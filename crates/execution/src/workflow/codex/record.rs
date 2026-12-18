use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Write as _};
use std::num::NonZeroU64;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::workflow::agent_diagnostics::AgentDiagnosticSession;

const MAXIMUM_SUMMARY_STRING_BYTES: usize = 256;
const MAXIMUM_UNREADABLE_TEXT_BYTES: usize = 4 * 1024;
// Preserve enough lookahead to decode a UTF-8 character crossing the excerpt boundary.
const MAXIMUM_UNREADABLE_PREFIX_BYTES: usize = MAXIMUM_UNREADABLE_TEXT_BYTES + 3;

pub(super) struct ConversationRecordLimits {
    maximum_string_bytes: usize,
    maximum_stream_bytes: usize,
    maximum_conversations: usize,
    maximum_token_usage_bytes: usize,
}

impl ConversationRecordLimits {
    pub(super) const fn profile() -> Self {
        Self {
            maximum_string_bytes: 256 * 1024,
            maximum_stream_bytes: 64 * 1024 * 1024,
            maximum_conversations: 1024,
            maximum_token_usage_bytes: 4 * 1024,
        }
    }
}

/// Observes the exchange independently of the parser that decides the step.
pub(super) struct ConversationRecord {
    session: AgentDiagnosticSession,
    writer: Option<BufWriter<File>>,
    limits: ConversationRecordLimits,
    maximum_line_bytes: usize,
    line: Vec<u8>,
    line_bytes: usize,
    client_requests: HashMap<u64, ClientRequest>,
    lead_observed: bool,
    conversations: Vec<Conversation>,
    conversation_indices: HashMap<String, Option<usize>>,
    stream: StreamSummary,
    stream_limit_reached: bool,
}

#[derive(Clone, Copy)]
enum ClientRequest {
    ThreadStart,
    Turn,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum Direction {
    Client,
    Server,
}

enum FrameKind {
    ClientRequest(ClientRequest),
    ThreadStartReply,
    Notification,
    StreamOnly,
}

#[derive(Deserialize)]
struct FrameHeader {
    #[serde(default, deserialize_with = "present_value")]
    id: Option<Value>,
    #[serde(default, deserialize_with = "present_value")]
    method: Option<Value>,
}

fn present_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    // An explicit null still occupies the field, even in a protocol-breaking frame.
    Value::deserialize(deserializer).map(Some)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FrameEntry<'a> {
    from: Direction,
    frame: &'a Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    cut_strings: Option<usize>,
}

#[derive(Serialize)]
struct UnreadableEntry<'a> {
    from: Direction,
    unreadable: UnreadableLine<'a>,
}

#[derive(Serialize)]
struct UnreadableLine<'a> {
    bytes: usize,
    text: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Summary<'a> {
    schema_version: u8,
    conversations: &'a [Conversation],
    conversations_omitted: usize,
    stream: &'a StreamSummary,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Conversation {
    thread_id: String,
    lead: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_thread_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_nickname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    turns_started: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    turns_completed: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_turn_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_usage: Option<Value>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamSummary {
    retained_frames: usize,
    retained_bytes: usize,
    filtered_frames: usize,
    discarded_frames: usize,
    discarded_bytes: usize,
    cut_strings: usize,
    unreadable_lines: usize,
    write_failed: bool,
}

impl ConversationRecord {
    pub(super) fn open(
        session: AgentDiagnosticSession,
        maximum_frame_bytes: NonZeroU64,
        limits: ConversationRecordLimits,
    ) -> Self {
        let writer = session
            .open_codex_conversation_stream()
            .ok()
            .map(BufWriter::new);
        Self {
            session,
            limits,
            maximum_line_bytes: usize::try_from(maximum_frame_bytes.get()).unwrap_or(usize::MAX),
            line: Vec::new(),
            line_bytes: 0,
            client_requests: HashMap::new(),
            lead_observed: false,
            conversations: Vec::new(),
            conversation_indices: HashMap::new(),
            stream: StreamSummary {
                write_failed: writer.is_none(),
                ..StreamSummary::default()
            },
            stream_limit_reached: false,
            writer,
        }
    }

    pub(super) fn record_stdout(&mut self, bytes: &[u8]) {
        for fragment in bytes.split_inclusive(|byte| *byte == b'\n') {
            if self.writer.is_none() {
                break;
            }
            let complete = fragment.strip_suffix(b"\n");
            let payload = complete.unwrap_or(fragment);
            self.line_bytes = self.line_bytes.saturating_add(payload.len());
            let payload = if self.line_bytes > self.maximum_line_bytes {
                self.line.truncate(MAXIMUM_UNREADABLE_PREFIX_BYTES);
                let remaining = MAXIMUM_UNREADABLE_PREFIX_BYTES.saturating_sub(self.line.len());
                &payload[..payload.len().min(remaining)]
            } else {
                payload
            };
            self.line.extend_from_slice(payload);
            if complete.is_some() {
                self.end_stdout_line(true);
            }
        }
    }

    fn end_stdout_line(&mut self, terminated: bool) {
        let mut line = std::mem::take(&mut self.line);
        let bytes = std::mem::take(&mut self.line_bytes);
        if terminated && bytes <= self.maximum_line_bytes {
            self.record_frame(Direction::Server, &line);
        } else {
            self.record_unreadable(Direction::Server, bytes, &line);
        }
        line.clear();
        self.line = line;
    }

    pub(super) fn record_sent(&mut self, frame: &[u8]) {
        if self.writer.is_some() {
            self.record_frame(Direction::Client, frame);
        }
    }

    pub(super) fn flush(&mut self) {
        if let Some(writer) = &mut self.writer
            && writer.flush().is_err()
        {
            self.stop_writing();
        }
    }

    pub(super) fn finish(mut self) {
        if self.writer.is_some() && self.line_bytes != 0 {
            self.end_stdout_line(false);
        }
        self.flush();
        if let Some(writer) = self.writer.take()
            && writer.get_ref().sync_all().is_err()
        {
            self.stream.write_failed = true;
        }

        let summary = Summary {
            schema_version: 1,
            conversations: &self.conversations,
            conversations_omitted: self.conversation_indices.len() - self.conversations.len(),
            stream: &self.stream,
        };
        if let Ok(mut bytes) = serde_json::to_vec_pretty(&summary) {
            bytes.push(b'\n');
            let _ = self.session.retain_codex_conversations(&bytes);
        }
    }

    fn stop_writing(&mut self) {
        self.stream.write_failed = true;
        if let Some(writer) = self.writer.take() {
            // Avoid BufWriter's implicit retry of a failed flush on drop.
            drop(writer.into_parts());
        }
    }

    fn record_frame(&mut self, from: Direction, bytes: &[u8]) {
        let Some(header) = decode_header(bytes) else {
            self.record_unreadable(from, bytes.len(), bytes);
            return;
        };
        let Some(kind) = self.classify(from, &header) else {
            self.stream.filtered_frames += 1;
            return;
        };
        let Ok(mut frame) = serde_json::from_slice::<Value>(bytes) else {
            self.record_unreadable(from, bytes.len(), bytes);
            return;
        };
        match kind {
            FrameKind::ClientRequest(request) => {
                if let Some(id) = header.id.as_ref().and_then(Value::as_u64) {
                    self.client_requests.insert(id, request);
                }
            }
            FrameKind::ThreadStartReply => {
                if !self.lead_observed
                    && let Some(thread) = frame.pointer("/result/thread")
                    && summary_string(&thread["id"]).is_some_and(|id| !id.is_empty())
                {
                    self.lead_observed = true;
                    self.observe_thread(thread, true);
                }
            }
            FrameKind::Notification => {
                if let Some(method) = header.method.as_ref().and_then(Value::as_str) {
                    self.observe_notification(method, &frame["params"]);
                }
            }
            FrameKind::StreamOnly => {}
        }
        let cut_strings = trim_strings(&mut frame, self.limits.maximum_string_bytes);
        let entry = FrameEntry {
            from,
            frame: &frame,
            cut_strings: (cut_strings > 0).then_some(cut_strings),
        };
        if self.append_entry(&entry) {
            self.stream.cut_strings += cut_strings;
        }
    }

    fn record_unreadable(&mut self, from: Direction, bytes: usize, prefix: &[u8]) {
        if matches!(from, Direction::Client) {
            return;
        }
        self.stream.unreadable_lines += 1;
        let prefix = &prefix[..prefix.len().min(MAXIMUM_UNREADABLE_PREFIX_BYTES)];
        let text = String::from_utf8_lossy(prefix);
        let text = &text[..text.floor_char_boundary(MAXIMUM_UNREADABLE_TEXT_BYTES)];
        self.append_entry(&UnreadableEntry {
            from,
            unreadable: UnreadableLine { bytes, text },
        });
    }

    fn classify(&self, from: Direction, header: &FrameHeader) -> Option<FrameKind> {
        let method = header.method.as_ref().and_then(Value::as_str);
        match (from, &header.id, &header.method) {
            (Direction::Client, Some(_), Some(_)) => match method {
                Some("thread/start") => Some(FrameKind::ClientRequest(ClientRequest::ThreadStart)),
                Some("turn/start" | "turn/interrupt") => {
                    Some(FrameKind::ClientRequest(ClientRequest::Turn))
                }
                _ => None,
            },
            (Direction::Client, Some(_), None) | (Direction::Server, Some(_), Some(_)) => {
                Some(FrameKind::StreamOnly)
            }
            (Direction::Server, Some(id), None) => {
                match self.client_requests.get(&id.as_u64()?)? {
                    ClientRequest::ThreadStart => Some(FrameKind::ThreadStartReply),
                    ClientRequest::Turn => Some(FrameKind::StreamOnly),
                }
            }
            (Direction::Server, None, Some(_)) => match method {
                Some(
                    "thread/started"
                    | "thread/status/changed"
                    | "thread/closed"
                    | "thread/compacted"
                    | "thread/tokenUsage/updated"
                    | "turn/started"
                    | "turn/completed"
                    | "item/started"
                    | "item/completed"
                    | "error"
                    | "model/rerouted",
                ) => Some(FrameKind::Notification),
                _ => None,
            },
            _ => None,
        }
    }

    fn append_entry(&mut self, entry: &impl Serialize) -> bool {
        let Some(writer) = &mut self.writer else {
            return false;
        };
        let Ok(mut bytes) = serde_json::to_vec(entry) else {
            self.stop_writing();
            return false;
        };
        bytes.push(b'\n');
        if self.stream_limit_reached
            || bytes.len() > self.limits.maximum_stream_bytes - self.stream.retained_bytes
        {
            self.stream_limit_reached = true;
            self.stream.discarded_frames += 1;
            self.stream.discarded_bytes += bytes.len();
            return false;
        }
        if writer.write_all(&bytes).is_err() {
            self.stop_writing();
            return false;
        }
        self.stream.retained_frames += 1;
        self.stream.retained_bytes += bytes.len();
        true
    }

    fn observe_thread(&mut self, thread: &Value, lead: bool) {
        let Some(id) = summary_string(&thread["id"]) else {
            return;
        };
        let Some(conversation) = self.conversation(id) else {
            return;
        };
        conversation.lead |= lead;
        if let Some(parent) = summary_string(&thread["parentThreadId"]) {
            conversation.parent_thread_id = Some(parent.to_owned());
        }
        if let Some(nickname) = summary_string(&thread["agentNickname"]) {
            conversation.agent_nickname = Some(nickname.to_owned());
        }
        if let Some(role) = summary_string(&thread["agentRole"]) {
            conversation.agent_role = Some(role.to_owned());
        }
    }

    fn observe_notification(&mut self, method: &str, params: &Value) {
        if method == "thread/started" {
            self.observe_thread(&params["thread"], false);
            return;
        }
        let Some(id) = summary_string(&params["threadId"]) else {
            return;
        };
        let maximum_token_usage_bytes = self.limits.maximum_token_usage_bytes;
        let Some(conversation) = self.conversation(id) else {
            return;
        };
        match method {
            "turn/started" | "turn/completed" => {
                if method == "turn/started" {
                    *conversation.turns_started.get_or_insert(0) += 1;
                } else {
                    *conversation.turns_completed.get_or_insert(0) += 1;
                }
                if let Some(status) = summary_string(&params["turn"]["status"]) {
                    conversation.last_turn_status = Some(status.to_owned());
                }
            }
            "thread/tokenUsage/updated" if params["tokenUsage"].is_object() => {
                let usage = &params["tokenUsage"];
                conversation.token_usage = serde_json::to_vec(usage)
                    .ok()
                    .filter(|bytes| bytes.len() <= maximum_token_usage_bytes)
                    .map(|_| usage.clone());
            }
            _ => {}
        }
    }

    fn conversation(&mut self, id: &str) -> Option<&mut Conversation> {
        if let Some(index) = self.conversation_indices.get(id).copied() {
            return index.map(|index| &mut self.conversations[index]);
        }
        let index = self.conversations.len();
        if index >= self.limits.maximum_conversations {
            // Keep only the ID of an omitted conversation so repeated frames count once.
            self.conversation_indices.insert(id.to_owned(), None);
            return None;
        }
        self.conversations.push(Conversation {
            thread_id: id.to_owned(),
            ..Conversation::default()
        });
        self.conversation_indices.insert(id.to_owned(), Some(index));
        Some(&mut self.conversations[index])
    }
}

fn trim_strings(value: &mut Value, maximum_bytes: usize) -> usize {
    match value {
        Value::String(text) if text.len() > maximum_bytes => {
            text.truncate(text.floor_char_boundary(maximum_bytes));
            1
        }
        Value::Array(values) => values
            .iter_mut()
            .map(|value| trim_strings(value, maximum_bytes))
            .sum(),
        Value::Object(fields) => fields
            .values_mut()
            .map(|value| trim_strings(value, maximum_bytes))
            .sum(),
        _ => 0,
    }
}

fn decode_header(bytes: &[u8]) -> Option<FrameHeader> {
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.trim_start().starts_with('{') {
        return None;
    }
    let header: FrameHeader = serde_json::from_str(text).ok()?;
    (header.id.is_some() || header.method.is_some()).then_some(header)
}

fn summary_string(value: &Value) -> Option<&str> {
    value
        .as_str()
        .filter(|value| value.len() <= MAXIMUM_SUMMARY_STRING_BYTES)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use serde_json::json;

    use super::*;

    fn open_record(directory: &Path, limits: ConversationRecordLimits) -> ConversationRecord {
        let session = AgentDiagnosticSession::codex_fixture(directory.to_owned());
        ConversationRecord::open(session, NonZeroU64::new(4096).unwrap(), limits)
    }

    fn finish_record(record: ConversationRecord, directory: &Path) -> (String, Value) {
        record.finish();
        let session = directory.join("session");
        let stream = fs::read_to_string(session.join("stream.jsonl")).unwrap();
        let summary = fs::read_to_string(session.join("conversations.json")).unwrap();
        (stream, serde_json::from_str(&summary).unwrap())
    }

    fn read_frame(record: &mut ConversationRecord, frame: &Value) {
        record.record_stdout(format!("{frame}\n").as_bytes());
    }

    #[test]
    fn keeps_a_repeated_thread_start_reply_without_marking_another_lead() {
        let temporary = tempfile::tempdir().unwrap();
        let mut record = open_record(temporary.path(), ConversationRecordLimits::profile());
        record.record_sent(br#"{"id":2,"method":"thread/start"}"#);
        let reply = |thread_id: &str| json!({"id": 2, "result": {"thread": {"id": thread_id}}});
        let repeat = reply("another-thread");
        read_frame(&mut record, &reply("lead-thread"));
        read_frame(&mut record, &repeat);
        let (stream, summary) = finish_record(record, temporary.path());

        let last: Value = serde_json::from_str(stream.lines().last().unwrap()).unwrap();
        assert_eq!(last, json!({"from": "server", "frame": repeat}));
        assert_eq!(
            summary["conversations"],
            json!([{"threadId": "lead-thread", "lead": true}])
        );
    }

    #[test]
    fn keeps_a_bounded_lossy_excerpt_of_an_oversized_line_at_finish() {
        let temporary = tempfile::tempdir().unwrap();
        let mut record = open_record(temporary.path(), ConversationRecordLimits::profile());
        let prefix = "a".repeat(4092);
        record.record_stdout(prefix.as_bytes());
        record.record_stdout(&[0xff]);
        record.record_stdout("é".as_bytes());
        record.record_stdout(b"bc");
        let (stream, summary) = finish_record(record, temporary.path());

        let entry: Value = serde_json::from_str(&stream).unwrap();
        assert_eq!(
            entry,
            json!({"from": "server", "unreadable": {"bytes": 4097, "text": format!("{prefix}�")}})
        );
        assert_eq!(summary["stream"]["unreadableLines"], 1);
        assert_eq!(summary["stream"]["retainedFrames"], 1);
        assert_eq!(summary["stream"]["retainedBytes"], stream.len());
    }

    #[test]
    fn keeps_nested_strings_at_character_boundaries_and_counts_cuts() {
        let temporary = tempfile::tempdir().unwrap();
        let mut record = open_record(
            temporary.path(),
            ConversationRecordLimits {
                maximum_string_bytes: 14,
                ..ConversationRecordLimits::profile()
            },
        );
        let original = "abcdefghijklméx";
        let client = json!({
            "id": 4,
            "method": "turn/start",
            "params": {"input": [{"text": original, "type": "text"}]}
        });
        let server = json!({
            "method": "item/completed",
            "params": {"item": {"id": "item-1", "text": original, "complete": true}}
        });
        record.record_sent(client.to_string().as_bytes());
        read_frame(&mut record, &server);
        let (stream, summary) = finish_record(record, temporary.path());
        let entries: Vec<Value> = stream
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();

        let mut client = client;
        client["params"]["input"][0]["text"] = json!("abcdefghijklm");
        let mut server = server;
        server["params"]["item"]["text"] = json!("abcdefghijklm");
        assert_eq!(
            entries,
            [
                json!({"from": "client", "frame": client, "cutStrings": 1}),
                json!({"from": "server", "frame": server, "cutStrings": 1}),
            ]
        );
        assert_eq!(summary["stream"]["cutStrings"], 2);
    }

    #[test]
    fn keeps_only_the_stream_prefix_and_updates_usage_after_the_limit() {
        let temporary = tempfile::tempdir().unwrap();
        let usage = |cached_input| {
            json!({
                "method": "thread/tokenUsage/updated",
                "params": {
                    "threadId": "builder",
                    "tokenUsage": {"total": {"cachedInputTokens": cached_input}}
                }
            })
        };
        let retained = usage(1);
        let large = json!({"method": "item/completed", "params": {"text": "x".repeat(256)}});
        let small = json!({"method": "error"});
        let updated = usage(2);
        let entry_length =
            |frame: &Value| format!("{}\n", json!({"from": "server", "frame": frame})).len();
        let maximum_stream_bytes = entry_length(&retained) + entry_length(&small);
        let mut record = open_record(
            temporary.path(),
            ConversationRecordLimits {
                maximum_stream_bytes,
                ..ConversationRecordLimits::profile()
            },
        );
        for frame in [&retained, &large, &small, &updated] {
            read_frame(&mut record, frame);
        }
        let (stream, summary) = finish_record(record, temporary.path());

        assert_eq!(stream.lines().count(), 1);
        let entry: Value = serde_json::from_str(&stream).unwrap();
        assert_eq!(entry, json!({"from": "server", "frame": retained}));
        assert_eq!(summary["stream"]["retainedFrames"], 1);
        assert_eq!(summary["stream"]["retainedBytes"], stream.len());
        assert_eq!(summary["stream"]["discardedFrames"], 3);
        assert_eq!(
            summary["stream"]["discardedBytes"],
            entry_length(&large) + entry_length(&small) + entry_length(&updated)
        );
        assert_eq!(summary["stream"]["writeFailed"], false);
        assert_eq!(
            summary["conversations"][0]["tokenUsage"],
            updated["params"]["tokenUsage"]
        );
    }

    #[test]
    fn counts_omitted_conversations_once_and_keeps_observing_listed_conversations() {
        let temporary = tempfile::tempdir().unwrap();
        let mut record = open_record(
            temporary.path(),
            ConversationRecordLimits {
                maximum_conversations: 1,
                ..ConversationRecordLimits::profile()
            },
        );
        for id in ["listed", "omitted", "omitted", "listed"] {
            read_frame(
                &mut record,
                &json!({"method": "turn/started", "params": {"threadId": id}}),
            );
        }
        let (_, summary) = finish_record(record, temporary.path());

        assert_eq!(
            summary["conversations"],
            json!([{"threadId": "listed", "lead": false, "turnsStarted": 2}])
        );
        assert_eq!(summary["conversationsOmitted"], 1);
    }

    #[test]
    fn omits_an_oversized_latest_usage_report_from_the_summary() {
        let temporary = tempfile::tempdir().unwrap();
        let mut record = open_record(
            temporary.path(),
            ConversationRecordLimits {
                maximum_token_usage_bytes: 24,
                ..ConversationRecordLimits::profile()
            },
        );
        for usage in [json!({"input": 1}), json!({"extra": "x".repeat(24)})] {
            read_frame(
                &mut record,
                &json!({
                    "method": "thread/tokenUsage/updated",
                    "params": {"threadId": "lead", "tokenUsage": usage}
                }),
            );
        }
        let (stream, summary) = finish_record(record, temporary.path());

        assert_eq!(stream.lines().count(), 2);
        assert_eq!(
            summary["conversations"],
            json!([{"threadId": "lead", "lead": false}])
        );
    }
}
