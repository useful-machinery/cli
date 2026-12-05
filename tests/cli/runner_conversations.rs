use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error, Message, error::ProtocolError};
use useful_test_support::watchdog::host_scaled_watchdog;

use super::assignment::{WATCHDOG, cloud_frame};
use super::gateway::{RunnerMessage, RunnerSession, RunnerWelcome};
use super::runner_reconnect::ServingRunner;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Conversation {
    conversation_version: u64,
    name: String,
    recorded_by: String,
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Entry {
    advance_ms: u64,
    from: Peer,
    kind: Kind,
    payload: Option<Value>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Peer {
    Gateway,
    Runner,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Text,
    Ping,
    Pong,
    Close,
}

/// The runner the recorded conversations name in their hello.
const RECORDED_RUNNER: &str = "rnr_01k0z6r1w8f4jy2m7q9v3x5abd";

#[derive(Default)]
struct RunnerFrameNormalizer {
    message_ids: HashMap<String, String>,
    boot_ids: HashMap<String, String>,
}

impl RunnerFrameNormalizer {
    fn normalize(&mut self, frame: &mut Value) {
        frame["messageId"] = indexed_id(&mut self.message_ids, &frame["messageId"], "mid");
        frame["bootId"] = indexed_id(&mut self.boot_ids, &frame["bootId"], "boot");
        OffsetDateTime::parse(frame["sentAt"].as_str().unwrap(), &Rfc3339)
            .expect("runner sentAt must be an RFC 3339 timestamp");
        frame["sentAt"] = "«ts-1»".into();
        if let Some(version) = frame["payload"].get_mut("runnerVersion") {
            assert!(version.is_string(), "runnerVersion must be a string");
            *version = "«ver»".into();
        }
    }

    fn concrete_message_id(&self, placeholder: &str) -> &str {
        self.message_ids
            .iter()
            .find(|(_, normalized)| normalized.as_str() == placeholder)
            .unwrap_or_else(|| panic!("acknowledgement names an unseen runner frame {placeholder}"))
            .0
    }
}

fn indexed_id(ids: &mut HashMap<String, String>, id: &Value, kind: &str) -> Value {
    let next = ids.len() + 1;
    ids.entry(id.as_str().unwrap().to_owned())
        .or_insert_with(|| format!("«{kind}-{next}»"))
        .as_str()
        .into()
}

fn load_conversation(path: &Path) -> Conversation {
    let bytes = fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let conversation: Conversation = serde_json::from_slice(&bytes)
        .unwrap_or_else(|error| panic!("decode {}: {error}", path.display()));
    assert_eq!(conversation.conversation_version, 1);
    assert_eq!(conversation.recorded_by, "gateway");
    assert_eq!(path.file_stem().unwrap(), conversation.name.as_str());
    assert!(matches!(
        conversation.entries.last(),
        Some(Entry {
            kind: Kind::Close,
            ..
        })
    ));
    conversation
}

#[expect(
    clippy::disallowed_methods,
    reason = "replay applies the recording's delays to a separate runner process"
)]
async fn send_gateway_entry(
    socket: &mut RunnerSession,
    entry: Entry,
    normalizer: &RunnerFrameNormalizer,
) {
    tokio::time::sleep(Duration::from_millis(entry.advance_ms)).await;
    let message = match entry.kind {
        Kind::Text => {
            let mut frame = entry.payload.unwrap();
            if frame["type"] == "observation_ack" {
                let id = &mut frame["payload"]["acknowledgedMessageId"];
                *id = normalizer.concrete_message_id(id.as_str().unwrap()).into();
            }
            socket.send_frame(&frame).await;
            return;
        }
        Kind::Ping => Message::Ping(Default::default()),
        Kind::Pong => Message::Pong(Default::default()),
        Kind::Close => Message::Close(None),
    };
    socket.send(message).await.unwrap();
}

async fn assert_runner_entry(
    socket: &mut RunnerSession,
    mut entry: Entry,
    normalizer: &mut RunnerFrameNormalizer,
    name: &str,
) {
    // The recordings model a runner with step isolation, which requires Linux.
    if !cfg!(target_os = "linux")
        && let Some(frame) = entry.payload.as_mut()
        && frame["type"] == "hello"
    {
        frame["payload"]
            .as_object_mut()
            .unwrap()
            .remove("isolatesSteps");
    }
    let (kind, payload) = match socket.receive().await {
        Some(Ok(RunnerMessage::Frame(mut frame))) => {
            normalizer.normalize(&mut frame);
            (Kind::Text, Some(frame))
        }
        Some(Ok(RunnerMessage::Control(Message::Ping(bytes)))) if bytes.is_empty() => {
            (Kind::Ping, None)
        }
        Some(Ok(RunnerMessage::Control(Message::Pong(bytes)))) if bytes.is_empty() => {
            (Kind::Pong, None)
        }
        Some(Ok(RunnerMessage::Control(Message::Close(_)))) => (Kind::Close, None),
        message => panic!("unexpected runner message in {name}: {message:?}"),
    };
    assert_eq!(kind, entry.kind, "runner message kind in {name}");
    assert_eq!(payload, entry.payload, "runner frame in {name}");
}

async fn welcome(socket: &mut RunnerSession, opening: &Value) {
    let welcome = RunnerWelcome {
        ping_interval_seconds: 60,
        pong_timeout_seconds: 120,
        registration_mode: Some("enabled"),
        ..RunnerWelcome::default()
    };
    socket.send(welcome.continuing(opening)).await.unwrap();
    socket.acknowledge(opening).await.unwrap();
}

async fn release_unheld_assignment(socket: &mut RunnerSession) -> Value {
    let release: Value = serde_json::from_str(include_str!(
        "../fixtures/runner-protocol/v1/valid/cloud-assignment-release.json"
    ))
    .unwrap();
    socket.send_frame(&release).await;
    let Some(Ok(RunnerMessage::Frame(receipt))) = socket.receive().await else {
        panic!("runner did not send the release effect receipt");
    };
    assert_eq!(receipt["type"], "effect_acknowledged");
    assert_eq!(
        receipt["payload"]["effectId"],
        release["payload"]["effectId"]
    );
    receipt
}

async fn assert_closed(socket: &mut RunnerSession) {
    let next = socket.receive().await;
    assert!(
        matches!(
            next,
            None | Some(Ok(RunnerMessage::Control(Message::Close(_))))
                | Some(Err(Error::Protocol(
                    ProtocolError::ResetWithoutClosingHandshake
                )))
        ),
        "expected runner socket to close, got {next:?}"
    );
}

async fn replay(conversation: Conversation) {
    let mut runner = ServingRunner::start_as(Some(RECORDED_RUNNER)).await;
    let mut socket = runner.upgrade().await;
    let mut normalizer = RunnerFrameNormalizer::default();
    if conversation.name == "gateway.redelivery-after-reset" {
        // The recording begins after an earlier session on the same boot.
        let opening = socket.receive_hello().await;
        welcome(&mut socket, &opening).await;
        let receipt = release_unheld_assignment(&mut socket).await;
        socket.acknowledge(&receipt).await.unwrap();
        socket.send(Message::Close(None)).await.unwrap();
        assert_closed(&mut socket).await;
        socket = runner.upgrade().await;
        indexed_id(&mut normalizer.boot_ids, &opening["bootId"], "boot");
    }

    // Leave the listener bound without answering broker requests. In particular, the
    // source credential request stays pending until the recorded Gateway close.
    let mut gateway_closed = false;
    for entry in conversation.entries {
        assert!(
            !gateway_closed,
            "entry after close in {}",
            conversation.name
        );
        match entry.from {
            Peer::Gateway => {
                gateway_closed = entry.kind == Kind::Close;
                send_gateway_entry(&mut socket, entry, &normalizer).await;
            }
            Peer::Runner => {
                assert_runner_entry(&mut socket, entry, &mut normalizer, &conversation.name).await;
            }
        }
    }
    if gateway_closed {
        assert_closed(&mut socket).await;
    }
    runner.child.kill().await.unwrap();
}

#[tokio::test]
async fn replays_gateway_conversations_against_the_serving_runner() {
    let dir = crate::fixture_root().join("tests/fixtures/runner-conversations/v1");
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    assert!(!paths.is_empty(), "missing Gateway conversation fixtures");
    paths.sort();
    for path in paths {
        let conversation = load_conversation(&path);
        host_scaled_watchdog(conversation.name.clone(), WATCHDOG, replay(conversation)).await;
    }
}

#[tokio::test]
async fn rejects_sequence_correct_acknowledgement_for_another_runner_frame() {
    host_scaled_watchdog(
        "runner to reject an acknowledgement for another frame",
        WATCHDOG,
        async {
            let mut runner = ServingRunner::start_as(Some(RECORDED_RUNNER)).await;
            let mut socket = runner.upgrade().await;
            let opening = socket.receive_hello().await;
            welcome(&mut socket, &opening).await;
            let receipt = release_unheld_assignment(&mut socket).await;
            assert_ne!(opening["messageId"], receipt["messageId"]);
            socket
                .send_frame(&cloud_frame(
                    "observation_ack",
                    1,
                    json!({
                        "acknowledgedMessageId": opening["messageId"],
                        "acknowledgedSequence": receipt["sequence"],
                    }),
                ))
                .await;

            let next = socket.receive().await;
            assert!(
                matches!(&next, Some(Ok(RunnerMessage::Control(Message::Close(Some(frame)))))
                if frame.code == CloseCode::Protocol),
                "expected a protocol close after the mismatched acknowledgement, got {next:?}"
            );
            runner
                .assert_terminal_exit("the mismatched acknowledgement")
                .await;
        },
    )
    .await;
}
