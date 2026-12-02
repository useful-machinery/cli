use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};
use useful_test_support::watchdog::host_scaled_watchdog;

use super::api_test_support::{read_request, split_request};
use super::assignment::{AssignmentFixture, WATCHDOG, source_response, wire_time};
use super::gateway::{GatewayTask, RunnerHttpReply};
use super::http_response;
use super::run_command::hex_digest;
use super::workflow_run::isolated_command;

const TREE_OFFER: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-assignment-offer-workflow-tree.json");
const TREE_OFFER_WITHOUT_SOURCE: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-assignment-offer-no-source.json");
const SUPERSEDED: &str = include_str!("../fixtures/run-records/v1/commit-superseded-response.json");

pub(super) struct TreeFile<'a> {
    pub(super) path: &'a str,
    pub(super) bytes: &'a [u8],
    pub(super) executable: bool,
}

pub(super) struct RunRecordStore {
    broker: Arc<Broker>,
    digest: String,
    _blobs: GatewayTask,
}

struct Broker {
    blob_origin: String,
    tree_files: Vec<Value>,
    records: Mutex<Records>,
    changed: Notify,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum RecordRoute {
    Upload,
    Commit,
    Download,
}

#[derive(Clone, Copy)]
pub(super) enum RecordReply {
    Refused(&'static str),
    NotFound,
    Conflict,
    HoldFinalCommit,
}

#[derive(Clone, Debug)]
pub(super) struct RecordCommit {
    pub(super) request: Value,
    pub(super) outcome: Value,
    pub(super) run_state: Option<String>,
}

pub(super) struct DeferredCommit {
    reply: oneshot::Sender<Vec<u8>>,
    response: Vec<u8>,
}

impl DeferredCommit {
    pub(super) fn acknowledge(self) {
        self.reply.send(self.response).unwrap();
    }
}

#[derive(Default)]
struct Records {
    blobs: BTreeMap<String, Vec<u8>>,
    tree_downloads: Vec<Value>,
    commits: Vec<RecordCommit>,
    requests: BTreeMap<RecordRoute, Vec<Value>>,
    replies: BTreeMap<RecordRoute, RecordReply>,
    closes: BTreeMap<RecordRoute, usize>,
    closed_requests: BTreeMap<RecordRoute, usize>,
    downloads: BTreeMap<String, KeptRecord>,
    held_commit: Option<(Value, oneshot::Receiver<()>)>,
    defer_waiting_commit: bool,
    waiting_commit: Option<DeferredCommit>,
    supersede_waiting: bool,
    source_credential_requests: usize,
}

struct KeptRecord {
    description: Value,
    files: BTreeMap<String, u64>,
}

impl RunRecordStore {
    pub(super) async fn start(files: &[TreeFile<'_>]) -> Self {
        Self::start_with_blob_fallback(files, |mut stream, _| async move {
            let _ = stream
                .write_all(&http_response("404 Not Found", None, b""))
                .await;
        })
        .await
    }

    pub(super) async fn start_with_blob_fallback<F>(
        files: &[TreeFile<'_>],
        fallback: impl Fn(tokio::net::TcpStream, Vec<u8>) -> F + Send + 'static,
    ) -> Self
    where
        F: Future<Output = ()> + Send,
    {
        Self::start_broker(files, None, fallback).await
    }

    pub(super) async fn start_invalid_tree(files: &[TreeFile<'_>]) -> Self {
        let fixture: Value = serde_json::from_str(TREE_OFFER_WITHOUT_SOURCE).unwrap();
        let digest = fixture["payload"]["executionSpec"]["workflowTree"]["digest"]
            .as_str()
            .unwrap();
        Self::start_broker(files, Some(digest), |mut stream, _| async move {
            let _ = stream
                .write_all(&http_response("404 Not Found", None, b""))
                .await;
        })
        .await
    }

    async fn start_broker<F>(
        files: &[TreeFile<'_>],
        refused_tree_digest: Option<&str>,
        fallback: impl Fn(tokio::net::TcpStream, Vec<u8>) -> F + Send + 'static,
    ) -> Self
    where
        F: Future<Output = ()> + Send,
    {
        let tree = tempfile::tempdir().unwrap();
        let mut tree_blobs = BTreeMap::new();
        let mut tree_files = Vec::new();
        for file in files {
            let path = tree.path().join(file.path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, file.bytes).unwrap();
            if file.executable {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let hash = hex_digest(file.bytes);
            tree_files.push(json!({
                "path": file.path,
                "sha256": hash,
                "size": file.bytes.len(),
                "executable": file.executable,
            }));
            tree_blobs.insert(hash, file.bytes.to_vec());
        }
        tree_files.sort_by(|left, right| left["path"].as_str().cmp(&right["path"].as_str()));

        let tree_path = tree.path().to_str().unwrap();
        let validation =
            isolated_command(&["workflow", "validate", tree_path, "--json"].map(str::to_owned))
                .output()
                .unwrap();
        let validation: Value = serde_json::from_slice(&validation.stdout).unwrap();
        let digest = if let Some(digest) = refused_tree_digest {
            assert_ne!(validation["outcome"], "valid", "{validation}");
            digest.to_owned()
        } else {
            assert_eq!(validation["outcome"], "valid", "{validation}");
            let digest = &validation["digest"];
            format!(
                "{}:{}",
                digest["algorithm"].as_str().unwrap(),
                digest["value"].as_str().unwrap(),
            )
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let broker = Arc::new(Broker {
            blob_origin: format!("http://{}", listener.local_addr().unwrap()),
            tree_files,
            records: Mutex::default(),
            changed: Notify::new(),
        });
        let blobs = broker.clone();
        let worker = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (mut stream, request) = tokio::task::spawn_blocking(move || {
                    let mut stream = stream.into_std().unwrap();
                    stream.set_nonblocking(false).unwrap();
                    let request = read_request(&mut stream);
                    stream.set_nonblocking(true).unwrap();
                    (tokio::net::TcpStream::from_std(stream).unwrap(), request)
                })
                .await
                .unwrap();
                if let Some(response) = blobs.blob_response(&tree_blobs, &request) {
                    let _ = stream.write_all(&response).await;
                } else {
                    fallback(stream, request).await;
                }
            }
        });
        Self {
            broker,
            digest,
            _blobs: GatewayTask(worker),
        }
    }

    pub(super) fn blob_origin(&self) -> &str {
        &self.broker.blob_origin
    }

    pub(super) fn offer(&self, workflow_path: &str, source: &AssignmentFixture) -> Value {
        let mut offer: Value = serde_json::from_str(TREE_OFFER).unwrap();
        let spec = &mut offer["payload"]["executionSpec"];
        let source = &source.offer["payload"]["executionSpec"];
        spec["primaryWorkspaceSource"] = source["primaryWorkspaceSource"].clone();
        spec["workflowDefinitionSource"] = source["workflowDefinitionSource"].clone();
        spec["capacity"]["sourceClosureDigest"] = source["capacity"]["sourceClosureDigest"].clone();
        self.fill_tree(&mut spec["workflowTree"], workflow_path);
        offer
    }

    pub(super) fn offer_without_source(&self, workflow_path: &str) -> Value {
        let mut offer: Value = serde_json::from_str(TREE_OFFER_WITHOUT_SOURCE).unwrap();
        let spec = &mut offer["payload"]["executionSpec"];
        spec["capacity"]["sourceClosureDigest"]["value"] =
            self.digest.strip_prefix("sha256:").unwrap().into();
        self.fill_tree(&mut spec["workflowTree"], workflow_path);
        offer
    }

    pub(super) fn numbered_offer_without_source(&self, workflow_path: &str, number: u64) -> Value {
        Self::number_offer(self.offer_without_source(workflow_path), number)
    }

    pub(super) fn numbered_offer(
        &self,
        workflow_path: &str,
        source: &AssignmentFixture,
        number: u64,
    ) -> Value {
        Self::number_offer(self.offer(workflow_path, source), number)
    }

    fn number_offer(mut offer: Value, number: u64) -> Value {
        offer["messageId"] = format!("cmsg_{number:026}").into();
        let payload = &mut offer["payload"];
        payload["effectId"] = format!("eff_{number:026}").into();
        payload["assignmentId"] = format!("asn_{number:026}").into();
        payload["attemptId"] = format!("atm_{number:026}").into();
        let run = format!("run_{number:026}");
        payload["executionSpec"]["workflowTree"]["runUrl"] =
            format!("https://usefulmachinery.com/acme/runs/{run}").into();
        payload["runId"] = run.into();
        offer
    }

    fn fill_tree(&self, tree: &mut Value, workflow_path: &str) {
        tree["workflowPath"] = workflow_path.into();
        tree["digest"] = self.digest.as_str().into();
        tree["files"] = json!(self.broker.tree_files);
        tree["bindings"] = json!({});
        tree["resolution"] = json!({});
    }

    pub(super) fn routes(
        &self,
    ) -> impl Fn(&[u8], &[u8]) -> Option<RunnerHttpReply> + Send + Sync + use<> {
        let broker = self.broker.clone();
        move |route, request| broker.route(route, request)
    }

    pub(super) fn tree_downloads(&self) -> Vec<Value> {
        self.broker.records.lock().unwrap().tree_downloads.clone()
    }

    pub(super) fn commits(&self) -> Vec<Value> {
        self.broker
            .records
            .lock()
            .unwrap()
            .commits
            .iter()
            .filter(|commit| commit.outcome == "stored")
            .map(|commit| commit.request.clone())
            .collect()
    }

    pub(super) fn record_requests(&self, route: RecordRoute) -> Vec<Value> {
        self.broker
            .records
            .lock()
            .unwrap()
            .requests
            .get(&route)
            .cloned()
            .unwrap_or_default()
    }

    pub(super) async fn wait_for_record_request(&self, route: RecordRoute) {
        host_scaled_watchdog(
            &format!("first {route:?} record request"),
            WATCHDOG,
            async {
                while self.record_requests(route).is_empty() {
                    self.broker.changed.notified().await;
                }
            },
        )
        .await;
    }

    pub(super) fn answer_record_requests(&self, route: RecordRoute, reply: RecordReply) {
        self.broker
            .records
            .lock()
            .unwrap()
            .replies
            .insert(route, reply);
    }

    pub(super) fn resume_record_requests(&self, route: RecordRoute) {
        let mut records = self.broker.records.lock().unwrap();
        records.replies.remove(&route);
        records.closes.remove(&route);
    }

    pub(super) fn close_record_requests(&self, route: RecordRoute, count: usize) {
        self.broker
            .records
            .lock()
            .unwrap()
            .closes
            .insert(route, count);
    }

    pub(super) async fn wait_for_closed_record_requests(&self, route: RecordRoute, count: usize) {
        host_scaled_watchdog("the record store to close connections", WATCHDOG, async {
            loop {
                if self
                    .broker
                    .records
                    .lock()
                    .unwrap()
                    .closed_requests
                    .get(&route)
                    .is_some_and(|closed| *closed >= count)
                {
                    return;
                }
                self.broker.changed.notified().await;
            }
        })
        .await;
    }

    pub(super) async fn wait_for_held_commit(&self) -> (Value, oneshot::Receiver<()>) {
        host_scaled_watchdog("final record commit to be held", WATCHDOG, async {
            loop {
                if let Some(held) = self.broker.records.lock().unwrap().held_commit.take() {
                    return held;
                }
                self.broker.changed.notified().await;
            }
        })
        .await
    }

    pub(super) fn defer_next_waiting_commit(&self) {
        self.broker.records.lock().unwrap().defer_waiting_commit = true;
    }

    pub(super) async fn wait_for_deferred_commit(&self) -> DeferredCommit {
        host_scaled_watchdog("waiting record response to be deferred", WATCHDOG, async {
            loop {
                if let Some(reply) = self.broker.records.lock().unwrap().waiting_commit.take() {
                    return reply;
                }
                self.broker.changed.notified().await;
            }
        })
        .await
    }

    pub(super) fn stored_manifest(&self, commit: &Value) -> Vec<u8> {
        let records = self.broker.records.lock().unwrap();
        records.blobs[commit["manifest"]["sha256"].as_str().unwrap()].clone()
    }

    pub(super) fn stored_run(&self, commit: &Value) -> Value {
        let records = self.broker.records.lock().unwrap();
        let manifest = &records.blobs[commit["manifest"]["sha256"].as_str().unwrap()];
        records.record_json(manifest, "run.json").unwrap()
    }

    pub(super) fn authorize_restore(&self, offer: &Value, commit: &Value) {
        self.authorize_restore_from_attempt(
            offer,
            commit,
            offer["payload"]["attemptNumber"].as_u64().unwrap() - 1,
        );
    }

    pub(super) fn authorize_restore_from_attempt(
        &self,
        offer: &Value,
        commit: &Value,
        stored_attempt: u64,
    ) {
        let mut records = self.broker.records.lock().unwrap();
        let manifest: Value =
            serde_json::from_slice(&records.blobs[commit["manifest"]["sha256"].as_str().unwrap()])
                .unwrap();
        let files: BTreeMap<_, _> = manifest["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|file| file["kind"] == "file")
            .map(|file| {
                (
                    file["sha256"].as_str().unwrap().to_owned(),
                    file["sizeBytes"].as_u64().unwrap(),
                )
            })
            .collect();
        let payload = &offer["payload"];
        let description = json!({
            "runId": payload["runId"],
            "engineRunId": manifest["run"],
            "attemptNumber": stored_attempt,
            "sequence": commit["sequence"],
            "storedAt": wire_time(time::Duration::ZERO),
            "manifest": commit["manifest"],
            "fileCount": files.len(),
            "totalSizeBytes": files.values().sum::<u64>(),
        });
        records.downloads.insert(
            payload["attemptId"].as_str().unwrap().to_owned(),
            KeptRecord { description, files },
        );
    }

    pub(super) fn find_commit(
        &self,
        select: impl Fn(&RecordCommit) -> bool,
    ) -> Option<RecordCommit> {
        self.broker
            .records
            .lock()
            .unwrap()
            .commits
            .iter()
            .find(|commit| select(commit))
            .cloned()
    }

    pub(super) async fn wait_for_commit(
        &self,
        description: &str,
        select: impl Fn(&RecordCommit) -> bool,
    ) -> RecordCommit {
        host_scaled_watchdog(description, WATCHDOG, async {
            loop {
                if let Some(commit) = self.find_commit(&select) {
                    return commit;
                }
                self.broker.changed.notified().await;
            }
        })
        .await
    }

    pub(super) async fn wait_for_repeated_commit(&self, request: &Value) {
        host_scaled_watchdog("the stored record to be retried", WATCHDOG, async {
            loop {
                if self
                    .broker
                    .records
                    .lock()
                    .unwrap()
                    .commits
                    .iter()
                    .filter(|commit| commit.outcome == "stored" && &commit.request == request)
                    .take(2)
                    .count()
                    == 2
                {
                    return;
                }
                self.broker.changed.notified().await;
            }
        })
        .await;
    }

    pub(super) fn supersede_waiting_commits(&self) {
        self.broker.records.lock().unwrap().supersede_waiting = true;
    }

    pub(super) fn source_credential_requests(&self) -> usize {
        self.broker
            .records
            .lock()
            .unwrap()
            .source_credential_requests
    }
}

impl Broker {
    fn route(&self, route: &[u8], request: &[u8]) -> Option<RunnerHttpReply> {
        let (_, body) = split_request(request).unwrap();
        let route = match route {
            b"/v1/runner/workflow-trees/download-capabilities" => {
                let response = self.tree_capabilities(serde_json::from_slice(body).unwrap());
                return Some(source_response("200 OK", response).into());
            }
            b"/v1/runner/run-records/upload-capabilities" => RecordRoute::Upload,
            b"/v1/runner/run-records/commit" => RecordRoute::Commit,
            b"/v1/runner/run-records/download-capabilities" => RecordRoute::Download,
            b"/v1/runner/source-credentials" | b"/v1/runner/workflow-git-credentials" => {
                self.records.lock().unwrap().source_credential_requests += 1;
                return None;
            }
            _ => return None,
        };
        let request: Value = serde_json::from_slice(body).unwrap();
        let mut records = self.records.lock().unwrap();
        records
            .requests
            .entry(route)
            .or_default()
            .push(request.clone());
        self.changed.notify_one();
        if let Some(remaining) = records.closes.get_mut(&route)
            && *remaining > 0
        {
            *remaining -= 1;
            *records.closed_requests.entry(route).or_default() += 1;
            // The fake Gateway closes a deferred socket when its sender is dropped.
            let (_, reply) = oneshot::channel();
            return Some(RunnerHttpReply::Deferred(reply));
        }
        let reply = records.replies.get(&route).copied();
        let response = match reply {
            Some(RecordReply::Refused(fixture)) => serde_json::from_str(fixture).unwrap(),
            Some(RecordReply::NotFound) => {
                return Some(source_response("404 Not Found", Value::Null).into());
            }
            Some(RecordReply::Conflict) => {
                return Some(source_response("409 Conflict", Value::Null).into());
            }
            Some(RecordReply::HoldFinalCommit) | None => match route {
                RecordRoute::Upload => self.upload_capabilities(&records, &request),
                RecordRoute::Commit => {
                    return Some(
                        records
                            .commit(request, matches!(reply, Some(RecordReply::HoldFinalCommit))),
                    );
                }
                RecordRoute::Download => self.download_capabilities(&records, &request),
            },
        };
        Some(source_response("200 OK", response).into())
    }

    fn tree_capabilities(&self, request: Value) -> Value {
        let files: Vec<_> = request["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|path| {
                let mut file = self
                    .tree_files
                    .iter()
                    .find(|file| &file["path"] == path)
                    .unwrap()
                    .clone();
                let sha256 = file["sha256"].as_str().unwrap();
                file["url"] = format!("{}/tree/{sha256}", self.blob_origin).into();
                file
            })
            .collect();
        let answer = json!({
            "schemaVersion": 1,
            "digest": request["digest"],
            "capabilityExpiresAt": wire_time(time::Duration::hours(1)),
            "files": files,
        });
        self.records.lock().unwrap().tree_downloads.push(request);
        answer
    }

    fn upload_capabilities(&self, records: &Records, request: &Value) -> Value {
        let files: Vec<_> = request["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| {
                let sha256 = file["sha256"].as_str().unwrap();
                let mut file = file.clone();
                let held = records.blobs.contains_key(sha256);
                file["held"] = held.into();
                if !held {
                    file["url"] = format!("{}/records/{sha256}", self.blob_origin).into();
                    file["headers"] = json!({"If-None-Match": "*"});
                }
                file
            })
            .collect();
        json!({
            "schemaVersion": 1,
            "outcome": "issued",
            "capabilityExpiresAt": wire_time(time::Duration::hours(1)),
            "files": files,
        })
    }

    fn download_capabilities(&self, records: &Records, request: &Value) -> Value {
        let Some(kept) = records
            .downloads
            .get(request["attemptId"].as_str().unwrap())
        else {
            return json!({"schemaVersion": 1, "outcome": "refused", "reason": "record_absent"});
        };
        let requested = request["files"].as_array().unwrap();
        let mut files = Vec::new();
        if requested.is_empty() {
            files.push(kept.description["manifest"].clone());
        } else {
            for digest in requested {
                let Some(size) = kept.files.get(digest.as_str().unwrap()) else {
                    return json!({"schemaVersion": 1, "outcome": "refused", "reason": "file_unavailable"});
                };
                files.push(json!({"sha256": digest, "sizeBytes": size}));
            }
        }
        for file in &mut files {
            let digest = file["sha256"].as_str().unwrap();
            file["url"] = format!("{}/records/{digest}", self.blob_origin).into();
        }
        json!({
            "schemaVersion": 1,
            "outcome": "issued",
            "record": kept.description,
            "capabilityExpiresAt": wire_time(time::Duration::hours(1)),
            "files": files,
        })
    }

    fn blob_response(&self, tree: &BTreeMap<String, Vec<u8>>, request: &[u8]) -> Option<Vec<u8>> {
        let (head, body) = split_request(request).unwrap();
        let mut parts = std::str::from_utf8(head).unwrap().split_ascii_whitespace();
        let method = parts.next().unwrap();
        let path = parts.next().unwrap();
        if let Some(bytes) = path.strip_prefix("/tree/").and_then(|key| tree.get(key))
            && method == "GET"
        {
            return Some(http_response(
                "200 OK",
                Some("application/octet-stream"),
                bytes,
            ));
        }
        if let Some(key) = path.strip_prefix("/records/")
            && method == "PUT"
        {
            if hex_digest(body) != key {
                return Some(http_response("400 Bad Request", None, b""));
            }
            self.records
                .lock()
                .unwrap()
                .blobs
                .insert(key.to_owned(), body.to_vec());
            return Some(http_response("200 OK", None, b""));
        }
        if let Some(key) = path.strip_prefix("/records/")
            && method == "GET"
            && let Some(bytes) = self.records.lock().unwrap().blobs.get(key)
        {
            return Some(http_response(
                "200 OK",
                Some("application/octet-stream"),
                bytes,
            ));
        }
        None
    }
}

impl Records {
    fn commit(&mut self, request: Value, hold_final: bool) -> RunnerHttpReply {
        let manifest = &request["manifest"];
        let sha256 = manifest["sha256"].as_str().unwrap();
        let manifest_bytes = self
            .blobs
            .get(sha256)
            .filter(|bytes| manifest["sizeBytes"] == bytes.len());
        let run_state = manifest_bytes
            .and_then(|bytes| self.record_json(bytes, "run.json"))
            .and_then(|record| record["state"].as_str().map(str::to_owned));
        if hold_final && run_state.as_deref() == Some("exited") {
            let (disconnected, waiting) = oneshot::channel();
            self.held_commit = Some((request, waiting));
            return RunnerHttpReply::Hold(disconnected);
        }
        let answer = if manifest_bytes.is_none() {
            json!({
                "schemaVersion": 1,
                "outcome": "incomplete",
                "missing": [manifest],
                "missingCount": 1,
            })
        } else if self.supersede_waiting && run_state.as_deref() == Some("waiting") {
            let mut refusal: Value = serde_json::from_str(SUPERSEDED).unwrap();
            refusal["keptSequence"] = (request["sequence"].as_u64().unwrap() + 1).into();
            refusal
        } else {
            json!({
                "schemaVersion": 1,
                "outcome": "stored",
                "sequence": request["sequence"],
                "storedAt": wire_time(time::Duration::ZERO),
            })
        };
        let defer = run_state.as_deref() == Some("waiting")
            && std::mem::take(&mut self.defer_waiting_commit);
        self.commits.push(RecordCommit {
            request,
            outcome: answer["outcome"].clone(),
            run_state,
        });
        let response = source_response("200 OK", answer);
        if defer {
            let (reply, deferred) = oneshot::channel();
            self.waiting_commit = Some(DeferredCommit { reply, response });
            RunnerHttpReply::Deferred(deferred)
        } else {
            response.into()
        }
    }

    fn record_json(&self, manifest: &[u8], path: &str) -> Option<Value> {
        let manifest: Value = serde_json::from_slice(manifest).ok()?;
        let entry = manifest["entries"]
            .as_array()?
            .iter()
            .find(|entry| entry["path"] == path)?;
        let bytes = self.blobs.get(entry["sha256"].as_str()?)?;
        serde_json::from_slice(bytes).ok()
    }
}
