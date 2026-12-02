use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use useful_test_support::watchdog::host_scaled_watchdog;

use super::api_test_support::split_request;
use super::assignment::{AssignmentSession, WATCHDOG, effect, source_response, wire_time};
use super::http_response;
use super::http_response_with_headers;
use super::run_command::hex_digest;
use super::run_records::{RunRecordStore, TreeFile};
use super::runner_work_root::assignment_directory;

const WORKFLOW: &str = "workflow.yaml";
const MINIMAL: &[u8] = b"schemaVersion: 1\nname: runInputs\nsteps:\n  work:\n    kind: cmd\n    command: {argv: ['true']}\n";
const MANIFEST: &[u8] = b"/v1/runner/run-inputs/manifest";
const CAPABILITIES: &[u8] = b"/v1/runner/run-inputs/download-capabilities";
const OBJECTS: &str = "/run-inputs/";
const INPUT_SET: &str = "ris_01k0z6r1w8f4jy2m7q9v3x5abc";
const OTHER_SET: &str = "ris_01k0z6r1w8f4jy2m7q9v3x5abx";
const TEXT: &str = "text/plain; charset=utf-8";
const JSON: &str = "application/json";
const BYTES: &str = "application/octet-stream";

#[derive(Default)]
struct Requests {
    manifest: Vec<Value>,
    capabilities: Vec<Value>,
    downloads: Vec<String>,
}

struct InputFixture {
    records: RunRecordStore,
    requests: Arc<Mutex<Requests>>,
}

impl InputFixture {
    async fn start(workflow: &[u8], objects: BTreeMap<String, ObjectReply>) -> Self {
        let requests = Arc::<Mutex<Requests>>::default();
        let storage_requests = Arc::clone(&requests);
        let objects = Arc::new(Mutex::new(objects));
        let records = RunRecordStore::start_with_blob_fallback(
            &[TreeFile {
                path: WORKFLOW,
                bytes: workflow,
                executable: false,
            }],
            move |stream, request| {
                let requests = Arc::clone(&storage_requests);
                let objects = Arc::clone(&objects);
                async move {
                    serve_object(stream, &request, &requests, &objects).await;
                }
            },
        )
        .await;
        Self { records, requests }
    }

    fn offer(&self, digest: Option<&str>) -> Value {
        let mut offer = self.records.offer_without_source(WORKFLOW);
        if let Some(digest) = digest {
            offer["payload"]["executionSpec"]["runInputs"] = json!({
                "inputSetId": INPUT_SET,
                "manifestDigest": {"algorithm": "sha256", "value": digest},
            });
        }
        offer
    }

    async fn connect(
        &self,
        manifest_reply: Vec<u8>,
        answer_capabilities: impl Fn(usize, &Value, &str) -> Vec<u8> + Send + Sync + 'static,
    ) -> AssignmentSession {
        let records = self.records.routes();
        let origin = self.records.blob_origin().to_owned();
        let requests = Arc::clone(&self.requests);
        AssignmentSession::connect(
            None,
            None,
            move |route, request| {
                if !matches!(route, MANIFEST | CAPABILITIES) {
                    return records(route, request);
                }
                let (head, body) = split_request(request).unwrap();
                assert!(head.starts_with(b"POST "));
                let request: Value = serde_json::from_slice(body).unwrap();
                let mut requests = requests.lock().unwrap();
                let response = if route == MANIFEST {
                    requests.manifest.push(request);
                    manifest_reply.clone()
                } else {
                    let sequence = requests.capabilities.len();
                    let response = answer_capabilities(sequence, &request, &origin);
                    requests.capabilities.push(request);
                    response
                };
                Some(response.into())
            },
            &[],
        )
        .await
    }

    fn assert_requests(&self, session: &AssignmentSession, offer: &Value, batches: &[&[String]]) {
        let requests = self.requests.lock().unwrap();
        let identity = json!({
            "schemaVersion": 1,
            "bootId": session.hello["bootId"],
            "assignmentId": offer["payload"]["assignmentId"],
            "executionSpecId": offer["payload"]["executionSpec"]["executionSpecId"],
        });
        if offer["payload"]["executionSpec"]["runInputs"].is_null() {
            assert!(requests.manifest.is_empty(), "{:?}", requests.manifest);
        } else {
            assert_eq!(requests.manifest, std::slice::from_ref(&identity));
        }
        let expected: Vec<_> = batches
            .iter()
            .map(|batch| {
                let mut request = identity.clone();
                request["members"] = json!(batch);
                request
            })
            .collect();
        assert_eq!(requests.capabilities, expected);
    }

    fn assert_downloads(&self, members: &[String]) {
        assert_eq!(self.requests.lock().unwrap().downloads, members);
    }
}

struct ObjectReply {
    response: Vec<u8>,
    pause: Option<ObjectPause>,
}

impl ObjectReply {
    fn new(response: Vec<u8>) -> Self {
        Self {
            response,
            pause: None,
        }
    }

    fn content(bytes: &[u8]) -> Self {
        Self::new(http_response("200 OK", Some(BYTES), bytes))
    }

    fn held(bytes: &[u8]) -> (Self, HeldObject) {
        assert!(bytes.len() > 1);
        let (ready, started) = oneshot::channel();
        let (finish, complete) = oneshot::channel();
        let (closed, disconnected) = oneshot::channel();
        let mut object = Self::content(bytes);
        object.pause = Some(ObjectPause {
            ready,
            complete,
            closed,
        });
        (
            object,
            HeldObject {
                started,
                finish,
                disconnected,
            },
        )
    }
}

struct ObjectPause {
    ready: oneshot::Sender<()>,
    complete: oneshot::Receiver<()>,
    closed: oneshot::Sender<()>,
}

struct HeldObject {
    started: oneshot::Receiver<()>,
    finish: oneshot::Sender<()>,
    disconnected: oneshot::Receiver<()>,
}

async fn serve_object(
    mut stream: TcpStream,
    request: &[u8],
    requests: &Mutex<Requests>,
    objects: &Mutex<BTreeMap<String, ObjectReply>>,
) {
    let (head, _) = split_request(request).unwrap();
    let line = std::str::from_utf8(head).unwrap().lines().next().unwrap();
    let mut parts = line.split_ascii_whitespace();
    assert_eq!(parts.next(), Some("GET"), "{line}");
    let path = parts.next().unwrap();
    let id = path.strip_prefix(OBJECTS).unwrap_or(path);
    requests.lock().unwrap().downloads.push(id.to_owned());
    let object = objects.lock().unwrap().remove(id);
    let Some(ObjectReply { response, pause }) = object else {
        let _ = stream
            .write_all(&http_response("404 Not Found", None, b""))
            .await;
        return;
    };
    let Some(pause) = pause else {
        let _ = stream.write_all(&response).await;
        return;
    };

    // Send headers and all but the last byte, then keep the body open until the test
    // finishes this object or the runner cancels the request.
    let (prefix, suffix) = response.split_at(response.len() - 1);
    stream.write_all(prefix).await.unwrap();
    pause.ready.send(()).unwrap();
    let mut unexpected = [0];
    tokio::select! {
        result = pause.complete => {
            result.unwrap();
            stream.write_all(suffix).await.unwrap();
        }
        result = stream.read(&mut unexpected) => {
            match result {
                Ok(0) => {}
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                other => panic!("expected the runner to close the incomplete download: {other:?}"),
            }
            pause.closed.send(()).unwrap();
        }
    }
}

fn manifest_reply(manifest: &Value, digest: &str) -> Vec<u8> {
    source_response(
        "200 OK",
        json!({
            "schemaVersion": 1,
            "inputSetId": INPUT_SET,
            "manifestDigest": {"algorithm": "sha256", "value": digest},
            "manifest": manifest,
        }),
    )
}

/// Encodes `value` with every object's members in descending key order, which
/// is never the canonical ascending order for an object of two or more members.
fn descending_members(value: &Value) -> String {
    match value {
        Value::Object(members) => {
            let members: Vec<String> = members
                .iter()
                .rev()
                .map(|(key, member)| format!("{}:{}", json!(key), descending_members(member)))
                .collect();
            format!("{{{}}}", members.join(","))
        }
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(descending_members).collect();
            format!("[{}]", items.join(","))
        }
        scalar => scalar.to_string(),
    }
}

/// The manifest answer with the manifest's members out of canonical order, as
/// the Gateway sends them: the runner has to canonicalize before it digests.
fn unordered_manifest_reply(manifest: &Value, digest: &str) -> Vec<u8> {
    let body = format!(
        r#"{{"schemaVersion":1,"inputSetId":"{INPUT_SET}","manifestDigest":{{"algorithm":"sha256","value":"{digest}"}},"manifest":{}}}"#,
        descending_members(manifest)
    );
    http_response_with_headers(
        "200 OK",
        Some(JSON),
        &[("Cache-Control", "private, no-store")],
        body.as_bytes(),
    )
}

fn no_capabilities(_: usize, _: &Value, _: &str) -> Vec<u8> {
    source_response("404 Not Found", Value::Null)
}

async fn decline(session: &mut AssignmentSession, offer: &Value, kind: &str, reason: &str) {
    session
        .offer_and_prepare(offer, time::Duration::minutes(15))
        .await;
    let frame = session.expect(offer, "assignment_rejected").await;
    let decline = &frame["payload"]["decline"];
    assert_eq!(decline["type"], kind, "{frame}");
    assert_eq!(decline["reason"], reason, "{frame}");
    assert_eq!(
        decline["diagnostic"]["stage"], "input_materialization",
        "{frame}"
    );
    session.wait_for_idle().await;
    session.flush_observations().await;
    session.assert_never_accepted(offer);
}

fn staging(private: &Path) -> Vec<PathBuf> {
    let entries = match fs::read_dir(private) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => panic!("read {private:?}: {error}"),
    };
    entries
        .map(|entry| entry.unwrap())
        .filter(|entry| {
            entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(b"run-inputs-")
        })
        .map(|entry| entry.path())
        .collect()
}

fn private_root(session: &AssignmentSession, offer: &Value) -> PathBuf {
    assignment_directory(session, offer).join("private")
}

fn ids(members: &[&str]) -> Vec<String> {
    members.iter().map(|member| (*member).to_owned()).collect()
}

#[tokio::test]
async fn runner_accepts_each_shared_canonical_manifest_digest() {
    let file: Value = serde_json::from_str(include_str!(
        "../fixtures/run-inputs/v1/manifest-digests.json"
    ))
    .unwrap();
    for vector in file["vectors"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let digest = vector["sha256"].as_str().unwrap();
        let manifest = &vector["manifest"];
        let members = match name {
            "present-empty-text" | "present-json-null" | "inclusive-text-boundary" => {
                ids(&["inputs/request"])
            }
            "present-empty-file" => ids(&["inputs/payload"]),
            "map-order-and-ordered-unicode-attachments" => ids(&[
                "inputs/evidence/000000",
                "inputs/evidence/000001",
                "inputs/zRequest",
            ]),
            "inclusive-aggregate-boundary" => (0..4)
                .map(|index| format!("inputs/evidence/{index:06}"))
                .collect(),
            "zero-object-empty-collection" => Vec::new(),
            _ => panic!("declare the member expectation for shared run-input vector {name}"),
        };
        let workflow = if members.is_empty() {
            &b"schemaVersion: 1\nname: emptyCollection\ninputs:\n  evidence: {kind: attachments}\nsteps:\n  work:\n    kind: cmd\n    command: {argv: ['true']}\n"[..]
        } else {
            MINIMAL
        };
        let fixture = InputFixture::start(workflow, BTreeMap::new()).await;
        let offer = fixture.offer(Some(digest));
        let mut session = fixture
            .connect(unordered_manifest_reply(manifest, digest), no_capabilities)
            .await;
        if members.is_empty() {
            session.start(&offer).await;
            session.finish_tree(&offer, "succeeded").await;
            fixture.assert_requests(&session, &offer, &[]);
        } else {
            decline(
                &mut session,
                &offer,
                "execution_spec_invalid",
                "input_content_unavailable",
            )
            .await;
            fixture.assert_requests(&session, &offer, &[&members]);
        }
        fixture.assert_downloads(&[]);
    }
}

#[tokio::test]
async fn flipped_digest_declines_before_requesting_capabilities() {
    let manifest = json!({
        "schemaVersion": 1,
        "inputs": {"request": {"kind": "text", "sizeBytes": 0, "sha256": hex_digest(b"")}},
    });
    let digest = hex_digest(manifest.to_string().as_bytes());
    let first = if digest.starts_with('0') { "1" } else { "0" };
    let flipped = format!("{first}{}", &digest[1..]);
    let fixture = InputFixture::start(MINIMAL, BTreeMap::new()).await;
    let offer = fixture.offer(Some(&flipped));
    // Matching envelope and offer digests must still be compared to the canonical bytes.
    let mut session = fixture
        .connect(manifest_reply(&manifest, &flipped), no_capabilities)
        .await;
    decline(
        &mut session,
        &offer,
        "execution_spec_invalid",
        "input_manifest_mismatch",
    )
    .await;
    fixture.assert_requests(&session, &offer, &[]);
    fixture.assert_downloads(&[]);
}

#[tokio::test]
async fn null_projection_skips_input_routes() {
    let fixture = InputFixture::start(MINIMAL, BTreeMap::new()).await;
    let offer = fixture.offer(None);
    let mut session = fixture
        .connect(
            source_response("503 Service Unavailable", Value::Null),
            no_capabilities,
        )
        .await;
    session.start(&offer).await;
    session.finish_tree(&offer, "succeeded").await;
    fixture.assert_requests(&session, &offer, &[]);
    fixture.assert_downloads(&[]);
}

#[tokio::test]
async fn unavailable_manifest_is_a_runner_unable_decline() {
    let fixture = InputFixture::start(MINIMAL, BTreeMap::new()).await;
    let offer = fixture.offer(Some(&"0".repeat(64)));
    let mut session = fixture
        .connect(
            source_response("503 Service Unavailable", Value::Null),
            no_capabilities,
        )
        .await;
    decline(
        &mut session,
        &offer,
        "runner_unable",
        "input_service_unavailable",
    )
    .await;
    fixture.assert_requests(&session, &offer, &[]);
    fixture.assert_downloads(&[]);
}

struct Member {
    id: String,
    media_type: &'static str,
    bytes: Vec<u8>,
}

impl Member {
    fn new(id: impl Into<String>, media_type: &'static str, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            id: id.into(),
            media_type,
            bytes: bytes.into(),
        }
    }

    fn description(&self) -> Value {
        json!({
            "sizeBytes": self.bytes.len(),
            "sha256": hex_digest(&self.bytes),
        })
    }

    fn value(&self, kind: &str) -> Value {
        let mut value = self.description();
        value["kind"] = kind.into();
        if kind == "file" {
            value["mediaType"] = self.media_type.into();
        }
        value
    }

    fn capability(&self, origin: &str) -> Value {
        let mut value = self.description();
        value["memberId"] = self.id.as_str().into();
        value["mediaType"] = self.media_type.into();
        value["url"] = format!("{origin}{OBJECTS}{}", self.id).into();
        value
    }
}

fn member_ids(members: &[Member]) -> Vec<String> {
    members.iter().map(|member| member.id.clone()).collect()
}

fn objects(members: &[Member]) -> BTreeMap<String, ObjectReply> {
    members
        .iter()
        .map(|member| (member.id.clone(), ObjectReply::content(&member.bytes)))
        .collect()
}

fn capability_answer(
    members: &[Member],
    request: &Value,
    origin: &str,
    valid_for: time::Duration,
) -> Value {
    let requested: Vec<_> = request["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| {
            members
                .iter()
                .find(|member| member.id == *id)
                .unwrap()
                .capability(origin)
        })
        .collect();
    json!({
        "schemaVersion": 1,
        "inputSetId": INPUT_SET,
        "capabilityExpiresAt": wire_time(valid_for),
        "members": requested,
    })
}

fn valid_capabilities(
    members: Vec<Member>,
) -> impl Fn(usize, &Value, &str) -> Vec<u8> + Send + Sync + 'static {
    move |_, request, origin| {
        source_response(
            "200 OK",
            capability_answer(&members, request, origin, time::Duration::minutes(5)),
        )
    }
}

fn manifest(inputs: Value) -> (Value, String) {
    let manifest = json!({"schemaVersion": 1, "inputs": inputs});
    // These fixtures use sorted JSON object keys and ASCII strings, so no special
    // string escaping or ordering is needed. The shared vectors above supply their
    // own digests and are served out of canonical order, so they verify the
    // cross-service encoding independently.
    let digest = hex_digest(manifest.to_string().as_bytes());
    (manifest, digest)
}

const OBSERVE_INPUTS: &[u8] = br#"schemaVersion: 1
name: observeInputs
inputs:
  config: {kind: json}
  evidence: {kind: attachments}
  payload: {kind: file}
  request: {kind: text}
steps:
  work:
    kind: cmd
    inputs:
      config: {ref: inputs.config}
      evidence: {ref: inputs.evidence}
      payload: {ref: inputs.payload}
      request: {ref: inputs.request}
    command:
      argv:
        - sh
        - -ec
        - |
          set -- "$USEFUL_STEP_INPUTS"/values/*
          test "$#" -eq 3
          set -- "$USEFUL_STEP_INPUTS"/collections/*
          test "$#" -eq 1
          set -- "$USEFUL_STEP_INPUTS"/collections/evidence/*
          test "$#" -eq 98
          mkdir -p received/evidence
          cp "$USEFUL_STEP_INPUTS"/manifest.json received/
          cp "$USEFUL_STEP_INPUTS"/values/* received/
          cp "$@" received/evidence/
"#;

#[tokio::test]
async fn batches_101_members_and_gives_the_step_one_binding_per_value() {
    let config = Member::new("inputs/config", JSON, b"{\"count\":3}".to_vec());
    let payload = Member::new(
        "inputs/payload",
        "application/x-useful-fixture",
        vec![0, 0xff, 4],
    );
    let request = Member::new("inputs/request", TEXT, b"two words\nnext line\n".to_vec());
    let evidence: Vec<_> = (0..98)
        .map(|index| {
            Member::new(
                format!("inputs/evidence/{index:06}"),
                if index % 2 == 0 { BYTES } else { TEXT },
                format!("attachment {index}").into_bytes(),
            )
        })
        .collect();
    let items: Vec<_> = evidence
        .iter()
        .enumerate()
        .map(|(index, member)| {
            let mut item = member.description();
            item["index"] = index.into();
            item["displayName"] = Value::Null;
            item["mediaType"] = member.media_type.into();
            item
        })
        .collect();
    let (manifest, digest) = manifest(json!({
        "config": config.value("json"),
        "evidence": {"kind": "attachments", "items": items},
        "payload": payload.value("file"),
        "request": request.value("text"),
    }));
    let step_items: Vec<_> = evidence
        .iter()
        .enumerate()
        .map(|(index, member)| {
            json!({
                "index": index,
                "mediaType": member.media_type,
                "path": format!("collections/evidence/{index:06}"),
            })
        })
        .collect();
    let step_value = |kind: &str, media_type: &str, path: &str| json!({"kind": kind, "mediaType": media_type, "path": path});
    let expected_step_manifest = json!({
        "schemaVersion": 1,
        "inputs": {
            "config": step_value("json", JSON, "values/config"),
            "evidence": {"kind": "attachment_collection", "path": "collections/evidence", "items": step_items},
            "payload": step_value("file", payload.media_type, "values/payload"),
            "request": step_value("text", TEXT, "values/request"),
        },
    });
    let mut members = vec![config];
    members.extend(evidence);
    members.extend([payload, request]);
    let expected_bytes: Vec<_> = members.iter().map(|member| member.bytes.clone()).collect();
    let expected_ids = member_ids(&members);
    let fixture = InputFixture::start(OBSERVE_INPUTS, objects(&members)).await;
    let offer = fixture.offer(Some(&digest));
    let mut session = fixture
        .connect(
            manifest_reply(&manifest, &digest),
            valid_capabilities(members),
        )
        .await;
    session.start(&offer).await;
    session.finish_tree(&offer, "succeeded").await;
    let retained = match session
        .observed
        .iter()
        .find(|frame| frame["type"] == "workspace_retention_report")
    {
        Some(frame) => frame.clone(),
        None => session.expect(&offer, "workspace_retention_report").await,
    };
    assert_eq!(retained["payload"]["state"], "retained", "{retained}");
    session.wait_for_idle().await;
    fixture.assert_requests(
        &session,
        &offer,
        &[&expected_ids[..100], &expected_ids[100..]],
    );
    fixture.assert_downloads(&expected_ids);

    let private = private_root(&session, &offer);
    assert!(private.join("home").is_dir());
    let [staged] = staging(&private).try_into().unwrap();
    let mut files: Vec<_> = fs::read_dir(staged)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    assert_eq!(files.len(), expected_bytes.len());
    for (file, bytes) in files.iter().zip(&expected_bytes) {
        let metadata = file.symlink_metadata().unwrap();
        assert!(metadata.is_file(), "{file:?}");
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o400, "{file:?}");
        assert_eq!(fs::read(file).unwrap(), *bytes, "{file:?}");
    }

    let received = assignment_directory(&session, &offer).join("workspace/received");
    let step_manifest: Value =
        serde_json::from_slice(&fs::read(received.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(step_manifest, expected_step_manifest);
    assert_eq!(
        fs::read(received.join("config")).unwrap(),
        expected_bytes[0]
    );
    assert_eq!(
        fs::read(received.join("payload")).unwrap(),
        expected_bytes[99]
    );
    assert_eq!(
        fs::read(received.join("request")).unwrap(),
        expected_bytes[100]
    );
    for (index, bytes) in expected_bytes[1..99].iter().enumerate() {
        let file = received.join(format!("evidence/{index:06}"));
        assert_eq!(fs::read(&file).unwrap(), *bytes, "{file:?}");
    }
}

#[derive(Clone, Copy, Debug)]
enum InvalidBatch {
    Missing,
    Extra,
    Duplicate,
    MediaType,
    Size,
    Digest,
    ForeignMember,
    ForeignSet,
    Expired,
}

impl InvalidBatch {
    fn corrupt(self, answer: &mut Value) {
        let members = answer["members"].as_array_mut().unwrap();
        match self {
            Self::Missing => {
                members.pop().unwrap();
            }
            Self::Extra => {
                let mut extra = members[0].clone();
                extra["memberId"] = "inputs/other".into();
                members.push(extra);
            }
            Self::Duplicate => members[1] = members[0].clone(),
            Self::MediaType => members[1]["mediaType"] = BYTES.into(),
            Self::Size => members[1]["sizeBytes"] = 0.into(),
            Self::Digest => members[1]["sha256"] = "0".repeat(64).into(),
            Self::ForeignMember => members[1]["memberId"] = "inputs/other".into(),
            Self::ForeignSet => answer["inputSetId"] = OTHER_SET.into(),
            Self::Expired => {
                answer["capabilityExpiresAt"] = wire_time(time::Duration::seconds(-1)).into()
            }
        }
    }
}

fn two_text_members() -> (Vec<Member>, Value, String) {
    let first = Member::new("inputs/first", TEXT, b"first value".to_vec());
    let second = Member::new("inputs/second", TEXT, b"second value".to_vec());
    let (manifest, digest) =
        manifest(json!({"first": first.value("text"), "second": second.value("text")}));
    (vec![first, second], manifest, digest)
}

#[tokio::test]
async fn invalid_capability_batches_download_nothing_and_remove_staging() {
    for defect in [
        InvalidBatch::Missing,
        InvalidBatch::Extra,
        InvalidBatch::Duplicate,
        InvalidBatch::MediaType,
        InvalidBatch::Size,
        InvalidBatch::Digest,
        InvalidBatch::ForeignMember,
        InvalidBatch::ForeignSet,
        InvalidBatch::Expired,
    ] {
        let (members, manifest, digest) = two_text_members();
        let expected_ids = member_ids(&members);
        let fixture = InputFixture::start(MINIMAL, objects(&members)).await;
        let offer = fixture.offer(Some(&digest));
        let mut session = fixture
            .connect(
                manifest_reply(&manifest, &digest),
                move |_, request, origin| {
                    let mut reply =
                        capability_answer(&members, request, origin, time::Duration::minutes(5));
                    defect.corrupt(&mut reply);
                    source_response("200 OK", reply)
                },
            )
            .await;
        decline(
            &mut session,
            &offer,
            "execution_spec_invalid",
            "input_manifest_mismatch",
        )
        .await;
        fixture.assert_requests(&session, &offer, &[&expected_ids]);
        fixture.assert_downloads(&[]);
        assert!(
            staging(&private_root(&session, &offer)).is_empty(),
            "{defect:?}"
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum BadContent {
    WrongDigest,
    InvalidUtf8,
    DuplicateJsonKey,
    Forbidden,
    Redirect,
}

impl BadContent {
    fn member(self) -> (Member, &'static str) {
        let (media_type, kind, bytes): (_, _, &[u8]) = match self {
            Self::InvalidUtf8 => (TEXT, "text", b"\xff"),
            Self::DuplicateJsonKey => (JSON, "json", br#"{"key":1,"key":2}"#),
            _ => (TEXT, "text", b"right"),
        };
        (Member::new("inputs/request", media_type, bytes), kind)
    }

    fn status(self) -> (&'static str, &'static str) {
        match self {
            Self::WrongDigest => ("execution_spec_invalid", "input_content_mismatch"),
            Self::InvalidUtf8 => ("execution_spec_invalid", "input_text_invalid"),
            Self::DuplicateJsonKey => ("execution_spec_invalid", "input_json_invalid"),
            Self::Forbidden => ("runner_unable", "input_service_unavailable"),
            Self::Redirect => ("execution_spec_invalid", "input_content_unavailable"),
        }
    }
}

#[tokio::test]
async fn rejects_wrong_or_invalid_content_and_does_not_follow_redirects() {
    for defect in [
        BadContent::WrongDigest,
        BadContent::InvalidUtf8,
        BadContent::DuplicateJsonKey,
        BadContent::Forbidden,
        BadContent::Redirect,
    ] {
        let (member, kind) = defect.member();
        let (manifest, digest) = manifest(json!({"request": member.value(kind)}));
        let response = match defect {
            BadContent::WrongDigest => ObjectReply::content(b"wrong"),
            BadContent::Forbidden => ObjectReply::new(http_response("403 Forbidden", None, b"")),
            BadContent::Redirect => ObjectReply::new(http_response_with_headers(
                "302 Found",
                None,
                &[("Location", "/run-inputs/redirect-target")],
                b"",
            )),
            _ => ObjectReply::content(&member.bytes),
        };
        let fixture = InputFixture::start(
            MINIMAL,
            BTreeMap::from([
                (member.id.clone(), response),
                (
                    "redirect-target".to_owned(),
                    ObjectReply::content(&member.bytes),
                ),
            ]),
        )
        .await;
        let offer = fixture.offer(Some(&digest));
        let expected_ids = ids(&[&member.id]);
        let mut session = fixture
            .connect(
                manifest_reply(&manifest, &digest),
                valid_capabilities(vec![member]),
            )
            .await;
        let (kind, reason) = defect.status();
        decline(&mut session, &offer, kind, reason).await;
        fixture.assert_requests(&session, &offer, &[&expected_ids]);
        fixture.assert_downloads(&expected_ids);
        assert!(
            staging(&private_root(&session, &offer)).is_empty(),
            "{defect:?}"
        );
    }
}

#[tokio::test]
async fn release_interrupts_a_partial_download_and_removes_its_staging() {
    let (members, manifest, digest) = two_text_members();
    let expected_ids = member_ids(&members);
    let (held, download) = ObjectReply::held(&members[0].bytes);
    let partial_length = members[0].bytes.len() - 1;
    let mut blobs = objects(&members);
    blobs.insert(expected_ids[0].clone(), held);
    let fixture = InputFixture::start(MINIMAL, blobs).await;
    let offer = fixture.offer(Some(&digest));
    let mut session = fixture
        .connect(
            manifest_reply(&manifest, &digest),
            valid_capabilities(members),
        )
        .await;
    session
        .offer_and_prepare(&offer, time::Duration::minutes(15))
        .await;

    host_scaled_watchdog("partial run input download", WATCHDOG, download.started)
        .await
        .unwrap();
    let private = private_root(&session, &offer);
    let [staged] = staging(&private).try_into().unwrap();
    super::poll_until(
        "first bytes in private run-input staging",
        || {
            fs::read_dir(&staged)
                .unwrap()
                .map(|entry| entry.unwrap().metadata().unwrap().len())
                .collect::<Vec<_>>()
        },
        |lengths| lengths == &[partial_length as u64],
    );
    let release = effect(
        &offer,
        "assignment_release",
        4,
        json!({"reason": "target_presence_lost"}),
    );
    session.socket.send_frame(&release).await;
    session
        .until("assignment release acknowledgment", |frame| {
            frame["type"] == "effect_acknowledged"
                && frame["payload"]["effectId"] == release["payload"]["effectId"]
        })
        .await;
    host_scaled_watchdog(
        "runner to close the partial download",
        WATCHDOG,
        download.disconnected,
    )
    .await
    .unwrap();
    session.wait_for_idle().await;
    session.flush_observations().await;
    session.assert_never_accepted(&offer);
    assert!(!staged.exists(), "{staged:?}");
    fixture.assert_requests(&session, &offer, &[&expected_ids]);
    fixture.assert_downloads(&expected_ids[..1]);
}

const TWO_TEXT_WORKFLOW: &[u8] = b"schemaVersion: 1\nname: twoInputs\ninputs:\n  first: {kind: text}\n  second: {kind: text}\nsteps:\n  work:\n    kind: cmd\n    command: {argv: ['true']}\n";

#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "the fixture must let real UTC pass a capability expiry while the download remains open"
)]
async fn refreshes_only_the_remaining_members_when_a_capability_expires_mid_batch() {
    const CAPABILITY_LIFETIME: time::Duration = time::Duration::seconds(8);
    let (members, manifest, digest) = two_text_members();
    let expected_ids = member_ids(&members);
    let (held, download) = ObjectReply::held(&members[0].bytes);
    let mut blobs = objects(&members);
    blobs.insert(expected_ids[0].clone(), held);
    let fixture = InputFixture::start(TWO_TEXT_WORKFLOW, blobs).await;
    let offer = fixture.offer(Some(&digest));
    let mut session = fixture
        .connect(
            manifest_reply(&manifest, &digest),
            move |sequence, request, origin| {
                let lifetime = if sequence == 0 {
                    CAPABILITY_LIFETIME
                } else {
                    time::Duration::minutes(5)
                };
                source_response(
                    "200 OK",
                    capability_answer(&members, request, origin, lifetime),
                )
            },
        )
        .await;
    session
        .offer_and_prepare(&offer, time::Duration::minutes(15))
        .await;
    host_scaled_watchdog(
        "first run input to begin before expiry",
        WATCHDOG,
        download.started,
    )
    .await
    .unwrap();
    tokio::time::sleep(CAPABILITY_LIFETIME.unsigned_abs()).await;
    download.finish.send(()).unwrap();

    session.start_prepared(&offer, 2).await;
    session.finish_tree(&offer, "succeeded").await;
    fixture.assert_requests(&session, &offer, &[&expected_ids, &expected_ids[1..]]);
    fixture.assert_downloads(&expected_ids);
}
