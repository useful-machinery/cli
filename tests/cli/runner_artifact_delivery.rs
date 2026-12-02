use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use useful_test_support::watchdog::{host_scaled_duration, host_scaled_watchdog};

use super::api_test_support::{RefusedPort, read_request, split_request};
use super::assignment::{
    AssignmentFixture, AssignmentSession, Source, WATCHDOG, cloud_frame, wire_time,
};
use super::gateway::GatewayTask;
use super::run_command::hex_digest;
use super::{http_response, monotonic_now};

const RESULT_REGISTER: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/runner-artifact-result-register.json");
const RESULT_REGISTRATION: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-artifact-result-registration.json");
const RESULT_CONFIRM: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/runner-artifact-result-confirm.json");
const RESULT_CONFIRMATION: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-artifact-result-confirmation.json");
const RESULT_PENDING: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-artifact-result-pending.json");
const CARRIER_REGISTER: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/runner-artifact-carrier-register.json");
const CARRIER_REGISTRATION: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-artifact-carrier-registration.json");
const CARRIER_CONFIRM: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/runner-artifact-carrier-confirm.json");
const CARRIER_CONFIRMATION: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-artifact-carrier-confirmation.json");

const EXPORTS_WORKFLOW: &str = r#"schemaVersion: 1
steps:
  write:
    kind: cmd
    command:
      argv:
        - sh
        - -c
        - |
          printf first > first.txt
          i=0
          while [ "$i" -lt 2048 ]; do
            printf '%04d abcdefghijklmnopqrstuvwxyz0123456789\n' "$i"
            i=$((i + 1))
          done > second.txt
    outputs:
      first:
        kind: file
        from: path
        path: first.txt
        mediaType: text/plain
      second:
        kind: file
        from: path
        path: second.txt
        mediaType: text/plain
exports:
  first:
    ref: outputs.write.first
  second:
    ref: outputs.write.second
"#;

fn frame(fixture: &str) -> Value {
    serde_json::from_str(fixture).unwrap()
}

fn upload_capability(origin: &str, target: &str, registration: &Value, media_type: &str) -> Value {
    let payload = &registration["payload"];
    let checksum = payload["sha256"].as_str().unwrap();
    let bytes: Vec<_> = (0..checksum.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&checksum[offset..offset + 2], 16).unwrap())
        .collect();
    json!({
        "url": format!("{origin}{target}"),
        "headers": {
            "Content-Length": payload["sizeBytes"].to_string(),
            "Content-Type": media_type,
            "If-None-Match": "*",
            "X-Amz-Checksum-Sha256": STANDARD.encode(bytes),
        },
        "expiresAt": wire_time(time::Duration::minutes(5)),
    })
}

struct UploadServer {
    origin: String,
    requests: mpsc::UnboundedReceiver<Vec<u8>>,
    _worker: GatewayTask,
}

impl UploadServer {
    async fn start(status: Option<&str>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (record, requests) = mpsc::unbounded_channel();
        let response = status.map(|status| http_response(status, None, b""));
        let worker = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (stream, request) = tokio::task::spawn_blocking(move || {
                    let mut stream = stream.into_std().unwrap();
                    stream.set_nonblocking(false).unwrap();
                    let request = read_request(&mut stream);
                    stream.set_nonblocking(true).unwrap();
                    (stream, request)
                })
                .await
                .unwrap();
                record.send(request).unwrap();
                if let Some(response) = &response {
                    tokio::net::TcpStream::from_std(stream)
                        .unwrap()
                        .write_all(response)
                        .await
                        .unwrap();
                }
            }
        });
        Self {
            origin,
            requests,
            _worker: GatewayTask(worker),
        }
    }

    fn capability(&self, target: &str, registration: &Value, media_type: &str) -> Value {
        upload_capability(&self.origin, target, registration, media_type)
    }

    fn verify_put(&self, request: &[u8], registration: &Value, capability: &Value) -> Vec<u8> {
        let (head, body) = split_request(request).unwrap();
        let mut lines = std::str::from_utf8(head).unwrap().lines();
        let target = capability["url"]
            .as_str()
            .unwrap()
            .strip_prefix(&self.origin)
            .unwrap();
        assert_eq!(lines.next().unwrap(), format!("PUT {target} HTTP/1.1"));
        let mut headers = BTreeMap::new();
        for line in lines.take_while(|line| !line.is_empty()) {
            let (name, value) = line.split_once(':').unwrap();
            let name = name.to_ascii_lowercase();
            // HTTP framing and reqwest's default accept header are independent of the capability.
            if !matches!(name.as_str(), "host" | "accept") {
                assert!(headers.insert(name, value.trim()).is_none(), "{line}");
            }
        }
        let expected = capability["headers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.as_str().unwrap()))
            .collect();
        assert_eq!(headers, expected);
        assert_eq!(registration["payload"]["sizeBytes"], body.len());
        assert_eq!(registration["payload"]["sha256"], hex_digest(body));
        body.to_vec()
    }

    fn assert_no_more_puts(&mut self) {
        assert_eq!(
            self.requests.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        );
    }
}

struct ArtifactSession {
    session: AssignmentSession,
    offer: Value,
    response_number: u64,
}

impl ArtifactSession {
    async fn start(fixture: &AssignmentFixture) -> Self {
        let mut session = fixture.connect(None).await;
        session.withhold_artifact_responses();
        session.start(&fixture.offer).await;
        Self {
            session,
            offer: fixture.offer.clone(),
            response_number: 100,
        }
    }

    async fn next(&mut self) -> Value {
        let observation = self
            .session
            .until_before_ack("next artifact or finish frame", |frame| {
                let kind = frame["type"].as_str().unwrap();
                kind.starts_with("artifact_") || kind == "execution_finished"
            })
            .await;
        for field in ["assignmentId", "attemptId"] {
            assert_eq!(observation["payload"][field], self.offer["payload"][field]);
        }
        observation
    }

    async fn request(&mut self, fixture: &str) -> Value {
        let request = self.next().await;
        assert_eq!(request["type"], frame(fixture)["type"], "{request}");
        request
    }

    async fn answer(&mut self, request: Value, answer: Option<Value>) {
        let Some(mut answer) = answer else {
            self.session.socket.acknowledge(&request).await.unwrap();
            return;
        };
        answer["payload"]["requestMessageId"] = request["messageId"].clone();
        let response = cloud_frame(
            answer["type"].as_str().unwrap(),
            self.response_number,
            answer["payload"].clone(),
        );
        self.response_number += 1;
        self.session
            .answer_artifact_request(request, &response)
            .await;
    }

    async fn expect_put(
        &mut self,
        uploads: &mut UploadServer,
        registration: &Value,
        capability: &Value,
    ) -> Vec<u8> {
        let request = host_scaled_watchdog("artifact capability PUT", WATCHDOG, async {
            tokio::select! {
                biased;
                request = uploads.requests.recv() => request.expect("upload server stopped"),
                frame = self.next() => panic!("runner sent {frame} before uploading the artifact"),
            }
        })
        .await;
        uploads.verify_put(&request, registration, capability)
    }

    async fn accept_result_registration(
        &mut self,
        register: &Value,
        capability: &Value,
        deadline: time::Duration,
    ) {
        let mut succeeded = frame(RESULT_REGISTRATION);
        succeeded["payload"]["uploadCapability"] = capability.clone();
        succeeded["payload"]["finalizationDeadline"] = wire_time(deadline).into();
        self.answer(register.clone(), Some(succeeded)).await;
    }

    async fn upload_result(&mut self, uploads: &mut UploadServer) -> (Value, Vec<u8>) {
        let register = self.request(RESULT_REGISTER).await;
        let capability = uploads.capability(
            "/result.json?capability=first",
            &register,
            "application/json",
        );
        self.accept_result_registration(&register, &capability, NORMAL_DEADLINE)
            .await;
        let body = self.expect_put(uploads, &register, &capability).await;
        (register, body)
    }

    async fn upload_carrier(
        &mut self,
        uploads: &mut UploadServer,
        ordinal: u64,
        bytes: &[u8],
    ) -> Value {
        let register = self.request(CARRIER_REGISTER).await;
        let owner = format!("exports/{ordinal:04}");
        assert_eq!(register["payload"]["portableOwnerPath"], owner);
        assert_eq!(register["payload"]["mediaType"], "text/plain");
        let capability = uploads.capability(
            &format!("/{owner}?capability=carrier"),
            &register,
            "text/plain",
        );
        let mut succeeded = frame(CARRIER_REGISTRATION);
        let carrier_id = format!("acr_{ordinal:026}");
        succeeded["payload"]["carrierId"] = carrier_id.as_str().into();
        succeeded["payload"]["uploadCapability"] = capability.clone();
        self.answer(register.clone(), Some(succeeded)).await;
        assert!(
            self.expect_put(uploads, &register, &capability).await == bytes,
            "carrier {ordinal} did not retain its original bytes"
        );
        let confirm = self.request(CARRIER_CONFIRM).await;
        assert_eq!(
            confirm["payload"]["artifactSetId"],
            frame(CARRIER_CONFIRMATION)["payload"]["artifactSetId"]
        );
        assert_eq!(confirm["payload"]["carrierId"], carrier_id);
        confirm
    }

    async fn confirm_request(&mut self) -> Value {
        let confirm = self.request(RESULT_CONFIRM).await;
        assert_eq!(
            confirm["payload"]["artifactSetId"],
            frame(RESULT_CONFIRM)["payload"]["artifactSetId"]
        );
        confirm
    }

    async fn finish(&mut self, expected_delivery: Value) {
        let finish = self.next().await;
        assert_eq!(finish["type"], "execution_finished", "{finish}");
        assert_eq!(
            finish["payload"]["outcome"]["outcome"], "succeeded",
            "{finish}"
        );
        assert_eq!(
            finish["payload"]["artifactDelivery"], expected_delivery,
            "{finish}"
        );
        self.session.socket.acknowledge(&finish).await.unwrap();
    }

    async fn confirm_and_finish(&mut self, confirm: Value) {
        let confirmed = frame(RESULT_CONFIRMATION);
        let artifact_set = confirmed["payload"]["artifactSetId"].clone();
        self.answer(confirm, Some(confirmed)).await;
        self.finish(json!({"outcome": "prepared", "artifactSetId": artifact_set}))
            .await;
    }

    async fn stop_and_read_log(&mut self) -> String {
        self.session.signal_stop();
        assert!(self.session.wait_for_exit().await.success());
        let config: Value =
            serde_json::from_slice(&std::fs::read(self.session.config_path()).unwrap()).unwrap();
        let state = Path::new(config["runnerStatePath"].as_str().unwrap());
        std::fs::read_to_string(state.with_file_name("logs").join("runner.log")).unwrap()
    }
}

const NORMAL_DEADLINE: time::Duration = time::Duration::minutes(15);
const POLL_INTERVAL: Duration = Duration::from_secs(2);

fn assert_new_poll(previous: &Value, current: &Value) {
    assert_eq!(current["payload"], previous["payload"]);
    assert_ne!(current["messageId"], previous["messageId"]);
}

fn assert_polled_after(sent_at: Instant) {
    let elapsed = monotonic_now().duration_since(sent_at);
    let slack = host_scaled_duration(Duration::from_millis(500));
    assert!(
        (POLL_INTERVAL..=POLL_INTERVAL + slack).contains(&elapsed),
        "confirmation polled after {elapsed:?}"
    );
}

async fn reissue_absent_result(
    gateway: &mut ArtifactSession,
    uploads: &mut UploadServer,
    confirm: Value,
    register: &Value,
    original: &[u8],
    target: &str,
) {
    let capability = uploads.capability(target, register, "application/json");
    let mut absent = frame(RESULT_CONFIRMATION);
    absent["payload"]["outcome"] = "absent".into();
    absent["payload"]["uploadCapability"] = capability.clone();
    gateway.answer(confirm, Some(absent)).await;
    assert_eq!(
        gateway.expect_put(uploads, register, &capability).await,
        original
    );
}

async fn fail_result_confirmation(gateway: &mut ArtifactSession) {
    let confirm = gateway.confirm_request().await;
    let mut failed = frame(RESULT_CONFIRMATION);
    failed["payload"]["outcome"] = "failed".into();
    failed["payload"]["phase"] = "upload".into();
    failed["payload"]["code"] = "result_upload_failed".into();
    gateway.answer(confirm, Some(failed)).await;
}

#[tokio::test]
async fn delivers_the_registered_result_after_put_success_or_precondition_failed() {
    for status in ["204 No Content", "412 Precondition Failed"] {
        let fixture = AssignmentFixture::new(false, Source::Available);
        let mut gateway = ArtifactSession::start(&fixture).await;
        let mut uploads = UploadServer::start(Some(status)).await;
        let (_, body) = gateway.upload_result(&mut uploads).await;
        let result: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(result["outcome"], "succeeded");
        let steps = result["steps"].as_array().unwrap();
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0]["id"], "check");
        assert_eq!(steps[0]["state"], "succeeded");
        assert_eq!(std::fs::read(&fixture.written).unwrap(), b"done");
        let confirm = gateway.confirm_request().await;
        gateway.confirm_and_finish(confirm).await;
        uploads.assert_no_more_puts();
    }
}

#[tokio::test]
async fn uploads_and_confirms_each_export_carrier_before_registering_the_result() {
    let fixture = AssignmentFixture::with_workflow(EXPORTS_WORKFLOW);
    let mut gateway = ArtifactSession::start(&fixture).await;
    let mut uploads = UploadServer::start(Some("204 No Content")).await;
    let mut expected_large_body = Vec::new();
    for index in 0..2048 {
        use std::io::Write as _;
        writeln!(
            &mut expected_large_body,
            "{index:04} abcdefghijklmnopqrstuvwxyz0123456789"
        )
        .unwrap();
    }
    assert!(expected_large_body.len() > 64 * 1024);
    for (ordinal, bytes) in [
        (1, b"first".as_slice()),
        (2, expected_large_body.as_slice()),
    ] {
        let confirm = gateway.upload_carrier(&mut uploads, ordinal, bytes).await;
        let mut confirmed = frame(CARRIER_CONFIRMATION);
        confirmed["payload"]["carrierId"] = confirm["payload"]["carrierId"].clone();
        gateway.answer(confirm, Some(confirmed)).await;
    }
    gateway.upload_result(&mut uploads).await;
    let confirm = gateway.confirm_request().await;
    gateway.confirm_and_finish(confirm).await;
    uploads.assert_no_more_puts();
}

#[tokio::test]
async fn reports_the_failure_disposition_and_operation_for_a_carrier_confirmation() {
    let fixture = AssignmentFixture::with_workflow(EXPORTS_WORKFLOW);
    let mut gateway = ArtifactSession::start(&fixture).await;
    let mut uploads = UploadServer::start(Some("204 No Content")).await;
    let confirm = gateway.upload_carrier(&mut uploads, 1, b"first").await;
    let request_id = confirm["messageId"].clone();
    let mut failed = frame(CARRIER_CONFIRMATION);
    failed["payload"]["carrierId"] = confirm["payload"]["carrierId"].clone();
    failed["payload"]["outcome"] = "failed".into();
    failed["payload"]["code"] = "stored_object_conflict".into();
    gateway.answer(confirm, Some(failed)).await;
    gateway
        .finish(json!({
            "outcome": "failed",
            "phase": "registration",
            "code": "stored_object_conflict",
        }))
        .await;
    uploads.assert_no_more_puts();

    let log = gateway.stop_and_read_log().await;
    let event = log
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|event| {
            event["event.name"] == "runner.artifact_delivery_failed"
                && event["um.protocol.request_message_id"] == request_id
        })
        .unwrap_or_else(|| panic!("no artifact failure for {request_id} in runner log: {log}"));
    assert_eq!(event["um.artifact.member"], "carrier");
    assert_eq!(event["um.artifact.operation"], "confirmation");
    assert_eq!(event["um.artifact.failure_code"], "stored_object_conflict");
}

#[tokio::test]
async fn exhausts_retryable_result_registration_after_three_retries() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut gateway = ArtifactSession::start(&fixture).await;
    let mut register = gateway.request(RESULT_REGISTER).await;
    let payload = register["payload"].clone();
    let mut retryable = frame(RESULT_REGISTRATION);
    retryable["payload"] = json!({"outcome": "retryable"});
    for _ in 0..3 {
        let previous = register["messageId"].clone();
        gateway.answer(register, Some(retryable.clone())).await;
        register = gateway.request(RESULT_REGISTER).await;
        assert_eq!(register["payload"], payload);
        assert_ne!(register["messageId"], previous);
    }
    gateway.answer(register, Some(retryable)).await;
    gateway.finish(json!({"outcome": "failed", "phase": "registration", "code": "delivery_internal_failure"})).await;
}

#[tokio::test]
async fn exhausts_retryable_result_confirmation_as_an_upload_failure() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut gateway = ArtifactSession::start(&fixture).await;
    let mut uploads = UploadServer::start(Some("204 No Content")).await;
    gateway.upload_result(&mut uploads).await;
    let mut confirm = gateway.confirm_request().await;
    let mut retryable = frame(RESULT_CONFIRMATION);
    retryable["payload"]["outcome"] = "retryable".into();
    for _ in 0..3 {
        let previous = confirm["messageId"].clone();
        gateway.answer(confirm, Some(retryable.clone())).await;
        confirm = gateway.confirm_request().await;
        assert_ne!(confirm["messageId"], previous);
    }
    gateway.answer(confirm, Some(retryable)).await;
    gateway
        .finish(json!({"outcome": "failed", "phase": "upload", "code": "result_upload_failed"}))
        .await;
    uploads.assert_no_more_puts();
}

#[tokio::test]
async fn polls_pending_result_confirmation_past_the_delivery_retry_limit() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut gateway = ArtifactSession::start(&fixture).await;
    let mut uploads = UploadServer::start(Some("204 No Content")).await;
    gateway.upload_result(&mut uploads).await;
    let mut confirm = gateway.confirm_request().await;
    for _ in 0..4 {
        let sent_at = monotonic_now();
        gateway.answer(confirm, Some(frame(RESULT_PENDING))).await;
        confirm = gateway.confirm_request().await;
        assert_polled_after(sent_at);
    }
    gateway.confirm_and_finish(confirm).await;
    uploads.assert_no_more_puts();
}

#[tokio::test]
async fn polls_result_confirmation_again_after_an_acknowledgement_without_a_reply() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut gateway = ArtifactSession::start(&fixture).await;
    let mut uploads = UploadServer::start(Some("204 No Content")).await;
    gateway.upload_result(&mut uploads).await;
    let confirm = gateway.confirm_request().await;
    let acknowledged_at = monotonic_now();
    gateway.answer(confirm.clone(), None).await;
    let poll = gateway.confirm_request().await;
    assert_polled_after(acknowledged_at);
    assert_new_poll(&confirm, &poll);
    gateway.confirm_and_finish(poll).await;
    uploads.assert_no_more_puts();
}

#[tokio::test]
async fn reads_at_the_deadline_and_preserves_all_absence_retries_until_cloud_decides() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut gateway = ArtifactSession::start(&fixture).await;
    let mut uploads = UploadServer::start(Some("204 No Content")).await;
    let register = gateway.request(RESULT_REGISTER).await;
    let capability = uploads.capability("/result.json", &register, "application/json");
    let deadline = Duration::from_millis(750);
    let registered_at = monotonic_now();
    gateway
        .accept_result_registration(&register, &capability, deadline.try_into().unwrap())
        .await;
    let original = gateway
        .expect_put(&mut uploads, &register, &capability)
        .await;
    let confirm = gateway.confirm_request().await;
    gateway.answer(confirm.clone(), None).await;
    let deadline_read = gateway.confirm_request().await;
    let elapsed = monotonic_now().duration_since(registered_at);
    let slack = host_scaled_duration(Duration::from_millis(200));
    assert!(
        (deadline..=deadline + slack).contains(&elapsed),
        "confirmation read at {elapsed:?} for a {deadline:?} deadline"
    );
    assert_new_poll(&confirm, &deadline_read);
    uploads.assert_no_more_puts();

    let acknowledged_at = monotonic_now();
    gateway.answer(deadline_read.clone(), None).await;
    let mut poll = gateway.confirm_request().await;
    assert_polled_after(acknowledged_at);
    assert_new_poll(&deadline_read, &poll);
    uploads.assert_no_more_puts();

    // Three reissued uploads consume the full retry budget.
    for retry in 1..=3 {
        reissue_absent_result(
            &mut gateway,
            &mut uploads,
            poll,
            &register,
            &original,
            &format!("/result.json?capability=reissued-{retry}"),
        )
        .await;
        poll = gateway.confirm_request().await;
    }
    gateway.confirm_and_finish(poll).await;
    uploads.assert_no_more_puts();
}

#[tokio::test]
async fn uploads_the_same_result_to_the_fresh_capability_from_an_absent_confirmation() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut gateway = ArtifactSession::start(&fixture).await;
    let mut uploads = UploadServer::start(Some("204 No Content")).await;
    let (register, original) = gateway.upload_result(&mut uploads).await;
    let confirm = gateway.confirm_request().await;
    reissue_absent_result(
        &mut gateway,
        &mut uploads,
        confirm,
        &register,
        &original,
        "/result.json?capability=reissued",
    )
    .await;
    let confirm = gateway.confirm_request().await;
    gateway.confirm_and_finish(confirm).await;
    uploads.assert_no_more_puts();
}

#[tokio::test]
async fn confirms_a_failed_put_and_retains_its_http_status_in_the_upload_failure() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut gateway = ArtifactSession::start(&fixture).await;
    let mut uploads = UploadServer::start(Some("500 Internal Server Error")).await;
    gateway.upload_result(&mut uploads).await;
    fail_result_confirmation(&mut gateway).await;
    gateway
        .finish(json!({
            "outcome": "failed",
            "phase": "upload",
            "code": "result_upload_failed",
            "diagnostic": {"stage": "artifact_upload", "httpStatus": 500},
        }))
        .await;
    uploads.assert_no_more_puts();
}

#[tokio::test]
async fn confirms_a_refused_put_and_keeps_its_connect_failure_class() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut gateway = ArtifactSession::start(&fixture).await;
    let refused = RefusedPort::hold();
    let register = gateway.request(RESULT_REGISTER).await;
    let capability = upload_capability(
        &format!("http://{}", refused.address()),
        "/result.json",
        &register,
        "application/json",
    );
    gateway
        .accept_result_registration(&register, &capability, NORMAL_DEADLINE)
        .await;
    fail_result_confirmation(&mut gateway).await;
    gateway
        .finish(json!({
            "outcome": "failed",
            "phase": "upload",
            "code": "result_upload_failed",
            "diagnostic": {"stage": "artifact_upload", "transportError": "connect_failed"},
        }))
        .await;
}

#[tokio::test]
async fn confirms_an_unanswered_put_with_only_the_upload_stage_in_its_diagnostic() {
    let fixture = AssignmentFixture::new(false, Source::Available);
    let mut gateway = ArtifactSession::start(&fixture).await;
    let mut uploads = UploadServer::start(None).await;
    gateway.upload_result(&mut uploads).await;
    fail_result_confirmation(&mut gateway).await;
    gateway
        .finish(json!({
            "outcome": "failed",
            "phase": "upload",
            "code": "result_upload_failed",
            "diagnostic": {"stage": "artifact_upload"},
        }))
        .await;
    uploads.assert_no_more_puts();
}

#[tokio::test]
async fn classifies_registration_conflict_and_integrity_refusals_in_their_wire_phases() {
    for (code, phase) in [
        ("stored_object_conflict", "registration"),
        ("stored_object_integrity_mismatch", "upload"),
    ] {
        let fixture = AssignmentFixture::new(false, Source::Available);
        let mut gateway = ArtifactSession::start(&fixture).await;
        let register = gateway.request(RESULT_REGISTER).await;
        let mut failed = frame(RESULT_REGISTRATION);
        failed["payload"] = json!({"outcome": "failed", "code": code});
        gateway.answer(register, Some(failed)).await;
        gateway
            .finish(json!({"outcome": "failed", "phase": phase, "code": code}))
            .await;
    }
}
