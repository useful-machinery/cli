use std::fs;
use std::time::{Duration, Instant};

use rustix::process::{Pid, test_kill_process};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::{Error, Message, error::ProtocolError};
use useful_test_support::watchdog::{host_scaled_duration, host_scaled_watchdog};

use super::assignment::{
    AssignmentFixture, AssignmentSession, Source, WATCHDOG, effect, wire_time,
};
use super::gateway::RunnerMessage;
use super::monotonic_now;

const RENEWAL_REQUEST: &str = "execution_lease_renewal_requested";
const RENEW_AFTER: Duration = Duration::from_secs(20);
const RETRY_AFTER: Duration = Duration::from_secs(30);
const CANCELLATION_START: Duration = Duration::from_secs(60);
const CANCELLATION_GRACE_SECONDS: u64 = 300;
const LATE_TOLERANCE: Duration = Duration::from_secs(6);
const EXECUTION_INTERRUPTED: &str = "execution_interrupted";

fn blocking_assignment() -> AssignmentFixture {
    let mut fixture = AssignmentFixture::new(true, Source::Available);
    fixture.offer["payload"]["executionSpec"]["executionLimits"]["cancellationGraceSeconds"] =
        CANCELLATION_GRACE_SECONDS.into();
    fixture
}

async fn accept(fixture: &AssignmentFixture) -> (AssignmentSession, Instant) {
    let mut session = fixture.connect(None).await;
    session
        .offer_and_prepare(&fixture.offer, time::Duration::minutes(15))
        .await;
    let accepted = session
        .until_before_ack("assignment_accepted", |frame| {
            frame["type"] == "assignment_accepted"
        })
        .await;
    let received = monotonic_now();
    assert_eq!(
        accepted["payload"]["assignmentId"],
        fixture.offer["payload"]["assignmentId"]
    );
    session.socket.acknowledge(&accepted).await.unwrap();
    (session, received)
}

async fn start(fixture: &AssignmentFixture) -> (AssignmentSession, Instant, Pid) {
    let (mut session, accepted) = accept(fixture).await;
    session.authorize_start(&fixture.offer, 2).await;
    let pid = fixture.step_pid();
    assert_eq!(test_kill_process(pid), Ok(()));
    (session, accepted, pid)
}

fn time_remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(monotonic_now()) + LATE_TOLERANCE
}

fn assert_timing(description: &str, since: Instant, actual: Instant, expected: Duration) {
    let elapsed = actual.duration_since(since);
    let earliest = expected.saturating_sub(Duration::from_secs(2));
    let latest = expected + host_scaled_duration(LATE_TOLERANCE);
    assert!(
        (earliest..=latest).contains(&elapsed),
        "{description} after {elapsed:?}, expected {earliest:?} to {latest:?}"
    );
}

// Let each test decide when the Gateway acknowledges the exact request it received.
async fn renewal_request(
    session: &mut AssignmentSession,
    offer: &Value,
    deadline: Instant,
    sequence: u64,
) -> (Value, Instant) {
    let frame = session
        .until_before_ack_within(RENEWAL_REQUEST, time_remaining(deadline), |frame| {
            frame["type"] == RENEWAL_REQUEST
        })
        .await;
    let received = monotonic_now();
    assert_eq!(
        frame["payload"],
        json!({
            "assignmentId": offer["payload"]["assignmentId"],
            "attemptId": offer["payload"]["attemptId"],
            "currentLeaseSequence": sequence,
        })
    );
    (frame, received)
}

fn grant(offer: &Value, number: u64, sequence: u64) -> Value {
    let fixture: Value = serde_json::from_str(include_str!(
        "../fixtures/runner-protocol/v1/valid/cloud-assignment-lease-renewed.json"
    ))
    .unwrap();
    let mut lease = fixture["payload"]["lease"].clone();
    lease["leaseSequence"] = sequence.into();
    effect(
        offer,
        fixture["type"].as_str().unwrap(),
        number,
        json!({"lease": lease}),
    )
}

async fn acknowledge_effect(session: &mut AssignmentSession, effect: &Value) {
    session.socket.send_frame(effect).await;
    session
        .until("effect receipt", |frame| {
            frame["type"] == "effect_acknowledged"
                && frame["payload"]["effectId"] == effect["payload"]["effectId"]
        })
        .await;
}

#[expect(
    clippy::disallowed_methods,
    reason = "the child process has no channel to notify the Gateway that it was reaped"
)]
async fn process_stopped(pid: Pid, deadline: Instant) -> Instant {
    host_scaled_watchdog(
        "step process to be reaped",
        time_remaining(deadline),
        async {
            loop {
                match test_kill_process(pid) {
                    Err(rustix::io::Errno::SRCH) => return monotonic_now(),
                    Ok(()) => tokio::time::sleep(Duration::from_millis(10)).await,
                    Err(error) => panic!("cannot observe the step process: {error}"),
                }
            }
        },
    )
    .await
}

async fn expect_renewal_loss(
    session: &mut AssignmentSession,
    offer: &Value,
    accepted: Instant,
    pid: Pid,
    reason: &str,
) -> Value {
    let deadline = accepted + CANCELLATION_START;
    let (report, stopped) = tokio::join!(
        expect_lease_interruption(session, offer, deadline, reason, "execution_lease_expired"),
        process_stopped(pid, deadline),
    );
    assert_timing("process stopped", accepted, stopped, CANCELLATION_START);
    report
}

async fn expect_lease_interruption(
    session: &mut AssignmentSession,
    offer: &Value,
    deadline: Instant,
    lease_loss: &str,
    cancellation_reason: &str,
) -> Value {
    let report = session
        .until_before_ack_within(EXECUTION_INTERRUPTED, time_remaining(deadline), |frame| {
            frame["type"] == EXECUTION_INTERRUPTED
        })
        .await;
    let contract: Value = serde_json::from_str(include_str!(
        "../fixtures/runner-protocol/v1/valid/runner-execution-interrupted-lease-loss.json"
    ))
    .unwrap();
    let mut terminal_outcome = contract["payload"]["terminalOutcome"].clone();
    terminal_outcome["reason"] = cancellation_reason.into();
    let payload = &report["payload"];
    assert_eq!(payload["assignmentId"], offer["payload"]["assignmentId"]);
    assert_eq!(payload["attemptId"], offer["payload"]["attemptId"]);
    assert_eq!(payload["reason"], contract["payload"]["reason"]);
    assert_eq!(payload["leaseLoss"], lease_loss);
    assert_eq!(payload["terminalOutcome"], terminal_outcome);
    assert_eq!(
        payload["artifactDelivery"],
        json!({"outcome": "failed", "phase": "registration", "code": "storage_quota_exceeded"})
    );
    assert!(
        session.observed.iter().any(|frame| {
            frame["type"] == "artifact_result_register"
                && frame["payload"]["assignmentId"] == payload["assignmentId"]
                && frame["payload"]["attemptId"] == payload["attemptId"]
                && frame["sequence"].as_u64().unwrap() < report["sequence"].as_u64().unwrap()
        }),
        "expected artifact registration before interruption: {:?}",
        session.observed
    );
    report
}

async fn release_interrupted_step(
    session: &mut AssignmentSession,
    fixture: &AssignmentFixture,
    pid: Pid,
    cancellation_reason: &str,
) {
    assert_eq!(test_kill_process(pid), Ok(()));
    assert!(!fixture.written.exists());
    fixture.release_step();
    let report = expect_lease_interruption(
        session,
        &fixture.offer,
        monotonic_now(),
        "lease_renewal_late",
        cancellation_reason,
    )
    .await;
    assert_eq!(fs::read(&fixture.written).unwrap(), b"done");
    assert_eq!(test_kill_process(pid), Err(rustix::io::Errno::SRCH));
    session.socket.acknowledge(&report).await.unwrap();
    assert_idle_without_finish(session).await;
}

async fn assert_idle_without_finish(session: &mut AssignmentSession) {
    session.wait_for_idle().await;
    session.flush_observations().await;
    assert!(
        session
            .observed
            .iter()
            .all(|frame| frame["type"] != "execution_finished"),
        "execution_finished after losing authority: {:?}",
        session.observed
    );
}

#[tokio::test]
async fn renews_on_causal_time_and_acknowledges_a_replayed_grant() {
    let fixture = blocking_assignment();
    let (mut session, accepted, _) = start(&fixture).await;
    let (first, received) =
        renewal_request(&mut session, &fixture.offer, accepted + RENEW_AFTER, 1).await;
    assert_timing("first renewal", accepted, received, RENEW_AFTER);
    session.socket.acknowledge(&first).await.unwrap();

    let mut second_lease = grant(&fixture.offer, 6, 2);
    second_lease["sentAt"] = wire_time(time::Duration::hours(-1)).into();
    acknowledge_effect(&mut session, &second_lease).await;
    session
        .observe_until(received + Duration::from_secs(10))
        .await;
    // Sending the same Value sends the same effect id and bytes. The next request
    // still uses the original request's basis and the applied lease sequence.
    acknowledge_effect(&mut session, &second_lease).await;
    let (second, received_again) =
        renewal_request(&mut session, &fixture.offer, received + RENEW_AFTER, 2).await;
    assert_timing("second renewal", received, received_again, RENEW_AFTER);
    session.socket.acknowledge(&second).await.unwrap();
    acknowledge_effect(&mut session, &grant(&fixture.offer, 7, 3)).await;
    let (third, third_received) = renewal_request(
        &mut session,
        &fixture.offer,
        received_again + RENEW_AFTER,
        3,
    )
    .await;
    assert_timing(
        "renewal of lease 3",
        received_again,
        third_received,
        RENEW_AFTER,
    );
    session.socket.acknowledge(&third).await.unwrap();

    session
        .observe_until(accepted + Duration::from_secs(65))
        .await;
    fixture.release_step();
    session.finish(&fixture.offer, "succeeded").await;
    session.wait_for_idle().await;
    session.flush_observations().await;
    assert_eq!(fs::read(&fixture.written).unwrap(), b"done");
    assert!(
        session
            .observed
            .iter()
            .all(|frame| frame["type"] != EXECUTION_INTERRUPTED)
    );
}

#[tokio::test]
async fn retries_acknowledged_renewal_and_registers_artifacts_before_interruption() {
    let fixture = blocking_assignment();
    let (mut session, accepted, pid) = start(&fixture).await;
    let (first, received) =
        renewal_request(&mut session, &fixture.offer, accepted + RENEW_AFTER, 1).await;
    assert_timing("first renewal", accepted, received, RENEW_AFTER);
    session.socket.acknowledge(&first).await.unwrap();

    let (retry, received_again) =
        renewal_request(&mut session, &fixture.offer, received + RETRY_AFTER, 1).await;
    assert_timing("renewal retry", received, received_again, RETRY_AFTER);
    assert_ne!(retry["messageId"], first["messageId"]);
    session.socket.acknowledge(&retry).await.unwrap();

    let report = expect_renewal_loss(
        &mut session,
        &fixture.offer,
        accepted,
        pid,
        "lease_renewal_late",
    )
    .await;
    session.socket.acknowledge(&report).await.unwrap();
    assert_idle_without_finish(&mut session).await;
    assert!(!fixture.written.exists());
}

#[tokio::test]
async fn never_retries_an_unacknowledged_renewal_on_the_same_session() {
    let fixture = blocking_assignment();
    let (mut session, accepted, pid) = start(&fixture).await;
    let (_, received) =
        renewal_request(&mut session, &fixture.offer, accepted + RENEW_AFTER, 1).await;
    assert_timing("first renewal", accepted, received, RENEW_AFTER);

    // Observation ACKs must be sent in sequence order. Keep receiving frames
    // and answering artifact requests after withholding this request's ACK.
    session.withhold_observation_acknowledgements();
    expect_renewal_loss(
        &mut session,
        &fixture.offer,
        accepted,
        pid,
        "lease_renewal_unreachable",
    )
    .await;
    session.flush_observations().await;
    assert!(
        session.observed.iter().all(|frame| !matches!(
            frame["type"].as_str(),
            Some(RENEWAL_REQUEST | "execution_finished")
        )),
        "runner retried the unacknowledged renewal or finished execution: {:?}",
        session.observed
    );
    assert!(!fixture.written.exists());
}

#[tokio::test]
async fn a_step_can_exit_cleanly_thirty_seconds_into_lease_cancellation() {
    let fixture = AssignmentFixture::with_interruptible_step(CANCELLATION_GRACE_SECONDS);
    let (mut session, accepted, pid) = start(&fixture).await;
    // Keep answering the Gateway observations until just before the local lease loss.
    session
        .observe_until(accepted + CANCELLATION_START - Duration::from_secs(5))
        .await;
    assert!(!fixture.interrupt_witness().exists());
    fixture.wait_for_step_interrupt().await;
    let interrupted = monotonic_now();
    assert_timing(
        "step handled SIGINT",
        accepted,
        interrupted,
        CANCELLATION_START,
    );

    session
        .observe_until(interrupted + Duration::from_secs(30))
        .await;
    release_interrupted_step(&mut session, &fixture, pid, "execution_lease_expired").await;
}

#[tokio::test]
async fn lease_loss_interrupts_a_run_already_cancelling_at_the_users_request() {
    let fixture = AssignmentFixture::with_interruptible_step(CANCELLATION_GRACE_SECONDS);
    let (mut session, accepted, pid) = start(&fixture).await;
    session.cancel_gracefully(&fixture.offer, 4).await;
    fixture.wait_for_step_interrupt().await;
    assert!(monotonic_now() < accepted + CANCELLATION_START);

    // The user cancellation has already signalled the step. Hold its clean exit
    // until the causal deadline passes without a renewal grant.
    session
        .observe_until(accepted + CANCELLATION_START + Duration::from_secs(5))
        .await;
    release_interrupted_step(&mut session, &fixture, pid, "user_request").await;
}

#[tokio::test]
async fn expiry_release_reaps_the_step_without_a_terminal_report() {
    let fixture = blocking_assignment();
    let (mut session, _, pid) = start(&fixture).await;
    let release = effect(
        &fixture.offer,
        "assignment_release",
        4,
        json!({"reason": "execution_lease_expired"}),
    );
    let sent = monotonic_now();
    let ((), stopped) = tokio::join!(
        acknowledge_effect(&mut session, &release),
        process_stopped(pid, sent),
    );
    assert_timing("released process stopped", sent, stopped, Duration::ZERO);
    assert_idle_without_finish(&mut session).await;
    assert!(
        session.observed.iter().all(|frame| !matches!(
            frame["type"].as_str(),
            Some(EXECUTION_INTERRUPTED | "execution_aborted" | "artifact_result_register")
        )),
        "runner reported after Cloud revoked its authority: {:?}",
        session.observed
    );
    assert!(!fixture.written.exists());
}

#[tokio::test]
async fn ignores_an_unsolicited_grant_and_closes_on_a_sequence_gap() {
    let fixture = blocking_assignment();
    let (mut session, accepted, _) = start(&fixture).await;
    acknowledge_effect(&mut session, &grant(&fixture.offer, 4, 2)).await;
    let (request, received) =
        renewal_request(&mut session, &fixture.offer, accepted + RENEW_AFTER, 1).await;
    assert_timing(
        "renewal after unsolicited grant",
        accepted,
        received,
        RENEW_AFTER,
    );
    session.socket.acknowledge(&request).await.unwrap();
    session
        .socket
        .send_frame(&grant(&fixture.offer, 5, 3))
        .await;
    let close = host_scaled_watchdog(
        "runner to close on a renewal sequence gap",
        WATCHDOG,
        async {
            loop {
                match session.socket.receive().await {
                    Some(Ok(RunnerMessage::Control(Message::Ping(_) | Message::Pong(_)))) => {}
                    other => return other,
                }
            }
        },
    )
    .await;
    // The conflict is terminal: the runner drops the socket without a close frame and exits.
    assert!(
        matches!(
            close,
            None | Some(Err(Error::Protocol(
                ProtocolError::ResetWithoutClosingHandshake
            )))
        ),
        "runner did not drop the session on a renewal sequence gap: {close:?}"
    );
    assert_eq!(session.wait_for_exit().await.code(), Some(1));
}

#[tokio::test]
async fn refuses_a_start_after_the_local_cancellation_deadline() {
    let fixture = blocking_assignment();
    let (mut session, accepted) = accept(&fixture).await;
    let delay = CANCELLATION_START + Duration::from_secs(1);
    session.observe_until(accepted + delay).await;
    session.send_start(&fixture.offer, 2).await;
    let interrupted = session
        .expect(&fixture.offer, "assignment_interrupted")
        .await;
    assert_timing("late start interruption", accepted, monotonic_now(), delay);
    let mut contract: Value = serde_json::from_str(include_str!(
        "../fixtures/runner-protocol/v1/valid/runner-assignment-interrupted-lease-loss.json"
    ))
    .unwrap();
    for identity in ["assignmentId", "attemptId"] {
        contract["payload"][identity] = fixture.offer["payload"][identity].clone();
    }
    assert_eq!(interrupted["payload"], contract["payload"]);
    assert_idle_without_finish(&mut session).await;
    assert!(
        session
            .observed
            .iter()
            .all(|frame| frame["type"] != "execution_started")
    );
    assert!(!fixture.step_pids.exists());
    assert!(!fixture.written.exists());
}

#[tokio::test]
async fn reconnect_keeps_the_original_basis_and_repeats_an_acknowledged_request() {
    let fixture = blocking_assignment();
    let (mut session, accepted, _) = start(&fixture).await;
    session
        .observe_until(accepted + Duration::from_secs(10))
        .await;
    session.reconnect().await;
    let (first, received) =
        renewal_request(&mut session, &fixture.offer, accepted + RENEW_AFTER, 1).await;
    assert_timing("renewal after reconnect", accepted, received, RENEW_AFTER);
    session.socket.acknowledge(&first).await.unwrap();
    session.flush_observations().await;
    session.reconnect().await;
    let welcomed = monotonic_now();
    let (retry, received_again) = renewal_request(&mut session, &fixture.offer, welcomed, 1).await;
    assert_timing(
        "renewal retry after welcome",
        welcomed,
        received_again,
        Duration::ZERO,
    );
    assert_ne!(retry["messageId"], first["messageId"]);
    session.socket.acknowledge(&retry).await.unwrap();

    fixture.release_step();
    session.finish(&fixture.offer, "succeeded").await;
}
