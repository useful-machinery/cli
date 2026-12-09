use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use useful_test_support::watchdog::{host_scaled_timeout, host_scaled_watchdog};

use super::gateway::{
    GIT_SOURCE_TOKEN, GatewayTask, GitSourceServer, HeldGitRequest, RunnerHttpReply, RunnerMessage,
    RunnerSession, RunnerWelcome, accept_runner_connection_answering, serve_git_source,
    serve_runner_http, welcome_runner_answering,
};
use super::runner_enrollment::{ServeProcess, serve_command};
use super::runner_status::{STATUS_REQUEST, ServeStatusFixture};
use super::workflow_run::{git, initialize_git_repository, isolated_command};
use super::{http_response_with_headers, poll_until};

const OFFER: &str =
    include_str!("../fixtures/runner-protocol/v1/valid/cloud-assignment-offer.json");
const CAPACITY_VECTORS: &str =
    include_str!("../fixtures/workflow/v1/recovery-capacity-vectors.json");
const WORKFLOW: &str = "workflow.yaml";
pub(super) const WATCHDOG: Duration = Duration::from_secs(25);

#[expect(
    clippy::disallowed_methods,
    reason = "the runner compares these fixture wire deadlines to the real UTC clock"
)]
pub(super) fn wire_time(after: time::Duration) -> String {
    (OffsetDateTime::now_utc() + after)
        .format(&Rfc3339)
        .unwrap()
}

#[derive(Clone, Copy)]
pub(super) enum Source {
    Available,
    DigestMismatch,
    NoCredential,
    CommitUnavailable,
}

pub(super) struct AssignmentFixture {
    root: tempfile::TempDir,
    source: Source,
    pub(super) offer: Value,
    pub(super) written: PathBuf,
    pub(super) step_pids: PathBuf,
    step_gate: PathBuf,
}

impl AssignmentFixture {
    pub(super) fn new(blocking_step: bool, source: Source) -> Self {
        let script = if blocking_step {
            r#"printf '%s\n' "$$" >> "$1"; read -r release < "$2" && printf done > "$3""#
        } else {
            r#"printf done > "$3""#
        };
        Self::with_command_step(blocking_step, source, script)
    }

    pub(super) fn with_command_step(blocking_step: bool, source: Source, script: &str) -> Self {
        Self::build(
            blocking_step,
            source,
            &[],
            |step_pids, step_gate, written| {
                // JSON is also YAML. Keeping the absolute paths in argv lets the test
                // see a step run independently of the runner's workspace lifecycle.
                json!({
                "schemaVersion": 1,
                "steps": {"check": {
                    "kind": "cmd",
                    "command": {"argv": ["sh", "-c", script, "check", step_pids, step_gate, written]}
                }}
            })
            .to_string()
            },
        )
    }

    pub(super) fn with_workflow(workflow: &str) -> Self {
        Self::with_workflow_files(workflow, &[])
    }

    pub(super) fn with_workflow_files(workflow: &str, files: &[(&str, &str)]) -> Self {
        Self::build(false, Source::Available, files, |_, _, _| {
            workflow.to_owned()
        })
    }

    // Supply the Gateway's declaration for a two-invocation workflow without conditions.
    pub(super) fn two_invocation_workflow(workflow: &str, finalizer: bool) -> Self {
        let mut fixture = Self::with_workflow(workflow);
        let (general, selected, outbox) = if finalizer {
            (16, 14, 87_293_952)
        } else {
            (13, 11, 86_507_520)
        };
        fixture.set_capacity(general, selected, outbox, 2);
        fixture
    }

    pub(super) fn set_capacity(
        &mut self,
        general: u64,
        selected: u64,
        outbox: u64,
        invocations: u64,
    ) {
        let capacity = &mut self.offer["payload"]["executionSpec"]["capacity"];
        capacity["generalMaximumTransitions"] = general.into();
        capacity["selectedMaximumTransitions"] = selected.into();
        capacity["encodedOutboxBytes"] = outbox.into();
        capacity["maximumInvocations"] = invocations.into();
        capacity["diagnosticRetentionBytes"] = (8_388_608 * invocations).into();
        capacity["nativeSessionRetentionBytes"] = (4_194_304 * invocations).into();
        capacity["aggregateRetentionBytes"] = (12_582_912 * invocations).into();
    }

    // The one-condition offers in these tests have small source closures.
    pub(super) fn set_small_condition_capacity(&mut self) {
        let capacity = &mut self.offer["payload"]["executionSpec"]["capacity"];
        let selected = capacity["selectedMaximumTransitions"].as_u64().unwrap();
        capacity["conditionTransitionCount"] = 1.into();
        capacity["aggregateConditionTransitionBytes"] = 33_871.into();
        capacity["terminalResultStructureBytes"] = 67_742.into();
        capacity["portableResultBytes"] = 364_277_238.into();
        capacity["encodedOutboxBytes"] = ((selected + 62) * 262_144 + 101_613).into();
    }

    pub(super) fn with_interruptible_step(cancellation_grace_seconds: u64) -> Self {
        let script = r#"
            exec 3<> "$2"
            trap '
                trap "" INT
                : > "$3.interrupted"
                read -r release <&3 || exit 1
                printf done > "$3"
                exit 0
            ' INT
            printf '%s\n' "$$" > "$1"
            read -r release <&3
        "#;
        let mut fixture = Self::with_command_step(true, Source::Available, script);
        fixture.offer["payload"]["executionSpec"]["executionLimits"]["cancellationGraceSeconds"] =
            cancellation_grace_seconds.into();
        fixture
    }

    fn build(
        blocking_step: bool,
        source: Source,
        files: &[(&str, &str)],
        workflow: impl FnOnce(&Path, &Path, &Path) -> String,
    ) -> Self {
        let root = tempfile::tempdir().unwrap();
        let written = root.path().join("effect");
        let step_pids = root.path().join("step-pids");
        let step_gate = root.path().join("step-gate");
        let checkout = root.path().join("checkout");
        fs::create_dir(&checkout).unwrap();
        initialize_git_repository(&checkout);
        let remote = root.path().join("workflow.git");
        let clone_bare = || {
            git(
                &checkout,
                &["clone", "--quiet", "--bare", ".", remote.to_str().unwrap()],
            );
        };
        if matches!(source, Source::CommitUnavailable) {
            // Cloud's source has a readable repository, but does not have
            // the workflow commit the test offers.
            clone_bare();
        }
        if blocking_step {
            nix::unistd::mkfifo(&step_gate, nix::sys::stat::Mode::S_IRWXU).unwrap();
        }
        fs::write(
            checkout.join(WORKFLOW),
            workflow(&step_pids, &step_gate, &written),
        )
        .unwrap();
        git(&checkout, &["add", WORKFLOW]);
        for &(name, contents) in files {
            fs::write(checkout.join(name), contents).unwrap();
            git(&checkout, &["add", "--", name]);
        }
        git(&checkout, &["commit", "--quiet", "-m", "test workflow"]);
        let commit = git(&checkout, &["rev-parse", "HEAD"]);
        if !remote.exists() {
            clone_bare();
        }
        git(
            &remote,
            &["config", "uploadpack.allowAnySHA1InWant", "true"],
        );

        // Validation computes the offered digest. The assignment tests assert
        // on the running candidate's socket and step effects.
        let validation = isolated_command(&[
            "workflow".into(),
            "validate".into(),
            "--json".into(),
            "--source-root".into(),
            checkout.to_str().unwrap().into(),
            WORKFLOW.into(),
        ])
        .current_dir(&checkout)
        .output()
        .unwrap();
        assert!(validation.status.success(), "{validation:?}");
        let validation: Value = serde_json::from_slice(&validation.stdout).unwrap();
        let mut digest = validation["digest"]["value"].as_str().unwrap().to_owned();
        if matches!(source, Source::DigestMismatch) {
            let first = if digest.starts_with('0') { "1" } else { "0" };
            digest.replace_range(..1, first);
        }

        let mut offer: Value = serde_json::from_str(OFFER).unwrap();
        let spec = &mut offer["payload"]["executionSpec"];
        let oid = commit.trim();
        spec["primaryWorkspaceSource"]["commitOid"] = oid.into();
        let definition = &mut spec["workflowDefinitionSource"];
        definition["commitOid"] = oid.into();
        definition["workflowPath"] = WORKFLOW.into();
        definition["workflowSourceClosureDigest"]["value"] = (&digest[..]).into();
        let vectors: Value = serde_json::from_str(CAPACITY_VECTORS).unwrap();
        let vector = vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vector| vector["name"] == "one-step-no-recovery")
            .unwrap();
        let capacity = spec["capacity"].as_object_mut().unwrap();
        for (field, value) in vector["expected"].as_object().unwrap() {
            let field = if field == "cloudMaximumTransitions" {
                "selectedMaximumTransitions"
            } else {
                field
            };
            capacity.insert(field.to_owned(), value.clone());
        }
        capacity.get_mut("sourceClosureDigest").unwrap()["value"] = digest.into();
        Self {
            root,
            source,
            offer,
            written,
            step_pids,
            step_gate,
        }
    }

    pub(super) async fn connect(
        &self,
        hold_request: Option<oneshot::Sender<HeldGitRequest>>,
    ) -> AssignmentSession {
        self.connect_welcoming(hold_request, RunnerWelcome::default())
            .await
    }

    pub(super) async fn connect_welcoming(
        &self,
        hold_request: Option<oneshot::Sender<HeldGitRequest>>,
        welcome: RunnerWelcome<'static>,
    ) -> AssignmentSession {
        AssignmentSession::connect_welcoming(
            Some((self.root.path(), self.source)),
            hold_request,
            |_, _| None,
            |_| {},
            welcome,
        )
        .await
    }

    pub(super) async fn connect_answering(
        &self,
        routes: impl Fn(&[u8], &[u8]) -> Option<RunnerHttpReply> + Send + Sync + 'static,
        environment: &[(&str, &OsStr)],
    ) -> AssignmentSession {
        AssignmentSession::connect(
            Some((self.root.path(), self.source)),
            None,
            routes,
            environment,
        )
        .await
    }

    pub(super) async fn connect_configuring_runner(
        &self,
        configure: impl FnOnce(&mut std::process::Command),
    ) -> AssignmentSession {
        self.connect_answering_and_configuring(|_, _| None, configure)
            .await
    }

    pub(super) async fn connect_answering_and_configuring(
        &self,
        routes: impl Fn(&[u8], &[u8]) -> Option<RunnerHttpReply> + Send + Sync + 'static,
        configure: impl FnOnce(&mut std::process::Command),
    ) -> AssignmentSession {
        AssignmentSession::connect_configuring_runner(
            Some((self.root.path(), self.source)),
            None,
            routes,
            configure,
        )
        .await
    }

    pub(super) fn step_pid(&self) -> Pid {
        wait_for_step_pid(&self.step_pids)
    }

    pub(super) fn source_project_root(&self) -> &Path {
        self.root.path()
    }

    pub(super) fn release_step(&self) {
        release_step_gate(&self.step_gate);
    }

    pub(super) fn interrupt_witness(&self) -> PathBuf {
        self.written.with_extension("interrupted")
    }

    pub(super) async fn wait_for_step_interrupt(&self) {
        let witness = self.interrupt_witness();
        tokio::task::spawn_blocking(move || {
            poll_until("step to handle SIGINT", || witness.is_file(), |seen| *seen);
        })
        .await
        .unwrap();
    }
}

pub(super) fn release_step_gate(path: &Path) {
    let mut gate = poll_until(
        "step to read its gate",
        || {
            OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
        },
        Result::is_ok,
    )
    .unwrap();
    gate.write_all(b"finish\n").unwrap();
}

pub(super) fn wait_for_step_pid(path: &Path) -> Pid {
    let pids = poll_until(
        "step to write its pid",
        || fs::read_to_string(path),
        |pids| pids.as_ref().is_ok_and(|pids| pids.ends_with('\n')),
    )
    .unwrap();
    let pid = Pid::from_raw(pids.trim().parse().unwrap()).unwrap();
    step_host_pid(pid, path).unwrap_or_else(|matches| {
        panic!("expected one host process for step pid {pid:?} and {path:?}, found {matches:?}")
    })
}

pub(super) fn step_host_pid(pid: Pid, witness: &Path) -> Result<Pid, Vec<Pid>> {
    let matches = useful_test_support::step_host_pid_candidates(pid, witness).unwrap();
    match matches.as_slice() {
        [host_pid] => Ok(*host_pid),
        _ => Err(matches),
    }
}

pub(super) fn execution_transitions(observations: &[Value]) -> impl Iterator<Item = &Value> {
    observations
        .iter()
        .filter(|frame| frame["type"] == "execution_transition")
        .map(|frame| &frame["payload"])
}

impl AssignmentSession {
    pub(super) async fn connect(
        git_source: Option<(&Path, Source)>,
        hold_request: Option<oneshot::Sender<HeldGitRequest>>,
        extra_routes: impl Fn(&[u8], &[u8]) -> Option<RunnerHttpReply> + Send + Sync + 'static,
        environment: &[(&str, &OsStr)],
    ) -> Self {
        Self::connect_configuring_runner(git_source, hold_request, extra_routes, |runner| {
            runner.envs(environment.iter().copied());
        })
        .await
    }

    pub(super) async fn connect_configuring_runner(
        git_source: Option<(&Path, Source)>,
        hold_request: Option<oneshot::Sender<HeldGitRequest>>,
        extra_routes: impl Fn(&[u8], &[u8]) -> Option<RunnerHttpReply> + Send + Sync + 'static,
        configure: impl FnOnce(&mut std::process::Command),
    ) -> Self {
        Self::connect_welcoming(
            git_source,
            hold_request,
            extra_routes,
            configure,
            RunnerWelcome::default(),
        )
        .await
    }

    pub(super) async fn connect_welcoming(
        git_source: Option<(&Path, Source)>,
        hold_request: Option<oneshot::Sender<HeldGitRequest>>,
        extra_routes: impl Fn(&[u8], &[u8]) -> Option<RunnerHttpReply> + Send + Sync + 'static,
        configure: impl FnOnce(&mut std::process::Command),
        welcome: RunnerWelcome<'static>,
    ) -> Self {
        let (source, git) = if let Some((root, source)) = git_source {
            let git = serve_git_source(root.to_owned(), hold_request).await;
            (Some((source, git.url("/workflow.git"))), Some(git))
        } else {
            (None, None)
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("ws://{}/v1/runner/connect", listener.local_addr().unwrap());
        let listener = listener.into_std().unwrap();
        let config = ServeStatusFixture::new(&endpoint);
        let home = tempfile::tempdir().unwrap();
        let mut command = serve_command(&["--config", &config.config]);
        command
            .env("HOME", home.path())
            .env("USEFUL_HOME", home.path().join("useful"));
        configure(&mut command);
        let mut command = tokio::process::Command::from(command);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .kill_on_drop(true);
        let runner = command.spawn().unwrap();
        let routes = move |request: &[u8]| {
            let route = request.split(|byte| *byte == b' ').nth(1).unwrap();
            if let Some(reply) = extra_routes(route, request) {
                return reply;
            }
            match (route, &source) {
                (b"/v1/runner/source-credentials", Some((source, repository_url)))
                    if !matches!(source, Source::NoCredential) =>
                {
                    source_response(
                        "200 OK",
                        json!({
                            "schemaVersion": 1,
                            "repositoryUrl": repository_url,
                            "token": GIT_SOURCE_TOKEN,
                            "expiresAt": wire_time(time::Duration::hours(1))
                        }),
                    )
                    .into()
                }
                (b"/v1/runner/source-commit-availability", Some((source, _))) => source_response(
                    "200 OK",
                    json!({
                        "schemaVersion": 1,
                        "availability": if matches!(source, Source::CommitUnavailable) {
                            "commit_unavailable"
                        } else {
                            "commit_available"
                        }
                    }),
                )
                .into(),
                (
                    b"/v1/runner/source-credentials/revoke"
                    | b"/v1/runner/workflow-git-credentials/revoke",
                    Some(_),
                ) => source_response("204 No Content", Value::Null).into(),
                _ => source_response("404 Not Found", Value::Null).into(),
            }
        };
        let gateway = AssignmentGateway {
            listener,
            routes: Arc::new(routes),
            welcome,
        };
        let (socket, hello, http) = gateway.connect("continue").await;
        Self {
            socket,
            hello,
            observed: Vec::new(),
            acknowledge_observations: true,
            refuse_artifact_results: true,
            runner,
            command,
            config,
            _home: home,
            http: Some(http),
            gateway,
            _git: git,
        }
    }
}

pub(super) fn source_response(status: &str, body: Value) -> Vec<u8> {
    let headers = &[("Cache-Control", "private, no-store")];
    if body.is_null() {
        http_response_with_headers(status, None, headers, b"")
    } else {
        http_response_with_headers(
            status,
            Some("application/json"),
            headers,
            body.to_string().as_bytes(),
        )
    }
}

pub(super) struct AssignmentSession {
    pub(super) socket: RunnerSession,
    pub(super) hello: Value,
    pub(super) observed: Vec<Value>,
    acknowledge_observations: bool,
    refuse_artifact_results: bool,
    runner: tokio::process::Child,
    command: tokio::process::Command,
    config: ServeStatusFixture,
    _home: tempfile::TempDir,
    http: Option<(GatewayTask, oneshot::Receiver<()>)>,
    gateway: AssignmentGateway,
    _git: Option<GitSourceServer>,
}

type AssignmentRoutes = dyn Fn(&[u8]) -> RunnerHttpReply + Send + Sync;

struct AssignmentGateway {
    listener: std::net::TcpListener,
    routes: Arc<AssignmentRoutes>,
    welcome: RunnerWelcome<'static>,
}

impl AssignmentGateway {
    async fn connect(
        &self,
        answer: &str,
    ) -> (RunnerSession, Value, (GatewayTask, oneshot::Receiver<()>)) {
        let stream = self.accept_upgrade().await;
        let http = self.serve_http();
        let (socket, hello) = welcome_runner_answering(stream, self.welcome, answer).await;
        (socket, hello, http)
    }

    async fn accept_upgrade(&self) -> tokio::net::TcpStream {
        let listener = TcpListener::from_std(self.listener.try_clone().unwrap()).unwrap();
        accept_runner_connection_answering(&listener, self.routes.as_ref()).await
    }

    fn serve_http(&self) -> (GatewayTask, oneshot::Receiver<()>) {
        let listener = TcpListener::from_std(self.listener.try_clone().unwrap()).unwrap();
        let routes = self.routes.clone();
        let (open, closed) = oneshot::channel::<()>();
        let http = serve_runner_http(listener, move |request| {
            // Keep the sender alive for as long as this task may accept on the listener.
            let _open = &open;
            routes(request)
        });
        (http, closed)
    }
}

pub(super) fn effect(offer: &Value, kind: &str, number: u64, members: Value) -> Value {
    let identity = &offer["payload"];
    let mut payload = json!({
        "effectId": format!("eff_{number:026}"),
        "assignmentId": identity["assignmentId"],
        "attemptId": identity["attemptId"],
        "runId": identity["runId"],
    });
    payload
        .as_object_mut()
        .unwrap()
        .extend(members.as_object().unwrap().clone());
    cloud_frame(kind, number, payload)
}

pub(super) fn cloud_frame(kind: &str, number: u64, payload: Value) -> Value {
    json!({
        "protocolVersion": 1,
        "direction": "cloud_to_runner",
        "messageId": format!("cmsg_{number:026}"),
        "sentAt": wire_time(time::Duration::ZERO),
        "type": kind,
        "payloadVersion": 1,
        "payload": payload
    })
}

impl AssignmentSession {
    pub(super) fn runner_pid(&self) -> Pid {
        let pid = i32::try_from(self.runner.id().unwrap()).unwrap();
        Pid::from_raw(pid).unwrap()
    }

    pub(super) fn signal_stop(&self) {
        kill_process(self.runner_pid(), Signal::TERM).unwrap();
    }

    pub(super) async fn wait_for_exit(&mut self) -> ExitStatus {
        host_scaled_watchdog("Runner Serve exit", WATCHDOG, self.runner.wait())
            .await
            .unwrap()
    }

    pub(super) async fn restart(&mut self) {
        self.signal_stop();
        let exit = self.wait_for_exit().await;
        assert!(exit.success(), "runner shutdown: {exit}");
        self.stop_serving_http().await;
        self.runner = self.command.spawn().unwrap();
        self.accept_reconnect().await;
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn kill_and_restart(&mut self) {
        self.runner.start_kill().unwrap();
        let exit = self.wait_for_exit().await;
        assert_eq!(exit.signal(), Some(Signal::KILL.as_raw()), "{exit}");
        self.stop_serving_http().await;
        self.runner = self.command.spawn().unwrap();
        self.accept_reconnect().await;
    }

    pub(super) async fn reconnect(&mut self) {
        self.reconnect_answering("continue").await;
    }

    /// Reconnects and gives each assignment the runner's hello holds `answer`.
    pub(super) async fn reconnect_answering(&mut self, answer: &str) {
        self.stop_serving_http().await;
        self.socket.send(Message::Close(None)).await.unwrap();
        self.accept_reconnect_answering(answer).await;
    }

    pub(super) async fn stop_serving_http(&mut self) {
        let (http, closed) = self.http.take().unwrap();
        drop(http);
        host_scaled_watchdog("old Gateway session to stop accepting", WATCHDOG, closed)
            .await
            .unwrap_err();
    }

    pub(super) async fn accept_upgrade(&self) -> tokio::net::TcpStream {
        assert!(
            self.http.is_none(),
            "pause the Gateway's HTTP task before accepting an upgrade"
        );
        host_scaled_watchdog("runner upgrade", WATCHDOG, self.gateway.accept_upgrade()).await
    }

    pub(super) fn resume_serving_http(&mut self) {
        assert!(self.http.is_none());
        self.http = Some(self.gateway.serve_http());
    }

    pub(super) fn config_path(&self) -> &str {
        &self.config.config
    }

    pub(super) fn state_directory(&self) -> PathBuf {
        self.config.state_directory()
    }

    pub(super) fn log_path(&self) -> PathBuf {
        self.state_directory().join("logs/runner.log")
    }

    async fn accept_reconnect(&mut self) {
        self.accept_reconnect_answering("continue").await;
    }

    pub(super) async fn accept_reconnect_answering(&mut self, answer: &str) {
        let (socket, hello, http) = host_scaled_watchdog(
            "runner to reconnect",
            WATCHDOG,
            self.gateway.connect(answer),
        )
        .await;
        self.socket = socket;
        self.hello = hello;
        self.http = Some(http);
    }

    pub(super) fn work_root(&self) -> PathBuf {
        let document: Value =
            serde_json::from_slice(&fs::read(&self.config.config).unwrap()).unwrap();
        fs::canonicalize(document["workRoot"].as_str().unwrap()).unwrap()
    }

    pub(super) fn withhold_observation_acknowledgements(&mut self) {
        self.acknowledge_observations = false;
    }

    pub(super) fn withhold_artifact_responses(&mut self) {
        self.refuse_artifact_results = false;
    }

    pub(super) async fn answer_artifact_request(&mut self, request: Value, answer: &Value) {
        self.socket.send_frame(answer).await;
        self.observe(request).await;
    }

    async fn observe(&mut self, frame: Value) {
        if self.refuse_artifact_results && frame["type"] == "artifact_result_register" {
            // The Gateway gives the request its result before acknowledging
            // it. A quota refusal lets execution report its own outcome.
            let refusal = cloud_frame(
                "artifact_result_registration",
                5,
                json!({
                    "requestMessageId": frame["messageId"],
                    "outcome": "failed",
                    "code": "storage_quota_exceeded"
                }),
            );
            self.socket.send_frame(&refusal).await;
        }
        if self.acknowledge_observations {
            self.socket.acknowledge(&frame).await.unwrap();
        }
        self.observed.push(frame);
    }

    pub(super) async fn until(
        &mut self,
        description: &str,
        wanted: impl Fn(&Value) -> bool,
    ) -> Value {
        let frame = self.until_before_ack(description, wanted).await;
        self.observe(frame.clone()).await;
        frame
    }

    pub(super) async fn until_before_ack(
        &mut self,
        description: &str,
        wanted: impl Fn(&Value) -> bool,
    ) -> Value {
        self.until_before_ack_within(description, WATCHDOG, wanted)
            .await
    }

    pub(super) async fn until_before_ack_within(
        &mut self,
        description: &str,
        bound: Duration,
        wanted: impl Fn(&Value) -> bool,
    ) -> Value {
        let found = host_scaled_timeout(description, bound, async {
            loop {
                let frame = self.receive_observation(description).await;
                if wanted(&frame) {
                    return frame;
                }
                self.observe(frame).await;
            }
        })
        .await;
        found.unwrap_or_else(|expired| panic!("{expired}; frames: {:?}", self.observed))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the fixture sends a real Gateway keepalive while waiting on the runner socket"
    )]
    async fn receive_observation(&mut self, description: &str) -> Value {
        loop {
            tokio::select! {
                frame = self.socket.receive_frame() => return frame.unwrap_or_else(|| {
                    panic!(
                        "runner disconnected while waiting for {description}: {:?}",
                        self.observed
                    )
                }),
                _ = tokio::time::sleep(Duration::from_secs(10)) => {
                    // The Gateway needs to send traffic even when there is no observation to ack.
                    self.socket.send(Message::Ping(Default::default())).await.unwrap();
                }
            }
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the test keeps the socket live while it observes the runner for a bounded time"
    )]
    pub(super) async fn observe_until(&mut self, deadline: Instant) {
        loop {
            let frame = tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline.into()) => return,
                frame = self.receive_observation("the next Gateway action") => frame,
            };
            self.observe(frame).await;
        }
    }

    pub(super) async fn expect(&mut self, offer: &Value, kind: &str) -> Value {
        self.expect_matching(offer, kind, |_| true).await
    }

    pub(super) async fn expect_matching(
        &mut self,
        offer: &Value,
        kind: &str,
        wanted: impl Fn(&Value) -> bool,
    ) -> Value {
        self.until(kind, |frame| {
            if frame["payload"]["assignmentId"] != offer["payload"]["assignmentId"] {
                return false;
            }
            assert!(
                kind == "assignment_rejected" || frame["type"] != "assignment_rejected",
                "runner declined while waiting for {kind}: {frame}"
            );
            frame["type"] == kind && wanted(frame)
        })
        .await
    }

    pub(super) async fn offer_and_prepare(
        &mut self,
        offer: &Value,
        preparation_window: time::Duration,
    ) {
        self.prepare_numbered(offer, preparation_window, 1).await;
    }

    pub(super) async fn prepare_numbered(
        &mut self,
        offer: &Value,
        preparation_window: time::Duration,
        effect_number: u64,
    ) {
        self.socket.send_frame(offer).await;
        self.expect(offer, "assignment_preparing").await;
        self.socket
            .send_frame(&effect(
                offer,
                "assignment_prepare",
                effect_number,
                json!({
                    "executionSpecId": offer["payload"]["executionSpec"]["executionSpecId"],
                    "preparationExpiresAt": wire_time(preparation_window)
                }),
            ))
            .await;
        self.expect(offer, "assignment_preparation_progress").await;
    }

    pub(super) async fn start(&mut self, offer: &Value) -> Value {
        self.start_numbered(offer, 1).await
    }

    pub(super) async fn start_numbered(&mut self, offer: &Value, first_effect: u64) -> Value {
        self.prepare_numbered(offer, time::Duration::minutes(15), first_effect)
            .await;
        self.start_prepared(offer, first_effect + 1).await
    }

    pub(super) async fn start_prepared(&mut self, offer: &Value, start_effect: u64) -> Value {
        self.expect(offer, "assignment_accepted").await;
        self.authorize_start(offer, start_effect).await
    }

    pub(super) async fn send_start(&mut self, offer: &Value, start_effect: u64) -> Value {
        let start = effect(
            offer,
            "assignment_start",
            start_effect,
            json!({
                "executionSpecId": offer["payload"]["executionSpec"]["executionSpecId"]
            }),
        );
        self.socket.send_frame(&start).await;
        start
    }

    pub(super) async fn authorize_start(&mut self, offer: &Value, start_effect: u64) -> Value {
        let start = self.send_start(offer, start_effect).await;
        self.expect(offer, "execution_started").await;
        self.socket
            .send_frame(&effect(
                offer,
                "execution_start_authorized",
                start_effect + 1,
                json!({}),
            ))
            .await;
        start
    }

    pub(super) async fn finish(&mut self, offer: &Value, outcome: &str) {
        self.expect(offer, "artifact_result_register").await;
        let finish = self.expect(offer, "execution_finished").await;
        assert_eq!(finish["payload"]["outcome"]["outcome"], outcome, "{finish}");
    }

    pub(super) async fn finish_tree(&mut self, offer: &Value, outcome: &str) -> Value {
        let finish = self.expect(offer, "execution_finished").await;
        assert_eq!(finish["payload"]["outcome"]["outcome"], outcome, "{finish}");
        finish
    }

    pub(super) async fn cancel_gracefully(&mut self, offer: &Value, number: u64) -> Value {
        self.cancel(offer, number, "graceful").await
    }

    pub(super) async fn cancel_forcibly(&mut self, offer: &Value, number: u64) -> Value {
        self.cancel(offer, number, "force").await
    }

    async fn cancel(&mut self, offer: &Value, number: u64, mode: &str) -> Value {
        let cancel = effect(
            offer,
            "assignment_cancel",
            number,
            json!({
                "mode": mode,
                "requestId": format!("cmd_{number:026}"),
            }),
        );
        self.socket.send_frame(&cancel).await;
        let applied = self.expect(offer, "assignment_cancellation_applied").await;
        assert_eq!(
            applied["payload"]["requestId"],
            cancel["payload"]["requestId"]
        );
        assert_eq!(applied["payload"]["effectiveMode"], mode);
        applied
    }

    pub(super) async fn wait_for_idle(&self) {
        self.wait_for_status("the runner to release its assignment", |status| {
            let counts = &status["assignmentCounts"];
            ["preparing", "accepted", "running", "finishing", "reporting"]
                .iter()
                .all(|field| counts[*field] == 0)
        })
        .await;
    }

    pub(super) async fn wait_for_stopping(&self) {
        self.wait_for_status("the runner to start stopping", |status| {
            status["processState"] == "stopping"
        })
        .await;
    }

    async fn wait_for_status(
        &self,
        description: &'static str,
        wanted: impl Fn(&Value) -> bool + Send + 'static,
    ) {
        let document: Value =
            serde_json::from_slice(&fs::read(&self.config.config).unwrap()).unwrap();
        let socket = PathBuf::from(document["controlSocketPath"].as_str().unwrap());
        tokio::task::spawn_blocking(move || {
            poll_until(
                description,
                || runner_status(&socket),
                |status| {
                    status
                        .as_ref()
                        .is_ok_and(|status| status["outcome"] == "ok" && wanted(&status["status"]))
                },
            )
        })
        .await
        .unwrap()
        .unwrap();
    }

    pub(super) async fn flush_observations(&mut self) {
        const BARRIER: &[u8] = b"assignment-check";
        let ping = Message::Ping(BARRIER.into());
        self.socket.send(ping).await.unwrap();
        host_scaled_watchdog("observation flush", WATCHDOG, async {
            loop {
                match self.socket.receive().await.unwrap().unwrap() {
                    RunnerMessage::Frame(frame) => self.observe(frame).await,
                    RunnerMessage::Control(Message::Pong(payload))
                        if payload.as_ref() == BARRIER =>
                    {
                        break;
                    }
                    RunnerMessage::Control(Message::Close(close)) => {
                        panic!("runner closed during observation flush: {close:?}");
                    }
                    RunnerMessage::Control(_) => {}
                }
            }
        })
        .await;
    }

    pub(super) fn assert_never_accepted(&self, offer: &Value) {
        assert!(
            !self.observed.iter().any(|frame| {
                frame["payload"]["assignmentId"] == offer["payload"]["assignmentId"]
                    && matches!(
                        frame["type"].as_str(),
                        Some("assignment_accepted" | "execution_started")
                    )
            }),
            "fenced assignment was accepted or started: {:?}",
            self.observed
        );
    }
}

pub(super) fn runner_status(socket: &Path) -> std::io::Result<Value> {
    let response = try_control_exchange(socket, STATUS_REQUEST, Duration::from_secs(2))?;
    Ok(serde_json::from_slice(&response)?)
}

pub(super) fn control_exchange(socket: &Path, bytes: &[u8]) -> Vec<u8> {
    try_control_exchange(socket, bytes, WATCHDOG)
        .unwrap_or_else(|error| panic!("exchange on {}: {error}", socket.display()))
}

fn try_control_exchange(
    socket: &Path,
    bytes: &[u8],
    timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.write_all(bytes)?;
    let mut response = Vec::new();
    BufReader::new(stream).read_until(b'\n', &mut response)?;
    Ok(response)
}

pub(super) fn control_schema() -> &'static jsonschema::Validator {
    static SCHEMA: OnceLock<jsonschema::Validator> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        let path = crate::fixture_root().join("schemas/runner-control-v1.schema.json");
        let bytes =
            fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        let schema: Value =
            serde_json::from_slice(&bytes).expect("parse the runner control schema");
        jsonschema::draft202012::new(&schema).expect("compile the runner control schema")
    })
}

/// The records in the log's complete lines.
pub(super) fn complete_records(log: &[u8]) -> impl Iterator<Item = Value> + '_ {
    let complete = log
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(&[][..], |end| &log[..end]);
    complete
        .split(|byte| *byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
}

/// Waits for the named record in the runner's log and panics if the runner exits first.
pub(super) fn wait_for_logged_record(log: &Path, serve: &mut ServeProcess, name: &str) -> Value {
    poll_until(
        &format!("a logged {name} record"),
        || {
            if let Some(status) = serve.exited() {
                panic!("Runner Serve exited {status} before writing {name}");
            }
            let bytes = fs::read(log).unwrap_or_default();
            complete_records(&bytes).find(|record| record["event.name"] == name)
        },
        Option::is_some,
    )
    .unwrap()
}
