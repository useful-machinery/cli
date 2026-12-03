use std::fs;
use std::io::Write as _;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Instant;

use base64::Engine as _;
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::sync::oneshot;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::http::{HeaderValue, header};
use tokio_tungstenite::tungstenite::{Error, Message, Utf8Bytes};

use super::{api_test_support, http_response, monotonic_now, read_request};

pub(super) fn cloud_welcome() -> Message {
    RunnerWelcome::default().message()
}

pub(super) fn cloud_welcome_with_mode(mode: Option<&str>) -> Message {
    RunnerWelcome {
        registration_mode: mode,
        ..RunnerWelcome::default()
    }
    .message()
}

#[derive(Clone, Copy)]
pub(super) struct RunnerWelcome<'a> {
    pub(super) ping_interval_seconds: u64,
    pub(super) pong_timeout_seconds: u64,
    pub(super) registration_mode: Option<&'a str>,
    pub(super) credential_mode: Option<&'a str>,
}

impl Default for RunnerWelcome<'_> {
    fn default() -> Self {
        Self {
            ping_interval_seconds: 10,
            pong_timeout_seconds: 30,
            registration_mode: None,
            credential_mode: None,
        }
    }
}

impl RunnerWelcome<'_> {
    /// The welcome of a runner that holds no assignment.
    pub(super) fn message(self) -> Message {
        self.answering(Value::Array(Vec::new()))
    }

    /// The welcome that continues each assignment the runner's hello holds.
    pub(super) fn continuing(self, hello: &Value) -> Message {
        self.answering_each(hello, "continue")
    }

    /// The welcome that gives each assignment the runner's hello holds one answer.
    pub(super) fn answering_each(self, hello: &Value, answer: &str) -> Message {
        let answers = hello["payload"]["heldAssignments"]
            .as_array()
            .expect("hello held assignments")
            .iter()
            .map(|held| serde_json::json!({"assignmentId": held["assignmentId"], "answer": answer}))
            .collect();
        self.answering(Value::Array(answers))
    }

    pub(super) fn answering(self, assignment_answers: Value) -> Message {
        let mut welcome = serde_json::json!({
                "protocolVersion": 1,
                "direction": "cloud_to_runner",
                "messageId": "cmsg_01k0z6r1w8f4jy2m7q9v3x5abh",
                "sentAt": "2026-07-23T00:00:00Z",
                "type": "welcome",
                "payloadVersion": 1,
                "payload": {
                    "sessionId": "rsn_01k0z6r1w8f4jy2m7q9v3x5abj",
                    "pingIntervalSeconds": self.ping_interval_seconds,
                    "pongTimeoutSeconds": self.pong_timeout_seconds,
                    "assignmentAnswers": assignment_answers
                }
        });
        if let Some(mode) = self.registration_mode {
            welcome["payload"]["registrationMode"] = mode.into();
        }
        if let Some(mode) = self.credential_mode {
            welcome["payload"]["credentialMode"] = mode.into();
        }
        Message::Text(welcome.to_string().into())
    }
}

fn cloud_observation_ack(message_id: &str, sequence: u64) -> Message {
    Message::Text(
        serde_json::json!({
            "protocolVersion": 1,
            "direction": "cloud_to_runner",
            "messageId": "cmsg_01k0z6r1w8f4jy2m7q9v3x5abk",
            "sentAt": "2026-07-23T00:00:01Z",
            "type": "observation_ack",
            "payloadVersion": 1,
            "payload": {
                "acknowledgedMessageId": message_id,
                "acknowledgedSequence": sequence
            }
        })
        .to_string()
        .into(),
    )
}

/// The start of each of the serving runner's HTTP requests to Cloud, its
/// agent-login setup and an admission's grant-token and source requests
/// among them, which share the endpoint's host and port with its connection.
const RUNNER_HTTP_REQUEST: &[u8] = b"POST /v1/runner/";

/// The next connection of the serving runner other than its HTTP requests:
/// this fake gateway has no HTTP routes and answers each of those requests
/// 404 at once, as a Cloud without them would.
pub(super) fn accept_runner_request(listener: &TcpListener) -> std::net::TcpStream {
    loop {
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_request(&mut stream);
        if !request.starts_with(RUNNER_HTTP_REQUEST) {
            return stream;
        }
        let _ = stream.write_all(&http_response("404 Not Found", None, b""));
    }
}

/// `accept_runner_request` on an async listener, leaving the request unread.
pub(super) async fn accept_runner_connection(
    listener: &tokio::net::TcpListener,
) -> tokio::net::TcpStream {
    accept_runner_connection_answering(listener, &|_request: &[u8]| {
        http_response("404 Not Found", None, b"")
    })
    .await
}

pub(super) enum RunnerHttpReply {
    Immediate(Vec<u8>),
    Hold(oneshot::Sender<()>),
    Deferred(oneshot::Receiver<Vec<u8>>),
}

impl From<Vec<u8>> for RunnerHttpReply {
    fn from(response: Vec<u8>) -> Self {
        Self::Immediate(response)
    }
}

/// `accept_runner_connection` for a fake gateway that has HTTP routes.
/// Held requests leave the socket open until the runner stops waiting.
pub(super) async fn accept_runner_connection_answering<Reply: Into<RunnerHttpReply>>(
    listener: &tokio::net::TcpListener,
    routes: &(impl Fn(&[u8]) -> Reply + ?Sized),
) -> tokio::net::TcpStream {
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let mut start = [0_u8; RUNNER_HTTP_REQUEST.len()];
        let mut peeked = 0;
        while peeked < start.len() {
            peeked = stream.peek(&mut start).await.unwrap();
            if peeked == 0 || !RUNNER_HTTP_REQUEST.starts_with(&start[..peeked]) {
                break;
            }
        }
        if peeked == 0 {
            // A connection closed before its first byte carries no request and no session.
            continue;
        }
        if start != RUNNER_HTTP_REQUEST {
            return stream;
        }
        // The runner sends each short request whole, so reading it blocks
        // this fake only briefly.
        let mut stream = stream.into_std().unwrap();
        stream.set_nonblocking(false).unwrap();
        let request = read_request(&mut stream);
        match routes(&request).into() {
            RunnerHttpReply::Immediate(reply) => {
                let _ = stream.write_all(&reply);
            }
            RunnerHttpReply::Hold(disconnected) => {
                stream.set_nonblocking(true).unwrap();
                let mut stream = tokio::net::TcpStream::from_std(stream).unwrap();
                tokio::spawn(async move {
                    let mut unexpected = [0_u8; 1];
                    match stream.read(&mut unexpected).await {
                        Ok(0) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                        other => panic!("expected the held HTTP client to close: {other:?}"),
                    }
                    let _ = disconnected.send(());
                });
            }
            RunnerHttpReply::Deferred(reply) => {
                stream.set_nonblocking(true).unwrap();
                let mut stream = tokio::net::TcpStream::from_std(stream).unwrap();
                tokio::spawn(async move {
                    if let Ok(reply) = reply.await {
                        let _ = stream.write_all(&reply).await;
                    }
                });
            }
        }
    }
}

#[allow(
    clippy::result_large_err,
    reason = "tungstenite's handshake callback requires its large error type"
)]
pub(super) async fn accept_runner_socket(stream: tokio::net::TcpStream) -> RunnerSession {
    let mut authorization = None;
    let socket = tokio_tungstenite::accept_hdr_async(
        RunnerTransport {
            stream,
            discard_writes: false,
        },
        |request: &tokio_tungstenite::tungstenite::handshake::server::Request,
         mut response: tokio_tungstenite::tungstenite::handshake::server::Response| {
            assert_eq!(
                request
                    .headers()
                    .get_all(header::SEC_WEBSOCKET_PROTOCOL)
                    .iter()
                    .count(),
                1
            );
            assert_eq!(
                request.headers()[header::SEC_WEBSOCKET_PROTOCOL],
                "um.runner.v1"
            );
            let bearer = &request.headers()[header::AUTHORIZATION];
            assert!(bearer.as_bytes().starts_with(b"Bearer rrc_"));
            authorization = Some(bearer.clone());
            response.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_static("um.runner.v1"),
            );
            Ok(response)
        },
    )
    .await
    .unwrap();
    RunnerSession {
        socket,
        authorization: authorization.unwrap(),
        last_frame_text: None,
    }
}

struct RunnerTransport {
    stream: tokio::net::TcpStream,
    discard_writes: bool,
}

impl AsyncRead for RunnerTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for RunnerTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.discard_writes {
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Debug)]
pub(super) enum RunnerMessage {
    Frame(Value),
    Control(Message),
}

/// The test Gateway's runner socket. Every protocol frame is checked before
/// the test can observe or acknowledge it.
pub(super) struct RunnerSession {
    socket: WebSocketStream<RunnerTransport>,
    pub(super) authorization: HeaderValue,
    last_frame_text: Option<Utf8Bytes>,
}

impl RunnerSession {
    pub(super) async fn receive_hello(&mut self) -> Value {
        let hello = self.receive_frame().await.expect("missing hello");
        assert_eq!(hello["type"], "hello");
        hello
    }

    pub(super) async fn receive(&mut self) -> Option<Result<RunnerMessage, Error>> {
        Some(self.socket.next().await?.map(|message| match message {
            Message::Text(text) => {
                let frame = decode_runner_frame(&text).unwrap_or_else(|error| panic!("{error}"));
                self.last_frame_text = Some(text);
                RunnerMessage::Frame(frame)
            }
            Message::Ping(_) | Message::Pong(_) | Message::Close(_) => {
                RunnerMessage::Control(message)
            }
            Message::Binary(_) | Message::Frame(_) => {
                panic!("runner sent a non-text protocol message")
            }
        }))
    }

    pub(super) fn last_frame_text(&self) -> &str {
        self.last_frame_text.as_ref().expect("missing text frame")
    }

    pub(super) fn stop_replying(&mut self) {
        // Keep observing incoming frames without sending tungstenite's automatic replies.
        self.socket.get_mut().discard_writes = true;
    }

    pub(super) async fn receive_frame(&mut self) -> Option<Value> {
        while let Some(Ok(message)) = self.receive().await {
            match message {
                RunnerMessage::Frame(frame) => return Some(frame),
                RunnerMessage::Control(Message::Close(_)) => break,
                RunnerMessage::Control(_) => {}
            }
        }
        None
    }

    pub(super) async fn send(&mut self, message: Message) -> Result<(), Error> {
        self.socket.send(message).await
    }

    pub(super) async fn send_frame(&mut self, frame: &Value) {
        protocol_schema()
            .validate(frame)
            .unwrap_or_else(|error| panic!("invalid Cloud frame {frame}: {error}"));
        self.send(Message::Text(frame.to_string().into()))
            .await
            .unwrap();
    }

    pub(super) async fn acknowledge(&mut self, frame: &Value) -> Result<(), Error> {
        self.send(cloud_observation_ack(
            frame["messageId"].as_str().unwrap(),
            frame["sequence"].as_u64().unwrap(),
        ))
        .await
    }
}

pub(super) fn decode_runner_frame(text: &str) -> Result<Value, String> {
    let frame: Value =
        serde_json::from_str(text).map_err(|error| format!("runner sent invalid JSON: {error}"))?;
    let identity = || {
        format!(
            "runner frame type={} messageId={}",
            frame["type"], frame["messageId"]
        )
    };
    if frame["direction"] != "runner_to_cloud" {
        return Err(format!(
            "{} has direction {}",
            identity(),
            frame["direction"]
        ));
    }
    protocol_schema()
        .validate(&frame)
        .map_err(|error| format!("{} does not match the protocol schema: {error}", identity()))?;
    Ok(frame)
}

pub(super) fn protocol_schema() -> &'static jsonschema::Validator {
    static SCHEMA: OnceLock<jsonschema::Validator> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        let path = crate::fixture_root()
            .join("tests/fixtures/runner-protocol/runner-protocol-v1.schema.json");
        let bytes =
            fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        let schema: Value =
            serde_json::from_slice(&bytes).expect("parse the runner protocol schema");
        jsonschema::draft202012::new(&schema).expect("compile the runner protocol schema")
    })
}

pub(super) async fn answer_until_runner_stops(
    mut socket: RunnerSession,
    welcome: Message,
    mut update: Option<Message>,
    welcomed_at: &mut Option<Instant>,
) {
    while let Some(frame) = socket.receive_frame().await {
        if frame["type"] == "hello" {
            *welcomed_at = Some(monotonic_now());
            socket.send(welcome.clone()).await.unwrap();
        }
        socket.acknowledge(&frame).await.unwrap();
        if frame["type"] == "hello"
            && let Some(update) = update.take()
        {
            socket.send(update).await.unwrap();
        }
    }
}

pub(super) async fn open_runner_session(
    listener: &tokio::net::TcpListener,
) -> (RunnerSession, Value) {
    welcome_runner(
        accept_runner_connection(listener).await,
        RunnerWelcome::default(),
    )
    .await
}

pub(super) async fn welcome_runner(
    stream: tokio::net::TcpStream,
    welcome: RunnerWelcome<'_>,
) -> (RunnerSession, Value) {
    welcome_runner_answering(stream, welcome, "continue").await
}

/// Welcomes the runner, giving each assignment its hello holds `answer`.
pub(super) async fn welcome_runner_answering(
    stream: tokio::net::TcpStream,
    welcome: RunnerWelcome<'_>,
    answer: &str,
) -> (RunnerSession, Value) {
    let mut socket = accept_runner_socket(stream).await;
    let hello = socket.receive_hello().await;
    socket
        .send(welcome.answering_each(&hello, answer))
        .await
        .unwrap();
    socket.acknowledge(&hello).await.unwrap();
    (socket, hello)
}

pub(super) struct GatewayTask(pub(super) tokio::task::JoinHandle<()>);

impl Drop for GatewayTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Serves broker requests while the test drives the runner's WebSocket.
pub(super) fn serve_runner_http(
    listener: tokio::net::TcpListener,
    routes: impl Fn(&[u8]) -> RunnerHttpReply + Send + Sync + 'static,
) -> GatewayTask {
    GatewayTask(tokio::spawn(async move {
        loop {
            // The test drives one WebSocket. Decline any later upgrade.
            let mut extra = accept_runner_connection_answering(&listener, &routes).await;
            let _ = extra
                .write_all(&http_response("404 Not Found", None, b""))
                .await;
        }
    }))
}

pub(super) const GIT_SOURCE_TOKEN: &str = "fixture-source-token";

pub(super) struct GitSourceServer {
    origin: String,
    requests: Arc<Mutex<Vec<String>>>,
    _task: GatewayTask,
}

impl GitSourceServer {
    pub(super) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin)
    }

    pub(super) fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

/// Releases the first authenticated Git request and observes the server making
/// its response, even if the cancelling client has already closed the socket.
pub(super) struct HeldGitRequest {
    resume: oneshot::Sender<()>,
    answered: oneshot::Receiver<()>,
}

impl HeldGitRequest {
    pub(super) async fn release(self) {
        self.resume.send(()).unwrap();
        self.answered.await.unwrap();
    }
}

pub(super) async fn serve_git_source(
    project_root: PathBuf,
    mut hold_request: Option<oneshot::Sender<HeldGitRequest>>,
) -> GitSourceServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&requests);
    let expected_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD
            .encode(format!("x-access-token:{GIT_SOURCE_TOKEN}"))
    );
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
            let (head, body) = api_test_support::split_request(&request).unwrap();
            let head = std::str::from_utf8(head).unwrap();
            observed
                .lock()
                .unwrap()
                .push(head.split_whitespace().nth(1).unwrap().to_owned());
            if api_test_support::request_header(head, "authorization") != Some(&expected_auth) {
                let response = super::http_response_with_headers(
                    "401 Unauthorized",
                    None,
                    &[("WWW-Authenticate", "Basic realm=\"fixture\"")],
                    b"",
                );
                let _ = stream.write_all(&response).await;
                continue;
            }
            let answered = if let Some(held) = hold_request.take() {
                let (resume, proceed) = oneshot::channel();
                let (answered, response) = oneshot::channel();
                if held
                    .send(HeldGitRequest {
                        resume,
                        answered: response,
                    })
                    .is_ok()
                {
                    let _ = proceed.await;
                }
                Some(answered)
            } else {
                None
            };
            let response = git_backend_response(&project_root, head, body).await;
            let _ = stream.write_all(&response).await;
            if let Some(answered) = answered {
                let _ = answered.send(());
            }
        }
    });
    GitSourceServer {
        origin,
        requests,
        _task: GatewayTask(worker),
    }
}

async fn git_backend_response(project_root: &Path, head: &str, body: &[u8]) -> Vec<u8> {
    let mut request_line = head.lines().next().unwrap().split_whitespace();
    let method = request_line.next().unwrap();
    let target = request_line.next().unwrap();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut command = tokio::process::Command::from(api_test_support::fixture_git_command("git"));
    command
        .arg("http-backend")
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("GIT_PROJECT_ROOT", project_root)
        .env("PATH_INFO", path)
        .env("QUERY_STRING", query)
        .env("REQUEST_METHOD", method)
        .env("CONTENT_LENGTH", body.len().to_string())
        .env("REMOTE_USER", "x-access-token")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (header, variable) in [
        ("content-type", "CONTENT_TYPE"),
        ("git-protocol", "HTTP_GIT_PROTOCOL"),
    ] {
        if let Some(value) = api_test_support::request_header(head, header) {
            command.env(variable, value);
        }
    }
    let mut backend = command.spawn().unwrap();
    backend.stdin.take().unwrap().write_all(body).await.unwrap();
    let output = backend.wait_with_output().await.unwrap();
    assert!(
        output.status.success(),
        "git http-backend: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let (headers, body) = api_test_support::split_request(&output.stdout).unwrap();
    let headers = std::str::from_utf8(headers).unwrap();
    let field = |name: &str| {
        headers.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    };
    let status = field("status").unwrap_or("200 OK");
    let content_type = field("content-type");
    http_response(status, content_type, body)
}
