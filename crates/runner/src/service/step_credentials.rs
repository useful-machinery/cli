//! The assignment's credential resolver, reached by each supervised tree runtime.

use std::ffi::OsString;
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;

use anyhow::Context as _;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::net::UnixListener;
use tokio::runtime::Runtime;
use tokio::sync::watch;
use useful_execution::{
    StepCredentialEnvironment, StepCredentialObservation, StepCredentialOutcome,
    StepCredentialRequest, StepCredentialResolver,
};
use zeroize::Zeroizing;

use super::workflow_git::{
    PathIdentity, SocketAlias, bind_private_socket, bound_helper_io, create_socket_alias,
    remove_recorded_path, remove_socket_alias,
};

pub(super) const SOCKET_ENVIRONMENT: &str = "USEFUL_INTERNAL_STEP_CREDENTIALS_SOCKET";
const SOCKET_FILE: &str = "step-credentials.sock";
const MAXIMUM_REQUEST_BYTES: usize = 16 * 1024;
const MAXIMUM_ANSWER_BYTES: usize = 1024 * 1024;

type CredentialPairs = Vec<(OsString, OsString)>;

#[derive(Deserialize, Serialize)]
#[serde(
    rename_all = "snake_case",
    tag = "kind",
    content = "request",
    deny_unknown_fields
)]
enum SocketRequest {
    Resolve(StepCredentialRequest),
    Observe(StepCredentialObservation),
}

#[derive(Serialize)]
#[serde(untagged)]
enum SocketAnswer {
    Resolution(Option<CredentialPairs>),
    Observation(bool),
}

pub(super) fn from_environment() -> Option<Arc<dyn StepCredentialResolver>> {
    let socket = std::env::var_os(SOCKET_ENVIRONMENT)?;
    Some(Arc::new(SocketResolver(socket.into())))
}

struct SocketResolver(PathBuf);

impl StepCredentialResolver for SocketResolver {
    fn resolve(&self, request: StepCredentialRequest) -> io::Result<StepCredentialEnvironment> {
        let answer: Option<CredentialPairs> = self.exchange(&SocketRequest::Resolve(request))?;
        answer
            .map(|pairs| pairs.into_iter().collect())
            .ok_or_else(|| io::Error::other("step credential resolver refused the request"))
    }

    fn observe(&self, observation: StepCredentialObservation) -> bool {
        match observation.outcome {
            StepCredentialOutcome::Refused | StepCredentialOutcome::Exhausted { .. } => self
                .exchange(&SocketRequest::Observe(observation))
                .unwrap_or(false),
            StepCredentialOutcome::Accepted | StepCredentialOutcome::Other => false,
        }
    }
}

impl SocketResolver {
    fn exchange<T: DeserializeOwned>(&self, request: &SocketRequest) -> io::Result<T> {
        let mut stream = at(
            UnixStream::connect(&self.0),
            "connect step credential socket",
        )?;
        at(bound_helper_io(&stream), "bound step credential socket I/O")?;
        at(
            write_json_line(&mut stream, request, MAXIMUM_REQUEST_BYTES),
            "send step credential request",
        )?;
        at(
            read_json_line(&mut stream, MAXIMUM_ANSWER_BYTES),
            "read step credential answer",
        )
    }
}

pub(super) struct StepCredentialSocket {
    address: PathBuf,
    stop: watch::Sender<bool>,
    cleanup: Option<(SocketFiles, JoinHandle<()>)>,
}

impl StepCredentialSocket {
    pub(super) fn bind(
        private: &Path,
        resolver: Arc<dyn StepCredentialResolver>,
    ) -> anyhow::Result<Self> {
        let path = private.join(SOCKET_FILE);
        let alias = create_socket_alias(private, SOCKET_FILE)
            .context("create step credential socket alias")?;
        let (listener, identity) = match bind_private_socket(&alias.socket_address, &path) {
            Ok(bound) => bound,
            Err(error) => {
                let _ = remove_socket_alias(&alias);
                return Err(error).context("bind step credential socket");
            }
        };
        let address = alias.socket_address.clone();
        let files = SocketFiles {
            path,
            identity,
            alias,
        };
        listener
            .set_nonblocking(true)
            .context("prepare step credential listener")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .context("start step credential socket reactor")?;
        let listener = {
            let _entered = runtime.enter();
            UnixListener::from_std(listener).context("register step credential listener")?
        };
        let (stop, stopping) = watch::channel(false);
        let worker = std::thread::Builder::new()
            .name("runner-step-credentials".to_owned())
            .spawn(move || serve(&runtime, listener, resolver.as_ref(), stopping))
            .context("start step credential socket worker")?;
        Ok(Self {
            address,
            stop,
            cleanup: Some((files, worker)),
        })
    }

    pub(super) fn address(&self) -> &Path {
        &self.address
    }
}

impl Drop for StepCredentialSocket {
    fn drop(&mut self) {
        // The assignment's directory can already be gone when its authority drops.
        // Wake the listener without opening the address.
        self.stop.send_replace(true);
        let Some((files, worker)) = self.cleanup.take() else {
            return;
        };
        let stop_worker = move || {
            drop(files);
            let _ = worker.join();
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(stop_worker)),
            Err(_) => stop_worker(),
        }
    }
}

struct SocketFiles {
    path: PathBuf,
    identity: PathIdentity,
    alias: SocketAlias,
}

impl Drop for SocketFiles {
    fn drop(&mut self) {
        let _ = remove_recorded_path(&self.path, Some(self.identity), None);
        let _ = remove_socket_alias(&self.alias);
    }
}

fn serve(
    runtime: &Runtime,
    listener: UnixListener,
    resolver: &dyn StepCredentialResolver,
    mut stop: watch::Receiver<bool>,
) {
    while !*stop.borrow() {
        let stream = runtime.block_on(async {
            tokio::select! {
                biased;
                _ = stop.changed() => None,
                accepted = listener.accept() => accepted.ok().map(|(stream, _)| stream),
            }
        });
        let Some(stream) = stream.filter(|_| !*stop.borrow()) else {
            break;
        };
        let Ok(mut stream) = stream.into_std() else {
            continue;
        };
        let request = stream
            .set_nonblocking(false)
            .and_then(|()| bound_helper_io(&stream))
            .and_then(|()| read_json_line(&mut stream, MAXIMUM_REQUEST_BYTES));
        let Ok(request) = request else {
            continue;
        };
        if *stop.borrow() {
            break;
        }
        let answer = match request {
            SocketRequest::Resolve(request) => SocketAnswer::Resolution(
                resolver
                    .resolve(request)
                    .ok()
                    .map(|environment| environment.into_iter().collect()),
            ),
            SocketRequest::Observe(observation) => {
                SocketAnswer::Observation(resolver.observe(observation))
            }
        };
        if *stop.borrow() {
            break;
        }
        let _ = write_json_line(&mut stream, &answer, MAXIMUM_ANSWER_BYTES);
    }
}

fn write_json_line(
    stream: &mut UnixStream,
    value: &impl Serialize,
    maximum: usize,
) -> io::Result<()> {
    let mut bytes = Zeroizing::new(serde_json::to_vec(value)?);
    bytes.push(b'\n');
    if bytes.len() > maximum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "step credential line is oversized",
        ));
    }
    stream.write_all(&bytes)
}

fn read_json_line<T: DeserializeOwned>(stream: &mut UnixStream, maximum: usize) -> io::Result<T> {
    let mut bytes = Zeroizing::new(Vec::new());
    let limit = u64::try_from(maximum + 1).map_err(io::Error::other)?;
    BufReader::new(stream.take(limit)).read_until(b'\n', &mut bytes)?;
    if bytes.len() > maximum || bytes.last() != Some(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "step credential line is incomplete or oversized",
        ));
    }
    serde_json::from_slice(&bytes).map_err(Into::into)
}

fn at<T>(result: io::Result<T>, stage: &'static str) -> io::Result<T> {
    result.map_err(|error| {
        io::Error::new(
            error.kind(),
            anyhow::Error::new(error)
                .context(stage)
                .into_boxed_dyn_error(),
        )
    })
}

#[cfg(test)]
mod tests;
