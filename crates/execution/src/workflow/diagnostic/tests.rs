use std::future::{Future, pending, poll_fn, ready};
use std::io;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWriteExt as _, ReadBuf};
use tokio::sync::oneshot;

use super::super::evidence::{FailureCode, FailureDetail};
use super::super::observation::NoopExecutionObserver;
use super::super::test_support::host_scaled_watchdog;
use super::*;

#[test]
fn command_output_requires_a_launched_command() {
    let log = StepDiagnosticLog::default();
    log.record(
        "step".to_owned(),
        ActionId {
            transition_sequence: Default::default(),
        },
        CapturedDiagnosticStream::from_parts(*b"output", 0, true),
        CapturedDiagnosticStream::from_parts(*b"", 0, true),
    );
    let captured = log.get("step").unwrap();

    let start = StepState::<()>::Failed {
        detail: FailureDetail::new(
            FailurePhase::Start,
            FailureCode::CommandLaunchNotFound,
            None,
            None,
            None,
            None,
        )
        .unwrap(),
    };
    let condition = StepState::<()>::Failed {
        detail: FailureDetail::json_pointer_missing("outputs.upstream.value", "/missing").unwrap(),
    };
    let execution = StepState::<()>::Failed {
        detail: FailureDetail::new(
            FailurePhase::Execution,
            FailureCode::CommandExit,
            None,
            None,
            None,
            Some(3),
        )
        .unwrap(),
    };
    assert_eq!(log.command_output_for_state("step", &start), None);
    assert_eq!(log.command_output_for_state("step", &condition), None);
    assert_eq!(
        log.command_output_for_state("step", &execution),
        Some(captured)
    );
}

struct ChunkedReader {
    bytes: Arc<[u8]>,
    maximum_chunks: Arc<[usize]>,
    position: usize,
    next_chunk: usize,
    observed_eof: Arc<AtomicBool>,
}

impl ChunkedReader {
    fn new(
        bytes: impl Into<Arc<[u8]>>,
        maximum_chunks: impl Into<Arc<[usize]>>,
    ) -> (Self, Arc<AtomicBool>) {
        let observed_eof = Arc::new(AtomicBool::new(false));
        (
            Self {
                bytes: bytes.into(),
                maximum_chunks: maximum_chunks.into(),
                position: 0,
                next_chunk: 0,
                observed_eof: Arc::clone(&observed_eof),
            },
            observed_eof,
        )
    }
}

impl AsyncRead for ChunkedReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.position == self.bytes.len() {
            self.observed_eof.store(true, Ordering::SeqCst);
            return Poll::Ready(Ok(()));
        }

        let maximum_chunk = self.maximum_chunks[self.next_chunk % self.maximum_chunks.len()];
        self.next_chunk += 1;
        let read = maximum_chunk
            .min(buffer.remaining())
            .min(self.bytes.len() - self.position);
        let end = self.position + read;
        buffer.put_slice(&self.bytes[self.position..end]);
        self.position = end;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn nontruncated_streams_preserve_raw_bytes_independently() {
    let standard_output = Arc::<[u8]>::from([0, 0xff, b'\n', 1]);
    let standard_error = Arc::<[u8]>::from([b'e', 0x80, b'r']);
    let (stdout_reader, stdout_eof) = ChunkedReader::new(standard_output.clone(), [2, 1]);
    let (stderr_reader, stderr_eof) = ChunkedReader::new(standard_error.clone(), [1]);
    let log = StepDiagnosticLog::default();

    log.start_capture::<(), _, _, _>(
        "step".to_owned(),
        ActionId {
            transition_sequence: Default::default(),
        },
        NonZeroU64::new(16).unwrap(),
        stdout_reader,
        stderr_reader,
        NoopExecutionObserver,
    )
    .finish(pending())
    .await;

    let captured = log.get("step").unwrap();
    assert_eq!(captured.standard_output().bytes(), standard_output.as_ref());
    assert_eq!(captured.standard_error().bytes(), standard_error.as_ref());
    assert_eq!(captured.standard_output().truncation(), None);
    assert_eq!(captured.standard_error().truncation(), None);
    assert!(captured.standard_output().fully_drained());
    assert!(captured.standard_error().fully_drained());
    assert!(stdout_eof.load(Ordering::SeqCst));
    assert!(stderr_eof.load(Ordering::SeqCst));
}

#[tokio::test]
async fn truncation_is_independent_chunk_invariant_and_drains_to_eof() {
    let stdout = Arc::<[u8]>::from(*b"abcdefghijk");
    let stderr = Arc::<[u8]>::from(*b"12345678");
    let (single_read, single_stdout_eof, single_stderr_eof) =
        capture_with_chunks(stdout.clone(), stderr.clone(), [64], [64]).await;
    let (fragmented, fragmented_stdout_eof, fragmented_stderr_eof) =
        capture_with_chunks(stdout, stderr, [1, 4, 2], [3, 1]).await;

    assert_eq!(single_read, fragmented);
    assert_eq!(single_read.standard_output().bytes(), b"abcde");
    assert_eq!(single_read.standard_error().bytes(), b"12345");
    assert_eq!(
        single_read
            .standard_output()
            .truncation()
            .map(DiagnosticTruncation::discarded_bytes),
        Some(6)
    );
    assert_eq!(
        single_read
            .standard_error()
            .truncation()
            .map(DiagnosticTruncation::discarded_bytes),
        Some(3)
    );
    for observed_eof in [
        single_stdout_eof,
        single_stderr_eof,
        fragmented_stdout_eof,
        fragmented_stderr_eof,
    ] {
        assert!(observed_eof.load(Ordering::SeqCst));
    }
}

#[tokio::test]
async fn a_capture_whose_writers_stay_open_ends_after_the_grace() {
    let (stdout, mut stdout_writer) = tokio::io::duplex(1);
    let (stderr, mut stderr_writer) = tokio::io::duplex(1);
    let log = StepDiagnosticLog::default();
    let capture = log.start_capture::<(), _, _, _>(
        "step".to_owned(),
        ActionId {
            transition_sequence: Default::default(),
        },
        NonZeroU64::new(16).unwrap(),
        stdout,
        stderr,
        NoopExecutionObserver,
    );
    stdout_writer.write_all(b"stdout").await.unwrap();
    stderr_writer.write_all(b"stderr").await.unwrap();
    let (release_grace, grace) = oneshot::channel();
    let finish = capture.finish(async { grace.await.unwrap() });
    tokio::pin!(finish);

    poll_fn(|context| {
        assert!(finish.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    assert!(log.get("step").is_none());

    release_grace.send(()).unwrap();
    host_scaled_watchdog("idle output capture", Duration::from_secs(1), finish).await;
    let captured = log.get("step").unwrap();
    assert_eq!(captured.standard_output().bytes(), b"stdout");
    assert_eq!(captured.standard_error().bytes(), b"stderr");
    assert!(captured.standard_output().fully_drained());
    assert!(captured.standard_error().fully_drained());
    drop((stdout_writer, stderr_writer));
}

#[tokio::test]
async fn a_released_reader_whose_pipe_never_idles_is_cut_off() {
    let limit = 1024 * 1024;
    let (stdout, mut stdout_writer) = tokio::io::duplex(limit + 1);
    let (stderr, _stderr_writer) = tokio::io::duplex(1);
    let log = StepDiagnosticLog::default();
    let capture = log.start_capture::<(), _, _, _>(
        "step".to_owned(),
        ActionId {
            transition_sequence: Default::default(),
        },
        NonZeroU64::new(1).unwrap(),
        stdout,
        stderr,
        NoopExecutionObserver,
    );
    let finish = capture.finish(ready(()));
    tokio::pin!(finish);
    poll_fn(|context| {
        assert!(finish.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;

    // Keep more than the limit ready to read after the grace has ended.
    stdout_writer
        .write_all(&vec![b'x'; limit + 1])
        .await
        .unwrap();
    host_scaled_watchdog("busy output capture", Duration::from_secs(1), finish).await;
    let captured = log.get("step").unwrap();
    let stdout = captured.standard_output();
    assert!(!stdout.fully_drained());
    assert_eq!(stdout.bytes(), b"x");
    assert_eq!(
        stdout
            .truncation()
            .map(DiagnosticTruncation::discarded_bytes),
        Some(1024 * 1024 - 1)
    );
    drop(stdout_writer);
}

async fn capture_with_chunks(
    stdout: Arc<[u8]>,
    stderr: Arc<[u8]>,
    stdout_chunks: impl Into<Arc<[usize]>>,
    stderr_chunks: impl Into<Arc<[usize]>>,
) -> (StepDiagnostic, Arc<AtomicBool>, Arc<AtomicBool>) {
    let (stdout, stdout_eof) = ChunkedReader::new(stdout, stdout_chunks);
    let (stderr, stderr_eof) = ChunkedReader::new(stderr, stderr_chunks);
    let log = StepDiagnosticLog::default();
    log.start_capture::<(), _, _, _>(
        "step".to_owned(),
        ActionId {
            transition_sequence: Default::default(),
        },
        NonZeroU64::new(5).unwrap(),
        stdout,
        stderr,
        NoopExecutionObserver,
    )
    .finish(pending())
    .await;
    (log.get("step").unwrap(), stdout_eof, stderr_eof)
}
