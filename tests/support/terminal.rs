use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process};
use rustix::termios::{SpecialCodeIndex, Termios, Winsize, tcgetattr, tcsetwinsize};
use useful_test_support::screen::{Screen, TerminalModel};
use useful_test_support::watchdog::{FIXTURE_WAIT_BASE, host_scaled_duration};

use crate::workflow_run::isolated_command;
use crate::{
    TestPty, monotonic_now, open_test_pty, poll_until_with_timeout, record_invocation,
    transcript_directory,
};

pub(crate) struct TerminalSession {
    child: Child,
    master: File,
    slave: Option<OwnedFd>,
    original_mode: Termios,
    model: Arc<Mutex<TerminalModel>>,
    reader: Option<JoinHandle<io::Result<Vec<u8>>>>,
    stderr: Option<JoinHandle<io::Result<Vec<u8>>>>,
    transcript: Option<TerminalTranscript>,
}

struct TerminalTranscript {
    arguments: Vec<OsString>,
    screens: Vec<serde_json::Value>,
}

#[derive(Debug)]
pub(crate) struct TerminalExit {
    pub(crate) status: ExitStatus,
    pub(crate) primary: Screen,
    pub(crate) last_alternate: Option<Screen>,
    pub(crate) alternate_entries: usize,
    pub(crate) output: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

impl TerminalSession {
    pub(crate) fn start(args: &[String]) -> Self {
        Self::spawn(isolated_command(args), (30, 100), false, false)
    }

    pub(crate) fn spawn(
        mut command: Command,
        (rows, cols): (u16, u16),
        color: bool,
        pipe_stderr: bool,
    ) -> Self {
        let transcript = transcript_directory().map(|_| TerminalTranscript {
            arguments: command.get_args().map(OsStr::to_owned).collect(),
            screens: Vec::new(),
        });
        let TestPty { master, slave } = open_test_pty(Some(&winsize(rows, cols))).unwrap();
        let original_mode = tcgetattr(&slave).unwrap();
        if color {
            command.env("TERM", "xterm-256color").env_remove("NO_COLOR");
        } else {
            command.env("TERM", "xterm").env("NO_COLOR", "1");
        }
        let stderr = if pipe_stderr {
            Stdio::piped()
        } else {
            Stdio::from(rustix::io::dup(&slave).unwrap())
        };
        let mut child = command
            .stdin(Stdio::from(rustix::io::dup(&slave).unwrap()))
            .stdout(Stdio::from(rustix::io::dup(&slave).unwrap()))
            .stderr(stderr)
            .spawn()
            .unwrap();
        // The command retains its configured slave descriptors after spawning.
        drop(command);
        let stderr = child.stderr.take().map(|mut pipe| {
            thread::spawn(move || {
                let mut bytes = Vec::new();
                pipe.read_to_end(&mut bytes)?;
                Ok(bytes)
            })
        });
        let model = Arc::new(Mutex::new(TerminalModel::new(rows, cols)));
        let reader = {
            let model = Arc::clone(&model);
            let mut master_reader = File::from(rustix::io::dup(&master).unwrap());
            thread::spawn(move || {
                let mut bytes = Vec::new();
                let mut buffer = [0; 4096];
                loop {
                    match master_reader.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(count) => {
                            let mut model = model.lock().unwrap();
                            model.process(&buffer[..count]);
                            // Noninteractive PTY tests also check the complete JSON or plain
                            // stream, which may not fit on the visible primary screen.
                            if model.alternate_entries() == 0 {
                                bytes.extend_from_slice(&buffer[..count]);
                            }
                        }
                        Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) => return Err(error),
                    }
                }
                Ok(bytes)
            })
        };
        Self {
            child,
            master: File::from(master),
            slave: Some(slave),
            original_mode,
            model,
            reader: Some(reader),
            stderr,
            transcript,
        }
    }

    pub(crate) fn slave(&self) -> &OwnedFd {
        self.slave.as_ref().unwrap()
    }

    pub(crate) fn try_wait(&mut self) -> Option<ExitStatus> {
        self.child.try_wait().unwrap()
    }

    pub(crate) fn pid(&self) -> Pid {
        Pid::from_raw(i32::try_from(self.child.id()).unwrap()).unwrap()
    }

    pub(crate) fn signal(&self, signal: Signal) {
        kill_process(self.pid(), signal).unwrap();
    }

    pub(crate) fn resize(&self, rows: u16, cols: u16) {
        self.set_size(rows, cols);
        self.signal(Signal::WINCH);
    }

    pub(crate) fn resize_without_signal(&self, rows: u16, cols: u16) {
        // The PTY is opened with NOCTTY and the child inherits its descriptors.
        // On Linux, checking the master also confirms it has no foreground group
        // for the kernel to signal. rustix maps a group of zero to OPNOTSUPP.
        #[cfg(target_os = "linux")]
        assert_eq!(
            rustix::termios::tcgetpgrp(&self.master),
            Err(rustix::io::Errno::OPNOTSUPP),
            "signal-free resize requires a PTY without a foreground process group"
        );
        self.set_size(rows, cols);
    }

    fn set_size(&self, rows: u16, cols: u16) {
        // Hold the model lock while applying the size so the reader interprets the
        // candidate's redraw against the new grid.
        let mut model = self.model.lock().unwrap();
        self.set_size_with_model(&mut model, rows, cols);
    }

    fn set_size_with_model(&self, model: &mut TerminalModel, rows: u16, cols: u16) {
        tcsetwinsize(self.slave(), winsize(rows, cols)).unwrap();
        model.resize(rows, cols);
    }

    /// The reader can pick up one chunk before it blocks on the model lock. A larger
    /// redraw fills the PTY and holds the candidate in its write until we drain again.
    #[cfg(target_os = "linux")]
    pub(crate) fn resize_with_output_paused(
        &mut self,
        rows: u16,
        cols: u16,
        while_paused: impl FnOnce(&mut Self),
    ) {
        let model = Arc::clone(&self.model);
        let mut model = model.lock().unwrap();
        self.set_size_with_model(&mut model, rows, cols);
        self.signal(Signal::WINCH);
        while_paused(self);
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn pending_output_bytes(&self) -> u64 {
        rustix::io::ioctl_fionread(&self.master).unwrap()
    }

    /// Resize, then wait for the redraw. A candidate can miss a notification that
    /// arrives while it also has input ready, so the notification is repeated until the
    /// redraw shows; repeating it at an unchanged size draws nothing new.
    pub(crate) fn resize_until(
        &mut self,
        (rows, cols): (u16, u16),
        description: &str,
        redrawn: impl Fn(&Screen) -> bool,
    ) -> Screen {
        self.resize(rows, cols);
        poll_until_with_timeout(
            description,
            host_scaled_duration(FIXTURE_WAIT_BASE),
            || {
                let retry_at = monotonic_now() + Duration::from_millis(250);
                let screen = self.wait_for(description, |screen| {
                    redrawn(screen) || monotonic_now() >= retry_at
                });
                if !redrawn(&screen) {
                    self.signal(Signal::WINCH);
                }
                screen
            },
            &redrawn,
        )
    }

    pub(crate) fn press(&mut self, keys: &[u8]) {
        self.master.write_all(keys).unwrap();
        self.master.flush().unwrap();
    }

    pub(crate) fn wait_for(
        &mut self,
        description: &str,
        wanted: impl FnMut(&Screen) -> bool,
    ) -> Screen {
        let mut wanted = wanted;
        let (screen, exit) = poll_until_with_timeout(
            description,
            host_scaled_duration(FIXTURE_WAIT_BASE),
            || {
                (
                    self.model.lock().unwrap().screen(),
                    self.child.try_wait().unwrap(),
                )
            },
            |(screen, exit)| exit.is_some() || wanted(screen),
        );
        assert!(
            exit.is_none(),
            "{description}: candidate exited with {exit:?}\n{screen:?}"
        );
        screen
    }

    /// Record a checkpoint once the fixture has waited for the settled screen.
    pub(crate) fn record_screen(&mut self) {
        if let Some(transcript) = &mut self.transcript {
            let screen = self.model.lock().unwrap().screen();
            transcript.screens.push(screen.transcript());
        }
    }

    pub(crate) fn finish(mut self) -> TerminalExit {
        let status = poll_until_with_timeout(
            "candidate exit and terminal restoration",
            host_scaled_duration(FIXTURE_WAIT_BASE),
            || self.try_wait(),
            Option::is_some,
        )
        .unwrap();
        assert_terminal_mode(self.slave(), &self.original_mode);
        drop(self.slave.take());
        let output = self.reader.take().unwrap().join().unwrap().unwrap();
        let stderr = self
            .stderr
            .take()
            .map_or_else(Vec::new, |reader| reader.join().unwrap().unwrap());
        let exit = {
            let mut model = self.model.lock().unwrap();
            model.finish_output();
            assert!(
                model.unhandled().is_empty(),
                "unhandled terminal output: {:?}",
                model.unhandled()
            );
            let screen = model.screen();
            let alternate = model.last_alternate().unwrap_or(&screen);
            if alternate.alternate() && !alternate.text().trim().is_empty() {
                assert!(
                    model.synchronized_updates() > 0,
                    "candidate painted the alternate screen without ending a synchronized update"
                );
            }
            TerminalExit {
                status,
                primary: screen,
                last_alternate: model.last_alternate().cloned(),
                alternate_entries: model.alternate_entries(),
                output,
                stderr,
            }
        };
        if let (Some(transcript), Some(screen)) = (&mut self.transcript, &exit.last_alternate) {
            transcript.screens.push(screen.transcript());
        }
        self.record_screen();
        if let Some(transcript) = self.transcript.take() {
            record_invocation(
                transcript.arguments.iter().map(OsString::as_os_str),
                None,
                exit.status,
                b"",
                &exit.stderr,
                Some(transcript.screens),
            );
        }
        exit
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        if self.reader.is_some() {
            let _ = self.child.kill();
            let _ = self.child.wait();
            drop(self.slave.take());
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
        }
        if let Some(stderr) = self.stderr.take() {
            let _ = stderr.join();
        }
    }
}

/// Wait for a settled screen and record the snapshot the caller asserts on.
pub(crate) fn checkpoint(
    terminal: &mut TerminalSession,
    description: &str,
    wanted: impl FnMut(&Screen) -> bool,
) -> Screen {
    let screen = terminal.wait_for(description, wanted);
    if let Some(transcript) = &mut terminal.transcript {
        transcript.screens.push(screen.transcript());
    }
    screen
}

pub(crate) fn assert_terminal_mode(slave: &OwnedFd, expected: &Termios) {
    let actual = tcgetattr(slave).unwrap();
    assert_eq!(actual.input_modes, expected.input_modes);
    assert_eq!(actual.output_modes, expected.output_modes);
    assert_eq!(actual.control_modes, expected.control_modes);
    assert_eq!(actual.local_modes, expected.local_modes);
    assert_eq!(
        actual.special_codes[SpecialCodeIndex::VMIN],
        expected.special_codes[SpecialCodeIndex::VMIN]
    );
    assert_eq!(
        actual.special_codes[SpecialCodeIndex::VTIME],
        expected.special_codes[SpecialCodeIndex::VTIME]
    );
}

fn winsize(rows: u16, cols: u16) -> Winsize {
    Winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}
