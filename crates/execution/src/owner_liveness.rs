use std::env;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileTypeExt as _;
use std::process::Command;
use std::thread;

use rustix::process::{Signal, getpgrp, getpid, kill_process_group};
use rustix::stdio;

const OWNER_LIVENESS_MARKER: &str = "USEFUL_INTERNAL_OWNER_LIVENESS";

/// Tells a `useful` command that standard input is a pipe to its serving runner.
pub fn mark_owner_liveness_pipe(command: &mut Command) {
    command.env(OWNER_LIVENESS_MARKER, "1");
}

/// Watches the serving runner's pipe before executing a tree-run command.
pub fn arm_owner_liveness_watch() -> io::Result<()> {
    if env::var_os(OWNER_LIVENESS_MARKER).is_none() {
        return Ok(());
    }

    let mut owner = File::from(stdio::stdin().try_clone_to_owned()?);
    if !owner.metadata()?.file_type().is_fifo() {
        return Ok(());
    }

    let group = getpid();
    if getpgrp() != group {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the tree-run command must lead its process group",
        ));
    }

    // The clone closes on exec. The command and its descendants still see /dev/null on stdin.
    stdio::dup2_stdin(File::open("/dev/null")?)?;
    drop(thread::Builder::new().spawn(move || {
        // Only the runner holds the write end. EOF or a read error means the owner is lost.
        let _ = io::copy(&mut owner, &mut io::sink());
        let _ = kill_process_group(group, Signal::KILL);
    })?);
    Ok(())
}
