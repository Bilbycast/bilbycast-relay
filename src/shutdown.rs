// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stopping: what asks a process to, and how long it may take.
//!
//! systemd stops the relay and the portal with SIGTERM (`KillSignal=SIGTERM`,
//! `TimeoutStopSec=10` in both units under `packaging/`) and an operator with
//! Ctrl-C (SIGINT). Up to relay v0.21.0 both listened for SIGINT alone, so
//! SIGTERM killed them where they stood. For the relay that meant no QUIC
//! connection was closed, and a restarted relay drew new stateless-reset and
//! connection-ID keys, so it could not tell an edge afterwards that its
//! connection had gone: every QUIC tunnel through it was down until the edges'
//! 25 s idle timeout, and one with two relays moved to the other only then. (A
//! relay with a node secret now keeps those keys, which covers a relay that is
//! killed: `server::EndpointKeys`.)

use std::future::Future;
use std::time::Duration;

use tokio::sync::watch;

/// How long a stopping relay gives what it closes. Each edge's QUIC connection
/// is closed at once and its CONNECTION_CLOSE sent with the next datagram; this
/// bounds the wait for quinn to be done with them, and for the HTTP servers to
/// answer what they are answering. Well inside the unit's `TimeoutStopSec=10`.
pub const GRACE: Duration = Duration::from_secs(2);

/// How long the runtime is given to end what is still running once the relay or
/// the portal has stopped ([`run`]). Every task is dropped at once; what this
/// bounds is a blocking one in flight — a DNS lookup of the manager's address,
/// an origin or account-sync file operation — which `#[tokio::main]` waits for
/// without limit: past `TimeoutStopSec` systemd would kill the process and
/// record a failed stop.
pub const RUNTIME_GRACE: Duration = Duration::from_secs(1);

/// Run `work` to its end on a multi-threaded runtime, as `#[tokio::main]` does,
/// then give the runtime [`RUNTIME_GRACE`] at most to shut down. So the relay
/// exits within 4 s of a stop whatever is in flight ([`GRACE`], a second more
/// for a REST request still open, and this), and the portal within 3 s.
pub fn run(work: impl Future<Output = anyhow::Result<()>>) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let ran = runtime.block_on(work);
    runtime.shutdown_timeout(RUNTIME_GRACE);
    ran
}

/// Listen for SIGTERM and SIGINT (Ctrl-C elsewhere than unix) from now on. The
/// future resolves on the first, naming it.
///
/// Once listened for, neither kills the process any more: only what waits on
/// this future ends it.
pub fn listen() -> std::io::Result<impl Future<Output = &'static str> + Send + 'static> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        Ok(async move {
            tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = int.recv() => "SIGINT",
            }
        })
    }
    #[cfg(not(unix))]
    {
        Ok(async move {
            let _ = tokio::signal::ctrl_c().await;
            "Ctrl-C"
        })
    }
}

/// Resolves once `stop` says to stop, or nobody is left to say it.
pub async fn stopped(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

#[cfg(test)]
mod run_tests {
    use super::*;

    /// A blocking task still running when the work is done does not hold the
    /// exit past [`RUNTIME_GRACE`]. Under `#[tokio::main]` it held it for as
    /// long as it ran.
    #[test]
    fn a_blocking_task_in_flight_does_not_hold_the_exit() {
        let since = std::time::Instant::now();
        let ran = run(async {
            let (started, has_started) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                std::thread::sleep(Duration::from_secs(20));
            });
            let _ = has_started.await;
            Ok(())
        });
        assert!(ran.is_ok());
        let took = since.elapsed();
        assert!(took < RUNTIME_GRACE + Duration::from_secs(5), "{took:?}");
    }

    /// What the work ends with is what `run` returns.
    #[test]
    fn the_work_s_error_is_returned() {
        let ran = run(async { anyhow::bail!("no config") });
        assert_eq!(ran.unwrap_err().to_string(), "no config");
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A SIGTERM — what systemd sends — is heard, and does not kill.
    #[tokio::test]
    async fn sigterm_is_heard() {
        let asked = listen().unwrap();
        let pid = std::process::id().to_string();
        let sent = std::process::Command::new("kill").args(["-TERM", &pid]).status().unwrap();
        assert!(sent.success());
        let which = tokio::time::timeout(Duration::from_secs(10), asked).await;
        assert_eq!(which, Ok("SIGTERM"));
    }

    #[tokio::test]
    async fn a_stop_is_heard_and_so_is_its_sender_going() {
        let (stop, heard) = watch::channel(false);
        let waiting = tokio::spawn(stopped(heard.clone()));
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        stop.send_replace(true);
        tokio::time::timeout(Duration::from_secs(5), waiting).await.unwrap().unwrap();

        let (stop, heard) = watch::channel(false);
        drop(stop);
        tokio::time::timeout(Duration::from_secs(5), stopped(heard)).await.unwrap();
    }
}
