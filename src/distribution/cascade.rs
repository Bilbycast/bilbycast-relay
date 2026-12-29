// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cascade: a downstream (regional) relay pulls a stream from an upstream
//! relay's WHEP and re-fans-it-out to its own viewers.
//!
//! This is how the WHEP tier scales past one relay's ~hundreds–low-thousands
//! viewer ceiling: an origin relay feeds N regional relays, each serving
//! nearby viewers. The downstream relay is "just another viewer" of the
//! upstream (a WHEP **client**) that republishes into its local
//! [`DistributionHub`] — so its own viewers, LL-HLS origin, keyframe cache,
//! etc. all work unchanged.
//!
//! The media receive path is shared with WHIP ingest
//! ([`super::whip_ingest::republish_from_session`]) — both terminate a WebRTC
//! session and republish its media to the hub. Only the signalling differs:
//! WHIP ingest is a server (`accept_offer`); cascade is a client
//! (`create_offer` + POST to the upstream's WHEP endpoint).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use std::collections::HashMap;

use crate::config::CascadeSource;
use crate::distribution_control::DistributionControl;

use super::hub::{DistributionHub, StreamEnd};
use super::webrtc::session::{SessionConfig, WebrtcSession};
use super::webrtc::{SETUP_DEADLINE, Setup, await_connected};
use super::whip_ingest::{MAX_RTP_AU_BYTES, republish_from_session};

/// Supervise the set of cascade pulls, reconciling running WHEP-client tasks
/// against the (manager-updatable) source list on every change. Keyed by
/// `local_stream`; a source whose URL/token changed is cancelled + respawned.
/// The pulls run on `tasks`, the distribution service's, which its stop waits
/// for, so that each has closed its upstream session first.
pub async fn run_cascade_supervisor(
    hub: Arc<DistributionHub>,
    control: Arc<DistributionControl>,
    cancel: CancellationToken,
    tasks: TaskTracker,
) {
    let mut rx = control.subscribe_cascade();
    // local_stream -> (source, its cancel token)
    let mut running: HashMap<String, (CascadeSource, CancellationToken)> = HashMap::new();

    loop {
        let sources = rx.borrow_and_update().clone();
        reconcile_cascade(&hub, &control, &cancel, &tasks, &mut running, sources);
        tokio::select! {
            _ = cancel.cancelled() => break,
            changed = rx.changed() => {
                if changed.is_err() { break; } // control dropped
            }
        }
    }
    for (_, (_, c)) in running.drain() {
        c.cancel();
    }
}

fn reconcile_cascade(
    hub: &Arc<DistributionHub>,
    control: &Arc<DistributionControl>,
    parent_cancel: &CancellationToken,
    tasks: &TaskTracker,
    running: &mut HashMap<String, (CascadeSource, CancellationToken)>,
    sources: Vec<CascadeSource>,
) {
    let desired: HashMap<String, CascadeSource> = sources
        .into_iter()
        .map(|s| (s.local_stream.clone(), s))
        .collect();

    // Cancel pulls that were removed or whose source changed.
    running.retain(|k, (src, c)| match desired.get(k) {
        Some(new) if new == src => true,
        _ => {
            c.cancel();
            false
        }
    });

    // Spawn pulls that are new (or changed and just cancelled above).
    for (k, src) in desired {
        if running.contains_key(&k) {
            continue;
        }
        let child = parent_cancel.child_token();
        running.insert(k, (src.clone(), child.clone()));
        let hub = hub.clone();
        let public_ip = control.load().public_ip;
        let service = parent_cancel.clone();
        tasks.spawn(async move {
            run_cascade(hub, src, public_ip, child, service).await;
        });
    }
}

/// Run one cascade pull, reconnecting on failure until cancelled. The upstream
/// stream may not exist yet (its edge not connected) — we keep retrying.
///
/// `cancel` is this pull's token, which its withdrawal fires; `service` is the
/// distribution service's, whose stop also closes the pull's upstream session
/// ([`republish_from_session`]).
pub async fn run_cascade(
    hub: Arc<DistributionHub>,
    source: CascadeSource,
    public_ip: Option<IpAddr>,
    cancel: CancellationToken,
    service: CancellationToken,
) {
    // The URL can carry the upstream viewer token (`?token=`), so it is logged
    // redacted, like everything else that leaves the process.
    tracing::info!(
        "cascade: pulling '{}' from {} -> local stream '{}'",
        source.local_stream,
        crate::config::redact_url(&source.upstream_whep_url),
        source.local_stream
    );
    loop {
        if cancel.is_cancelled() {
            break;
        }
        match cascade_attempt(&hub, &source, public_ip, &cancel, &service, SETUP_DEADLINE).await {
            Ok(()) => tracing::info!(
                "cascade '{}': upstream closed; will reconnect",
                source.local_stream
            ),
            Err(e) => tracing::warn!("cascade '{}': {e:#}; will retry", source.local_stream),
        }
        // Backoff before reconnecting.
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
    }
    tracing::info!("cascade '{}' stopped", source.local_stream);
}

/// One pull: offer, exchange, connect within `setup_deadline`, republish until
/// the upstream goes. `Err` for anything that failed before media flowed,
/// `Ok` once a connected pull ends (or ICE gives up during setup), or once
/// `cancel` fires, the exchange with the upstream included.
async fn cascade_attempt(
    hub: &DistributionHub,
    source: &CascadeSource,
    public_ip: Option<IpAddr>,
    cancel: &CancellationToken,
    service: &CancellationToken,
    setup_deadline: Duration,
) -> Result<()> {
    let bind_addr = match public_ip {
        Some(ip) => SocketAddr::new(ip, 0),
        None => "0.0.0.0:0".parse().unwrap(),
    };
    // Client role (NOT ice-lite): we build the offer.
    let cfg = SessionConfig { bind_addr, public_ip, ice_lite: false };
    let mut client = WebrtcSession::new(&cfg).await.context("create cascade session")?;
    client.count_other_paths_into(hub.other_path_counter());

    // Recvonly video + audio.
    let (offer, pending) = client
        .create_offer(true, true, false)
        .context("create cascade offer")?;

    // Up to 20 s against an upstream that does not answer, which a stop must
    // not wait out.
    let answer = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        answer = whep_post(&source.upstream_whep_url, source.token.as_deref(), &offer) => {
            answer.context("upstream WHEP exchange")?
        }
    };

    client
        .apply_answer(&answer, pending)
        .context("apply upstream WHEP answer")?;

    // Drive ICE + DTLS to Connected. Bounded: an answer with no candidate
    // leaves ICE checking for ever, and the pull would never retry.
    match await_connected(&mut client, cancel, setup_deadline).await {
        Setup::Connected => {}
        Setup::Disconnected => return Ok(()),
        Setup::TimedOut => bail!("upstream did not complete ICE + DTLS within {setup_deadline:?}"),
    }
    tracing::info!("cascade '{}': connected to upstream", source.local_stream);
    // The local stream ends with this pull, its viewers with it — unless a
    // newer ingest has taken it from this one (see `Publisher`).
    let publisher = hub.claim(&source.local_stream);
    republish_from_session(client, &publisher, cancel, service, MAX_RTP_AU_BYTES).await;
    match publisher.end() {
        StreamEnd::Closed => {}
        StreamEnd::HeldByAnother => tracing::info!(
            "cascade '{}': another ingest holds the local stream, which plays on",
            source.local_stream
        ),
        StreamEnd::Unheld => tracing::info!(
            "cascade '{}': a newer ingest had taken the local stream from this pull, and no \
             ingest holds it now",
            source.local_stream
        ),
    }
    Ok(())
}

/// Minimal HTTP/1.1 WHEP POST: send the SDP offer, return the SDP answer.
///
/// Relay-to-relay cascade signalling uses plain `http://` on a trusted network
/// in v1 (the upstream relay's distribution HTTP listener). `https://` upstreams
/// are rejected here — front them at the LB, or use the internal http address.
pub(crate) async fn whep_post(url: &str, token: Option<&str>, offer: &str) -> Result<String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| {
            anyhow!("cascade upstream must be http:// (got {})", crate::config::redact_url(url))
        })?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(80)),
        None => (authority.to_string(), 80),
    };

    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/sdp\r\n\
         Content-Length: {}\r\nConnection: close\r\n",
        offer.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(offer);

    let mut stream = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect((host.as_str(), port)),
    )
    .await
    .context("connect timed out")?
    .context("connect upstream")?;

    stream.write_all(req.as_bytes()).await.context("write request")?;

    let mut buf = Vec::with_capacity(4096);
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut buf))
        .await
        .context("read timed out")?
        .context("read response")?;

    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed WHEP response"))?;
    let status_line = head.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        bail!("upstream WHEP returned {code}: {}", body.trim());
    }
    if body.trim().is_empty() {
        bail!("upstream WHEP returned an empty answer");
    }
    Ok(body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An upstream that answers but never connects — here, an answer with no
    /// candidate, which leaves ICE checking for ever — ends the attempt at
    /// the setup deadline, so the pull retries. Unbounded, the attempt never
    /// returned, and the pull never retried.
    #[tokio::test]
    async fn an_upstream_that_never_connects_ends_the_attempt_at_the_deadline() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            // The whole request: headers, then the Content-Length body.
            let mut req = Vec::new();
            let mut chunk = [0u8; 4096];
            let offer = loop {
                let n = conn.read(&mut chunk).await.unwrap();
                req.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&req);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap();
                    if body.len() >= len {
                        break body[..len].to_string();
                    }
                }
            };
            let mut upstream = WebrtcSession::new(&SessionConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                public_ip: Some("127.0.0.1".parse().unwrap()),
                ice_lite: true,
            })
            .await
            .unwrap();
            let answer: String = upstream
                .accept_offer(&offer)
                .unwrap()
                .split_inclusive('\n')
                .filter(|l| !l.starts_with("a=candidate"))
                .collect();
            let resp = format!(
                "HTTP/1.1 201 Created\r\nContent-Type: application/sdp\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            );
            conn.write_all(resp.as_bytes()).await.unwrap();
            // `Connection: close`: the client reads to the end.
            drop(conn);
            // Keep the upstream's session alive, silent, past the deadline.
            tokio::time::sleep(Duration::from_secs(10)).await;
            drop(upstream);
        });

        let hub = DistributionHub::new();
        let source = CascadeSource {
            upstream_whep_url: format!("http://{addr}/whep/up"),
            local_stream: "down".to_string(),
            token: None,
        };
        let cancel = CancellationToken::new();
        let attempt = tokio::time::timeout(
            Duration::from_secs(5),
            cascade_attempt(
                &hub,
                &source,
                Some("127.0.0.1".parse().unwrap()),
                &cancel,
                &cancel,
                Duration::from_millis(500),
            ),
        )
        .await
        .expect("the attempt must end at its setup deadline");
        let err = attempt.expect_err("a pull that never connected is a failed attempt");
        assert!(
            format!("{err:#}").contains("did not complete ICE"),
            "{err:#}"
        );
        assert!(hub.get("down").is_none(), "nothing was registered");
    }

    /// A pull cancelled while its upstream has not answered the offer ends at
    /// once, so the relay's stop is not held up by the 10 s connect and 10 s
    /// read `whep_post` allows. Before, it waited them out.
    #[tokio::test]
    async fn a_cancelled_pull_does_not_wait_for_its_upstream_to_answer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            // Take the request and answer nothing.
            let (conn, _) = listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(conn);
        });

        let hub = DistributionHub::new();
        let source = CascadeSource {
            upstream_whep_url: format!("http://{addr}/whep/up"),
            local_stream: "down".to_string(),
            token: None,
        };
        let cancel = CancellationToken::new();
        let attempt = cascade_attempt(
            &hub,
            &source,
            Some("127.0.0.1".parse().unwrap()),
            &cancel,
            &cancel,
            SETUP_DEADLINE,
        );
        let stop = async {
            accepted.await.unwrap();
            cancel.cancel();
        };
        let (ended, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(attempt, stop)
        })
        .await
        .expect("a cancelled pull must end without its upstream's answer");
        ended.expect("a cancelled pull is no failed attempt");
        assert!(hub.get("down").is_none(), "nothing was registered");
    }

    #[test]
    fn whep_post_rejects_non_http() {
        // Only checks the URL guard; no network.
        let fut = whep_post("https://x/whep/s", None, "v=0");
        let res = futures_block(fut);
        assert!(res.is_err());
    }

    // Tiny blocking helper so the guard test needs no tokio runtime.
    fn futures_block<F: std::future::Future>(f: F) -> F::Output {
        // The URL guard returns before any await point, so a no-op waker
        // poll is enough to drive it to completion.
        use std::task::{Context, Poll};
        let mut f = std::pin::pin!(f);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("guard should resolve synchronously"),
        }
    }

    fn noop_waker() -> std::task::Waker {
        use std::task::{RawWaker, RawWakerVTable, Waker};
        fn no_op(_: *const ()) {}
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
        unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
    }
}
