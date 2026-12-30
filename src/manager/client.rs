// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Manager WebSocket client for bilbycast-relay.
//!
//! Maintains a persistent outbound WebSocket connection to the manager,
//! forwarding relay stats (tunnels, edges, bandwidth) and executing commands.
//!
//! Authentication uses the same protocol as bilbycast-edge: first WebSocket
//! frame contains either registration_token or node_id + node_secret.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::FuturesUnordered;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Bytes, Message, Utf8Bytes};
use uuid::Uuid;

use crate::config::{ManagerConfig, RelayConfig};
use crate::distribution_control::DistributionControl;
use crate::session::SessionContext;
use crate::stats::RelayStats;

use super::events::{Event, build_event_envelope, category};

/// Compute SHA-256 fingerprint of a DER-encoded certificate.
fn compute_cert_fingerprint(cert_der: &[u8]) -> String {
    use sha2::Digest;
    let hash = sha2::Sha256::digest(cert_der);
    hash.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Certificate verifier that accepts any certificate (for self-signed cert support).
#[derive(Debug)]
struct InsecureCertVerifier;

impl rustls::client::danger::ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        crate::tls::crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Certificate verifier with fingerprint pinning.
#[derive(Debug)]
struct PinnedCertVerifier {
    expected_fingerprint: String,
    inner: Arc<rustls::client::WebPkiServerVerifier>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        let actual = compute_cert_fingerprint(end_entity.as_ref());
        if actual != self.expected_fingerprint {
            tracing::error!(
                "Certificate fingerprint mismatch! Expected: {}, got: {}",
                self.expected_fingerprint, actual
            );
            return Err(rustls::Error::General(format!(
                "Certificate fingerprint mismatch: expected {}, got {}",
                self.expected_fingerprint, actual
            )));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

// ───────────────────────────────────────────────────────
// Deadlines on the manager link
// ───────────────────────────────────────────────────────
//
// The reconnect loop is a single task, so one await in it that never
// completes ends all reconnection: the relay drops off the manager and stays
// off, still forwarding media but out of reach of retention pushes,
// distribution config and token secrets, with nothing logged after
// "Connecting to manager" until it is restarted. Production edges did exactly
// that against a manager front door that completed TLS and never returned the
// 101 (bilbycast-edge#180), and this client was the same code. Every await on
// the link is bounded below. The constants and rules are shared with the
// edge's and the gateway SDK's manager clients, so an operator sees one model:
// change them together.

/// Deadline on the whole dial: DNS, TCP, TLS and the HTTP upgrade.
///
/// tokio-tungstenite has none of its own, and a peer that has taken the
/// upgrade request and never answers it leaves nothing unacknowledged on the
/// socket, so not even TCP's retransmission timer ends the wait.
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// How long one TCP attempt runs alone before the next address is tried
/// beside it (RFC 8305's connection attempt delay).
///
/// The addresses are not tried one after another, which is what tokio's
/// `TcpStream::connect(host)` does, with no deadline per address. A first
/// address that silently drops SYNs — a broken IPv6 path to a dual-stack
/// manager, a dead A record — holds that for the kernel's SYN timeout, about
/// 127 s, and under the 30 s dial deadline the second address would never be
/// tried: a relay that used to connect slowly would never connect. Neither a
/// longer deadline nor sorting IPv4 first fixes that; the first brings the
/// stall back and the second only moves it to the other family.
const CONNECT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// A dial slower than this is logged even when it succeeds, so a path going
/// bad shows before it becomes an outage.
const SLOW_DIAL_WARN: Duration = Duration::from_secs(5);

/// Deadline on writing the auth frame.
const AUTH_SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline on the manager's answer to the auth frame.
const AUTH_REPLY_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline on every write the live session makes, the first health frame
/// after authentication included.
///
/// A write that cannot complete for five minutes means the manager stopped
/// reading the connection — a wedged handler, a proxy that keeps the TCP
/// connection but has stalled its upstream — and TCP never says so, because
/// the manager's kernel goes on acknowledging zero-window probes. The session
/// ends with an error naming the stall. This is also what covers a session
/// before the manager's first ping, and one with a manager that never pings,
/// which the silence check leaves alone ([`InboundCadence`]).
///
/// It is at least the manager's 10 s wait for a `rotate_secret`
/// acknowledgement, which is what makes an acknowledgement that has not been
/// written by the deadline one the manager cannot have stored (see
/// [`LinkCredentials::rotated`]).
const WRITE_STALL_LIMIT: Duration = Duration::from_secs(300);

/// Inbound silence never ends a session sooner than this, however fast the
/// manager pings. It is only a floor: the limit scales with the cadence the
/// manager actually uses ([`InboundCadence::silence_limit`]).
const SILENCE_FLOOR: Duration = Duration::from_secs(90);

/// How many ping intervals of silence end a session. Four, so one lost ping
/// cannot.
const SILENCE_PINGS: u32 = 4;

/// How often the silence is checked. Coarse on purpose: the limit is
/// measured in minutes, and a check is a clock read.
const SILENCE_CHECK: Duration = Duration::from_secs(5);

/// How many of the latest gaps between pings the cadence is judged on.
const CADENCE_GAPS: usize = 8;

/// No gap between pings counts for more than this, the longest keepalive the
/// manager can be set to (`ws_keepalive_interval_secs`, 1–300 s). A longer
/// gap is the manager stalling, not its cadence.
const MAX_PING_GAP: Duration = Duration::from_secs(300);

/// Frames the reader holds for the session loop while it is busy writing.
const INBOUND_QUEUE: usize = 256;

/// What the live session has heard from the manager, and how often it pings.
///
/// The manager pings every node on its `ws_keepalive_interval_secs` setting,
/// which an operator can set anywhere from 1 to 300 s and which holds for the
/// life of one connection. So the cadence is learned from the pings rather
/// than assumed. Until the first ping the check is **unarmed**: a manager from
/// before the keepalive never pings, and its quiet must never end a healthy
/// session ([`WRITE_STALL_LIMIT`] still covers that one).
///
/// It arms on the first ping, counting the time since the session started as
/// the first gap — an over-estimate, which is the safe direction — and judges
/// by the **median** of the latest [`CADENCE_GAPS`] gaps, each clamped to
/// [`MAX_PING_GAP`]. Not the widest gap: a running maximum only ever grows, so
/// one 85 s stall in the manager would turn a 90 s limit into 340 s for the
/// rest of the session. Pings read back to back — late, say, after the reader
/// waited for room — pull the median down, which the floor absorbs.
struct InboundCadence {
    /// The last frame of any kind.
    last_frame: Instant,
    /// The last ping, or the start of the session until the first one.
    last_ping: Instant,
    /// The latest gaps between pings, oldest first.
    gaps: VecDeque<Duration>,
}

impl InboundCadence {
    fn new(session_start: Instant) -> Self {
        Self {
            last_frame: session_start,
            last_ping: session_start,
            gaps: VecDeque::with_capacity(CADENCE_GAPS),
        }
    }

    /// Any frame at all proves the manager is there.
    fn on_frame(&mut self, now: Instant) {
        self.last_frame = now;
    }

    /// A ping also teaches the cadence.
    fn on_ping(&mut self, now: Instant) {
        self.on_frame(now);
        if self.gaps.len() == CADENCE_GAPS {
            self.gaps.pop_front();
        }
        self.gaps
            .push_back(now.saturating_duration_since(self.last_ping).min(MAX_PING_GAP));
        self.last_ping = now;
    }

    /// The silence that ends the session, or `None` before the first ping.
    fn silence_limit(&self) -> Option<Duration> {
        let mut gaps: Vec<Duration> = self.gaps.iter().copied().collect();
        gaps.sort_unstable();
        // With an even count, the upper of the two middle gaps: the longer
        // limit is the safe side.
        let median = *gaps.get(gaps.len() / 2)?;
        Some(SILENCE_FLOOR.max(median.saturating_mul(SILENCE_PINGS)))
    }

    /// How long the manager has been silent and the limit, once that is past
    /// the limit.
    fn dead_for(&self, now: Instant) -> Option<(Duration, Duration)> {
        let limit = self.silence_limit()?;
        let silent = now.saturating_duration_since(self.last_frame);
        (silent > limit).then_some((silent, limit))
    }
}

/// The stream every dial produces.
type ManagerWsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Dial the manager at `url`, giving up at `deadline`, and name the stage
/// that failed: the DNS lookup, the TCP connect, or the TLS handshake and
/// HTTP upgrade.
///
/// The connected socket goes to `client_async_tls_with_config`, the function
/// `connect_async*` calls once it has a socket of its own, so TLS, SNI,
/// certificate pinning and the insecure verifier behave exactly as they did
/// and so does the stream it returns. `None` as the connector is for the tests'
/// `ws://` URLs ([`manager_connector`]). Nagle is left on, as those calls left it
/// (`disable_nagle: false`).
async fn dial_manager(
    url: &str,
    connector: Option<tokio_tungstenite::Connector>,
    deadline: Instant,
) -> Result<ManagerWsStream, String> {
    let started = Instant::now();
    let request = url
        .into_client_request()
        .map_err(|e| format!("WebSocket connect failed: {e}"))?;
    let (host, port) = manager_host_port(&request)?;

    // An IP literal resolves to itself, without a lookup.
    let lookup = tokio::net::lookup_host((host.as_str(), port));
    let addrs: Vec<SocketAddr> = match tokio::time::timeout_at(deadline, lookup).await {
        Ok(Ok(found)) => found.collect(),
        Ok(Err(e)) => return Err(format!("manager DNS lookup for {host} failed: {e}")),
        Err(_) => return Err(format!("manager DNS lookup for {host} timed out")),
    };

    let connect = connect_first(&host, addrs, tokio::net::TcpStream::connect);
    let tcp = match tokio::time::timeout_at(deadline, connect).await {
        Ok(connected) => connected?,
        Err(_) => return Err(format!("TCP connect to {host} timed out")),
    };

    let upgrading = Instant::now();
    let upgrade = tokio_tungstenite::client_async_tls_with_config(request, tcp, None, connector);
    let (ws_stream, _response) = match tokio::time::timeout_at(deadline, upgrade).await {
        Ok(Ok(upgraded)) => upgraded,
        Ok(Err(e)) => return Err(format!("TLS/WebSocket upgrade with {host} failed: {e}")),
        Err(_) => {
            return Err(format!(
                "TLS/WebSocket upgrade with {host} timed out after {}s",
                upgrading.elapsed().as_secs()
            ));
        }
    };

    let took = started.elapsed();
    if took >= SLOW_DIAL_WARN {
        tracing::warn!(
            "Manager dial to {host} took {:.1}s — a slow path; watch it for a stall",
            took.as_secs_f64()
        );
    }
    Ok(ws_stream)
}

/// The host and port a manager URL names, as the upgrade will use them: the
/// port defaults by scheme, and an IPv6 literal loses its brackets.
fn manager_host_port(
    request: &tokio_tungstenite::tungstenite::handshake::client::Request,
) -> Result<(String, u16), String> {
    let uri = request.uri();
    let host = uri
        .host()
        .ok_or_else(|| "WebSocket connect failed: the manager URL has no host".to_string())?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .to_string();
    let port = uri
        .port_u16()
        .or(match uri.scheme_str() {
            Some("wss") => Some(443),
            Some("ws") => Some(80),
            _ => None,
        })
        .ok_or_else(|| "WebSocket connect failed: the manager URL is not ws:// or wss://".to_string())?;
    Ok((host, port))
}

/// Connect to whichever of `addrs` answers first, Happy-Eyeballs style
/// (RFC 8305, without its DNS half).
///
/// The first attempt starts alone; the next starts beside it
/// [`CONNECT_ATTEMPT_DELAY`] later if nothing has connected, or at once when
/// an attempt fails. The first to connect wins and the rest are dropped,
/// which closes them. No attempt has a deadline of its own: the dial's
/// deadline bounds them all. `connect` is `TcpStream::connect`, or a stand-in
/// in the tests.
async fn connect_first<C, F, T>(host: &str, addrs: Vec<SocketAddr>, mut connect: C) -> Result<T, String>
where
    C: FnMut(SocketAddr) -> F,
    F: std::future::Future<Output = std::io::Result<T>>,
{
    let count = addrs.len();
    let mut waiting = interleave_families(addrs);
    let mut attempts = FuturesUnordered::new();
    let mut start = |order: usize, addr: SocketAddr| {
        let attempt = connect(addr);
        async move { (order, addr, attempt.await) }
    };
    let mut started = 0;
    let mut last_error = None;
    let next_attempt = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(next_attempt);

    loop {
        tokio::select! {
            () = &mut next_attempt, if !waiting.is_empty() => {
                if let Some(addr) = waiting.pop_front() {
                    attempts.push(start(started, addr));
                    started += 1;
                }
                next_attempt.as_mut().reset(Instant::now() + CONNECT_ATTEMPT_DELAY);
            }
            Some((order, addr, result)) = attempts.next() => match result {
                Ok(stream) => {
                    tracing::debug!("Manager {host}: TCP connected to {addr}");
                    if order > 0 {
                        tracing::warn!(
                            "Manager {host}: connected to {addr} after {order} earlier address(es) failed \
                             or did not answer; check the path to those"
                        );
                    }
                    return Ok(stream);
                }
                Err(e) => {
                    tracing::debug!("Manager {host}: TCP connect to {addr} failed: {e}");
                    last_error = Some(format!("{addr}: {e}"));
                    // The next address now, not after the rest of the delay.
                    next_attempt.as_mut().reset(Instant::now());
                }
            },
            else => {
                return Err(format!(
                    "TCP connect to {host} ({count} addresses) failed: {}",
                    last_error.unwrap_or_else(|| "the lookup found none".to_string())
                ));
            }
        }
    }
}

/// `addrs` with the address families alternating, led by the family of the
/// first: the resolver's preference still goes first, and a family whose
/// path is broken costs one [`CONNECT_ATTEMPT_DELAY`] before the other is
/// tried rather than one per address.
fn interleave_families(addrs: Vec<SocketAddr>) -> VecDeque<SocketAddr> {
    let lead_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let (lead, other): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|a| a.is_ipv6() == lead_v6);
    let (mut lead, mut other) = (lead.into_iter(), other.into_iter());
    let mut ordered = VecDeque::new();
    loop {
        match (lead.next(), other.next()) {
            (None, None) => return ordered,
            (a, b) => ordered.extend(a.into_iter().chain(b)),
        }
    }
}

/// Start the manager client background task.
#[allow(clippy::too_many_arguments)]
pub fn start_manager_client(
    config: ManagerConfig,
    ctx: Arc<SessionContext>,
    relay_stats: Arc<RelayStats>,
    relay_config: RelayConfig,
    config_path: PathBuf,
    event_rx: mpsc::Receiver<Event>,
    event_sender: super::events::EventSender,
    distribution_control: Option<Arc<DistributionControl>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        manager_client_loop(
            config,
            ctx,
            relay_stats,
            relay_config,
            config_path,
            event_rx,
            event_sender,
            distribution_control,
            connect_to_manager,
        )
        .await;
    })
}

/// The reconnect loop. `connect` opens the WebSocket for one attempt, by the
/// deadline it is given — [`connect_to_manager`] in the relay, an in-memory
/// stream in the tests — and [`run_session`] runs it.
#[allow(clippy::too_many_arguments)]
async fn manager_client_loop<C, F, S>(
    config: ManagerConfig,
    ctx: Arc<SessionContext>,
    relay_stats: Arc<RelayStats>,
    relay_config: RelayConfig,
    config_path: PathBuf,
    mut event_rx: mpsc::Receiver<Event>,
    event_sender: super::events::EventSender,
    distribution_control: Option<Arc<DistributionControl>>,
    mut connect: C,
) where
    C: FnMut(String, ManagerConfig, Instant) -> F,
    F: std::future::Future<Output = Result<tokio_tungstenite::WebSocketStream<S>, String>>,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Multi-URL failover: rotate to the next manager URL on each close/error;
    // constant 5 s backoff between attempts (no delay while connected; never
    // accumulates). 1-16 URLs in config.urls.
    let fixed_backoff = Duration::from_secs(5);
    let mut cursor: usize = 0;
    // Made once, before the loop, and handed to every session: a session
    // records here what it learns about the credentials — a registration, a
    // rotated secret, which candidate secret the manager accepted — and the
    // next attempt must authenticate with that, not with the startup config.
    let mut creds = LinkCredentials::new(config);

    // Surface manager-link state on the relay's OWN local REST/metrics
    // (purely local observability — no WS-protocol change). A configured
    // manager means the reconnect loop is running, so the local surface
    // reports `reconnecting` whenever the link is down.
    relay_stats
        .manager_configured
        .store(true, std::sync::atomic::Ordering::Relaxed);

    loop {
        let urls = &creds.config.urls;
        if urls.is_empty() {
            tracing::error!("Manager client started with no URLs — config.urls is empty");
            tokio::time::sleep(fixed_backoff).await;
            continue;
        }
        let current_url = urls[cursor % urls.len()].clone();
        // For the log only: a manager URL may carry a credential for whatever
        // fronts the manager (a userinfo, a `?token=`).
        let shown_url = crate::config::redact_url(&current_url);
        tracing::info!(
            "Connecting to manager at {shown_url} (url {} of {})",
            (cursor % urls.len()) + 1,
            urls.len(),
        );

        // Bounded here rather than only inside `connect_to_manager`, so the
        // bound holds whatever `connect` is. `connect_to_manager` works to
        // the same deadline and names the stage it was in when it passed;
        // its timer is due at the same instant and is polled first, so its
        // message is the one that surfaces.
        let deadline = Instant::now() + DIAL_TIMEOUT;
        let dialled = match tokio::time::timeout_at(deadline, connect(current_url, creds.config.clone(), deadline)).await {
            Ok(dialled) => dialled,
            Err(_) => Err(format!("Manager dial timed out after {}s", DIAL_TIMEOUT.as_secs())),
        };
        let ended = match dialled {
            Ok(ws_stream) => run_session(ws_stream, &mut creds, &ctx, &relay_stats, &relay_config, &config_path, &mut event_rx, &event_sender, distribution_control.as_ref()).await,
            Err(e) => Err(e),
        };
        match ended {
            Ok(()) => {
                tracing::info!("Manager connection to {shown_url} closed normally");
                event_sender.emit(super::events::EventSeverity::Warning, category::MANAGER, "Manager connection lost, rotating to next URL");
            }
            Err(e) => {
                tracing::warn!("Manager connection to {shown_url} failed: {e}");
                event_sender.emit(super::events::EventSeverity::Warning, category::MANAGER, format!("Manager connection lost, rotating to next URL: {}", e));
            }
        }

        // The link is down again (an attempt only ends on close/error).
        // Stamp the disconnect for the local manager-link surface.
        relay_stats.mark_manager_disconnected();

        cursor = cursor.wrapping_add(1);
        tracing::info!(
            "Reconnecting to next manager URL in {}s...",
            fixed_backoff.as_secs()
        );
        tokio::time::sleep(fixed_backoff).await;
    }
}

/// How many secrets the relay keeps besides the one it presents.
///
/// Each is one refused authentication at worst, and the manager locks a node
/// out after five refusals in 60 s (`NodeAuthLimiter`). Four fallbacks means
/// the right secret is reached on the fifth attempt at the latest, before the
/// lockout would refuse it too.
const MAX_FALLBACK_SECRETS: usize = 4;

/// What the reconnect loop authenticates with, carried from one connection to
/// the next.
///
/// The connection that learns of a change — a registration, a rotated secret,
/// which of several candidate secrets the manager accepted — updates this in
/// place, so the change survives however that connection ends. Registration
/// used to hand its credentials back in the `Ok` value a session ended with,
/// and a connection reset, the usual way a WebSocket ends, comes back as
/// `Err`: the credentials were dropped, and the relay presented its consumed
/// registration token at every reconnect until it was restarted.
struct LinkCredentials {
    /// The connection settings. `node_secret` is the secret presented at the
    /// next authentication.
    config: ManagerConfig,
    /// Secrets the manager may hold instead of `config.node_secret`, the most
    /// likely first. Empty except between a rotation and the first
    /// authentication that shows which secret the manager stored.
    fallback_secrets: Vec<String>,
}

impl LinkCredentials {
    fn new(config: ManagerConfig) -> Self {
        Self {
            config,
            fallback_secrets: Vec::new(),
        }
    }

    /// The manager registered the relay and issued these credentials.
    fn registered(&mut self, node_id: String, node_secret: String) {
        self.config.registration_token = None;
        self.config.node_id = Some(node_id);
        self.config.node_secret = Some(node_secret);
        self.fallback_secrets.clear();
    }

    /// The relay saved `new_secret` and answered the `rotate_secret` that
    /// carried it. `ack_sent` is whether that answer was written to the
    /// connection.
    ///
    /// The relay cannot know whether the manager stored the new secret. The
    /// manager stores it only once it reads a successful acknowledgement, so it
    /// keeps the old one when the acknowledgement is lost with the connection,
    /// arrives after the manager's 10 s wait, or its database write fails. A
    /// relay that simply switched to the new secret would be refused at its
    /// next reconnect in each of those cases, and keep being refused. A relay
    /// that kept the old one — as this one did, until a restart read the file
    /// — is refused whenever the rotation did land. So it keeps both, presents
    /// the likelier one first and falls back to the other ([`Self::rejected`])
    /// until an authentication settles it ([`Self::accepted`]).
    ///
    /// The likelier one is the new secret when the acknowledgement left, and
    /// the old one when it did not, since then the manager cannot have read it.
    /// One whose write stalled until [`WRITE_STALL_LIMIT`] counts as one that
    /// did not leave: whatever part of it got out, it cannot have arrived
    /// within the manager's 10 s wait.
    ///
    /// The fallbacks live in memory only. A relay restarted before its next
    /// authentication presents the secret in the file, with nothing to fall
    /// back to. When the acknowledgement did not leave, the handler has put
    /// the secret presented first back in the file, since this rotation
    /// cannot have reached the manager. When it did, the file holds the new
    /// one: right whenever the manager stored that rotation, and locked out
    /// when it did not.
    fn rotated(&mut self, new_secret: String, ack_sent: bool) {
        if ack_sent {
            if let Some(previous) = self.config.node_secret.replace(new_secret) {
                self.fallback_secrets.insert(0, previous);
            }
        } else {
            self.fallback_secrets.push(new_secret);
        }
        // Oldest last, and the least likely: it is the manager's only if every
        // rotation since was lost.
        self.fallback_secrets.truncate(MAX_FALLBACK_SECRETS);
    }

    /// The manager refused `config.node_secret`. Present the next candidate at
    /// the next attempt.
    ///
    /// The refused secret goes to the back rather than away. A refusal is not
    /// always a verdict on the secret: the manager also answers `auth_error`
    /// while a node is locked out and when its database read fails.
    fn rejected(&mut self) {
        if self.fallback_secrets.is_empty() {
            return;
        }
        let next = self.fallback_secrets.remove(0);
        if let Some(refused) = self.config.node_secret.replace(next) {
            self.fallback_secrets.push(refused);
        }
    }

    /// The manager accepted `config.node_secret`. Returns whether this settled
    /// which secret it holds, in which case the caller saves it: the config
    /// file holds the secret presented first after the rotation, and the
    /// manager may have accepted another.
    fn accepted(&mut self) -> bool {
        let settled = !self.fallback_secrets.is_empty();
        self.fallback_secrets.clear();
        settled
    }
}

/// The TLS of the manager link: `roots` vouch for the manager, beside a pinned
/// fingerprint where there is one, unless `config` takes any certificate.
///
/// Made here for every mode. Without a connector tokio-tungstenite asks rustls
/// for the process default provider, and rustls panics where the build holds
/// two and has installed neither.
fn manager_connector(
    config: &ManagerConfig,
    roots: rustls::RootCertStore,
) -> Result<tokio_tungstenite::Connector, String> {
    let tls_config = if config.accept_self_signed_cert {
        // SECURITY: Require explicit env var to allow insecure connections.
        if std::env::var("BILBYCAST_ALLOW_INSECURE").as_deref() != Ok("1") {
            return Err(
                "accept_self_signed_cert is enabled but BILBYCAST_ALLOW_INSECURE=1 is not set. \
                 This is a security safeguard — self-signed cert mode disables ALL certificate \
                 validation, making the connection vulnerable to MITM attacks. Set \
                 BILBYCAST_ALLOW_INSECURE=1 to confirm this is intentional (dev/testing only)."
                    .into(),
            );
        }
        tracing::warn!(
            "SECURITY WARNING: accept_self_signed_cert is enabled — ALL TLS certificate \
             validation is disabled. This makes the connection vulnerable to man-in-the-middle \
             attacks. Do NOT use this in production."
        );
        crate::tls::client_config_builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(InsecureCertVerifier))
            .with_no_client_auth()
    } else if let Some(ref fingerprint) = config.cert_fingerprint {
        // Certificate pinning: validate CA chain AND check fingerprint
        tracing::info!("Certificate pinning enabled (fingerprint: {}...)", &fingerprint[..fingerprint.len().min(11)]);
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            std::sync::Arc::new(crate::tls::crypto_provider()),
        )
            .build()
            .map_err(|e| format!("Failed to build certificate verifier: {e}"))?;
        let verifier = PinnedCertVerifier {
            expected_fingerprint: fingerprint.clone(),
            inner,
        };
        crate::tls::client_config_builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(verifier))
            .with_no_client_auth()
    } else {
        crate::tls::client_config_builder().with_root_certificates(roots).with_no_client_auth()
    };
    Ok(tokio_tungstenite::Connector::Rustls(std::sync::Arc::new(tls_config)))
}

/// Open the WebSocket to the manager at `current_url`, over TLS as `config`
/// asks, by `deadline`. It takes its arguments by value so the reconnect loop
/// can take it as a plain function; the loop hands it a copy of the
/// credentials it holds.
async fn connect_to_manager(
    current_url: String,
    config: ManagerConfig,
    deadline: Instant,
) -> Result<ManagerWsStream, String> {
    let current_url = current_url.as_str();
    // Enforce TLS — only wss:// connections are allowed
    if !current_url.starts_with("wss://") {
        return Err(
            "Manager URL must use wss:// (TLS). Plaintext ws:// connections are not allowed."
                .into(),
        );
    }

    let connector = manager_connector(&config, crate::tls::webpki_root_store())?;
    let ws_stream = dial_manager(current_url, Some(connector), deadline).await?;

    tracing::info!("WebSocket connected, sending auth...");

    Ok(ws_stream)
}

/// One manager session over an established WebSocket: authenticate, then pump
/// stats, health, events and commands until the connection ends.
///
/// Separate from [`connect_to_manager`] so the tests can drive it over an
/// in-memory stream; `connect_to_manager` only enforces `wss://` and builds
/// the TLS connection.
#[allow(clippy::too_many_arguments)]
async fn run_session<T>(
    ws_stream: tokio_tungstenite::WebSocketStream<T>,
    creds: &mut LinkCredentials,
    ctx: &Arc<SessionContext>,
    relay_stats: &Arc<RelayStats>,
    relay_config: &RelayConfig,
    config_path: &PathBuf,
    event_rx: &mut mpsc::Receiver<Event>,
    event_sender: &super::events::EventSender,
    distribution_control: Option<&Arc<DistributionControl>>,
) -> Result<(), String>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut ws_write, mut ws_read) = ws_stream.split();

    // Step 1: Send auth message
    let auth_msg = build_auth_message(&creds.config);
    if let Ok(json) = serde_json::to_string(&auth_msg) {
        match tokio::time::timeout(AUTH_SEND_TIMEOUT, ws_write.send(Message::Text(json.into()))).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(format!("Failed to send auth: {e}")),
            Err(_) => return Err(format!("Auth send timed out after {}s", AUTH_SEND_TIMEOUT.as_secs())),
        }
    }

    // Step 2: Wait for auth response
    let auth_timeout = tokio::time::timeout(AUTH_REPLY_TIMEOUT, ws_read.next()).await;

    match auth_timeout {
        Ok(Some(Ok(Message::Text(text)))) => {
            let response: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| format!("Invalid auth response: {e}"))?;

            match response["type"].as_str().unwrap_or("") {
                "auth_ok" => {
                    tracing::info!("Authenticated with manager");
                    relay_stats.mark_manager_connected();
                    ctx.router.manager_authenticated();
                    event_sender.emit(super::events::EventSeverity::Info, category::MANAGER, "Connected to manager");
                    if creds.accepted()
                        && let Some(secret) = &creds.config.node_secret
                    {
                        // The file holds the secret presented first after the
                        // rotation, which the manager may never have stored.
                        // Save the one it just accepted, so a restart presents
                        // it too.
                        match persist_node_secret(relay_config, config_path, &creds.config, secret) {
                            Ok(()) => tracing::info!(
                                "Manager accepted a node secret after a rotation; saved it to {}",
                                config_path.display()
                            ),
                            Err(e) => {
                                tracing::warn!(
                                    "Failed to save the node secret the manager accepted: {e}; \
                                     after a restart the relay may present one the manager does not hold"
                                );
                                event_sender.emit(super::events::EventSeverity::Warning, category::MANAGER, format!("Credential persistence failed: {}", e));
                            }
                        }
                    }
                }
                "register_ack" => {
                    let payload = &response["payload"];
                    let node_id = payload["node_id"].as_str().unwrap_or("").to_string();
                    let node_secret = payload["node_secret"].as_str().unwrap_or("").to_string();
                    tracing::info!("Registered with manager: node_id={node_id}");
                    relay_stats.mark_manager_connected();
                    ctx.router.manager_authenticated();
                    event_sender.emit(super::events::EventSeverity::Info, category::MANAGER, "Connected to manager");

                    if !node_id.is_empty() && !node_secret.is_empty() {
                        persist_credentials(relay_config, config_path, &node_id, &node_secret);
                        creds.registered(node_id, node_secret);
                    }
                }
                "auth_error" => {
                    let msg = response["message"].as_str().unwrap_or("Unknown auth error");
                    event_sender.emit(super::events::EventSeverity::Critical, category::MANAGER, format!("Manager authentication failed: {}", msg));
                    creds.rejected();
                    return Err(format!("Auth rejected: {msg}"));
                }
                other => {
                    return Err(format!("Unexpected auth response type: {other}"));
                }
            }
        }
        Ok(Some(Ok(_))) => return Err("Unexpected non-text auth response".into()),
        Ok(Some(Err(e))) => return Err(format!("WebSocket error during auth: {e}")),
        Ok(None) => return Err("Connection closed during auth".into()),
        Err(_) => return Err(format!("Auth response timeout ({}s)", AUTH_REPLY_TIMEOUT.as_secs())),
    }

    // The reader runs beside the session loop for as long as the session
    // does, and is dropped with it, which loses nothing but frames nobody is
    // left to handle. It never resolves, so it never drops the loop: the
    // loop ends the session itself, between operations.
    let (inbound_tx, mut inbound) = mpsc::channel(INBOUND_QUEUE);
    let reader = read_manager(ws_read, inbound_tx);
    let session = live_session(
        &mut ws_write,
        &mut inbound,
        creds,
        ctx,
        relay_stats,
        relay_config,
        config_path,
        event_rx,
        distribution_control,
    );
    tokio::select! {
        ended = session => ended,
        never = reader => match never {},
    }
}

/// What the reader hands the session loop.
enum Inbound {
    /// A text frame: a command, or the manager's JSON ping.
    Text(Utf8Bytes),
    /// A WebSocket ping, for the loop to answer.
    Ping(Bytes),
    /// The manager closed the connection, or it ended.
    Closed,
    /// Reading failed.
    Failed(String),
    /// Nothing has come from the manager for `silent`, past its `limit`.
    Silent { silent: Duration, limit: Duration },
}

/// Read the manager's side of a live session, beside the session loop's
/// writes rather than between them.
///
/// Every frame is stamped on the cadence here, as it arrives. A loop that
/// only read between its own writes would, when held up writing on a starved
/// uplink, leave the manager's pings unread in the socket buffer and take a
/// busy session for a dead one. The reader owns the cadence and checks it, and
/// the loop learns of a silence as one more inbound item, ending the session
/// between operations, never in the middle of one: `rotate_secret` saves the
/// secret, answers and then adopts it, and a session dropped while answering
/// would leave the new secret in the file, the old one in memory, and nothing
/// to fall back to.
///
/// Only the loop writes, so a ping is passed on for it to answer — and
/// dropped if [`INBOUND_QUEUE`] items are already waiting, since a pong is a
/// courtesy and the reader must not stop reading for one. A command is never
/// dropped: the reader waits for room.
///
/// It never returns. Once it has passed on how the connection ended, it waits
/// to be dropped with the session.
async fn read_manager<S>(mut ws_read: S, inbound: mpsc::Sender<Inbound>) -> std::convert::Infallible
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let mut cadence = InboundCadence::new(Instant::now());
    let mut check = tokio::time::interval(SILENCE_CHECK);
    check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let last = loop {
        tokio::select! {
            // A frame that is already waiting is stamped before the check
            // runs, so one that arrives on the limit is not taken for silence.
            biased;
            frame = ws_read.next() => {
                let now = Instant::now();
                let item = match frame {
                    Some(Ok(Message::Text(text))) => {
                        cadence.on_frame(now);
                        Inbound::Text(text)
                    }
                    Some(Ok(Message::Ping(data))) => {
                        cadence.on_ping(now);
                        let _ = inbound.try_send(Inbound::Ping(data));
                        continue;
                    }
                    Some(Ok(Message::Close(_))) | None => break Inbound::Closed,
                    Some(Ok(_)) => {
                        cadence.on_frame(now);
                        continue;
                    }
                    Some(Err(e)) => break Inbound::Failed(e.to_string()),
                };
                if inbound.send(item).await.is_err() {
                    // The session has ended; nothing is listening.
                    break Inbound::Closed;
                }
            }
            _ = check.tick() => {
                if let Some((silent, limit)) = cadence.dead_for(Instant::now()) {
                    break Inbound::Silent { silent, limit };
                }
            }
        }
    };
    let _ = inbound.send(last).await;
    std::future::pending().await
}

/// The authenticated session: stats every second, health every 15 s, events
/// as they come, and the manager's commands, until the connection ends, a
/// write stalls past [`WRITE_STALL_LIMIT`] or the manager falls silent.
///
/// Every await in it is bounded, so it always gets back to `inbound`, which
/// is how it hears of a silence; `rotate_secret` relies on the session never
/// being dropped part-way through a command (see [`read_manager`]).
#[allow(clippy::too_many_arguments)]
async fn live_session<W>(
    ws_write: &mut W,
    inbound: &mut mpsc::Receiver<Inbound>,
    creds: &mut LinkCredentials,
    ctx: &Arc<SessionContext>,
    relay_stats: &Arc<RelayStats>,
    relay_config: &RelayConfig,
    config_path: &PathBuf,
    event_rx: &mut mpsc::Receiver<Event>,
    distribution_control: Option<&Arc<DistributionControl>>,
) -> Result<(), String>
where
    W: futures_util::Sink<Message> + Unpin,
    W::Error: std::fmt::Display,
{
    // Send initial health
    let health = build_health_message(ctx, relay_stats, relay_config, distribution_control);
    if let Ok(json) = serde_json::to_string(&health) {
        send_bounded(ws_write, Message::Text(json.into())).await?;
    }

    // Main loop: stats every 1s, health every 15s, handle incoming commands
    let mut stats_interval = tokio::time::interval(Duration::from_secs(1));
    stats_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut health_interval = tokio::time::interval(Duration::from_secs(15));
    health_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = stats_interval.tick() => {
                let envelope = serde_json::json!({
                    "type": "stats",
                    "timestamp": chrono::Utc::now().to_rfc3339(),
                    "payload": build_stats_payload(ctx, relay_stats)
                });
                if let Ok(json) = serde_json::to_string(&envelope) {
                    send_bounded(ws_write, Message::Text(json.into())).await?;
                }
            }

            _ = health_interval.tick() => {
                let envelope = build_health_message(ctx, relay_stats, relay_config, distribution_control);
                if let Ok(json) = serde_json::to_string(&envelope) {
                    send_bounded(ws_write, Message::Text(json.into())).await?;
                }
            }

            item = inbound.recv() => match item {
                Some(Inbound::Text(text)) => {
                    handle_manager_message(&text, ctx, relay_config, config_path, ws_write, distribution_control, creds).await?;
                }
                Some(Inbound::Ping(data)) => {
                    send_bounded(ws_write, Message::Pong(data)).await?;
                }
                Some(Inbound::Closed) | None => return Ok(()),
                Some(Inbound::Failed(e)) => return Err(format!("WebSocket error: {e}")),
                Some(Inbound::Silent { silent, limit }) => {
                    return Err(format!(
                        "Nothing heard from the manager for {}s (limit {}s from its ping cadence) \
                         — treating the session as dead and reconnecting",
                        silent.as_secs(),
                        limit.as_secs()
                    ));
                }
            },

            // Forward queued events to the manager
            Some(event) = event_rx.recv() => {
                let envelope = build_event_envelope(&event);
                if let Ok(json) = serde_json::to_string(&envelope) {
                    send_bounded(ws_write, Message::Text(json.into())).await?;
                }
            }
        }
    }
}

/// Write one frame to the manager, bounded by [`WRITE_STALL_LIMIT`]. A write
/// that fails or stalls ends the session, so the error says which.
async fn send_bounded<W>(ws_write: &mut W, msg: Message) -> Result<(), String>
where
    W: futures_util::Sink<Message> + Unpin,
    W::Error: std::fmt::Display,
{
    match tokio::time::timeout(WRITE_STALL_LIMIT, ws_write.send(msg)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(format!("WebSocket write failed: {e}")),
        Err(_) => Err(format!(
            "A write to the manager made no progress for {}s — the manager stopped reading; \
             ending the session",
            WRITE_STALL_LIMIT.as_secs()
        )),
    }
}

// ───────────────────────────────────────────────────────
// Message builders
// ───────────────────────────────────────────────────────

/// WebSocket protocol version. Sent in auth payload so the manager can detect mismatches.
///
/// The relay's own count, not the manager's `WS_PROTOCOL_VERSION`: the
/// manager's steps 2–4 added edge surfaces (the VAAPI resource-budget block,
/// interface binding, the binary media-upload frame), none of which a relay
/// carries. The manager holds a relay to its relay driver's
/// `ws_protocol_version` (`crates/device-relay`), which is `1`; bump the two
/// together when the relay adds to its protocol, or every relay login raises
/// a Warning `compatibility` event.
const WS_PROTOCOL_VERSION: u32 = 1;

fn build_auth_message(config: &ManagerConfig) -> serde_json::Value {
    if let (Some(node_id), Some(node_secret)) = (&config.node_id, &config.node_secret) {
        serde_json::json!({
            "type": "auth",
            "payload": {
                "node_id": node_id,
                "node_secret": node_secret,
                "software_version": env!("CARGO_PKG_VERSION"),
                "protocol_version": WS_PROTOCOL_VERSION
            }
        })
    } else if let Some(token) = &config.registration_token {
        serde_json::json!({
            "type": "auth",
            "payload": {
                "registration_token": token,
                "software_version": env!("CARGO_PKG_VERSION"),
                "protocol_version": WS_PROTOCOL_VERSION
            }
        })
    } else {
        serde_json::json!({
            "type": "auth",
            "payload": {}
        })
    }
}

fn build_stats_payload(ctx: &SessionContext, relay_stats: &RelayStats) -> serde_json::Value {
    let tunnel_infos = ctx.router.list_tunnels();
    // Native plain-UDP plane (native SRT/RIST over relay + individual bonded
    // legs). Streamed alongside the QUIC tunnels — previously only the aggregate
    // count crossed the wire (in the 15s health), so a relay forwarding bond
    // legs showed no per-leg rows. The relay stays opaque: each session carries
    // only the tunnel UUID + post-NAT addrs (no edge identity, no bond grouping)
    // — the manager joins the UUID to its tunnel table for a friendly name.
    let udp_sessions = ctx.udp_sessions.list();
    let (total_tunnels, active_tunnels) = ctx.router.counts();
    let connected_edges = ctx.edge_connections.len();

    let totals = ctx.router.totals();
    let active_tcp_streams: u64 = tunnel_infos.iter().map(|t| t.stats.tcp_streams_active).sum();

    // Update peaks
    relay_stats.update_peaks(active_tunnels as u64, connected_edges as u64);

    // Compute current throughput
    let total_bandwidth_bps = relay_stats.compute_bandwidth_bps(totals.bytes_forwarded());

    // Build edges list
    let edges: Vec<serde_json::Value> = ctx
        .edge_connections
        .iter()
        .map(|entry| {
            serde_json::json!({
                "edge_id": entry.key(),
                "remote_addr": entry.value().remote_address().to_string()
            })
        })
        .collect();

    let mut stats = serde_json::json!({
        "tunnels": tunnel_infos,
        "udp_sessions": udp_sessions,
        "udp_sessions_total": ctx.udp_sessions.count(),
        "udp_sessions_active": ctx.udp_sessions.active_count(),
        "edges": edges,
        "connected_edges": connected_edges,
        "active_tunnels": active_tunnels,
        "total_tunnels": total_tunnels,
        "total_bytes_ingress": totals.bytes_ingress,
        "total_bytes_egress": totals.bytes_egress,
        "total_bytes_forwarded": totals.bytes_forwarded(),
        "total_bandwidth_bps": total_bandwidth_bps,
        "total_tcp_streams": totals.tcp_streams_total,
        "active_tcp_streams": active_tcp_streams,
        "total_udp_datagrams": totals.udp_datagrams_total,
        "peak_tunnels": relay_stats.peak_tunnels.load(std::sync::atomic::Ordering::Relaxed),
        "peak_edges": relay_stats.peak_edges.load(std::sync::atomic::Ordering::Relaxed),
        "connections_total": relay_stats.connections_total.load(std::sync::atomic::Ordering::Relaxed),
        "uptime_secs": relay_stats.uptime_secs()
    });

    // Viewer-distribution telemetry (present only when the subsystem runs) —
    // lets the manager dashboard show live viewer counts per relay.
    if let Some(d) = relay_stats.distribution_snapshot() {
        stats["distribution"] = serde_json::json!({
            "streams": d.streams,
            "viewers": d.viewers,
            "bytes_out": d.bytes_out,
            "origin_bytes": d.origin_bytes,
            // Additive JSON field on an existing stats message — the manager
            // parses this object loosely, so an older manager simply ignores
            // it. No wire-format or protocol-version change.
            "offpath_sessions": d.offpath_sessions,
            "other_path_datagrams": d.other_path_datagrams,
            "superseded_frames": d.superseded_frames,
        });
    }

    stats
}

/// Parse one origin retention policy patch, bounding every field.
///
/// The bounds are not decoration. `max_bytes_per_stream` below one segment
/// evicts each segment as it lands, which presents as a stream that accepts
/// PUTs and serves an empty window — healthy-looking and unplayable. A
/// retention of zero does the same by age.
fn parse_origin_policy_patch(
    v: &serde_json::Value,
) -> Result<crate::distribution_control::OriginPolicyPatch, String> {
    let obj = v.as_object().ok_or_else(|| "must be an object".to_string())?;
    for k in obj.keys() {
        if !matches!(
            k.as_str(),
            "retention_secs" | "max_bytes_per_stream" | "min_segments" | "idle_grace_secs"
        ) {
            return Err(format!("unknown field '{k}'"));
        }
    }
    let num = |name: &str| -> Result<Option<u64>, String> {
        match obj.get(name) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(x) => x
                .as_u64()
                .ok_or_else(|| format!("{name} must be a non-negative integer"))
                .map(Some),
        }
    };

    let mut patch = crate::distribution_control::OriginPolicyPatch::default();

    if let Some(n) = num("retention_secs")? {
        // 24 h ceiling: the DVR feature asks for 60 minutes, and a runaway
        // value here fills the volume rather than erroring.
        if !(1..=86_400).contains(&n) {
            return Err("retention_secs must be 1..=86400".to_string());
        }
        patch.retention_secs = Some(n);
    }
    if let Some(n) = num("max_bytes_per_stream")? {
        // 16 MiB floor comfortably exceeds one 2 s segment of high-bitrate HD.
        if n < 16 * 1024 * 1024 {
            return Err("max_bytes_per_stream must be at least 16 MiB".to_string());
        }
        patch.max_bytes_per_stream = Some(n);
    }
    if let Some(n) = num("min_segments")? {
        if !(1..=64).contains(&n) {
            return Err("min_segments must be 1..=64".to_string());
        }
        patch.min_segments = Some(n as usize);
    }
    if let Some(n) = num("idle_grace_secs")? {
        if n > 86_400 {
            return Err("idle_grace_secs must be <= 86400".to_string());
        }
        patch.idle_grace_secs = Some(n);
    }
    if patch.is_empty() {
        return Err("no recognised fields".to_string());
    }
    Ok(patch)
}

/// Undo `get_config`'s redaction on a cascade source pushed back with it.
///
/// A source carries the marker if its `token` is the marker or its
/// `upstream_whep_url` holds one (a `?token=` or a userinfo, see
/// [`crate::config::redact_url`]). It is matched against the source this relay
/// **runs** for the same `local_stream` — the last entry for that stream, which
/// is the one the cascade supervisor keeps — and only when that source redacts
/// to exactly the URL pushed. The real URL and the real token then come back
/// from it. The marker is not a credential: pulled with it, the upstream would
/// refuse every retry, silently.
///
/// With nothing to restore from (a new source, an upstream that changed, a
/// source with no token to keep), the push is refused rather than run with the
/// marker as its credential.
fn restore_redacted_cascade_source(
    src: &mut crate::config::CascadeSource,
    current: &[crate::config::CascadeSource],
) -> Result<(), String> {
    use crate::config::{is_redaction_marker, redact_url, url_holds_marker};
    let url_redacted = url_holds_marker(&src.upstream_whep_url);
    let token_redacted = src.token.as_deref().is_some_and(is_redaction_marker);
    if !url_redacted && !token_redacted {
        return Ok(());
    }
    let nothing_to_keep = || {
        format!(
            "'{}' carries the redaction marker, but this relay runs no source for it that \
             redacts to {} — send the credential itself",
            src.local_stream, src.upstream_whep_url
        )
    };
    let running = current
        .iter()
        .rev()
        .find(|c| c.local_stream == src.local_stream)
        .filter(|c| redact_url(&c.upstream_whep_url) == src.upstream_whep_url)
        .ok_or_else(nothing_to_keep)?;
    let token = if token_redacted {
        Some(running.token.clone().ok_or_else(nothing_to_keep)?)
    } else {
        src.token.clone()
    };
    if url_redacted {
        src.upstream_whep_url = running.upstream_whep_url.clone();
    }
    src.token = token;
    Ok(())
}

/// Parse a pushed `cascade_sources` list into what the relay will run: each
/// entry deserialised, every redaction marker restored, the result through the
/// same validator config load uses (`config::validate_cascade_sources`), and
/// no `local_stream` twice. Reads the current set; applies nothing.
fn parse_cascade_sources(
    arr: &[serde_json::Value],
    current: &[crate::config::CascadeSource],
) -> Result<Vec<crate::config::CascadeSource>, String> {
    let mut sources = Vec::with_capacity(arr.len());
    for v in arr {
        let src: crate::config::CascadeSource = serde_json::from_value(v.clone())
            .map_err(|e| format!("invalid cascade source: {e}"))?;
        sources.push(src);
    }
    // The supervisor keys pulls by `local_stream` and keeps the last, so a
    // second entry would be acked and silently never pulled.
    if let Some(stream) = crate::config::duplicate_local_streams(&sources).first() {
        return Err(format!(
            "cascade_sources: local_stream '{stream}' appears more than once"
        ));
    }
    for (i, src) in sources.iter_mut().enumerate() {
        restore_redacted_cascade_source(src, current)
            .map_err(|e| format!("cascade_sources[{i}]: {e}"))?;
    }
    // After the restore, so what is checked is what would run. A pushed source
    // used to skip every check a config file gets — a scheme the pull cannot
    // dial, a stream name no viewer URL can present, any number of entries.
    crate::config::validate_cascade_sources(&sources, "cascade_sources")
        .map_err(|e| e.to_string())?;
    Ok(sources)
}

/// `previous_token_secret` / `previous_token_until` from a push, resolved
/// against what the relay holds (`held`) into the update
/// [`DistributionControl::apply`] takes: `None` leaves the previous key as it
/// is, `Some(None)` clears it, `Some(Some((key, until)))` sets it.
///
/// - `previous_token_secret` is 64 hex, or the redaction marker, which means
///   the key this relay holds.
/// - `previous_token_until` is unix seconds. `0`, or anything not after
///   `now`, clears the key (an older relay ignores the field, which is why the
///   manager says "clear" with a number rather than by leaving the key out).
///   One more than [`MAX_PREVIOUS_AHEAD_SECS`] ahead is refused, so a slip
///   cannot keep the old key alive for years.
/// - An `until` that sets a key needs one: in the push, or held. A key with
///   no `until` beside it is refused rather than guessed at.
///
/// Reads `held`; applies nothing, so a refusal here refuses the whole push.
///
/// [`MAX_PREVIOUS_AHEAD_SECS`]: crate::distribution_control::MAX_PREVIOUS_AHEAD_SECS
fn parse_previous_key(
    action: &serde_json::Value,
    held: &crate::distribution_control::RuntimeDistConfig,
    now: u64,
) -> Result<Option<Option<(String, u64)>>, String> {
    use crate::distribution_control::MAX_PREVIOUS_AHEAD_SECS;
    // `Some(None)` is the marker: whatever key is held.
    let key: Option<Option<String>> = match action.get("previous_token_secret") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if crate::config::is_redaction_marker(s) => Some(None),
        Some(serde_json::Value::String(s)) => {
            if s.len() != 64 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("previous_token_secret must be exactly 64 hex chars".to_string());
            }
            Some(Some(s.clone()))
        }
        Some(_) => return Err("previous_token_secret must be a string".to_string()),
    };
    let until = match action.get("previous_token_until") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => Some(v.as_u64().ok_or_else(|| {
            "previous_token_until must be unix seconds, a whole number from 0".to_string()
        })?),
    };
    let Some(until) = until else {
        return match key {
            Some(Some(_)) => {
                Err("previous_token_secret needs previous_token_until in the same push".to_string())
            }
            // Absent, or the marker alone: keep what is held, as it is.
            _ => Ok(None),
        };
    };
    if until <= now {
        return Ok(Some(None));
    }
    if until > now.saturating_add(MAX_PREVIOUS_AHEAD_SECS) {
        return Err(format!(
            "previous_token_until {until} is more than {} days ahead",
            MAX_PREVIOUS_AHEAD_SECS / 86_400
        ));
    }
    let key = match key {
        Some(Some(key)) => key,
        Some(None) | None => held.previous_token_secret.clone().ok_or_else(|| {
            "previous_token_until with no previous_token_secret in the push, and this relay \
             holds none"
                .to_string()
        })?,
    };
    Ok(Some(Some((key, until))))
}

/// Apply a manager `configure_distribution` command onto the runtime control
/// cell (secret / gates / public IP+URL / storage policy / cascade sources).
/// Partial: only the fields present in the action are changed.
///
/// **All or nothing.** Every key is parsed, validated and (for a redaction
/// marker) restored before anything is applied, so a refused push changes
/// nothing. It used to apply the secret and the gates first and refuse a bad
/// cascade source or policy after — leaving a new secret live, acked as a
/// failure, and never persisted, so the relay lost it at its next restart.
fn apply_configure_distribution(
    control: Option<&Arc<DistributionControl>>,
    action: &serde_json::Value,
) -> Result<(), String> {
    let Some(control) = control else {
        return Err(
            "this relay is not a viewer-distribution node (built without the feature, or role disabled)"
                .to_string(),
        );
    };
    use crate::distribution_control::DistUpdate;

    // ── Parse and validate everything first: only this half may refuse. ──
    let mut update = DistUpdate::default();
    // `get_config` shows a set secret as the redaction marker. A push that
    // carries the marker back is "keep the one you have" — never a value, and
    // never a reason to abort the rest of the push.
    if let Some(s) = action
        .get("token_secret")
        .and_then(|v| v.as_str())
        .filter(|s| !crate::config::is_redaction_marker(s))
    {
        if s.len() != 64 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("token_secret must be exactly 64 hex chars".to_string());
        }
        update.token_secret = Some(s.to_string());
    }
    update.previous =
        parse_previous_key(action, &control.load(), crate::distribution_control::now_unix())?;
    if let Some(b) = action.get("require_viewer_token").and_then(|v| v.as_bool()) {
        update.require_viewer_token = Some(b);
    }
    if let Some(b) = action.get("require_origin_token").and_then(|v| v.as_bool()) {
        update.require_origin_token = Some(b);
    }
    if let Some(b) = action.get("require_ingest_token").and_then(|v| v.as_bool()) {
        update.require_ingest_token = Some(b);
    }
    // An empty string is "the operator left the box blank", not a value.
    //
    // The manager's own validators admit `""` for these three (each is guarded
    // by `!v.is_empty() &&`) and its Distribution tab sends all three keys on
    // every save, so a blank Public IP arrived here as `""` — and rejecting it
    // aborts the WHOLE command, so the token secret, the gates and the cascade
    // sources in the same push were not applied either. The ordinary case of
    // saving that form with one box empty silently applied nothing.
    let non_empty = |k: &str| -> Option<String> {
        action
            .get(k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    if let Some(s) = non_empty("public_ip") {
        match s.parse() {
            Ok(ip) => update.public_ip = Some(ip),
            Err(_) => return Err(format!("invalid public_ip '{s}'")),
        }
    }
    if let Some(s) = non_empty("portal_url") {
        if !s.starts_with("http://") && !s.starts_with("https://") {
            return Err("portal_url must start with http:// or https://".to_string());
        }
        update.portal_url = Some(s);
    }
    if let Some(s) = non_empty("public_base_url") {
        if !(s.starts_with("http://") || s.starts_with("https://")) {
            return Err("public_base_url must start with http:// or https://".to_string());
        }
        update.public_base_url = Some(s);
    }

    // Storage policy: node-wide default plus per-stream overrides. Both
    // optional, so a push that only rotates the token secret leaves retention
    // exactly as it was.
    let mut origin_update = crate::distribution_control::OriginPolicyUpdate::default();
    let mut origin_touched = false;
    if let Some(v) = action.get("origin_policy") {
        let patch = parse_origin_policy_patch(v).map_err(|e| format!("origin_policy: {e}"))?;
        origin_update.default = Some(patch);
        origin_touched = true;
    }
    if let Some(v) = action.get("origin_stream_policies") {
        let obj = v
            .as_object()
            .ok_or_else(|| "origin_stream_policies must be an object keyed by stream id".to_string())?;
        let mut per_stream = Vec::with_capacity(obj.len());
        for (stream, pv) in obj {
            // Same sanitiser the request path uses. A length check alone
            // accepts a name no request can ever present — the override is
            // then stored, acked as applied, reported on the health tick and
            // matches nothing, so the session's window silently never applies.
            if crate::distribution_control::sanitize_stream_id(stream).as_deref() != Some(stream.as_str()) {
                return Err(format!("invalid stream id '{stream}'"));
            }
            let patch = parse_origin_policy_patch(pv)
                .map_err(|e| format!("origin_stream_policies['{stream}']: {e}"))?;
            per_stream.push((stream.clone(), patch));
        }
        // An empty object is meaningful: it clears every override.
        origin_update.per_stream = Some(per_stream);
        origin_touched = true;
    }

    let cascade = match action.get("cascade_sources").and_then(|v| v.as_array()) {
        Some(arr) => Some(parse_cascade_sources(arr, &control.cascade_now())?),
        None => None,
    };

    // ── Apply. Everything above has been accepted. ──
    control.apply(update);
    if origin_touched {
        control.set_origin_policy(origin_update);
    }
    if let Some(sources) = cascade {
        control.set_cascade(sources);
    }

    // Streams to drop outright. Applied after the policy above, so a push that
    // both re-states the override set and retires a session's streams does the
    // two in the order the manager meant them.
    if let Some(list) = action.get("drop_origin_streams").and_then(|v| v.as_array()) {
        for name in list.iter().filter_map(|v| v.as_str()) {
            // The origin sanitises its own stream ids; this only forwards.
            control.drop_stream(name);
        }
    }

    // Streams whose session is over but whose clips are not. The media goes,
    // the clips stay until the manager sends the stream to
    // `drop_origin_streams` at the end of their own retention.
    if let Some(list) = action.get("retire_origin_streams").and_then(|v| v.as_array()) {
        for name in list.iter().filter_map(|v| v.as_str()) {
            control.retire_stream(name);
        }
    }

    tracing::info!("configure_distribution applied from manager");
    Ok(())
}

/// The whole `configure_distribution` command as the handler runs it: apply,
/// and persist to `config.json` only what was applied, so the config survives a
/// relay restart without the manager having to re-push.
/// Why a `configure_distribution` push must be refused outright: the
/// subsystem it configures has stopped (relay#15). It used to be acked as
/// applied — the `DistributionControl` outlives the subsystem — so a drop or
/// retirement went into a queue nothing reads, and the manager, told it had
/// landed, settled the drop debt or deleted the expired session's row while
/// its clips stayed on disk for the stream's next owner. Refused, the manager
/// keeps the debt and re-pushes at the next reconnect. The second test covers
/// the moment between the origin letting go of its drop queue and the
/// watcher recording the stop.
fn distribution_refusal(
    stats: &RelayStats,
    control: Option<&Arc<DistributionControl>>,
) -> Option<String> {
    if let Some(reason) = stats.distribution_stopped() {
        return Some(format!(
            "the viewer-distribution subsystem on this relay has stopped ({reason}); nothing \
             pushed can take effect until the cause is fixed and the relay restarted"
        ));
    }
    if control.is_some_and(|c| c.drops_closed()) {
        return Some(
            "the viewer-distribution subsystem on this relay is stopping; nothing pushed can \
             take effect until the relay is restarted"
                .to_string(),
        );
    }
    None
}

fn configure_distribution(
    control: Option<&Arc<DistributionControl>>,
    relay_config: &RelayConfig,
    identity: &ManagerConfig,
    config_path: &PathBuf,
    action: &serde_json::Value,
) -> Result<(), String> {
    apply_configure_distribution(control, action)?;
    persist_distribution_config(control, relay_config, identity, config_path);
    Ok(())
}

/// Rewrite the config file, changing only what `edit` touches.
///
/// **Read from disk, not from the startup snapshot.** Three separate places
/// persist to this one file — registration credentials, a rotated secret, and
/// the distribution config the manager pushes — and each used to rebuild the
/// whole file from the `RelayConfig` captured at startup. Whichever wrote last
/// silently reverted the others.
///
/// That was not theoretical. A relay registers, writes its `node_secret` and
/// clears the consumed `registration_token`; the manager then pushes a
/// distribution config, which rewrites the file from the startup snapshot —
/// restoring the burnt registration token and erasing the secret. The relay
/// keeps running, because it is already authenticated. On its next restart it
/// presents a token the manager has already consumed, is refused with
/// "Invalid registration token", and never reconnects. It goes on forwarding
/// media while being invisible to the manager, until an operator notices and
/// reissues a token by hand.
///
/// Falling back to the in-memory config when the file cannot be read keeps the
/// old behaviour for the case it was written for — a file that is missing or
/// unparseable — rather than refusing to persist at all. That config is the
/// startup snapshot, so each writer also writes what it knows to be live: the
/// credentials it saves, and the identity the relay authenticates with now
/// ([`set_identity`]), never the startup one.
///
/// The write itself ([`super::config_file::write`]) leaves the file as it was
/// when it fails: a full disk or a quota used to leave a fragment, and the next
/// start refused it (relay#20).
fn update_config_file(
    config_path: &PathBuf,
    fallback: &RelayConfig,
    edit: impl FnOnce(&mut RelayConfig),
) -> Result<(), String> {
    if config_path.as_os_str().is_empty() {
        return Ok(()); // running without a config file — nothing to persist to
    }
    let mut config = match std::fs::read_to_string(config_path)
        .ok()
        .and_then(|t| serde_json::from_str::<RelayConfig>(&t).ok())
    {
        Some(on_disk) => on_disk,
        None => {
            tracing::warn!(
                "could not re-read {config_path:?}; persisting from the in-memory config, \
                 which may drop changes another writer made since startup"
            );
            fallback.clone()
        }
    };
    edit(&mut config);
    let json = serde_json::to_string_pretty(&config).map_err(|e| e.to_string())?;
    super::config_file::write(config_path, json.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", config_path.display()))
}

/// Persist the current runtime distribution config into the relay's config.json
/// so it survives a restart without the manager having to re-push. Best-effort:
/// a write failure is logged, not fatal (the manager re-pushes on reconnect).
///
/// `identity` is the manager section the relay authenticates with now, and it
/// is written beside the distribution block. Without it a push over a file
/// that cannot be re-read wrote back the startup snapshot's: a registration
/// token the manager had consumed, or the secret from before a rotation, which
/// the next restart presented and was refused with (relay#20).
fn persist_distribution_config(
    control: Option<&Arc<DistributionControl>>,
    relay_config: &RelayConfig,
    identity: &ManagerConfig,
    config_path: &PathBuf,
) {
    let Some(control) = control else { return };
    if config_path.as_os_str().is_empty() {
        return; // running without a config file — nothing to persist to
    }
    let rt = control.load();
    let cascade = control.cascade_now();
    let origin_policy = control.origin_policy_now();
    if let Err(e) = update_config_file(config_path, relay_config, |config| {
        set_identity(config, identity, identity.node_secret.as_deref());
        let dcfg = config
            .distribution
            .get_or_insert_with(crate::config::DistributionConfig::default);
        dcfg.enabled = true;
        dcfg.token_secret = rt.token_secret.clone();
        // The previous key only while its grace is still ahead: one that has
        // lapsed is never tried again, and a file that kept it would hold the
        // old installation-wide key for no use at all.
        let (previous, until) = match &rt.previous_token_secret {
            Some(key) if rt.previous_token_until > crate::distribution_control::now_unix() => {
                (Some(key.clone()), Some(rt.previous_token_until))
            }
            _ => (None, None),
        };
        dcfg.previous_token_secret = previous;
        dcfg.previous_token_until = until;
        dcfg.require_viewer_token = rt.require_viewer_token;
        // The origin gate persists alongside its two siblings. Omitting it
        // made it the only gate that did not survive a restart — and because
        // `require_viewer_token` did, an operator inspecting the file after a
        // restart saw a gated session and concluded correctly for WHEP and
        // wrongly for the CMAF tier, which is the exact bypass the gate exists
        // to close. It fails OPEN, so the omission was silent.
        dcfg.require_origin_token = rt.require_origin_token;
        dcfg.require_ingest_token = rt.require_ingest_token;
        dcfg.public_ip = rt.public_ip.map(|ip| ip.to_string());
        dcfg.public_base_url = rt.public_base_url.clone();
        dcfg.portal_url = rt.portal_url.clone();
        dcfg.cascade_sources = cascade;
        // The node-wide storage policy persists too: it is the floor every
        // stream falls back to, and losing it silently narrows the window on
        // the next restart.
        //
        // Per-stream overrides deliberately do NOT persist. They belong to a
        // session, and a session that ended while the relay was down must not
        // come back holding that stream's disk at the widened window with
        // nothing left referencing it.
        if let Some(d) = &origin_policy.default {
            if let Some(v) = d.retention_secs {
                dcfg.origin_retention_secs = v;
            }
            if let Some(v) = d.max_bytes_per_stream {
                dcfg.origin_max_bytes_per_stream = v;
            }
            if let Some(v) = d.min_segments {
                dcfg.origin_window_segments = v;
            }
            if let Some(v) = d.idle_grace_secs {
                dcfg.origin_idle_grace_secs = v;
            }
        }
    }) {
        tracing::warn!("failed to persist distribution config to {config_path:?}: {e}");
    }
}

fn build_health_message(
    ctx: &SessionContext,
    relay_stats: &RelayStats,
    relay_config: &RelayConfig,
    distribution_control: Option<&Arc<DistributionControl>>,
) -> serde_json::Value {
    let (total_tunnels, active_tunnels) = ctx.router.counts();

    // Capability bits the manager UI gates on. "udp-relay" => native SRT/RIST
    // (no-QUIC) tunnels, withdrawn if the plane stopped (relay#15).
    // "udp-peer-liveness" => that plane's `Ack`s carry `peer_live`, `live_ms`,
    // `relay_id` and `seq`, and a departed slot is cleared, so a pair of edges
    // after v0.117.0 meets on whichever relay both reach and fails back
    // together; it goes with "udp-relay", since it says how that plane answers.
    // "viewer-distribution" => WHEP SFU + LL-HLS origin, present only while the
    // subsystem publishes telemetry — which a stopped one never does again.
    let mut capabilities: Vec<&str> = Vec::new();
    let udp_relay_stopped = relay_stats.udp_relay_stopped();
    if relay_config.udp_relay_enabled && udp_relay_stopped.is_none() {
        capabilities.push("udp-relay");
        capabilities.push("udp-peer-liveness");
    }
    let dist_snapshot = relay_stats.distribution_snapshot();
    if dist_snapshot.is_some() {
        capabilities.push("viewer-distribution");
        // "origin-policy" => this build understands `require_origin_token`,
        // `origin_policy` and `origin_stream_policies` on
        // `configure_distribution`. A relay that predates them advertises
        // `viewer-distribution` just the same and **acks the push anyway** —
        // unknown keys are ignored, so the manager records a gate or a
        // retention window as applied when nothing was. The bit is what lets
        // the manager refuse instead of reporting a success it cannot see is
        // false.
        capabilities.push("origin-policy");
        // "token-keyring" => this build understands `previous_token_secret` /
        // `previous_token_until`: it verifies with its own key first and the
        // previous one until its deadline. An older relay acks those keys and
        // ignores them, so a relay that already existed when the manager
        // started moving relays off the shared key is signed for with the
        // shared key, until the deadline, until the manager has seen this bit
        // and the relay's ack of its own key. Every other relay is signed for
        // with its own key from the start.
        capabilities.push("token-keyring");
        // "live-streams" => `distribution.live_streams` names every stream an
        // ingest publishes into the hub (a WHIP push, a QUIC ES ingest, a
        // cascade). Without it the manager cannot tell a name live on the hub
        // from a free one, so it lets only the relay's owner group claim a
        // name nobody holds.
        capabilities.push("live-streams");
    }

    let mut payload = serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": relay_stats.uptime_secs(),
        "connected_edges": ctx.edge_connections.len(),
        "active_tunnels": active_tunnels,
        "total_tunnels": total_tunnels,
        "total_bytes_forwarded": ctx.router.totals().bytes_forwarded(),
        "peak_tunnels": relay_stats.peak_tunnels.load(std::sync::atomic::Ordering::Relaxed),
        "peak_edges": relay_stats.peak_edges.load(std::sync::atomic::Ordering::Relaxed),
        "connections_total": relay_stats.connections_total.load(std::sync::atomic::Ordering::Relaxed),
        "api_addr": relay_config.api_addr,
        "quic_addr": relay_config.quic_addr,
        // Advertised address remote edges should dial (distinct
        // from the bind list). Omitted when unset — manager UI
        // falls back to `quic_addr` for legacy single-host setups.
        "public_quic_addr": relay_config.public_quic_addr,
        // Native plain-UDP relay (SRT/RIST without QUIC). Advertised so the
        // manager can offer the native-relay endpoint + gate the UI on it.
        "public_udp_addr": relay_config.public_udp_addr,
        "udp_sessions_total": ctx.udp_sessions.count(),
        "udp_sessions_active": ctx.udp_sessions.active_count(),
        "capabilities": capabilities
    });

    // An optional subsystem that stopped, and why — the relay is still
    // forwarding, so this is how the manager learns what it has lost beyond
    // the one Critical event (relay#15). Additive: an older manager ignores
    // both keys.
    if let Some(reason) = relay_stats.distribution_stopped() {
        payload["distribution_error"] = serde_json::json!(reason.as_str());
    }
    if let Some(reason) = udp_relay_stopped {
        payload["udp_relay_error"] = serde_json::json!(reason.as_str());
    }

    // Distribution telemetry + advertised viewer base URL, when the subsystem
    // is running. Lets the manager render live viewer counts and build
    // shareable viewer links.
    if let Some(d) = dist_snapshot {
        let viewers = relay_stats.viewer_metrics();
        payload["distribution"] = serde_json::json!({
            "streams": d.streams,
            "viewers": d.viewers,
            "bytes_out": d.bytes_out,
            "origin_bytes": d.origin_bytes,
            "offpath_sessions": d.offpath_sessions,
            // Additive, like the rest of this object: other-path drops inside
            // the source pin's grace, and frames dropped while a newer
            // ingest held a live one's stream.
            "other_path_datagrams": d.other_path_datagrams,
            "superseded_frames": d.superseded_frames,
            // Per-stream breakdown of origin_bytes, so an operator watching a
            // volume fill can see *which* stream is spending it and whether a
            // retention override put it there. Rides health (15 s), not stats
            // (1 s): it changes on the scale of a segment, and a list on every
            // stats tick is bandwidth for nothing. Additive — an older manager
            // parses the object loosely and ignores it.
            "origin_streams": d.origin_streams,
            // What each viewer's player last reported about its playback —
            // buffer ahead, stalls, reconnects, bandwidth estimate — bounded
            // (`origin::metrics::MAX_REPORTED`) and shared fairly across
            // streams. The manager joins each to a portal login by `client`
            // and shows it on the DVR Sessions page. Additive, as above.
            "viewer_metrics": viewers.reports,
            // Per stream, how many clients hold a live report and how many of
            // them made the list, so a cut reads as a cut on the manager and
            // not as viewers who stopped reporting.
            "viewer_metrics_streams": viewers.streams,
        });
        // While the relay still accepts the previous key: which streams it
        // has admitted tokens for, so the manager can name what will stop
        // working at the deadline. Present only then; additive, as above.
        if let Some(report) = distribution_control
            .and_then(|c| c.load().legacy_tokens_report(crate::distribution_control::now_unix()))
        {
            payload["distribution"]["legacy_tokens"] =
                serde_json::to_value(report).unwrap_or_default();
        }
        // Every stream an ingest publishes into the hub, and how long since
        // its last frame: what the manager reads as live there, beside
        // `origin_streams` for the origin (see "live-streams" above).
        let live = relay_stats.live_streams();
        payload["distribution"]["live_streams"] = serde_json::to_value(&live.streams).unwrap_or_default();
        payload["distribution"]["live_streams_overflow"] = serde_json::json!(live.overflow);
        // Which keys this relay verifies with, by id, so the manager can see
        // it holds the key it signs with and push again when it does not.
        if let Some(report) = distribution_control
            .and_then(|c| c.load().token_key_report(crate::distribution_control::now_unix()))
        {
            payload["distribution"]["token_key"] = serde_json::to_value(report).unwrap_or_default();
        }
    }
    // Advertised viewer base URL — the runtime (manager-pushed) value wins over
    // the config bootstrap so the manager's relay card + viewer links track the
    // live setting.
    let base_url = distribution_control
        .and_then(|c| c.load().public_base_url.clone())
        .or_else(|| relay_config.distribution.as_ref().and_then(|d| d.public_base_url.clone()));
    if let Some(base) = base_url {
        payload["distribution_base_url"] = serde_json::json!(base);
    }

    serde_json::json!({
        "type": "health",
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "payload": payload
    })
}

/// The `new_secret` of a `rotate_secret` command, if it is one the relay may
/// persist. `get_config`'s redaction marker is not a secret: persisting it
/// would lock the relay out at its next restart.
fn rotated_secret(action: &serde_json::Value) -> Result<&str, String> {
    match action["new_secret"].as_str() {
        None => Err("Missing new_secret".to_string()),
        Some("") => Err("Empty new_secret".to_string()),
        Some(s) if crate::config::is_redaction_marker(s) => {
            Err("new_secret is the redaction marker, not a secret".to_string())
        }
        Some(s) => Ok(s),
    }
}

/// The `config_response` the relay answers `get_config` with.
///
/// Every credential in the config is redacted ([`RelayConfig::redacted_json`]).
/// On the manager, reading a node's config needs only View on it, so anything
/// this carries in clear is handed to every user a relay is shared with — and
/// `distribution.token_secret` is the key the manager signs every viewer and
/// ingest token for this relay with (and `previous_token_secret`, during the
/// grace, the old installation-wide one).
fn build_config_response(relay_config: &RelayConfig) -> serde_json::Value {
    serde_json::json!({
        "type": "config_response",
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "payload": relay_config.redacted_json()
    })
}

// ───────────────────────────────────────────────────────
// Command handling
// ───────────────────────────────────────────────────────

/// Handle one text frame from the manager. `Err` is a write that failed or
/// stalled ([`send_bounded`]), which ends the session; a command that fails
/// is answered, not an `Err`.
#[allow(clippy::too_many_arguments)]
async fn handle_manager_message<W>(
    text: &str,
    ctx: &Arc<SessionContext>,
    relay_config: &RelayConfig,
    config_path: &PathBuf,
    ws_write: &mut W,
    distribution_control: Option<&Arc<DistributionControl>>,
    creds: &mut LinkCredentials,
) -> Result<(), String>
where
    W: futures_util::Sink<Message> + Unpin,
    W::Error: std::fmt::Display,
{
    let envelope: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("Invalid message from manager: {e}");
            return Ok(());
        }
    };

    let msg_type = envelope["type"].as_str().unwrap_or("");
    let payload = &envelope["payload"];

    match msg_type {
        "ping" => {
            let pong = serde_json::json!({
                "type": "pong",
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "payload": null
            });
            if let Ok(json) = serde_json::to_string(&pong) {
                send_bounded(ws_write, Message::Text(json.into())).await?;
            }
        }
        "command" => {
            let command_id = payload["command_id"].as_str().unwrap_or("unknown");
            let action = &payload["action"];
            let action_type = action["type"].as_str().unwrap_or("");

            // get_config sends a config_response, not a command_ack
            if action_type == "get_config" {
                tracing::info!("Manager command: get_config");
                let response = build_config_response(relay_config);
                if let Ok(json) = serde_json::to_string(&response) {
                    send_bounded(ws_write, Message::Text(json.into())).await?;
                }
                return Ok(());
            }

            // rotate_secret is handled inline: it writes to config_path, and it
            // changes the secret the next reconnect presents.
            //
            // The order is save, answer, adopt. A secret the relay could not
            // save is refused: the manager is told so and keeps the old secret,
            // which the relay goes on presenting. Answering success for it
            // instead would have the manager store a secret the file does not
            // hold, and the relay would be locked out at its next restart. The
            // answer is sent before the secret is adopted because whether it
            // left decides which secret the relay presents first — see
            // `LinkCredentials::rotated`, which also keeps the old secret for an
            // answer the manager never reads.
            //
            // A write that fails or stalls ends the session, but only after
            // the bookkeeping below: the answer's outcome is held, not
            // propagated, until the secret it decides has been adopted.
            //
            // A relay that has begun to stop refuses a rotation before it
            // saves anything. The link stays up through the stop, but the
            // process may exit with the answer unsent, and then the previous
            // secret is never put back: the file would hold a secret the
            // manager may not have stored, and the next start be refused.
            if action_type == "rotate_secret" {
                let new_secret = if ctx.is_stopping() {
                    tracing::info!("Manager command: rotate_secret refused — the relay is stopping");
                    Err("The relay is stopping, so it keeps its current secret".to_string())
                } else {
                    rotated_secret(action)
                };
                let result = new_secret.and_then(|new_secret| {
                    tracing::info!("Manager command: rotate_secret — updating node authentication secret");
                    // Through the shared helper: rotating must not revert the
                    // distribution config the manager pushed since startup.
                    match persist_node_secret(relay_config, config_path, &creds.config, new_secret) {
                        Ok(()) => Ok(new_secret.to_string()),
                        Err(e) => {
                            tracing::warn!("Failed to persist rotated secret: {e}");
                            ctx.event_sender.emit(super::events::EventSeverity::Warning, category::MANAGER, format!("Credential persistence failed: {}", e));
                            Err(format!("The relay could not save the new secret, so it keeps its current one: {e}"))
                        }
                    }
                });

                let ack = serde_json::json!({
                    "type": "command_ack",
                    "timestamp": chrono::Utc::now().to_rfc3339(),
                    "payload": {
                        "command_id": command_id,
                        "success": result.is_ok(),
                        "error": result.as_ref().err()
                    }
                });
                let (ack_sent, written) = match serde_json::to_string(&ack) {
                    Ok(json) => {
                        let written = send_bounded(ws_write, Message::Text(json.into())).await;
                        (written.is_ok(), written)
                    }
                    Err(_) => (false, Ok(())),
                };
                if let Ok(new_secret) = result {
                    if ack_sent {
                        tracing::info!("Node secret rotated and persisted; the next authentication presents it");
                        ctx.event_sender.emit(super::events::EventSeverity::Info, category::MANAGER, "Secret rotated successfully");
                    } else {
                        // The manager cannot have read an answer that never
                        // left, nor in time one whose write stalled until
                        // WRITE_STALL_LIMIT, far past its 10 s wait for it, so
                        // this rotation changed nothing there, and the file
                        // goes back to the secret the relay presents first.
                        // The answer failed because the connection did, so
                        // the relay may stay unconnected for a while —
                        // through a manager outage, say — and a restart in that
                        // time would otherwise present the new secret from the
                        // file with nothing to fall back to.
                        tracing::warn!(
                            "Node secret rotated and persisted, but the acknowledgement did not reach the \
                             manager; the relay keeps presenting the previous secret first"
                        );
                        if let Some(previous) = &creds.config.node_secret
                            && let Err(e) = persist_node_secret(relay_config, config_path, &creds.config, previous)
                        {
                            tracing::warn!(
                                "Failed to put the previous node secret back in the config file: {e}; \
                                 a restart before the next authentication would present one the manager \
                                 does not hold"
                            );
                            ctx.event_sender.emit(super::events::EventSeverity::Warning, category::MANAGER, format!("Credential persistence failed: {}", e));
                        }
                    }
                    creds.rotated(new_secret, ack_sent);
                }
                return written;
            }

            // configure_distribution updates the runtime distribution config
            // (secret, gates, public IP/URL, cascade sources) — the manager
            // owns the operational policy so the operator never hand-edits the
            // relay's config.json.
            if action_type == "configure_distribution" {
                let result = match distribution_refusal(&ctx.relay_stats, distribution_control) {
                    Some(why) => Err(why),
                    None => configure_distribution(distribution_control, relay_config, &creds.config, config_path, action),
                };
                let ack = serde_json::json!({
                    "type": "command_ack",
                    "timestamp": chrono::Utc::now().to_rfc3339(),
                    "payload": {
                        "command_id": command_id,
                        "success": result.is_ok(),
                        "error": result.err(),
                    }
                });
                if let Ok(json) = serde_json::to_string(&ack) {
                    send_bounded(ws_write, Message::Text(json.into())).await?;
                }
                return Ok(());
            }

            let result = execute_command(action_type, action, ctx).await;

            // For list commands, include data in the ack
            let ack = match &result {
                Ok(Some(data)) => serde_json::json!({
                    "type": "command_ack",
                    "timestamp": chrono::Utc::now().to_rfc3339(),
                    "payload": {
                        "command_id": command_id,
                        "success": true,
                        "data": data
                    }
                }),
                Ok(None) => serde_json::json!({
                    "type": "command_ack",
                    "timestamp": chrono::Utc::now().to_rfc3339(),
                    "payload": {
                        "command_id": command_id,
                        "success": true
                    }
                }),
                Err(e) => serde_json::json!({
                    "type": "command_ack",
                    "timestamp": chrono::Utc::now().to_rfc3339(),
                    "payload": {
                        "command_id": command_id,
                        "success": false,
                        "error": e
                    }
                }),
            };
            if let Ok(json) = serde_json::to_string(&ack) {
                send_bounded(ws_write, Message::Text(json.into())).await?;
            }
        }
        "register_ack" => {
            tracing::debug!("Late register_ack received, ignoring");
        }
        _ => {
            tracing::debug!("Unknown message type from manager: {msg_type}");
        }
    }
    Ok(())
}

async fn execute_command(
    action_type: &str,
    action: &serde_json::Value,
    ctx: &Arc<SessionContext>,
) -> Result<Option<serde_json::Value>, String> {
    match action_type {
        "disconnect_edge" => {
            let edge_id = action["edge_id"]
                .as_str()
                .ok_or("Missing edge_id")?;
            tracing::info!("Manager command: disconnect_edge '{edge_id}'");

            if let Some((_, conn)) = ctx.edge_connections.remove(edge_id) {
                conn.close(0u32.into(), b"disconnected by manager");
                // Session cleanup (tunnel teardown, peer notification) is handled
                // by the session task detecting the connection closure.
                Ok(None)
            } else {
                Err(format!("Edge '{edge_id}' is not connected"))
            }
        }
        "close_tunnel" => {
            let tunnel_id_str = action["tunnel_id"]
                .as_str()
                .ok_or("Missing tunnel_id")?;
            let tunnel_id: Uuid = tunnel_id_str
                .parse()
                .map_err(|e| format!("Invalid UUID: {e}"))?;
            tracing::info!("Manager command: close_tunnel '{tunnel_id}'");

            // Authoritatively drop the tunnel by id. force_remove_tunnel works
            // even for identified edges (edge_id != connection_id), where the
            // old unbind-by-edge_id path silently no-opped and left the entry
            // lingering in `waiting_ingress`. Notify every edge whose bind went
            // with it (matches connection-loss cleanup).
            match ctx.router.force_remove_tunnel(&tunnel_id) {
                Some(affected) => {
                    let reason = "tunnel closed by manager";
                    crate::session::notify_removed(ctx, affected, tunnel_id, reason).await;
                    Ok(None)
                }
                None => Err(format!("Tunnel '{tunnel_id}' not found")),
            }
        }
        "list_tunnels" => {
            tracing::info!("Manager command: list_tunnels");
            let tunnels = ctx.router.list_tunnels();
            let data = serde_json::to_value(&tunnels).unwrap_or_default();
            Ok(Some(data))
        }
        "list_edges" => {
            tracing::info!("Manager command: list_edges");
            let edges: Vec<serde_json::Value> = ctx
                .edge_connections
                .iter()
                .map(|entry| {
                    serde_json::json!({
                        "edge_id": entry.key(),
                        "remote_addr": entry.value().remote_address().to_string()
                    })
                })
                .collect();
            Ok(Some(serde_json::json!(edges)))
        }
        "list_udp_sessions" => {
            // Native plain-UDP relay sessions (SRT/RIST without QUIC).
            tracing::info!("Manager command: list_udp_sessions");
            let sessions = ctx.udp_sessions.list();
            let data = serde_json::to_value(&sessions).unwrap_or_default();
            Ok(Some(data))
        }
        "close_udp_session" => {
            let tunnel_id_str = action["tunnel_id"]
                .as_str()
                .ok_or("Missing tunnel_id")?;
            let tunnel_id: Uuid = tunnel_id_str
                .parse()
                .map_err(|e| format!("Invalid UUID: {e}"))?;
            tracing::info!("Manager command: close_udp_session '{tunnel_id}'");
            if ctx.udp_sessions.remove(&tunnel_id) {
                Ok(None)
            } else {
                Err(format!("Native-UDP session '{tunnel_id}' not found"))
            }
        }
        "authorize_tunnel" => {
            let tunnel_id_str = action["tunnel_id"]
                .as_str()
                .ok_or("Missing tunnel_id")?;
            let tunnel_id: Uuid = tunnel_id_str
                .parse()
                .map_err(|e| format!("Invalid UUID: {e}"))?;
            let ingress_token = action["ingress_token"]
                .as_str()
                .ok_or("Missing ingress_token")?;
            let egress_token = action["egress_token"]
                .as_str()
                .ok_or("Missing egress_token")?;
            tracing::info!("Manager command: authorize_tunnel '{tunnel_id}'");
            crate::session::authorize_tunnel(ctx, tunnel_id, ingress_token, egress_token);
            Ok(None)
        }
        "revoke_tunnel" => {
            let tunnel_id_str = action["tunnel_id"]
                .as_str()
                .ok_or("Missing tunnel_id")?;
            let tunnel_id: Uuid = tunnel_id_str
                .parse()
                .map_err(|e| format!("Invalid UUID: {e}"))?;
            tracing::info!("Manager command: revoke_tunnel '{tunnel_id}'");
            ctx.router.revoke_tunnel(&tunnel_id);
            Ok(None)
        }
        _ => Err(format!("Unknown relay command: {action_type}")),
    }
}

// ───────────────────────────────────────────────────────
// Credential persistence
// ───────────────────────────────────────────────────────

fn persist_credentials(
    relay_config: &RelayConfig,
    config_path: &PathBuf,
    node_id: &str,
    node_secret: &str,
) {
    match update_config_file(config_path, relay_config, |config| {
        if let Some(ref mut mgr) = config.manager {
            mgr.registration_token = None;
            mgr.node_id = Some(node_id.to_string());
            mgr.node_secret = Some(node_secret.to_string());
        }
    }) {
        Ok(()) => tracing::info!("Manager credentials saved to {}", config_path.display()),
        Err(e) => tracing::warn!("Failed to persist manager credentials: {e}"),
    }
}

/// Save `node_secret` as the relay's manager secret, with the identity it is
/// the secret of — `identity`'s node ID and registration token, which are the
/// ones the relay authenticates with now — and leave the rest of the file as
/// it is.
///
/// The identity is written too, not only the secret, because the file is not
/// always what gets edited: when it cannot be re-read, `update_config_file`
/// edits the startup config instead, and for a relay that registered since it
/// started that still holds the consumed registration token and no node ID. A
/// restart would then present the token, and be refused.
fn persist_node_secret(
    relay_config: &RelayConfig,
    config_path: &PathBuf,
    identity: &ManagerConfig,
    node_secret: &str,
) -> Result<(), String> {
    update_config_file(config_path, relay_config, |config| {
        set_identity(config, identity, Some(node_secret));
    })
}

/// Write `identity`'s node ID and registration token, and `node_secret`, into
/// `config`'s manager section, leaving its URLs and TLS settings as they are.
fn set_identity(config: &mut RelayConfig, identity: &ManagerConfig, node_secret: Option<&str>) {
    if let Some(mgr) = config.manager.as_mut() {
        mgr.registration_token = identity.registration_token.clone();
        mgr.node_id = identity.node_id.clone();
        mgr.node_secret = node_secret.map(str::to_string);
    }
}

#[cfg(test)]
mod persistence_tests {
    use super::*;
    use crate::config::{DistributionConfig, ManagerConfig, RelayConfig};
    use crate::distribution_control::{DistributionControl, RuntimeDistConfig};

    fn registered_config() -> RelayConfig {
        let manager = Some(ManagerConfig {
            enabled: true,
            urls: vec!["wss://m.example/ws/node".into()],
            accept_self_signed_cert: false,
            cert_fingerprint: None,
            registration_token: Some("one-time-token".into()),
            node_id: None,
            node_secret: None,
        });
        RelayConfig { manager, ..Default::default() }
    }

    /// Registering then receiving a distribution push must leave BOTH on disk.
    ///
    /// This is the sequence that broke it. Each writer rebuilt the whole file
    /// from the config captured at startup, so the distribution push restored
    /// the burnt registration token and erased the secret registration had
    /// just written. The relay kept running — it was already authenticated —
    /// and could never reconnect after a restart, having been left holding a
    /// credential the manager had already consumed.
    #[test]
    fn a_distribution_push_does_not_revert_the_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.json");
        let startup = registered_config();
        std::fs::write(&path, serde_json::to_string_pretty(&startup).unwrap()).unwrap();

        // 1. Registration lands.
        persist_credentials(&startup, &path, "node-1", "the-secret");
        let after_reg: RelayConfig =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let m = after_reg.manager.as_ref().unwrap();
        assert_eq!(m.node_secret.as_deref(), Some("the-secret"));
        assert_eq!(m.registration_token, None, "the used token must be cleared");

        // 2. The manager pushes a distribution config. `startup` is passed on
        //    purpose — it is the stale snapshot the old code always used —
        //    beside the identity the handler passes, the one registration set.
        let live = ManagerConfig {
            registration_token: None,
            node_id: Some("node-1".into()),
            node_secret: Some("the-secret".into()),
            ..startup.manager.clone().unwrap()
        };
        let control = DistributionControl::new(
            RuntimeDistConfig::from_config(&DistributionConfig::default(), None),
            vec![],
        );
        control.apply(crate::distribution_control::DistUpdate {
            public_base_url: Some("https://relay.example".into()),
            ..Default::default()
        });
        persist_distribution_config(Some(&control), &startup, &live, &path);

        // 3. Both must be on disk.
        let after_push: RelayConfig =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let m = after_push.manager.as_ref().unwrap();
        assert_eq!(
            m.node_secret.as_deref(),
            Some("the-secret"),
            "the distribution push erased the node secret"
        );
        assert_eq!(
            m.registration_token, None,
            "the distribution push restored a registration token the manager has consumed"
        );
        assert_eq!(
            after_push
                .distribution
                .as_ref()
                .and_then(|d| d.public_base_url.as_deref()),
            Some("https://relay.example"),
            "the push itself did not land"
        );
    }

    /// ...and the other way round: persisting credentials must not throw away
    /// a distribution config that arrived before registration completed.
    #[test]
    fn registering_does_not_revert_a_distribution_push() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.json");
        let startup = registered_config();

        let with_dist = RelayConfig {
            distribution: Some(DistributionConfig {
                public_base_url: Some("https://relay.example".into()),
                ..Default::default()
            }),
            ..startup.clone()
        };
        std::fs::write(&path, serde_json::to_string_pretty(&with_dist).unwrap()).unwrap();

        persist_credentials(&startup, &path, "node-1", "the-secret");

        let after: RelayConfig =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            after.distribution.as_ref().and_then(|d| d.public_base_url.as_deref()),
            Some("https://relay.example"),
            "registering discarded the distribution config already on disk"
        );
        assert_eq!(
            after.manager.as_ref().unwrap().node_secret.as_deref(),
            Some("the-secret")
        );
    }

    /// An unreadable file falls back to the in-memory config rather than
    /// refusing to persist — the case the old code was written for.
    #[test]
    fn an_unreadable_file_still_gets_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.json");
        std::fs::write(&path, "{ this is not json").unwrap();

        persist_credentials(&registered_config(), &path, "node-1", "the-secret");

        let after: RelayConfig =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            after.manager.as_ref().unwrap().node_secret.as_deref(),
            Some("the-secret")
        );
    }

    /// A save that runs out of room part-way leaves the file as it was, both
    /// where the directory takes new files and where it does not (the
    /// packaged `/etc/bilbycast`, root's, holding the relay's `relay.json`).
    /// Up to relay#20 the file was truncated first and left holding the part
    /// that fitted, which the next start refused to parse.
    ///
    /// The room runs out at a file-size limit, set on a child process running
    /// this test, since a limit is the whole process's: past it the kernel
    /// refuses a write, as it refuses one onto a full disk or past a quota.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_save_that_runs_out_of_room_leaves_the_file_as_it_was() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        const CHILD: &str = "BILBYCAST_RELAY_TEST_SAVE_PAST_THE_SIZE_LIMIT";
        const LIMIT: u64 = 4096;
        let startup = registered_config();
        let identity = startup.manager.clone().unwrap();
        let secret = "s".repeat(4 * LIMIT as usize);

        if let Some(dirs) = std::env::var_os(CHILD) {
            for dir in std::env::split_paths(&dirs) {
                let path = dir.join("relay.json");
                let err = persist_node_secret(&startup, &path, &identity, &secret)
                    .expect_err("a file four times the limit was saved");
                println!("refused: {err}");
            }
            return;
        }

        let root = tempfile::tempdir().unwrap();
        let (open, closed) = (root.path().join("open"), root.path().join("closed"));
        let before = serde_json::to_string_pretty(&startup).unwrap();
        for dir in [&open, &closed] {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join("relay.json"), &before).unwrap();
        }
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore = crate::manager::config_file::tests::Restore(closed.clone());
        if std::fs::File::create(closed.join("probe")).is_ok() {
            eprintln!("note: running as root, so the read-only directory takes new files too");
        }

        let test = format!(
            "{}::a_save_that_runs_out_of_room_leaves_the_file_as_it_was",
            module_path!().split_once("::").unwrap().1
        );
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([test.as_str(), "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD, std::env::join_paths([&open, &closed]).unwrap());
        // SAFETY: only async-signal-safe system calls between fork and exec.
        unsafe {
            child.pre_exec(|| {
                let limit = libc::rlimit { rlim_cur: LIMIT as libc::rlim_t, rlim_max: LIMIT as libc::rlim_t };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // Past the limit the kernel also sends SIGXFSZ, which ends the
                // process; a full disk or a quota answers with the error alone.
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                Ok(())
            });
        }
        let out = child.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.matches("refused: ").count() == 2,
            "the child did not run the saves as expected:\n{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        for dir in [&open, &closed] {
            let after = std::fs::read_to_string(dir.join("relay.json")).unwrap();
            assert!(
                after == before,
                "{}: the failed save left {} bytes, which {}",
                dir.display(),
                after.len(),
                match serde_json::from_str::<RelayConfig>(&after) {
                    Ok(_) => "parse but are not the file it had".to_string(),
                    Err(e) => format!("the next start refuses: {e}"),
                }
            );
            assert!(!dir.join(".relay.json.tmp").exists(), "{}: the temporary file was left", dir.display());
        }
    }

    /// No config file (CLI-only relay) must not create one.
    #[test]
    fn no_config_file_means_nothing_to_write() {
        let empty = PathBuf::new();
        persist_credentials(&registered_config(), &empty, "node-1", "s");
        assert!(!std::path::Path::new("").exists());
    }
}

#[cfg(test)]
mod manager_contract_tests {
    use super::*;
    use crate::config::DistributionConfig;
    use crate::distribution_control::{DistributionControl, RuntimeDistConfig};

    /// The relay must accept **the exact body bilbycast-manager builds**.
    ///
    /// This JSON is not hand-written: it is the literal output of
    /// `manager_core::db::dvr_sessions::relay_push_body`, captured from
    /// `cargo test -p manager-core dump_contract -- --nocapture`. The two
    /// sides were written independently, and a field-name disagreement here
    /// would not error — `apply_configure_distribution` applies what it
    /// recognises and ignores the rest, so a mismatch presents as a retention
    /// window that is stored, reported as pushed, and never takes effect.
    #[test]
    fn the_managers_dvr_push_is_understood() {
        let cfg = DistributionConfig::default();
        let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);

        let from_manager = serde_json::json!({
            "type": "configure_distribution",
            "token_secret": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "origin_stream_policies": {
                "e2e":       { "retention_secs": 300 },
                "e2e-proxy": { "retention_secs": 300 }
            },
            // `true`, because that is what the manager sends. `relay_push_body`
            // carries it unconditionally (migration 0063 — every DVR feed is
            // gated), so a fixture pinning `false` pins a body the manager has
            // never produced, and the one field whose value actually matters
            // here would go unchecked.
            "require_origin_token": true
        });

        apply_configure_distribution(Some(&control), &from_manager)
            .expect("the relay must accept the manager's push");
        assert!(
            control.load().require_origin_token,
            "the gate the manager always sends must actually engage"
        );

        // Applied, not merely parsed.
        let mut rx = control.subscribe_origin();
        let update = rx.borrow_and_update().clone();
        let per = update.per_stream.expect("per-stream overrides must arrive");
        assert_eq!(per.len(), 2, "both renditions must be carried");
        let names: Vec<&str> = per.iter().map(|(s, _)| s.as_str()).collect();
        assert!(names.contains(&"e2e") && names.contains(&"e2e-proxy"));
        assert_eq!(
            per[0].1.retention_secs,
            Some(300),
            "the window must survive the wire"
        );
    }

    /// A blank box on the Distribution tab must not abort the whole push.
    ///
    /// The manager admits `""` for `public_ip`, `public_base_url` and
    /// `portal_url` and its form sends all three keys on every save, so the
    /// ordinary case of leaving one empty used to return `Err` — which aborts
    /// `apply_configure_distribution` entirely, so the token secret and the
    /// gates in the same command were not applied either. Silently: the
    /// manager reports `success: true, pushed: false` at most.
    #[test]
    fn a_blank_field_does_not_abort_the_rest_of_the_push() {
        let cfg = DistributionConfig::default();
        let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);

        apply_configure_distribution(
            Some(&control),
            &serde_json::json!({
                "type": "configure_distribution",
                "public_ip": "",
                "portal_url": "",
                "public_base_url": "https://relay.example.com",
                "require_viewer_token": true,
                "token_secret": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            }),
        )
        .expect("a blank field must not abort the push");

        let rt = control.load();
        assert_eq!(
            rt.public_base_url.as_deref(),
            Some("https://relay.example.com"),
            "the field that WAS filled in must land"
        );
        assert!(rt.require_viewer_token, "the gate in the same push must land");
        assert!(rt.token_secret.is_some(), "the secret in the same push must land");
        assert!(rt.public_ip.is_none(), "a blank field stays unset");

        // A non-empty but malformed value is still refused.
        assert!(
            apply_configure_distribution(
                Some(&control),
                &serde_json::json!({ "type": "configure_distribution", "public_ip": "not-an-ip" }),
            )
            .is_err()
        );
    }

    /// `portal_url` must survive the wire, and a bad one must be refused.
    ///
    /// The relay renders this as a link a viewer is invited to click, so the
    /// consequence of the manager and the relay disagreeing about the field
    /// name is not a warning — it is a page that quietly reverts to telling a
    /// portal viewer to reload, which is the one thing that cannot help them.
    #[test]
    fn the_managers_portal_url_is_understood() {
        let cfg = DistributionConfig::default();
        let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
        assert_eq!(control.load().portal_url, None, "starts unset");

        apply_configure_distribution(
            Some(&control),
            &serde_json::json!({
                "type": "configure_distribution",
                "portal_url": "https://portal.example.com"
            }),
        )
        .expect("the relay must accept a portal url from the manager");
        assert_eq!(
            control.load().portal_url.as_deref(),
            Some("https://portal.example.com"),
            "the portal url did not reach the live config"
        );

        // A scheme-less or `javascript:` value must not reach a page that
        // presents it as the way back in. Checked on both sides on purpose.
        for bad in ["javascript:alert(1)", "portal.example.com", "//evil.example"] {
            assert!(
                apply_configure_distribution(
                    Some(&control),
                    &serde_json::json!({ "type": "configure_distribution", "portal_url": bad }),
                )
                .is_err(),
                "accepted {bad}"
            );
        }
        // ...and the refusal left the good one in place rather than clearing it.
        assert_eq!(
            control.load().portal_url.as_deref(),
            Some("https://portal.example.com")
        );
    }

    /// The gate is a separate field and must also land.
    #[test]
    fn the_managers_gate_flag_is_understood() {
        let cfg = DistributionConfig::default();
        let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);
        apply_configure_distribution(
            Some(&control),
            &serde_json::json!({
                "type": "configure_distribution",
                "require_origin_token": true,
                "origin_stream_policies": {}
            }),
        )
        .expect("accepted");
        assert!(control.load().require_origin_token, "the gate must be applied");

        // An empty override object is meaningful: it clears the set. It must
        // arrive as Some(empty), not None, or the last session to stop would
        // never get its window released.
        let mut rx = control.subscribe_origin();
        let update = rx.borrow_and_update().clone();
        assert_eq!(update.per_stream, Some(Vec::new()));
    }

    /// The manager holds a relay's `auth` to its relay driver's
    /// `ws_protocol_version`, `1`, and raises a Warning `compatibility`
    /// event at every login of a relay that sends another number. A relay
    /// that adds to its protocol bumps the two together.
    #[test]
    fn auth_sends_the_protocol_version_the_managers_relay_driver_speaks() {
        for config in [
            super::rotation_tests::manager_config(Some("secret"), None),
            super::rotation_tests::manager_config(None, Some("registration-token")),
        ] {
            let auth = build_auth_message(&config);
            assert_eq!(auth["payload"]["protocol_version"], 1, "{auth}");
        }
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;
    use crate::config::{CascadeSource, DistributionConfig, ManagerConfig, REDACTED};
    use crate::distribution_control::{DistributionControl, RuntimeDistConfig};

    const TOKEN_SECRET: &str = "5ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7e75ec7";

    /// The identity a push is persisted beside, for a relay whose config has
    /// no manager section to write it into.
    fn no_identity() -> ManagerConfig {
        super::rotation_tests::manager_config(None, None)
    }

    fn source(stream: &str, url: &str, token: Option<&str>) -> CascadeSource {
        CascadeSource {
            upstream_whep_url: url.into(),
            local_stream: stream.into(),
            token: token.map(str::to_string),
        }
    }

    /// The handler's own response, not just the helper: what the manager
    /// stores for `GET /api/v1/nodes/{id}/config`, which needs only View.
    #[test]
    fn get_config_response_carries_no_credential() {
        let config = RelayConfig {
            api_token: Some("planted-api-token-0123456789abcdef0123456789".into()),
            manager: Some(ManagerConfig {
                enabled: true,
                urls: vec!["wss://m.example/ws/node".into()],
                accept_self_signed_cert: false,
                cert_fingerprint: None,
                registration_token: Some("planted-registration-token".into()),
                node_id: Some("node-1".into()),
                node_secret: Some("planted-node-secret".into()),
            }),
            distribution: Some(DistributionConfig {
                token_secret: Some(TOKEN_SECRET.into()),
                cascade_sources: vec![source(
                    "feed",
                    "http://origin.example/whep/feed?token=planted-url-token",
                    Some("planted-cascade-token"),
                )],
                ..Default::default()
            }),
            ..Default::default()
        };

        let response = build_config_response(&config);
        assert_eq!(response["type"], "config_response");
        let text = response.to_string();
        for secret in [
            "planted-api-token-0123456789abcdef0123456789",
            "planted-registration-token",
            "planted-node-secret",
            TOKEN_SECRET,
            "planted-cascade-token",
            "planted-url-token",
        ] {
            assert!(!text.contains(secret), "get_config leaked {secret:?}");
        }
        let payload = &response["payload"];
        assert_eq!(payload["distribution"]["token_secret"], REDACTED);
        assert_eq!(payload["manager"]["registration_token"], REDACTED);
        assert_eq!(payload["distribution"]["cascade_sources"][0]["token"], REDACTED);
        // Still the config the manager needs to show.
        assert_eq!(payload["manager"]["node_id"], "node-1");
        assert_eq!(
            payload["distribution"]["cascade_sources"][0]["upstream_whep_url"],
            "http://origin.example/whep/feed?token=***REDACTED***"
        );
    }

    /// A push that carries the marker back as `token_secret` keeps the secret
    /// the relay holds — and the rest of the push still lands. Before, the
    /// marker failed the 64-hex check and aborted the whole command.
    #[test]
    fn a_redacted_token_secret_keeps_the_one_the_relay_holds() {
        let cfg = DistributionConfig { token_secret: Some(TOKEN_SECRET.into()), ..Default::default() };
        let control = DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![]);

        apply_configure_distribution(
            Some(&control),
            &serde_json::json!({
                "type": "configure_distribution",
                "token_secret": REDACTED,
                "require_viewer_token": true,
            }),
        )
        .expect("the marker means keep, not a bad value");

        let rt = control.load();
        assert_eq!(rt.token_secret.as_deref(), Some(TOKEN_SECRET), "the real secret must survive");
        assert!(rt.require_viewer_token, "the rest of the push must land");
    }

    /// The same for a cascade source's upstream token, matched on the source
    /// it belongs to. With nothing to keep, the source is refused rather than
    /// pulled with the marker as its credential.
    #[test]
    fn a_redacted_cascade_token_keeps_that_sources_token() {
        let url = "https://origin.example/whep/feed";
        let control = DistributionControl::new(
            RuntimeDistConfig::from_config(&DistributionConfig::default(), None),
            vec![source("feed", url, Some("the-upstream-token"))],
        );

        apply_configure_distribution(
            Some(&control),
            &serde_json::json!({
                "type": "configure_distribution",
                "cascade_sources": [
                    { "upstream_whep_url": url, "local_stream": "feed", "token": REDACTED },
                    { "upstream_whep_url": "https://other.example/whep/x", "local_stream": "x" },
                ],
            }),
        )
        .expect("a marker on a known source is accepted");
        let now = control.cascade_now();
        assert_eq!(now[0].token.as_deref(), Some("the-upstream-token"));
        assert_eq!(now[1].token, None);

        for (stream, upstream) in [
            ("new-feed", url),                            // a source the relay never had
            ("feed", "https://moved.example/whep/feed"), // the upstream changed
            ("x", "https://other.example/whep/x"),       // a source with no token to keep
        ] {
            let err = apply_configure_distribution(
                Some(&control),
                &serde_json::json!({
                    "type": "configure_distribution",
                    "cascade_sources": [
                        { "upstream_whep_url": upstream, "local_stream": stream, "token": REDACTED }
                    ],
                }),
            )
            .expect_err("nothing to keep: refuse rather than pull with the marker");
            assert!(err.contains("redaction marker"), "{err}");
        }
        assert!(
            control.cascade_now().iter().all(|s| s.token.as_deref() != Some(REDACTED)),
            "the marker never becomes a source's token"
        );
    }

    #[test]
    fn rotate_secret_refuses_the_marker() {
        assert_eq!(
            rotated_secret(&serde_json::json!({ "type": "rotate_secret", "new_secret": "fresh" })),
            Ok("fresh")
        );
        for bad in [
            serde_json::json!({ "type": "rotate_secret", "new_secret": REDACTED }),
            serde_json::json!({ "type": "rotate_secret", "new_secret": "" }),
            serde_json::json!({ "type": "rotate_secret" }),
        ] {
            assert!(rotated_secret(&bad).is_err(), "{bad}");
        }
    }

    fn control_with(
        cfg: &DistributionConfig,
        cascade: Vec<CascadeSource>,
    ) -> Arc<DistributionControl> {
        DistributionControl::new(RuntimeDistConfig::from_config(cfg, None), cascade)
    }

    fn push(control: &Arc<DistributionControl>, action: serde_json::Value) -> Result<(), String> {
        apply_configure_distribution(Some(control), &action)
    }

    /// A source exactly as `get_config` showed it — the token in its URL and
    /// its header token both redacted — comes back as the real one.
    #[test]
    fn a_source_pushed_back_as_shown_gets_its_real_url_and_token() {
        let real_url = "http://origin.example:4485/whep/feed?v=2&token=the-url-token";
        let control =
            control_with(&DistributionConfig::default(), vec![source("feed", real_url, Some("the-header-token"))]);
        let shown = crate::config::redact_url(real_url);
        assert!(!shown.contains("the-url-token"));

        push(
            &control,
            serde_json::json!({
                "type": "configure_distribution",
                "cascade_sources": [{ "upstream_whep_url": shown, "local_stream": "feed", "token": REDACTED }],
            }),
        )
        .expect("the source as shown is accepted");
        assert_eq!(control.cascade_now(), vec![source("feed", real_url, Some("the-header-token"))]);

        // A redacted URL with a fresh header token: the URL comes back, the
        // new token is kept.
        push(
            &control,
            serde_json::json!({
                "type": "configure_distribution",
                "cascade_sources": [{ "upstream_whep_url": shown, "local_stream": "feed", "token": "a-new-token" }],
            }),
        )
        .expect("a fresh token beside a redacted URL is accepted");
        assert_eq!(control.cascade_now(), vec![source("feed", real_url, Some("a-new-token"))]);
    }

    /// A redacted URL is only ever matched to the source it was shown for.
    #[test]
    fn a_redacted_url_with_nothing_to_restore_from_is_refused() {
        let real_url = "http://origin.example/whep/feed?token=the-url-token";
        let control = control_with(&DistributionConfig::default(), vec![source("feed", real_url, None)]);
        for (stream, url) in [
            // another stream's URL
            ("other", "http://origin.example/whep/feed?token=***REDACTED***"),
            // the upstream moved
            ("feed", "http://moved.example/whep/feed?token=***REDACTED***"),
            // a userinfo the source never had
            ("feed", "http://***REDACTED***@origin.example/whep/feed?token=***REDACTED***"),
        ] {
            let err = push(
                &control,
                serde_json::json!({
                    "type": "configure_distribution",
                    "cascade_sources": [{ "upstream_whep_url": url, "local_stream": stream }],
                }),
            )
            .expect_err("nothing to restore from: refuse rather than pull with the marker");
            assert!(err.contains("redaction marker"), "{err}");
        }
        assert_eq!(control.cascade_now(), vec![source("feed", real_url, None)], "unchanged");
    }

    /// Two entries for one `local_stream` would be acked and one silently never
    /// pulled — the supervisor keys pulls by stream. Refused on the push.
    #[test]
    fn a_push_naming_one_stream_twice_is_refused() {
        let control = control_with(&DistributionConfig::default(), vec![]);
        let err = push(
            &control,
            serde_json::json!({
                "type": "configure_distribution",
                "require_viewer_token": true,
                "cascade_sources": [
                    { "upstream_whep_url": "http://a.example/whep/feed", "local_stream": "feed" },
                    { "upstream_whep_url": "http://b.example/whep/feed", "local_stream": "feed" },
                ],
            }),
        )
        .expect_err("a duplicate local_stream is refused");
        assert!(err.contains("'feed' appears more than once"), "{err}");
        assert!(control.cascade_now().is_empty());
        assert!(!control.load().require_viewer_token, "a refused push applies nothing");
    }

    /// A config file may still hold two entries for a stream (it is loaded
    /// with a warning). The supervisor runs the **last**, so that is the one a
    /// marker is restored from.
    #[test]
    fn the_restore_follows_the_entry_the_supervisor_runs() {
        let a = "http://a.example/whep/feed";
        let b = "http://b.example/whep/feed";
        let control = control_with(
            &DistributionConfig::default(),
            vec![source("feed", a, Some("token-a")), source("feed", b, Some("token-b"))],
        );
        let marker_for = |url: &str| {
            serde_json::json!({
                "type": "configure_distribution",
                "cascade_sources": [{ "upstream_whep_url": url, "local_stream": "feed", "token": REDACTED }],
            })
        };
        assert!(push(&control, marker_for(a)).is_err(), "the shadowed entry is not what runs");
        push(&control, marker_for(b)).expect("the running entry restores");
        assert_eq!(control.cascade_now(), vec![source("feed", b, Some("token-b"))]);
    }

    /// A refused push applies nothing — not the secret, not the gates, not the
    /// storage policy — and so leaves `config.json` as it was. Before, the new
    /// secret went live and the refusal skipped the persist, so the relay ran
    /// on a secret it would forget at its next restart.
    #[test]
    fn a_refused_push_leaves_the_old_secret_live_and_on_disk() {
        const NEW_SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.json");
        let startup = RelayConfig {
            distribution: Some(DistributionConfig {
                token_secret: Some(TOKEN_SECRET.into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        std::fs::write(&path, serde_json::to_string_pretty(&startup).unwrap()).unwrap();
        let control = control_with(startup.distribution.as_ref().unwrap(), vec![]);
        let on_disk = || -> Option<String> {
            let c: RelayConfig =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            c.distribution.and_then(|d| d.token_secret)
        };

        let refused = serde_json::json!({
            "type": "configure_distribution",
            "token_secret": NEW_SECRET,
            "require_viewer_token": true,
            "origin_policy": { "retention_secs": 600 },
            "cascade_sources": [
                { "upstream_whep_url": "http://up.example/whep/new", "local_stream": "new", "token": REDACTED }
            ],
        });
        configure_distribution(Some(&control), &startup, &no_identity(), &path, &refused)
            .expect_err("an unrestorable marker refuses the push");
        let rt = control.load();
        assert_eq!(rt.token_secret.as_deref(), Some(TOKEN_SECRET), "the old secret stays live");
        assert!(!rt.require_viewer_token, "the gate in the refused push is not applied");
        assert!(
            control.subscribe_origin().borrow().default.is_none(),
            "the storage policy in the refused push is not applied"
        );
        assert!(control.cascade_now().is_empty());
        assert_eq!(on_disk().as_deref(), Some(TOKEN_SECRET), "and the old secret stays on disk");

        // The same push without the bad row lands, live and on disk.
        let mut accepted = refused.clone();
        accepted["cascade_sources"] = serde_json::json!([]);
        configure_distribution(Some(&control), &startup, &no_identity(), &path, &accepted).expect("accepted");
        assert_eq!(control.load().token_secret.as_deref(), Some(NEW_SECRET));
        assert_eq!(on_disk().as_deref(), Some(NEW_SECRET));
    }

    // ── The previous key (`previous_token_secret` / `previous_token_until`) ──

    const PREVIOUS: &str = "01d5ec7e01d5ec7e01d5ec7e01d5ec7e01d5ec7e01d5ec7e01d5ec7e01d5ec7e";
    const OWN: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// The manager's grace push: the relay's own key, and the old one until
    /// the deadline. Both land, and `until: 0` (or any time already past)
    /// clears the old one again.
    #[test]
    fn the_previous_key_lands_with_its_until_and_until_zero_clears_it() {
        let control = control_with(
            &DistributionConfig { token_secret: Some(TOKEN_SECRET.into()), ..Default::default() },
            vec![],
        );
        let until = crate::distribution_control::now_unix() + 3600;
        push(
            &control,
            serde_json::json!({
                "type": "configure_distribution",
                "token_secret": OWN,
                "previous_token_secret": PREVIOUS,
                "previous_token_until": until,
            }),
        )
        .expect("the grace push is accepted");
        let rt = control.load();
        assert_eq!(rt.token_secret.as_deref(), Some(OWN));
        assert_eq!(rt.previous_token_secret.as_deref(), Some(PREVIOUS));
        assert_eq!(rt.previous_token_until, until);

        // A push that names neither leaves the previous key as it is.
        push(
            &control,
            serde_json::json!({ "type": "configure_distribution", "require_viewer_token": true }),
        )
        .unwrap();
        assert_eq!(control.load().previous_token_secret.as_deref(), Some(PREVIOUS));

        for clear in [
            serde_json::json!({
                "type": "configure_distribution",
                "token_secret": OWN,
                "previous_token_until": 0,
            }),
            serde_json::json!({
                "type": "configure_distribution",
                "previous_token_secret": PREVIOUS,
                "previous_token_until": crate::distribution_control::now_unix() - 1,
            }),
        ] {
            push(&control, serde_json::json!({
                "type": "configure_distribution",
                "previous_token_secret": PREVIOUS,
                "previous_token_until": until,
            }))
            .unwrap();
            push(&control, clear.clone()).expect("a clear is accepted");
            let rt = control.load();
            assert!(rt.previous_token_secret.is_none(), "{clear}");
            assert_eq!(rt.previous_token_until, 0, "{clear}");
            assert_eq!(rt.token_secret.as_deref(), Some(OWN), "{clear}");
        }
    }

    /// The marker is the key this relay holds: with an `until` it moves the
    /// deadline of that key, alone it changes nothing.
    #[test]
    fn a_redacted_previous_key_keeps_the_one_the_relay_holds() {
        let now = crate::distribution_control::now_unix();
        let control = control_with(
            &DistributionConfig {
                token_secret: Some(OWN.into()),
                previous_token_secret: Some(PREVIOUS.into()),
                previous_token_until: Some(now + 600),
                ..Default::default()
            },
            vec![],
        );
        push(
            &control,
            serde_json::json!({ "type": "configure_distribution", "previous_token_secret": REDACTED }),
        )
        .expect("the marker alone keeps the key");
        assert_eq!(control.load().previous_token_until, now + 600);

        push(
            &control,
            serde_json::json!({
                "type": "configure_distribution",
                "previous_token_secret": REDACTED,
                "previous_token_until": now + 1200,
            }),
        )
        .expect("the marker with an until moves the held key's deadline");
        let rt = control.load();
        assert_eq!(rt.previous_token_secret.as_deref(), Some(PREVIOUS));
        assert_eq!(rt.previous_token_until, now + 1200);

        // An `until` alone does the same.
        push(
            &control,
            serde_json::json!({ "type": "configure_distribution", "previous_token_until": now + 900 }),
        )
        .unwrap();
        assert_eq!(control.load().previous_token_until, now + 900);
    }

    /// A previous key the relay cannot use as pushed refuses the whole push,
    /// and leaves the old secret live and on disk — the same all-or-nothing
    /// as every other key of `configure_distribution`.
    #[test]
    fn a_previous_key_the_relay_cannot_use_refuses_the_whole_push() {
        let now = crate::distribution_control::now_unix();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.json");
        let startup = RelayConfig {
            distribution: Some(DistributionConfig {
                token_secret: Some(TOKEN_SECRET.into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        std::fs::write(&path, serde_json::to_string_pretty(&startup).unwrap()).unwrap();
        let control = control_with(startup.distribution.as_ref().unwrap(), vec![]);
        let on_disk = || -> DistributionConfig {
            let c: RelayConfig = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            c.distribution.unwrap()
        };

        for (previous, reason) in [
            (
                serde_json::json!({
                    "previous_token_secret": PREVIOUS,
                    "previous_token_until": now + crate::distribution_control::MAX_PREVIOUS_AHEAD_SECS + 60,
                }),
                "days ahead",
            ),
            (
                serde_json::json!({ "previous_token_secret": "not-hex", "previous_token_until": now + 600 }),
                "previous_token_secret must be exactly 64 hex chars",
            ),
            (
                serde_json::json!({ "previous_token_secret": "zz".repeat(32), "previous_token_until": 0 }),
                "previous_token_secret must be exactly 64 hex chars",
            ),
            (
                serde_json::json!({ "previous_token_until": now + 600 }),
                "this relay holds none",
            ),
            (
                serde_json::json!({ "previous_token_secret": REDACTED, "previous_token_until": now + 600 }),
                "this relay holds none",
            ),
            (
                serde_json::json!({ "previous_token_secret": PREVIOUS }),
                "needs previous_token_until",
            ),
            (
                serde_json::json!({ "previous_token_secret": PREVIOUS, "previous_token_until": -5 }),
                "previous_token_until must be unix seconds",
            ),
            (
                serde_json::json!({ "previous_token_secret": PREVIOUS, "previous_token_until": "soon" }),
                "previous_token_until must be unix seconds",
            ),
            (
                serde_json::json!({ "previous_token_secret": 7, "previous_token_until": now + 600 }),
                "previous_token_secret must be a string",
            ),
        ] {
            let mut action = serde_json::json!({
                "type": "configure_distribution",
                "token_secret": OWN,
                "require_viewer_token": true,
            });
            for (k, v) in previous.as_object().unwrap() {
                action[k] = v.clone();
            }
            let err = configure_distribution(Some(&control), &startup, &no_identity(), &path, &action)
                .expect_err("the push is refused whole");
            assert!(err.contains(reason), "{action}: {err}");
            let rt = control.load();
            assert_eq!(rt.token_secret.as_deref(), Some(TOKEN_SECRET), "{err}: the old secret stays live");
            assert!(rt.previous_token_secret.is_none(), "{err}");
            assert!(!rt.require_viewer_token, "{err}: the gate in the refused push is not applied");
            let disk = on_disk();
            assert_eq!(disk.token_secret.as_deref(), Some(TOKEN_SECRET), "{err}: and on disk");
            assert!(disk.previous_token_secret.is_none() && disk.previous_token_until.is_none());
        }
    }

    /// The pair is written to `config.json` while the grace is ahead and read
    /// back at the next start; a key whose `until` has passed is neither
    /// written nor taken up.
    #[test]
    fn the_previous_key_persists_only_while_its_grace_is_ahead() {
        let now = crate::distribution_control::now_unix();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.json");
        let startup = RelayConfig {
            distribution: Some(DistributionConfig {
                token_secret: Some(TOKEN_SECRET.into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        std::fs::write(&path, serde_json::to_string_pretty(&startup).unwrap()).unwrap();
        let control = control_with(startup.distribution.as_ref().unwrap(), vec![]);
        let on_disk = || -> DistributionConfig {
            let c: RelayConfig = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            c.distribution.unwrap()
        };

        configure_distribution(
            Some(&control),
            &startup,
            &no_identity(),
            &path,
            &serde_json::json!({
                "type": "configure_distribution",
                "token_secret": OWN,
                "previous_token_secret": PREVIOUS,
                "previous_token_until": now + 600,
            }),
        )
        .unwrap();
        let disk = on_disk();
        assert_eq!(disk.previous_token_secret.as_deref(), Some(PREVIOUS));
        assert_eq!(disk.previous_token_until, Some(now + 600));
        let restarted = RuntimeDistConfig::from_config(&disk, None);
        assert_eq!(restarted.previous_token_secret.as_deref(), Some(PREVIOUS));
        assert_eq!(restarted.previous_token_until, now + 600);

        // The grace runs out while the relay holds the key; the next persist
        // leaves it out of the file.
        control.apply(crate::distribution_control::DistUpdate {
            previous: Some(Some((PREVIOUS.into(), now - 1))),
            ..Default::default()
        });
        persist_distribution_config(Some(&control), &startup, &no_identity(), &path);
        let disk = on_disk();
        assert!(disk.previous_token_secret.is_none() && disk.previous_token_until.is_none());
        assert_eq!(disk.token_secret.as_deref(), Some(OWN), "the relay's own key stays");

        // And a file that still holds a lapsed one is not taken up from.
        let stale = DistributionConfig {
            previous_token_secret: Some(PREVIOUS.into()),
            previous_token_until: Some(now - 1),
            ..disk
        };
        assert!(RuntimeDistConfig::from_config(&stale, None).previous_token_secret.is_none());
    }

    /// `get_config` shows a held previous key as the marker, like the current
    /// one, and its `until` as it is.
    #[test]
    fn get_config_redacts_the_previous_key() {
        let config = RelayConfig {
            distribution: Some(DistributionConfig {
                token_secret: Some(TOKEN_SECRET.into()),
                previous_token_secret: Some(PREVIOUS.into()),
                previous_token_until: Some(1_900_000_000),
                ..Default::default()
            }),
            ..Default::default()
        };
        let response = build_config_response(&config);
        assert!(!response.to_string().contains(PREVIOUS));
        assert_eq!(response["payload"]["distribution"]["previous_token_secret"], REDACTED);
        assert_eq!(response["payload"]["distribution"]["previous_token_until"], 1_900_000_000u64);
    }

    /// A pushed cascade list that config load would refuse is refused whole:
    /// the error names the entry and the reason, and nothing in the push —
    /// not the secret, not the gate, not the list — is applied.
    fn assert_push_refused(sources: serde_json::Value, reason: &str) {
        const NEW_SECRET: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let kept = source("feed", "http://origin.example/whep/feed", None);
        let control = control_with(
            &DistributionConfig { token_secret: Some(TOKEN_SECRET.into()), ..Default::default() },
            vec![kept.clone()],
        );
        let err = push(
            &control,
            serde_json::json!({
                "type": "configure_distribution",
                "token_secret": NEW_SECRET,
                "require_viewer_token": true,
                "cascade_sources": sources,
            }),
        )
        .expect_err("config load refuses this list, so the push must too");
        assert!(err.contains(reason), "{err}");
        let rt = control.load();
        assert_eq!(rt.token_secret.as_deref(), Some(TOKEN_SECRET), "{err}: secret applied");
        assert!(!rt.require_viewer_token, "{err}: gate applied");
        assert_eq!(control.cascade_now(), vec![kept], "{err}: list applied");
    }

    fn entry(url: &str, stream: &str) -> serde_json::Value {
        serde_json::json!({ "upstream_whep_url": url, "local_stream": stream })
    }

    #[test]
    fn a_pushed_source_with_a_scheme_the_pull_cannot_use_is_refused() {
        assert_push_refused(
            serde_json::json!([
                entry("http://ok.example/whep/a", "a"),
                entry("ftp://up.example/whep/b", "b"),
            ]),
            "cascade_sources[1].upstream_whep_url must start with http:// or https://",
        );
    }

    #[test]
    fn a_pushed_source_with_an_overlong_url_is_refused() {
        let long = format!("http://up.example/whep/{}", "x".repeat(2048));
        assert_push_refused(
            serde_json::json!([entry(&long, "a")]),
            "cascade_sources[0].upstream_whep_url too long",
        );
    }

    #[test]
    fn a_pushed_source_with_an_empty_stream_name_is_refused() {
        assert_push_refused(
            serde_json::json!([entry("http://up.example/whep/a", "  ")]),
            "cascade_sources[0].local_stream must be 1..=128 chars of [A-Za-z0-9._-]",
        );
    }

    #[test]
    fn a_pushed_source_with_a_stream_name_outside_the_charset_is_refused() {
        assert_push_refused(
            serde_json::json!([entry("http://up.example/whep/a", "../etc")]),
            "cascade_sources[0].local_stream must be 1..=128 chars of [A-Za-z0-9._-]",
        );
    }

    #[test]
    fn a_pushed_source_with_an_overlong_stream_name_is_refused() {
        assert_push_refused(
            serde_json::json!([entry("http://up.example/whep/a", &"s".repeat(129))]),
            "cascade_sources[0].local_stream must be 1..=128 chars of [A-Za-z0-9._-]",
        );
    }

    #[test]
    fn a_push_with_more_than_64_sources_is_refused() {
        let many: Vec<serde_json::Value> = (0..65)
            .map(|i| entry(&format!("http://up.example/whep/s{i}"), &format!("s{i}")))
            .collect();
        assert_push_refused(serde_json::json!(many), "cascade_sources: at most 64 entries (got 65)");
    }

    /// The validator is the one config load uses, so a list it accepts on load
    /// is accepted on a push — duplicates aside, which load warns about and a
    /// push refuses.
    #[test]
    fn a_push_accepts_what_config_load_accepts() {
        let control = control_with(&DistributionConfig::default(), vec![]);
        let list: Vec<CascadeSource> = (0..64)
            .map(|i| source(&format!("s{i}"), &format!("https://up.example/whep/s{i}"), None))
            .collect();
        let loads = |sources: &[CascadeSource]| {
            RelayConfig {
                distribution: Some(DistributionConfig {
                    cascade_sources: sources.to_vec(),
                    ..Default::default()
                }),
                ..Default::default()
            }
            .validate()
            .is_ok()
        };
        assert!(loads(&list));
        push(
            &control,
            serde_json::json!({ "type": "configure_distribution", "cascade_sources": list }),
        )
        .expect("what load accepts, a push accepts");
        assert_eq!(control.cascade_now().len(), 64);

        let twice = vec![source("a", "http://x.example/whep/a", None), source("a", "http://y.example/whep/a", None)];
        assert!(loads(&twice), "load takes duplicates, with a warning");
        assert!(push(
            &control,
            serde_json::json!({ "type": "configure_distribution", "cascade_sources": twice }),
        )
        .is_err());
    }
}

#[cfg(test)]
mod rotation_tests {
    //! The credentials a session hands the next one, driven through the real
    //! session loop and command handler against a fake manager on the other
    //! end of an in-memory WebSocket. `connect_to_manager` adds only the
    //! `wss://` check and the TLS connection in front of `run_session`.
    use super::*;
    use crate::config::{ManagerConfig, RelayConfig};
    use tokio::io::DuplexStream;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role;

    pub(super) type Ws = WebSocketStream<DuplexStream>;

    pub(super) const OLD: &str = "old-secret";
    pub(super) const NEW: &str = "new-secret";

    pub(super) fn manager_config(node_secret: Option<&str>, registration_token: Option<&str>) -> ManagerConfig {
        ManagerConfig {
            enabled: true,
            urls: vec!["wss://m.example/ws/node".into()],
            accept_self_signed_cert: false,
            cert_fingerprint: None,
            registration_token: registration_token.map(str::to_string),
            node_id: node_secret.map(|_| "node-1".to_string()),
            node_secret: node_secret.map(str::to_string),
        }
    }

    /// The relay's end: its config file, and what `manager_client_loop` hands
    /// every session.
    pub(super) struct Relay {
        _dir: tempfile::TempDir,
        pub(super) config_path: PathBuf,
        pub(super) relay_config: RelayConfig,
        pub(super) ctx: Arc<SessionContext>,
        pub(super) relay_stats: Arc<RelayStats>,
        pub(super) event_sender: crate::manager::events::EventSender,
        pub(super) event_rx: mpsc::Receiver<Event>,
    }

    impl Relay {
        /// A relay whose config file holds `manager`.
        pub(super) fn new(manager: ManagerConfig) -> Self {
            Self::at("relay.json", manager)
        }

        /// A relay whose config file is at `file` inside a fresh directory —
        /// a path under a directory that does not exist cannot be written.
        fn at(file: &str, manager: ManagerConfig) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let config_path = dir.path().join(file);
            let relay_config = RelayConfig { manager: Some(manager), ..Default::default() };
            if config_path.parent().is_some_and(|p| p.exists()) {
                std::fs::write(&config_path, serde_json::to_string_pretty(&relay_config).unwrap())
                    .unwrap();
            }
            let relay_stats = Arc::new(RelayStats::new());
            let (event_sender, event_rx) = crate::manager::event_channel();
            let ctx = crate::server::create_session_context(
                relay_stats.clone(),
                event_sender.clone(),
                false,
                64,
                100,
            );
            Self { _dir: dir, config_path, relay_config, ctx, relay_stats, event_sender, event_rx }
        }

        pub(super) fn credentials(&self) -> LinkCredentials {
            LinkCredentials::new(self.relay_config.manager.clone().unwrap())
        }

        pub(super) fn secret_on_disk(&self) -> Option<String> {
            let text = std::fs::read_to_string(&self.config_path).ok()?;
            serde_json::from_str::<RelayConfig>(&text).ok()?.manager?.node_secret
        }

        /// One session with `manager` playing the other end. Returns how the
        /// session ended and what `manager` returned.
        pub(super) async fn session<F, Fut, R>(&mut self, creds: &mut LinkCredentials, manager: F) -> (Result<(), String>, R)
        where
            F: FnOnce(Ws) -> Fut,
            Fut: std::future::Future<Output = R>,
        {
            self.session_over(1 << 20, Duration::from_secs(10), creds, manager).await
        }

        /// [`Self::session`] over a connection that holds `buffer` bytes each
        /// way, which must end within `within`.
        pub(super) async fn session_over<F, Fut, R>(
            &mut self,
            buffer: usize,
            within: Duration,
            creds: &mut LinkCredentials,
            manager: F,
        ) -> (Result<(), String>, R)
        where
            F: FnOnce(Ws) -> Fut,
            Fut: std::future::Future<Output = R>,
        {
            let (relay_io, manager_io) = tokio::io::duplex(buffer);
            let relay_ws = WebSocketStream::from_raw_socket(relay_io, Role::Client, None).await;
            let manager_ws = answer(manager_io).await;
            let session = run_session(
                relay_ws,
                creds,
                &self.ctx,
                &self.relay_stats,
                &self.relay_config,
                &self.config_path,
                &mut self.event_rx,
                &self.event_sender,
                None,
            );
            tokio::time::timeout(within, async {
                tokio::join!(session, manager(manager_ws))
            })
            .await
            .expect("the session did not end")
        }
    }

    /// The manager's end of a connection the relay opened.
    pub(super) async fn answer(io: DuplexStream) -> Ws {
        WebSocketStream::from_raw_socket(io, Role::Server, None).await
    }

    pub(super) async fn recv(ws: &mut Ws) -> serde_json::Value {
        loop {
            match ws.next().await {
                Some(Ok(Message::Text(text))) => return serde_json::from_str(&text).unwrap(),
                Some(Ok(_)) => continue,
                other => panic!("the relay's connection ended: {other:?}"),
            }
        }
    }

    pub(super) async fn send(ws: &mut Ws, value: serde_json::Value) {
        ws.send(Message::Text(value.to_string().into())).await.unwrap();
    }

    pub(super) fn auth_ok() -> serde_json::Value {
        serde_json::json!({ "type": "auth_ok" })
    }

    /// What the manager answers a secret it does not hold.
    fn auth_error() -> serde_json::Value {
        serde_json::json!({ "type": "auth_error", "message": "Invalid node secret" })
    }

    /// The manager's half of an authentication: answer `reply`, and return
    /// what the relay presented.
    pub(super) async fn authenticate(ws: &mut Ws, reply: serde_json::Value) -> serde_json::Value {
        let auth = recv(ws).await;
        assert_eq!(auth["type"], "auth", "{auth}");
        send(ws, reply).await;
        auth["payload"].clone()
    }

    pub(super) fn rotate_command(new_secret: &str) -> serde_json::Value {
        serde_json::json!({
            "type": "command",
            "payload": {
                "command_id": "rotate-1",
                "action": { "type": "rotate_secret", "new_secret": new_secret }
            }
        })
    }

    /// Send `rotate_secret`, as `POST /api/v1/nodes/{id}/rotate-secret` does,
    /// and return the relay's acknowledgement.
    async fn rotate(ws: &mut Ws, new_secret: &str) -> serde_json::Value {
        send(ws, rotate_command(new_secret)).await;
        loop {
            let msg = recv(ws).await;
            if msg["type"] == "command_ack" && msg["payload"]["command_id"] == "rotate-1" {
                return msg["payload"].clone();
            }
        }
    }

    /// End the connection the way a reset does: the relay's read fails, so
    /// the session returns `Err`, not `Ok`. Then wait for the relay to hang up.
    async fn break_connection(mut ws: Ws) {
        use tokio::io::AsyncWriteExt;
        // A frame with every reserved bit set, which no peer may send.
        ws.get_mut().write_all(&[0xF1, 0x00]).await.unwrap();
        while let Some(Ok(_)) = ws.next().await {}
    }

    /// The relay used to save the rotated secret and acknowledge it — so the
    /// manager stored it — and go on presenting the old one, refused at every
    /// reconnect until a restart read the file. The connection is broken
    /// rather than closed, because a session that returns `Err` is the path on
    /// which a credential handed back in the result would be lost.
    #[tokio::test]
    async fn a_rotated_secret_is_presented_at_the_next_reconnect() {
        let mut relay = Relay::new(manager_config(Some(OLD), None));
        let mut creds = relay.credentials();

        let (ended, ack) = relay
            .session(&mut creds, |mut ws| async move {
                let shown = authenticate(&mut ws, auth_ok()).await;
                assert_eq!(shown["node_secret"], OLD);
                let ack = rotate(&mut ws, NEW).await;
                break_connection(ws).await;
                ack
            })
            .await;
        assert_eq!(ack["success"], true, "{ack}");
        assert!(ended.unwrap_err().contains("WebSocket error"));
        assert_eq!(relay.secret_on_disk().as_deref(), Some(NEW));

        let (_, shown) = relay
            .session(&mut creds, |mut ws| async move { authenticate(&mut ws, auth_ok()).await })
            .await;
        assert_eq!(shown["node_id"], "node-1");
        assert_eq!(
            shown["node_secret"], NEW,
            "the reconnect presented the secret the manager replaced"
        );
        assert_eq!(relay.secret_on_disk().as_deref(), Some(NEW));
    }

    /// An acknowledgement the manager never read — lost with the connection,
    /// or later than its 10 s wait — leaves the manager on the old secret.
    /// The relay is refused once with the new one, falls back to the old one,
    /// and saves it, so a restart presents it too.
    #[tokio::test]
    async fn a_rotation_the_manager_did_not_store_falls_back_to_the_previous_secret() {
        let mut relay = Relay::new(manager_config(Some(OLD), None));
        let mut creds = relay.credentials();

        let (_, ack) = relay
            .session(&mut creds, |mut ws| async move {
                authenticate(&mut ws, auth_ok()).await;
                rotate(&mut ws, NEW).await
            })
            .await;
        assert_eq!(ack["success"], true, "{ack}");

        let (ended, shown) = relay
            .session(&mut creds, |mut ws| async move { authenticate(&mut ws, auth_error()).await })
            .await;
        assert_eq!(shown["node_secret"], NEW, "the likelier secret goes first");
        assert!(ended.unwrap_err().contains("Auth rejected"));

        let (_, shown) = relay
            .session(&mut creds, |mut ws| async move { authenticate(&mut ws, auth_ok()).await })
            .await;
        assert_eq!(shown["node_secret"], OLD, "the refused secret was presented again");
        assert_eq!(
            relay.secret_on_disk().as_deref(),
            Some(OLD),
            "a restart would present the secret the manager refused"
        );

        // Settled: nothing left to fall back to, and the next connection
        // presents the accepted secret straight away.
        assert!(creds.fallback_secrets.is_empty());
        let (_, shown) = relay
            .session(&mut creds, |mut ws| async move { authenticate(&mut ws, auth_ok()).await })
            .await;
        assert_eq!(shown["node_secret"], OLD);
    }

    /// A secret the relay cannot save is refused. Acknowledging it would have
    /// the manager store a secret the file does not hold, and the relay would
    /// be locked out at its next restart.
    #[tokio::test]
    async fn a_secret_that_cannot_be_saved_is_refused_and_the_old_one_kept() {
        let mut relay = Relay::at("missing/relay.json", manager_config(Some(OLD), None));
        let mut creds = relay.credentials();

        let (_, ack) = relay
            .session(&mut creds, |mut ws| async move {
                authenticate(&mut ws, auth_ok()).await;
                rotate(&mut ws, NEW).await
            })
            .await;
        assert_eq!(ack["success"], false, "{ack}");
        let error = ack["error"].as_str().unwrap();
        assert!(error.contains("could not save the new secret"), "{error}");

        let (_, shown) = relay
            .session(&mut creds, |mut ws| async move { authenticate(&mut ws, auth_ok()).await })
            .await;
        assert_eq!(shown["node_secret"], OLD);
        assert!(creds.fallback_secrets.is_empty(), "a refused secret is not a candidate");
    }

    /// A relay that has begun to stop refuses a rotation and writes nothing.
    /// Its link stays up through the stop, but the process may exit before
    /// the answer leaves, and the previous secret would then never be put
    /// back in the file.
    #[tokio::test]
    async fn a_relay_that_is_stopping_refuses_a_rotation() {
        let mut relay = Relay::new(manager_config(Some(OLD), None));
        let mut creds = relay.credentials();
        let before = std::fs::read(&relay.config_path).unwrap();
        relay.ctx.set_stopping();

        let (_, ack) = relay
            .session(&mut creds, |mut ws| async move {
                authenticate(&mut ws, auth_ok()).await;
                rotate(&mut ws, NEW).await
            })
            .await;
        assert_eq!(ack["success"], false, "{ack}");
        let error = ack["error"].as_str().unwrap();
        assert!(error.contains("stopping"), "{error}");
        assert_eq!(std::fs::read(&relay.config_path).unwrap(), before, "the file was written");

        let (_, shown) = relay
            .session(&mut creds, |mut ws| async move { authenticate(&mut ws, auth_ok()).await })
            .await;
        assert_eq!(shown["node_secret"], OLD);
        assert!(creds.fallback_secrets.is_empty(), "a refused secret is not a candidate");
    }

    /// When the acknowledgement could not even be written, the manager cannot
    /// have read it: the old secret goes first, and the file goes straight
    /// back to it. The connection that failed may stay down — a manager
    /// outage, say — and a restart in that time must not present the new one.
    #[tokio::test]
    async fn an_acknowledgement_that_never_left_puts_the_previous_secret_first() {
        let mut relay = Relay::new(manager_config(Some(OLD), None));
        let mut creds = relay.credentials();

        let (relay_io, manager_io) = tokio::io::duplex(1 << 20);
        let relay_ws = WebSocketStream::from_raw_socket(relay_io, Role::Client, None).await;
        drop(manager_io);
        let (mut ws_write, _ws_read) = relay_ws.split();
        let written = handle_manager_message(
            &rotate_command(NEW).to_string(),
            &relay.ctx,
            &relay.relay_config,
            &relay.config_path,
            &mut ws_write,
            None,
            &mut creds,
        )
        .await;
        assert!(written.is_err(), "a write that failed must end the session");
        assert_eq!(
            relay.secret_on_disk().as_deref(),
            Some(OLD),
            "a restart now would present a secret the manager never read"
        );

        let (_, shown) = relay
            .session(&mut creds, |mut ws| async move { authenticate(&mut ws, auth_ok()).await })
            .await;
        assert_eq!(shown["node_secret"], OLD);
        assert_eq!(relay.secret_on_disk().as_deref(), Some(OLD));
    }

    /// The file holds what a restart presents, so a saved secret takes the
    /// identity it belongs to with it. A file that cannot be re-read is
    /// rewritten from the startup config, and for a relay that registered
    /// since it started that config still holds the consumed registration
    /// token and no node ID.
    #[tokio::test]
    async fn a_secret_saved_over_an_unreadable_file_keeps_the_identity_it_belongs_to() {
        let mut relay = Relay::new(manager_config(None, Some("one-time-token")));
        let mut creds = relay.credentials();

        let (_, ()) = relay
            .session(&mut creds, |mut ws| async move {
                let register_ack = serde_json::json!({
                    "type": "register_ack",
                    "payload": { "node_id": "node-9", "node_secret": "issued-secret" }
                });
                authenticate(&mut ws, register_ack).await;
            })
            .await;
        std::fs::write(&relay.config_path, "{ not json").unwrap();

        let (_, ack) = relay
            .session(&mut creds, |mut ws| async move {
                authenticate(&mut ws, auth_ok()).await;
                rotate(&mut ws, NEW).await
            })
            .await;
        assert_eq!(ack["success"], true, "{ack}");

        let text = std::fs::read_to_string(&relay.config_path).unwrap();
        let on_disk = serde_json::from_str::<RelayConfig>(&text).unwrap().manager.unwrap();
        let after_restart = build_auth_message(&on_disk)["payload"].clone();
        assert_eq!(after_restart["node_id"], "node-9", "{after_restart}");
        assert_eq!(after_restart["node_secret"], NEW, "{after_restart}");
        assert!(on_disk.registration_token.is_none(), "the consumed token was written back");
    }

    /// A distribution push is saved with the identity the relay authenticates
    /// with now. Over a file that could not be re-read it used to be saved
    /// with the startup config's (relay#20): for a relay that registered and
    /// then rotated since it started, the consumed registration token and no
    /// node ID or secret at all, which the next restart presented and was
    /// refused with.
    #[tokio::test]
    async fn a_distribution_push_over_an_unreadable_file_keeps_the_identity_the_relay_holds() {
        use crate::config::DistributionConfig;
        use crate::distribution_control::RuntimeDistConfig;

        let mut relay = Relay::new(manager_config(None, Some("one-time-token")));
        let mut creds = relay.credentials();
        let (_, ()) = relay
            .session(&mut creds, |mut ws| async move {
                let register_ack = serde_json::json!({
                    "type": "register_ack",
                    "payload": { "node_id": "node-9", "node_secret": "issued-secret" }
                });
                authenticate(&mut ws, register_ack).await;
            })
            .await;
        let (_, ack) = relay
            .session(&mut creds, |mut ws| async move {
                authenticate(&mut ws, auth_ok()).await;
                rotate(&mut ws, NEW).await
            })
            .await;
        assert_eq!(ack["success"], true, "{ack}");
        std::fs::write(&relay.config_path, "{ not json").unwrap();

        let control = DistributionControl::new(
            RuntimeDistConfig::from_config(&DistributionConfig::default(), None),
            vec![],
        );
        let (relay_io, manager_io) = tokio::io::duplex(1 << 20);
        let relay_ws = WebSocketStream::from_raw_socket(relay_io, Role::Client, None).await;
        let mut manager_ws = answer(manager_io).await;
        let (mut ws_write, _ws_read) = relay_ws.split();
        let push = serde_json::json!({
            "type": "command",
            "payload": {
                "command_id": "c1",
                "action": { "type": "configure_distribution", "public_base_url": "https://relay.example" }
            }
        });
        handle_manager_message(
            &push.to_string(),
            &relay.ctx,
            &relay.relay_config,
            &relay.config_path,
            &mut ws_write,
            Some(&control),
            &mut creds,
        )
        .await
        .expect("the ack is written");
        assert_eq!(recv(&mut manager_ws).await["payload"]["success"], true);

        let text = std::fs::read_to_string(&relay.config_path).unwrap();
        let on_disk = serde_json::from_str::<RelayConfig>(&text).unwrap();
        let after_restart = build_auth_message(on_disk.manager.as_ref().unwrap())["payload"].clone();
        assert_eq!(after_restart["node_id"], "node-9", "{after_restart}");
        assert_eq!(after_restart["node_secret"], NEW, "{after_restart}");
        assert!(
            on_disk.manager.as_ref().unwrap().registration_token.is_none(),
            "the consumed token was written back"
        );
        assert_eq!(
            on_disk.distribution.and_then(|d| d.public_base_url).as_deref(),
            Some("https://relay.example"),
            "the push itself did not land"
        );
    }

    /// The reconnect loop itself, not only one session, carries what a session
    /// learned: the credentials outlive each attempt. This is where the relay
    /// was locked out — the loop kept authenticating with the config it
    /// started with, whatever the session before had been told.
    #[tokio::test(start_paused = true)]
    async fn the_reconnect_loop_presents_a_rotated_secret_at_its_next_attempt() {
        let relay = Relay::new(manager_config(Some(OLD), None));
        let manager = relay.relay_config.manager.clone().unwrap();

        // Each attempt gets a fresh in-memory connection, whose manager end
        // comes out here.
        let (manager_end, mut accepted) = mpsc::unbounded_channel();
        let connect = move |_url: String, _config: ManagerConfig, _deadline: Instant| {
            let (relay_io, manager_io) = tokio::io::duplex(1 << 20);
            let _ = manager_end.send(manager_io);
            async move { Ok(WebSocketStream::from_raw_socket(relay_io, Role::Client, None).await) }
        };
        let client = manager_client_loop(
            manager,
            relay.ctx.clone(),
            relay.relay_stats.clone(),
            relay.relay_config.clone(),
            relay.config_path.clone(),
            relay.event_rx,
            relay.event_sender.clone(),
            None,
            connect,
        );

        let fake_manager = async {
            let mut ws = answer(accepted.recv().await.unwrap()).await;
            let shown = authenticate(&mut ws, auth_ok()).await;
            assert_eq!(shown["node_secret"], OLD);
            let ack = rotate(&mut ws, NEW).await;
            assert_eq!(ack["success"], true, "{ack}");
            break_connection(ws).await;

            // The loop waits out its backoff (on the paused clock) and dials again.
            let mut ws = answer(accepted.recv().await.unwrap()).await;
            authenticate(&mut ws, auth_ok()).await
        };
        let shown = tokio::select! {
            _ = client => panic!("the reconnect loop never returns"),
            shown = fake_manager => shown,
        };
        assert_eq!(
            shown["node_secret"], NEW,
            "the reconnect presented the secret the manager replaced"
        );
    }

    /// Registration had the same flaw, handing its credentials back in the
    /// session's `Ok` value: a reset after `register_ack` dropped them, and
    /// the relay presented its consumed registration token until a restart.
    #[tokio::test]
    async fn a_registration_survives_a_reset_connection() {
        let mut relay = Relay::new(manager_config(None, Some("one-time-token")));
        let mut creds = relay.credentials();

        let (ended, shown) = relay
            .session(&mut creds, |mut ws| async move {
                let register_ack = serde_json::json!({
                    "type": "register_ack",
                    "payload": { "node_id": "node-9", "node_secret": "issued-secret" }
                });
                let shown = authenticate(&mut ws, register_ack).await;
                break_connection(ws).await;
                shown
            })
            .await;
        assert_eq!(shown["registration_token"], "one-time-token");
        assert!(ended.unwrap_err().contains("WebSocket error"));

        let (_, shown) = relay
            .session(&mut creds, |mut ws| async move { authenticate(&mut ws, auth_ok()).await })
            .await;
        assert_eq!(shown["node_id"], "node-9");
        assert_eq!(shown["node_secret"], "issued-secret");
        assert!(shown.get("registration_token").is_none(), "{shown}");
    }

    /// Two rotations in one session, the second never stored: the manager holds
    /// the first. Every secret issued since the last accepted one stays a
    /// candidate, newest first, and a refusal moves one to the back rather
    /// than dropping it.
    #[test]
    fn every_secret_since_the_last_accepted_one_is_tried_newest_first() {
        let mut creds = LinkCredentials::new(manager_config(Some("s0"), None));
        creds.rotated("s1".into(), true);
        creds.rotated("s2".into(), true);

        let mut presented = Vec::new();
        for _ in 0..4 {
            presented.push(creds.config.node_secret.clone().unwrap());
            creds.rejected();
        }
        assert_eq!(presented, ["s2", "s1", "s0", "s2"]);

        assert!(creds.accepted(), "accepting settles which secret the manager holds");
        assert!(creds.fallback_secrets.is_empty());
        assert!(!creds.accepted(), "nothing was open the second time");
    }

    /// The manager locks a node out after five refusals in 60 s. However many
    /// rotations go unconfirmed, the relay reaches the last candidate on its
    /// fifth attempt at the latest.
    #[test]
    fn the_candidates_stay_inside_the_managers_lockout() {
        let mut creds = LinkCredentials::new(manager_config(Some("s0"), None));
        for i in 1..=10 {
            creds.rotated(format!("s{i}"), true);
        }
        assert_eq!(creds.config.node_secret.as_deref(), Some("s10"));
        assert_eq!(creds.fallback_secrets, ["s9", "s8", "s7", "s6"]);
        // The one presented plus its fallbacks, so at most four refusals.
        let candidates = 1 + creds.fallback_secrets.len();
        assert!(candidates <= 5, "{candidates} candidates would run into the lockout");
    }
}

#[cfg(test)]
mod link_deadline_tests {
    //! The deadlines on the manager link: a dial that never completes, a
    //! write the manager never reads, a manager that falls silent — each must
    //! end in a reconnect, never in a relay stranded until it is restarted —
    //! and none of them may cut short a session that is merely busy.
    use super::rotation_tests::{
        NEW, OLD, Relay, Ws, answer, auth_ok, authenticate, manager_config, recv, rotate_command, send,
    };
    use super::*;
    use tokio::io::{AsyncReadExt, DuplexStream};
    use tokio::net::TcpListener;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    // ── the cadence ──────────────────────────────────────────────────────

    /// A manager that has not pinged has said nothing about its cadence, and
    /// one from before the keepalive never will: its quiet ends nothing.
    #[test]
    fn the_silence_check_is_unarmed_until_the_first_ping() {
        let t0 = Instant::now();
        let mut c = InboundCadence::new(t0);
        c.on_frame(t0 + secs(10));
        assert_eq!(c.dead_for(t0 + secs(3600)), None);
        c.on_ping(t0 + secs(15));
        assert_eq!(c.silence_limit(), Some(SILENCE_FLOOR));
        assert!(c.dead_for(t0 + secs(15) + secs(91)).is_some());
    }

    /// The first ping arms it with the time since the session started as its
    /// first gap, and that gap is taken at its word.
    #[test]
    fn the_first_ping_counts_the_session_so_far_as_a_gap() {
        let t0 = Instant::now();
        let mut c = InboundCadence::new(t0);
        c.on_ping(t0 + secs(120));
        assert_eq!(c.silence_limit(), Some(secs(480)));
    }

    /// The keepalive can be set to 300 s; a fixed limit would drop every
    /// healthy session on such a manager.
    #[test]
    fn a_slow_cadence_scales_the_limit() {
        let t0 = Instant::now();
        let mut c = InboundCadence::new(t0);
        for n in 1..=3 {
            c.on_ping(t0 + secs(300 * n));
        }
        assert_eq!(c.silence_limit(), Some(secs(1200)));
        assert_eq!(c.dead_for(t0 + secs(900) + secs(1199)), None);
        assert!(c.dead_for(t0 + secs(900) + secs(1201)).is_some());
    }

    /// One stall in the manager is not its cadence. Judged by the widest gap,
    /// an 85 s stall would have the next silence wait 340 s.
    #[test]
    fn one_long_gap_does_not_set_the_limit() {
        let t0 = Instant::now();
        let mut c = InboundCadence::new(t0);
        let mut at = 0;
        for gap in [15, 15, 15, 85, 15, 15] {
            at += gap;
            c.on_ping(t0 + secs(at));
        }
        assert_eq!(c.silence_limit(), Some(SILENCE_FLOOR));
    }

    /// Pings read late, back to back, after the session was held up, measure
    /// nothing; the floor stands.
    #[test]
    fn back_to_back_pings_do_not_take_the_limit_under_the_floor() {
        let t0 = Instant::now();
        let mut c = InboundCadence::new(t0);
        for _ in 0..CADENCE_GAPS {
            c.on_ping(t0);
        }
        assert_eq!(c.silence_limit(), Some(SILENCE_FLOOR));
    }

    /// A gap longer than any keepalive the manager can be set to is a stall,
    /// and counts as 300 s.
    #[test]
    fn a_gap_counts_for_at_most_300_s() {
        let t0 = Instant::now();
        let mut c = InboundCadence::new(t0);
        c.on_ping(t0 + secs(3600));
        assert_eq!(c.silence_limit(), Some(MAX_PING_GAP * SILENCE_PINGS));
    }

    /// Only the latest gaps count: the earliest fall out.
    #[test]
    fn the_cadence_is_the_latest_gaps() {
        let t0 = Instant::now();
        let mut c = InboundCadence::new(t0);
        let mut at = 0;
        for _ in 0..CADENCE_GAPS {
            at += 60;
            c.on_ping(t0 + secs(at));
        }
        assert_eq!(c.silence_limit(), Some(secs(240)));
        for _ in 0..CADENCE_GAPS {
            at += 15;
            c.on_ping(t0 + secs(at));
        }
        assert_eq!(c.silence_limit(), Some(SILENCE_FLOOR));
    }

    /// Any frame proves the manager is there, not only a ping.
    #[test]
    fn any_frame_resets_the_silence() {
        let t0 = Instant::now();
        let mut c = InboundCadence::new(t0);
        c.on_ping(t0 + secs(15));
        c.on_frame(t0 + secs(80));
        assert_eq!(c.dead_for(t0 + secs(170)), None);
        assert!(c.dead_for(t0 + secs(171)).is_some());
    }

    // ── the dial ─────────────────────────────────────────────────────────

    #[test]
    fn the_families_alternate_led_by_the_resolvers_first() {
        let v4 = |n: u8| SocketAddr::from(([192, 0, 2, n], 443));
        let v6 = |n: u16| SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, n], 443));
        assert_eq!(interleave_families(vec![v6(1), v6(2), v4(1), v4(2), v4(3)]), [v6(1), v4(1), v6(2), v4(2), v4(3)]);
        assert_eq!(interleave_families(vec![v4(1), v4(2), v6(1)]), [v4(1), v6(1), v4(2)]);
        assert_eq!(interleave_families(vec![v4(1), v4(2)]), [v4(1), v4(2)]);
        assert!(interleave_families(Vec::new()).is_empty());
    }

    #[test]
    fn the_host_and_port_are_the_ones_the_upgrade_uses() {
        let parse = |url: &str| manager_host_port(&url.into_client_request().unwrap());
        assert_eq!(parse("wss://m.example/ws/node"), Ok(("m.example".to_string(), 443)));
        assert_eq!(parse("ws://m.example/ws/node"), Ok(("m.example".to_string(), 80)));
        assert_eq!(parse("wss://[2001:db8::1]:8443/ws/node"), Ok(("2001:db8::1".to_string(), 8443)));
    }

    /// The next address starts a connection attempt delay after the last one,
    /// or at once when an attempt fails, and the first to connect wins.
    #[tokio::test(start_paused = true)]
    async fn the_next_address_starts_after_the_attempt_delay_or_at_once_after_a_failure() {
        let v4 = |n: u8| SocketAddr::from(([192, 0, 2, n], 443));
        let v6 = |n: u16| SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, n], 443));
        let (refused, winner) = (v4(1), v4(2));
        let t0 = Instant::now();
        let mut started = Vec::new();
        let connected = connect_first("m.example", vec![v6(1), v6(2), v4(1), v4(2)], |addr| {
            started.push((addr, t0.elapsed()));
            async move {
                if addr == refused {
                    return Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
                }
                if addr != winner {
                    std::future::pending::<()>().await;
                }
                Ok(addr)
            }
        })
        .await;
        assert_eq!(connected, Ok(winner));
        let ms = Duration::from_millis;
        assert_eq!(started, [(v6(1), ms(0)), (v4(1), ms(250)), (v6(2), ms(250)), (v4(2), ms(500))]);
    }

    #[tokio::test(start_paused = true)]
    async fn when_every_address_fails_the_last_error_is_named() {
        let addrs = vec![SocketAddr::from(([192, 0, 2, 1], 443)), SocketAddr::from(([192, 0, 2, 2], 443))];
        let failed = connect_first("m.example", addrs, |_| async {
            Err::<(), _>(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
        })
        .await
        .unwrap_err();
        assert!(failed.starts_with("TCP connect to m.example (2 addresses) failed: 192.0.2.2:443: "), "{failed}");
    }

    /// An address that silently drops SYNs — a broken IPv6 path to a
    /// dual-stack manager — must not hold up the one after it. tokio's own
    /// connect would wait out the kernel's SYN timeout (~127 s) on it, past
    /// the whole dial deadline.
    #[tokio::test]
    async fn an_address_that_never_answers_does_not_hold_up_the_next() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        // TEST-NET-1. Stood in for rather than dialled, so the test does not
        // depend on how this host routes it.
        let black_hole = SocketAddr::from(([192, 0, 2, 1], 443));
        let started = std::time::Instant::now();
        let connect = |addr: SocketAddr| async move {
            if addr == black_hole {
                std::future::pending::<()>().await;
            }
            tokio::net::TcpStream::connect(addr).await
        };
        let stream = tokio::time::timeout(secs(5), connect_first("m.example", vec![black_hole, live], connect))
            .await
            .expect("the second address was never tried")
            .expect("the second address is live");
        assert_eq!(stream.peer_addr().unwrap(), live);
        let took = started.elapsed();
        assert!(took >= CONNECT_ATTEMPT_DELAY && took < secs(2), "{took:?}");
    }

    /// The stall behind bilbycast-edge#180: the peer takes the upgrade request
    /// and never answers it. `ws://`, so the stall is exactly at the upgrade.
    #[tokio::test]
    async fn a_dial_to_a_peer_that_never_answers_the_upgrade_gives_up() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (asked_tx, asked) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let n = socket.read(&mut request).await.unwrap();
            let _ = asked_tx.send(String::from_utf8_lossy(&request[..n]).into_owned());
            // Hold the connection open and never answer.
            std::future::pending::<()>().await;
        });

        let started = std::time::Instant::now();
        let url = format!("ws://{addr}/ws/node");
        let failed = tokio::time::timeout(secs(10), dial_manager(&url, None, Instant::now() + secs(1)))
            .await
            .expect("a peer that never answers held the dial past its deadline")
            .expect_err("a peer that never answers cannot complete the upgrade");
        assert!(asked.await.unwrap().starts_with("GET /ws/node"), "the upgrade request was never sent");
        assert!(failed.starts_with("TLS/WebSocket upgrade with 127.0.0.1 timed out"), "{failed}");
        assert!(started.elapsed() < secs(5), "the deadline did not apply: {:?}", started.elapsed());
    }

    /// A manager answering `wss://localhost` on a certificate of its own, over
    /// `versions` of TLS: its URL and that certificate.
    async fn tls_manager(
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> (String, rustls::pki_types::CertificateDer<'static>) {
        let made = crate::tls::self_signed_cert(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()).into();
        let cert = made.cert.der().clone();
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(crate::tls::crypto_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("wss://localhost:{}/ws/node", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    tokio::spawn(tokio_tungstenite::accept_async(tls));
                }
            }
        });
        (url, cert)
    }

    /// Dial `url` as `config` says, `roots` vouching for the manager: the TLS
    /// version and key exchange of the link that came up.
    async fn reach(
        url: &str,
        config: &ManagerConfig,
        roots: rustls::RootCertStore,
    ) -> Result<(rustls::ProtocolVersion, rustls::NamedGroup), String> {
        let ws = dial_manager(url, Some(manager_connector(config, roots)?), Instant::now() + secs(10)).await?;
        let tokio_tungstenite::MaybeTlsStream::Rustls(tls) = ws.get_ref() else {
            panic!("not over TLS");
        };
        let link = tls.get_ref().1;
        Ok((link.protocol_version().unwrap(), link.negotiated_key_exchange_group().unwrap().name()))
    }

    /// `config` with nothing else set, and with `cert` pinned.
    fn trusting_and_pinned(cert: &rustls::pki_types::CertificateDer<'_>) -> [ManagerConfig; 2] {
        let mut pinned = manager_config(None, None);
        pinned.cert_fingerprint = Some(compute_cert_fingerprint(cert));
        [manager_config(None, None), pinned]
    }

    /// The link to a manager whose certificate an authority vouches for, with
    /// nothing else set, and with its fingerprint pinned.
    #[tokio::test]
    async fn a_manager_with_a_trusted_certificate_is_reached_over_tls() {
        let (url, cert) = tls_manager(rustls::DEFAULT_VERSIONS).await;
        let mut trusted = rustls::RootCertStore::empty();
        trusted.add(cert.clone()).unwrap();
        let [mut config, pinned] = trusting_and_pinned(&cert);
        for config in [&config, &pinned] {
            let link = reach(&url, config, trusted.clone()).await.expect("a trusted manager");
            assert_eq!(link, (rustls::ProtocolVersion::TLSv1_3, rustls::NamedGroup::X25519MLKEM768));
        }
        // Neither passes for a certificate no public authority signed, nor for
        // another than the one pinned.
        assert!(reach(&url, &config, crate::tls::webpki_root_store()).await.is_err());
        config.cert_fingerprint = Some("00:11".into());
        assert!(reach(&url, &config, trusted).await.is_err());
    }

    /// A manager behind a proxy that speaks nothing newer than TLS 1.2. The
    /// plain relay could not reach one: only the crates of the other builds
    /// turned TLS 1.2 on in rustls.
    #[tokio::test]
    async fn a_manager_behind_a_tls_1_2_proxy_is_reached() {
        let (url, cert) = tls_manager(&[&rustls::version::TLS12]).await;
        let mut trusted = rustls::RootCertStore::empty();
        trusted.add(cert.clone()).unwrap();
        for config in trusting_and_pinned(&cert) {
            let (version, _) = reach(&url, &config, trusted.clone()).await.expect("a manager on TLS 1.2");
            assert_eq!(version, rustls::ProtocolVersion::TLSv1_2);
            assert!(reach(&url, &config, crate::tls::webpki_root_store()).await.is_err());
        }
    }

    /// A refused connection is an error of its own stage, not a timeout.
    #[tokio::test]
    async fn a_refused_dial_names_the_tcp_stage() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let failed = dial_manager(&format!("ws://{addr}/ws/node"), None, Instant::now() + secs(10))
            .await
            .expect_err("a closed port cannot connect");
        assert!(failed.starts_with("TCP connect to 127.0.0.1 (1 addresses) failed: "), "{failed}");
    }

    // ── the reconnect loop and the session ───────────────────────────────

    /// The reconnect loop over in-memory connections: the first `stalled`
    /// dials never complete, and the manager end of each later one is sent
    /// to `accepted`.
    async fn reconnect_loop(relay: Relay, stalled: usize, accepted: mpsc::UnboundedSender<DuplexStream>) {
        let manager = relay.relay_config.manager.clone().unwrap();
        let mut dials = 0;
        let connect = move |_url: String, _config: ManagerConfig, _deadline: Instant| {
            dials += 1;
            let stall = dials <= stalled;
            let (relay_io, manager_io) = tokio::io::duplex(1 << 20);
            if !stall {
                let _ = accepted.send(manager_io);
            }
            async move {
                if stall {
                    std::future::pending::<()>().await;
                }
                Ok(WebSocketStream::from_raw_socket(relay_io, Role::Client, None).await)
            }
        };
        manager_client_loop(
            manager,
            relay.ctx.clone(),
            relay.relay_stats.clone(),
            relay.relay_config.clone(),
            relay.config_path.clone(),
            relay.event_rx,
            relay.event_sender.clone(),
            None,
            connect,
        )
        .await;
    }

    /// The message of the first event the relay sends that starts with
    /// `prefix`. The relay queues its events while it is disconnected and
    /// sends them on the next connection.
    async fn event_starting(ws: &mut Ws, prefix: &str) -> String {
        loop {
            let msg = recv(ws).await;
            if msg["type"] == "event"
                && let Some(text) = msg["payload"]["message"].as_str()
                && text.starts_with(prefix)
            {
                return text.to_string();
            }
        }
    }

    /// Read what the relay has written until it has been quiet for half a
    /// second — of the paused clock, so less than its 1 s stats tick.
    async fn drain(ws: &mut Ws) {
        while let Ok(Some(Ok(_))) = tokio::time::timeout(Duration::from_millis(500), ws.next()).await {}
    }

    /// The loop bounds the dial whatever `connect` is, and dials again after
    /// its usual backoff. Before the deadline, this was the relay stranded.
    #[tokio::test(start_paused = true)]
    async fn a_dial_that_never_completes_is_abandoned_and_dialled_again() {
        let relay = Relay::new(manager_config(Some(OLD), None));
        let (accepted_tx, mut accepted) = mpsc::unbounded_channel();
        let t0 = Instant::now();
        let fake_manager = async {
            let mut ws = answer(accepted.recv().await.unwrap()).await;
            let dialled_again_after = t0.elapsed();
            authenticate(&mut ws, auth_ok()).await;
            (dialled_again_after, event_starting(&mut ws, "Manager connection lost").await)
        };
        let (dialled_again_after, lost) = tokio::time::timeout(secs(3600), async {
            tokio::select! {
                () = reconnect_loop(relay, 1, accepted_tx) => unreachable!("the reconnect loop never returns"),
                seen = fake_manager => seen,
            }
        })
        .await
        .expect("the relay never dialled again");
        assert!(
            dialled_again_after >= DIAL_TIMEOUT + secs(5) && dialled_again_after < DIAL_TIMEOUT + secs(6),
            "the 30 s dial deadline and the 5 s backoff: {dialled_again_after:?}"
        );
        assert!(lost.ends_with("Manager dial timed out after 30s"), "{lost}");
    }

    /// The manager pings, then falls silent but still reads, so no write
    /// stalls: only the silence can end the session, and it does, on the
    /// 90 s floor, after which the loop dials again.
    #[tokio::test(start_paused = true)]
    async fn a_manager_that_pings_twice_and_falls_silent_is_dropped_and_dialled_again() {
        let relay = Relay::new(manager_config(Some(OLD), None));
        let (accepted_tx, mut accepted) = mpsc::unbounded_channel();
        let fake_manager = async {
            let mut ws = answer(accepted.recv().await.unwrap()).await;
            authenticate(&mut ws, auth_ok()).await;
            ws.send(Message::Ping(Bytes::new())).await.unwrap();
            tokio::time::sleep(secs(15)).await;
            ws.send(Message::Ping(Bytes::new())).await.unwrap();
            let last_ping = Instant::now();
            while let Some(Ok(_)) = ws.next().await {}
            let dropped_after = last_ping.elapsed();

            let mut ws = answer(accepted.recv().await.unwrap()).await;
            authenticate(&mut ws, auth_ok()).await;
            (dropped_after, event_starting(&mut ws, "Manager connection lost").await)
        };
        let (dropped_after, lost) = tokio::time::timeout(secs(3600), async {
            tokio::select! {
                () = reconnect_loop(relay, 0, accepted_tx) => unreachable!("the reconnect loop never returns"),
                seen = fake_manager => seen,
            }
        })
        .await
        .expect("a silent manager held the session for an hour");
        assert!(
            dropped_after > SILENCE_FLOOR && dropped_after <= SILENCE_FLOOR + 2 * SILENCE_CHECK,
            "{dropped_after:?}"
        );
        assert!(lost.contains("Nothing heard from the manager for"), "{lost}");
    }

    /// The other half of the silence check: a manager that is plainly there
    /// is never taken for a silent one because the relay's own writes are
    /// held up. Here the manager reads nothing for 150 s — past the 90 s
    /// floor — while pinging on the default 15 s keepalive, and the relay's
    /// session loop sits in a write the whole time. Pings read only between
    /// those writes would have gone unseen.
    #[tokio::test(start_paused = true)]
    async fn a_manager_that_keeps_pinging_keeps_a_session_whose_writes_are_held_up() {
        let mut relay = Relay::new(manager_config(Some(OLD), None));
        let mut creds = relay.credentials();
        let (ended, ack) = relay
            .session_over(4096, secs(3600), &mut creds, |mut ws| async move {
                authenticate(&mut ws, auth_ok()).await;
                for _ in 0..10 {
                    ws.send(Message::Ping(Bytes::new())).await.unwrap();
                    tokio::time::sleep(secs(15)).await;
                }
                let list = serde_json::json!({
                    "type": "command",
                    "payload": { "command_id": "list-1", "action": { "type": "list_tunnels" } }
                });
                send(&mut ws, list).await;
                loop {
                    let msg = recv(&mut ws).await;
                    if msg["type"] == "command_ack" {
                        return msg["payload"].clone();
                    }
                }
            })
            .await;
        assert_eq!(ack["command_id"], "list-1", "{ack}");
        assert_eq!(ack["success"], true, "{ack}");
        // The manager hung up without a close handshake when it was done.
        let ended = ended.unwrap_err();
        assert!(ended.starts_with("WebSocket error"), "{ended}");
    }

    /// The auth frame has a deadline of its own.
    #[tokio::test(start_paused = true)]
    async fn an_auth_frame_the_manager_never_reads_ends_the_attempt() {
        let mut relay = Relay::new(manager_config(Some(OLD), None));
        let mut creds = relay.credentials();
        // 64 bytes each way, and the auth frame is longer.
        let (ended, _held) = relay
            .session_over(64, secs(3600), &mut creds, |ws| async move {
                tokio::time::sleep(secs(60)).await;
                ws
            })
            .await;
        assert_eq!(ended, Err("Auth send timed out after 10s".to_string()));
    }

    /// A manager that stops reading while the relay answers `rotate_secret`.
    /// The acknowledgement cannot leave, so the manager cannot have stored the
    /// new secret, and the session must end with the old one back in the file
    /// and presented first. The manager has pinged, so the silence check is
    /// armed and falls due while the acknowledgement is stuck; a session
    /// dropped there, part-way through the command, would have left the new
    /// secret in the file and the old one in memory with nothing to fall back
    /// to — a relay locked out at its next restart.
    #[tokio::test(start_paused = true)]
    async fn a_manager_that_stops_reading_at_a_rotation_leaves_the_old_secret_on_disk() {
        let mut relay = Relay::new(manager_config(Some(OLD), None));
        let mut creds = relay.credentials();
        // 64 bytes each way: the acknowledgement does not fit.
        let (ended, _held) = relay
            .session_over(64, secs(3600), &mut creds, |mut ws| async move {
                authenticate(&mut ws, auth_ok()).await;
                ws.send(Message::Ping(Bytes::new())).await.unwrap();
                ws.send(Message::Ping(Bytes::new())).await.unwrap();
                drain(&mut ws).await;
                send(&mut ws, rotate_command(NEW)).await;
                // Never read again, and never hang up.
                ws
            })
            .await;
        let ended = ended.unwrap_err();
        assert!(ended.contains("made no progress for 300s"), "{ended}");
        assert_eq!(
            relay.secret_on_disk().as_deref(),
            Some(OLD),
            "a restart would present a secret the manager never stored"
        );
        assert_eq!(creds.config.node_secret.as_deref(), Some(OLD));
        assert_eq!(creds.fallback_secrets, [NEW]);

        let (_, shown) = relay
            .session(&mut creds, |mut ws| async move { authenticate(&mut ws, auth_ok()).await })
            .await;
        assert_eq!(shown["node_secret"], OLD);
    }
}

#[cfg(test)]
mod stopped_subsystem_health_tests {
    //! relay#15: an optional subsystem that stopped is reported, and its
    //! capability withdrawn, while the relay goes on forwarding.
    use super::*;
    use crate::config::RelayConfig;

    fn health(stats: &Arc<RelayStats>, config: &RelayConfig) -> serde_json::Value {
        let (events, _rx) = crate::manager::event_channel();
        let ctx = crate::server::create_session_context(stats.clone(), events, false, 64, 100);
        build_health_message(&ctx, stats, config, None)["payload"].clone()
    }

    fn capabilities(payload: &serde_json::Value) -> Vec<String> {
        payload["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn a_running_relay_advertises_both_subsystems_and_no_errors() {
        let stats = Arc::new(RelayStats::new());
        stats.set_distribution(0, 0, 0, 0, 0, Vec::new());
        let config = RelayConfig { udp_relay_enabled: true, ..Default::default() };
        let p = health(&stats, &config);
        assert_eq!(
            capabilities(&p),
            ["udp-relay", "udp-peer-liveness", "viewer-distribution", "origin-policy", "token-keyring", "live-streams"]
        );
        assert!(p.get("distribution_error").is_none());
        assert!(p.get("udp_relay_error").is_none());
        assert!(p.get("distribution").is_some());
    }

    /// `distribution.legacy_tokens` rides health while the relay holds a live
    /// previous key, whether or not anything has used it yet, and is absent
    /// otherwise.
    #[test]
    fn legacy_tokens_ride_health_only_while_a_previous_key_is_live() {
        use crate::distribution_control::legacy::Scope;
        use crate::distribution_control::{DistUpdate, DistributionControl, RuntimeDistConfig, now_unix};

        let stats = Arc::new(RelayStats::new());
        stats.set_distribution(0, 0, 0, 0, 0, Vec::new());
        let config = RelayConfig::default();
        let control = DistributionControl::new(
            RuntimeDistConfig::from_config(&crate::config::DistributionConfig::default(), None),
            vec![],
        );
        let health_with = |control: &Arc<DistributionControl>| {
            let (events, _rx) = crate::manager::event_channel();
            let ctx = crate::server::create_session_context(stats.clone(), events, false, 64, 100);
            build_health_message(&ctx, &stats, &config, Some(control))["payload"].clone()
        };
        assert!(health_with(&control)["distribution"].get("legacy_tokens").is_none());

        let until = now_unix() + 3600;
        control.apply(DistUpdate {
            previous: Some(Some(("ab".repeat(32), until))),
            ..Default::default()
        });
        let p = health_with(&control);
        assert_eq!(
            p["distribution"]["legacy_tokens"],
            serde_json::json!({ "until": until, "entries": [], "overflow": 0 })
        );

        let (events, _rx) = crate::manager::event_channel();
        control.load().note_previous_key(&events, "feed", Scope::Viewer);
        control.load().note_previous_key(&events, "feed", Scope::Viewer);
        let entry = &health_with(&control)["distribution"]["legacy_tokens"]["entries"][0];
        assert_eq!(entry["stream"], "feed");
        assert_eq!(entry["scope"], "viewer");
        assert_eq!(entry["count"], 2);

        control.apply(DistUpdate { previous: Some(None), ..Default::default() });
        assert!(health_with(&control)["distribution"].get("legacy_tokens").is_none());
    }

    /// The hub's live streams ride health, named and bounded, and so does
    /// the id of each key the relay verifies with — never a key.
    #[test]
    fn live_streams_and_the_key_ids_ride_health() {
        use crate::distribution_control::{DistUpdate, DistributionControl, RuntimeDistConfig, key_id_of, now_unix};

        let stats = Arc::new(RelayStats::new());
        stats.set_distribution(0, 0, 0, 0, 0, Vec::new());
        stats.set_live_streams(crate::stats::LiveStreams {
            streams: vec![crate::stats::LiveStream { stream: "feed".into(), idle_secs: 3 }],
            overflow: 2,
        });
        let config = RelayConfig::default();
        let p = health(&stats, &config);
        assert_eq!(p["distribution"]["live_streams"], serde_json::json!([{"stream": "feed", "idle_secs": 3}]));
        assert_eq!(p["distribution"]["live_streams_overflow"], 2);
        assert!(p["distribution"].get("token_key").is_none(), "no control, no key");

        let own = "ab".repeat(32);
        let previous = "cd".repeat(32);
        let control = DistributionControl::new(
            RuntimeDistConfig::from_config(&crate::config::DistributionConfig::default(), None),
            vec![],
        );
        let until = now_unix() + 3600;
        control.apply(DistUpdate {
            token_secret: Some(own.clone()),
            previous: Some(Some((previous.clone(), until))),
            ..Default::default()
        });
        let (events, _rx) = crate::manager::event_channel();
        let ctx = crate::server::create_session_context(stats.clone(), events, false, 64, 100);
        let p = build_health_message(&ctx, &stats, &config, Some(&control))["payload"].clone();
        assert_eq!(
            p["distribution"]["token_key"],
            serde_json::json!({
                "key_id": key_id_of(&own), "previous_key_id": key_id_of(&previous), "previous_until": until,
            })
        );
        let text = p.to_string();
        assert!(!text.contains(&own) && !text.contains(&previous), "a key reached health: {text}");
    }

    /// The source pin's other-path drops and the frames dropped while a
    /// newer ingest held a live one's stream reach the manager on both the
    /// health and the stats payloads, from the telemetry tick's sample.
    #[test]
    fn the_distribution_drop_counters_reach_health_and_stats() {
        let stats = Arc::new(RelayStats::new());
        stats.set_distribution(0, 0, 0, 0, 0, Vec::new());
        stats.set_distribution_drops(18, 250);
        let config = RelayConfig::default();
        let p = health(&stats, &config);
        assert_eq!(p["distribution"]["other_path_datagrams"], 18);
        assert_eq!(p["distribution"]["superseded_frames"], 250);

        let (events, _rx) = crate::manager::event_channel();
        let ctx = crate::server::create_session_context(stats.clone(), events, false, 64, 100);
        let s = build_stats_payload(&ctx, &stats);
        assert_eq!(s["distribution"]["other_path_datagrams"], 18);
        assert_eq!(s["distribution"]["superseded_frames"], 250);
    }

    #[test]
    fn a_stopped_distribution_withdraws_its_capabilities_and_says_why() {
        let stats = Arc::new(RelayStats::new());
        stats.set_distribution(0, 0, 0, 0, 0, Vec::new());
        stats.mark_distribution_stopped("Permission denied (os error 13)".into());
        let config = RelayConfig { udp_relay_enabled: true, ..Default::default() };
        let p = health(&stats, &config);
        // The native plane's two bits stay, and go together: the liveness bit
        // says how the plane answers, so it is never there without the plane.
        assert_eq!(capabilities(&p), ["udp-relay", "udp-peer-liveness"]);
        assert_eq!(p["distribution_error"], "Permission denied (os error 13)");
        assert!(p.get("distribution").is_none());
        assert_eq!(p["status"], "ok", "the forwarder is still up");

        let disabled = RelayConfig { udp_relay_enabled: false, ..Default::default() };
        assert!(capabilities(&health(&stats, &disabled)).is_empty());
    }

    #[test]
    fn a_stopped_udp_plane_withdraws_udp_relay_and_says_why() {
        let stats = Arc::new(RelayStats::new());
        stats.mark_udp_relay_stopped("native-UDP relay: no listener could be bound".into());
        let config = RelayConfig { udp_relay_enabled: true, ..Default::default() };
        let p = health(&stats, &config);
        assert!(capabilities(&p).is_empty());
        assert_eq!(p["udp_relay_error"], "native-UDP relay: no listener could be bound");
    }
}

#[cfg(all(test, feature = "viewer-distribution"))]
mod distribution_counter_tests {
    //! relay#29: `bilbycast_relay_distribution_bytes_out_total` and
    //! `…_offpath_sessions` are counters, so neither falls while the relay
    //! runs. Both fell when a stream ended (up to v0.20.0).
    use super::*;
    use crate::config::RelayConfig;
    use crate::distribution::es::EsFrame;
    use crate::distribution::hub::DistributionHub;
    use crate::distribution::origin::{OriginConfig, OriginStore, metrics::ViewerMetrics};
    use axum::response::IntoResponse;

    /// What the telemetry tick publishes reads the same on `/metrics`, the
    /// health payload and the stats payload, and none of it falls when a
    /// viewer leaves, a newer push takes the stream over, the older one takes
    /// it back, or the stream ends.
    #[tokio::test]
    async fn metrics_health_and_stats_agree_and_never_fall() {
        let dir = tempfile::tempdir().unwrap();
        let origin = OriginStore::new(OriginConfig {
            root: dir.path().join("origin"),
            retention: Duration::from_secs(3600),
            max_bytes_per_stream: 1 << 30,
            min_segments: 8,
            min_free_bytes: 0,
            idle_grace: Duration::from_secs(60),
        })
        .unwrap();
        let viewer_metrics = ViewerMetrics::new();
        let hub = DistributionHub::new();
        let stats = Arc::new(RelayStats::new());
        let (events, _rx) = crate::manager::event_channel();
        let ctx = crate::server::create_session_context(stats.clone(), events, false, 64, 100);
        let api = Arc::new(crate::api::ApiState {
            ctx: ctx.clone(),
            relay_stats: stats.clone(),
            api_token: None,
        });

        // One tick, read on every surface: (bytes out, off-path sessions).
        let read = async || {
            crate::distribution::publish_telemetry(&hub, &origin, &viewer_metrics, &stats);
            let response = crate::api::prometheus_metrics(
                axum::extract::State(api.clone()),
                axum::Extension(crate::api::Sight::Full),
            )
            .await
            .into_response();
            let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let text = String::from_utf8(body.to_vec()).unwrap();
            let metric = |name: &str| -> u64 {
                let family = format!("bilbycast_relay_distribution_{name}");
                assert!(text.contains(&format!("# TYPE {family} counter\n")), "{text}");
                text.lines()
                    .find_map(|l| l.strip_prefix(&format!("{family} ")))
                    .unwrap_or_else(|| panic!("no {family} in {text}"))
                    .parse()
                    .unwrap()
            };
            let exported = (metric("bytes_out_total"), metric("offpath_sessions"));
            let health = build_health_message(&ctx, &stats, &RelayConfig::default(), None);
            for d in [
                &health["payload"]["distribution"],
                &build_stats_payload(&ctx, &stats)["distribution"],
            ] {
                let d = (d["bytes_out"].as_u64().unwrap(), d["offpath_sessions"].as_u64().unwrap());
                assert_eq!(d, exported, "the manager reads what /metrics does");
            }
            exported
        };
        let idr = || {
            let au: &[u8] = &[0, 0, 0, 1, 0x65, 0x88];
            EsFrame::video(0, bytes::Bytes::from_static(au), true)
        };

        assert_eq!(read().await, (0, 0));
        let old = hub.claim("s1");
        let viewer = hub.subscribe("s1");
        viewer.state.add_bytes_out(1000);
        viewer.state.add_offpath_session();
        assert_eq!(read().await, (1000, 1));
        drop(viewer);
        assert_eq!(read().await, (1000, 1), "a viewer left");

        let new = hub.claim("s1");
        assert_eq!(read().await, (1000, 1), "a newer push took the stream over");
        let viewer = hub.subscribe("s1");
        viewer.state.add_bytes_out(20);
        viewer.state.add_offpath_session();
        drop(viewer);
        assert_eq!(read().await, (1020, 2));
        drop(new);
        assert_eq!(read().await, (1020, 2), "the newer push's stream ended");

        old.publish(idr());
        assert_eq!(hub.stream_count(), 1);
        assert_eq!(read().await, (1020, 2), "the older push took the stream back");
        drop(old);
        assert_eq!(hub.stream_count(), 0);
        assert_eq!(read().await, (1020, 2), "every stream ended");
    }
}

#[cfg(test)]
mod tunnel_counter_tests {
    //! The relay-wide tunnel counters never fall, and read the same on
    //! `/metrics`, `/api/v1/stats`, the health payload and the stats payload.
    //! Up to v0.20.0 each was a sum over the tunnels, or the native-UDP
    //! sessions, held when it was read.
    use super::*;
    use crate::config::RelayConfig;
    use crate::protocol::{TunnelDirection, TunnelProtocol};
    use crate::session::test_relay::{edge, start_relay};
    use crate::stats::TunnelStats;
    use crate::tunnel_router::TunnelEndpoint;
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use uuid::Uuid;

    /// What the surfaces carry between them. `active_tcp_streams` is the one
    /// gauge here.
    #[derive(Clone, Copy, Debug, Default, PartialEq)]
    struct Read {
        bytes_ingress: u64,
        bytes_egress: u64,
        tcp_streams: u64,
        active_tcp_streams: u64,
        datagrams: u64,
        native_bytes: u64,
        native_datagrams: u64,
    }

    /// Serve the REST API on loopback.
    async fn serve_api(ctx: &Arc<SessionContext>) -> SocketAddr {
        let router = crate::api::create_router(Arc::new(crate::api::ApiState {
            ctx: ctx.clone(),
            relay_stats: ctx.relay_stats.clone(),
            api_token: None,
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(crate::api::serve(listener, router, std::future::pending()));
        addr
    }

    async fn get(api: SocketAddr, path: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(api).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        response.split_once("\r\n\r\n").unwrap().1.to_string()
    }

    /// One metric family's only sample, once its type is checked.
    fn metric(text: &str, name: &str, kind: &str) -> u64 {
        let family = format!("bilbycast_relay_{name}");
        assert!(text.contains(&format!("# TYPE {family} {kind}\n")), "{family}: {text}");
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{family} ")))
            .unwrap_or_else(|| panic!("no {family} in {text}"))
            .parse()
            .unwrap()
    }

    /// Read every surface, and check that they agree.
    async fn read(ctx: &SessionContext, api: SocketAddr) -> Read {
        let text = get(api, "/metrics").await;
        let counter = |name| metric(&text, name, "counter");
        let read = Read {
            bytes_ingress: counter("bytes_ingress_total"),
            bytes_egress: counter("bytes_egress_total"),
            tcp_streams: counter("tcp_streams_total"),
            active_tcp_streams: metric(&text, "tcp_streams_active", "gauge"),
            datagrams: counter("udp_datagrams_total"),
            native_bytes: counter("udp_bytes_forwarded_total"),
            native_datagrams: counter("udp_datagrams_forwarded_total"),
        };
        let forwarded = read.bytes_ingress + read.bytes_egress;
        assert_eq!(counter("bytes_forwarded_total"), forwarded);

        let rest: serde_json::Value = serde_json::from_str(&get(api, "/api/v1/stats").await).unwrap();
        for stats in [&rest, &build_stats_payload(ctx, &ctx.relay_stats)] {
            assert_eq!(stats["total_bytes_ingress"], read.bytes_ingress, "{stats}");
            assert_eq!(stats["total_bytes_egress"], read.bytes_egress, "{stats}");
            assert_eq!(stats["total_bytes_forwarded"], forwarded, "{stats}");
            assert_eq!(stats["total_tcp_streams"], read.tcp_streams, "{stats}");
            assert_eq!(stats["active_tcp_streams"], read.active_tcp_streams, "{stats}");
            assert_eq!(stats["total_udp_datagrams"], read.datagrams, "{stats}");
        }
        let health = build_health_message(ctx, &ctx.relay_stats, &RelayConfig::default(), None);
        assert_eq!(health["payload"]["total_bytes_forwarded"], forwarded, "{health}");
        read
    }

    /// Bind both sides of a tunnel, and look it up as a forwarding task does.
    fn bind(ctx: &SessionContext, id: Uuid, connection: &quinn::Connection) -> Arc<TunnelStats> {
        for direction in [TunnelDirection::Ingress, TunnelDirection::Egress] {
            ctx.router.bind(id, TunnelProtocol::Tcp, TunnelEndpoint {
                edge_id: "edge".into(),
                connection_id: format!("{direction:?}"),
                direction,
                connection: connection.clone(),
                shown: None,
            });
        }
        ctx.router.route(&id, "Ingress").unwrap().stats
    }

    #[tokio::test]
    async fn every_surface_agrees_and_no_counter_falls() {
        let (relay, cert, ctx) = start_relay();
        let (_endpoint, connection, _send, _recv) = edge(relay, &cert, 100).await;
        let api = serve_api(&ctx).await;
        assert_eq!(read(&ctx, api).await, Read::default());

        let id = Uuid::new_v4();
        let task = bind(&ctx, id, &connection);
        task.bytes_ingress.fetch_add(1000, Ordering::Relaxed);
        task.bytes_egress.fetch_add(20, Ordering::Relaxed);
        task.tcp_streams_total.fetch_add(3, Ordering::Relaxed);
        task.tcp_streams_active.fetch_add(2, Ordering::Relaxed);
        task.udp_datagrams_total.fetch_add(5, Ordering::Relaxed);
        let (source, destination): (SocketAddr, SocketAddr) =
            ("198.51.100.10:5000".parse().unwrap(), "203.0.113.7:6000".parse().unwrap());
        let register = |id| {
            ctx.udp_sessions.latch(id, TunnelDirection::Egress, source, 0, false, None, None);
            ctx.udp_sessions.latch(id, TunnelDirection::Ingress, destination, 0, false, None, None);
        };
        register(id);
        ctx.udp_sessions.forward_target(id, source, 700).unwrap();
        ctx.udp_sessions.forward_target(id, destination, 1).unwrap();
        let mut want = Read {
            bytes_ingress: 1000,
            bytes_egress: 20,
            tcp_streams: 3,
            active_tcp_streams: 2,
            datagrams: 5,
            native_bytes: 701,
            native_datagrams: 2,
        };
        assert_eq!(read(&ctx, api).await, want);

        ctx.router.force_remove_tunnel(&id).unwrap();
        assert!(ctx.udp_sessions.remove(&id));
        want.active_tcp_streams = 0;
        assert_eq!(read(&ctx, api).await, want, "the tunnel and the session are gone");

        task.bytes_ingress.fetch_add(4, Ordering::Relaxed);
        task.bytes_egress.fetch_add(8, Ordering::Relaxed);
        task.udp_datagrams_total.fetch_add(1, Ordering::Relaxed);
        want.bytes_ingress += 4;
        want.bytes_egress += 8;
        want.datagrams += 1;
        assert_eq!(read(&ctx, api).await, want, "counted after the tunnel had gone");

        let next = bind(&ctx, id, &connection);
        next.bytes_ingress.fetch_add(50, Ordering::Relaxed);
        next.tcp_streams_total.fetch_add(1, Ordering::Relaxed);
        next.tcp_streams_active.fetch_add(1, Ordering::Relaxed);
        register(id);
        ctx.udp_sessions.forward_target(id, source, 9).unwrap();
        want.bytes_ingress += 50;
        want.tcp_streams += 1;
        want.active_tcp_streams = 1;
        want.native_bytes += 9;
        want.native_datagrams += 1;
        assert_eq!(read(&ctx, api).await, want, "bound and registered again");
        let text = get(api, "/metrics").await;
        assert!(
            text.contains(&format!(
                "bilbycast_relay_tunnel_bytes_ingress{{tunnel_id=\"{id}\",protocol=\"tcp\"}} 50\n"
            )),
            "a tunnel's own series is its own: {text}"
        );

        drop((task, next));
        ctx.router.unbind(&id, "Ingress");
        ctx.router.unbind(&id, "Egress");
        assert!(ctx.udp_sessions.remove(&id));
        want.active_tcp_streams = 0;
        assert_eq!(read(&ctx, api).await, want, "gone again, and nothing holds either");
    }

    /// The bandwidth figure is the growth of `total_bytes_forwarded` since the
    /// last sample, in the stats payload and over REST. It read 0 for a sample
    /// in which a tunnel ended, because the total had fallen.
    #[tokio::test]
    async fn the_bandwidth_sample_takes_in_a_tunnel_that_ended() {
        let (relay, cert, ctx) = start_relay();
        let (_endpoint, connection, _send, _recv) = edge(relay, &cert, 100).await;
        let api = serve_api(&ctx).await;
        for (rest, ingress) in [(false, true), (false, false), (true, true), (true, false)] {
            let sample = async || {
                let stats = if rest {
                    serde_json::from_str(&get(api, "/api/v1/stats").await).unwrap()
                } else {
                    build_stats_payload(&ctx, &ctx.relay_stats)
                };
                stats["total_bandwidth_bps"].as_u64().unwrap()
            };
            let id = Uuid::new_v4();
            let task = bind(&ctx, id, &connection);
            let bytes = if ingress { &task.bytes_ingress } else { &task.bytes_egress };
            bytes.fetch_add(1_000_000, Ordering::Relaxed);
            sample().await;

            bytes.fetch_add(10_000, Ordering::Relaxed);
            drop(task);
            ctx.router.force_remove_tunnel(&id).unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            let bps = sample().await;
            // 80 000 bits in 200 ms, and no more than that.
            assert!((1..=400_000).contains(&bps), "REST {rest}, ingress {ingress}: {bps}");
        }
    }
}

#[cfg(test)]
mod held_bind_window_tests {
    //! A relay that has just started holds binds for the tokens the manager is
    //! to send it again until a while after it authenticated (`crate::bind_hold`).
    use super::rotation_tests::{Relay, auth_ok, authenticate, manager_config};
    use super::*;
    use crate::bind_hold::Bounds;

    /// Authenticating, with a secret or by registering, starts the while after
    /// which binds are held no more.
    #[tokio::test]
    async fn binds_are_held_only_a_while_after_the_manager_took_the_relay() {
        let register_ack = serde_json::json!({
            "type": "register_ack",
            "payload": { "node_id": "node-9", "node_secret": "issued-secret" }
        });
        for (manager, reply) in [
            (manager_config(Some("a secret"), None), auth_ok()),
            (manager_config(None, Some("one-time-token")), register_ack),
        ] {
            let reply_type = reply["type"].clone();
            let mut relay = Relay::new(manager);
            let after_manager = Duration::from_millis(500);
            let long = Duration::from_secs(60);
            let bounds = Bounds { hold: long, before_manager: long, after_manager, ..Bounds::default() };
            relay.ctx.router.expect_tokens_from_manager_within(bounds);
            let mut creds = relay.credentials();
            let (_, ()) = relay
                .session(&mut creds, |mut ws| async move {
                    authenticate(&mut ws, reply).await;
                })
                .await;
            assert!(relay.ctx.router.holds_binds(), "the while has only begun");
            tokio::time::sleep(after_manager).await;
            assert!(!relay.ctx.router.holds_binds(), "still held after {reply_type}");
        }
    }
}

#[cfg(test)]
mod authorize_tests {
    //! `authorize_tunnel`, as the manager sends it.
    use super::*;
    use crate::protocol::{TunnelDirection, TunnelProtocol};
    use crate::session::test_relay::{edge, start_relay};
    use crate::tunnel_router::{TokenDigest, TunnelEndpoint};

    #[tokio::test]
    async fn the_command_registers_each_sides_token() {
        let (relay, cert, ctx) = start_relay();
        let (_endpoint, connection, _send, _recv) = edge(relay, &cert, 100).await;
        let id = Uuid::new_v4();
        for (name, direction, shown) in [
            ("source", TunnelDirection::Egress, Some("for egress")),
            ("destination", TunnelDirection::Ingress, Some("for ingress")),
            ("stranger", TunnelDirection::Ingress, None),
        ] {
            ctx.router.bind(id, TunnelProtocol::Udp, TunnelEndpoint {
                edge_id: name.into(),
                connection_id: name.into(),
                direction,
                connection: connection.clone(),
                shown: shown.map(TokenDigest::of),
            });
        }
        let holder = |direction| ctx.router.tunnel(&id).unwrap().side(direction).unwrap().edge_id.clone();
        assert_eq!(holder(TunnelDirection::Ingress), "stranger");

        let action = |ingress: Option<&str>, egress: Option<&str>| {
            serde_json::json!({ "tunnel_id": id, "ingress_token": ingress, "egress_token": egress })
        };
        for (action, missing) in [
            (action(None, Some("for egress")), "Missing ingress_token"),
            (action(Some("for ingress"), None), "Missing egress_token"),
        ] {
            let refused = execute_command("authorize_tunnel", &action, &ctx).await;
            assert_eq!(refused, Err(missing.to_string()));
            assert_eq!(holder(TunnelDirection::Ingress), "stranger");
        }
        let action = action(Some("for ingress"), Some("for egress"));
        assert_eq!(execute_command("authorize_tunnel", &action, &ctx).await, Ok(None));
        assert_eq!(holder(TunnelDirection::Ingress), "destination");
        assert_eq!(holder(TunnelDirection::Egress), "source");
        for (direction, token) in
            [(TunnelDirection::Ingress, "for ingress"), (TunnelDirection::Egress, "for egress")]
        {
            let registered = ctx.router.registered_token(&id, direction).unwrap();
            assert!(registered.matches(&TokenDigest::of(token)));
        }
    }
}

#[cfg(test)]
mod removal_notice_tests {
    //! What the edges of a tunnel are told when it is removed under them: what
    //! every release tells them, and neither of the reasons that are about a
    //! peer, by which an edge keeps to the bind it has.
    use super::*;
    use crate::protocol::{
        EdgeMessage, RelayMessage, TunnelDirection, TunnelProtocol, read_message, write_message,
    };
    use crate::session::test_relay::{edge, start_relay, start_relay_with};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const API_TOKEN: &str = "a token for the REST API, long enough";

    /// The relay's REST API, with what it needs to take a delete.
    async fn serve_api(ctx: &Arc<SessionContext>) -> SocketAddr {
        let router = crate::api::create_router(Arc::new(crate::api::ApiState {
            ctx: ctx.clone(),
            relay_stats: ctx.relay_stats.clone(),
            api_token: Some(API_TOKEN.into()),
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = listener.local_addr().unwrap();
        tokio::spawn(crate::api::serve(listener, router, std::future::pending()));
        api
    }

    async fn rest_delete(api: SocketAddr, id: Uuid) {
        let mut http = tokio::net::TcpStream::connect(api).await.unwrap();
        let request = format!(
            "DELETE /api/v1/tunnels/{id} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {API_TOKEN}\r\nConnection: close\r\n\r\n"
        );
        http.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        http.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    type Edge = (quinn::Endpoint, quinn::Connection, quinn::SendStream, quinn::RecvStream);

    /// Ask for a side. Returns why it was refused, if it was.
    async fn ask(edge: &mut Edge, id: Uuid, side: TunnelDirection, token: Option<&str>) -> Option<String> {
        let bind = EdgeMessage::TunnelBind {
            tunnel_id: id,
            direction: side,
            protocol: TunnelProtocol::Udp,
            bind_token: token.map(str::to_owned),
        };
        write_message(&mut edge.2, &bind).await.unwrap();
        match read_message(&mut edge.3).await.unwrap() {
            RelayMessage::TunnelDown { reason, .. } => Some(reason),
            _ => None,
        }
    }

    #[tokio::test]
    async fn the_edges_of_a_removed_tunnel_are_told_that_it_was() {
        let (relay, cert, ctx) = start_relay();
        let api = serve_api(&ctx).await;
        for by_rest in [false, true] {
            let id = Uuid::new_v4();
            let mut edges = Vec::new();
            // The first had the side the last has taken.
            for (side, token) in [
                (TunnelDirection::Ingress, Some("token")),
                (TunnelDirection::Egress, None),
                (TunnelDirection::Ingress, None),
            ] {
                let mut edge = edge(relay, &cert, 100).await;
                assert_eq!(ask(&mut edge, id, side, token).await, None);
                edges.push(edge);
            }
            // That the other side bound: to the first once, to the second once
            // it was bound anew.
            edges[0].1.accept_uni().await.unwrap();
            edges[1].1.accept_uni().await.unwrap();

            let reason = if by_rest {
                rest_delete(api, id).await;
                "tunnel deleted via relay REST API"
            } else {
                let action = serde_json::json!({ "tunnel_id": id });
                assert_eq!(execute_command("close_tunnel", &action, &ctx).await, Ok(None));
                "tunnel closed by manager"
            };
            for edge in &edges {
                let mut notice = edge.1.accept_uni().await.unwrap();
                match read_message(&mut notice).await.unwrap() {
                    RelayMessage::TunnelDown { tunnel_id, reason: told } => {
                        assert_eq!((tunnel_id, &told[..]), (id, reason));
                        assert!(told != crate::protocol::PEER_DISCONNECTED);
                        assert!(told != crate::protocol::PEER_UNBOUND);
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
    }

    /// The edges of a tunnel deleted over REST bind it again. With bind auth
    /// they are refused until the manager authorizes it again; without, its
    /// tokens go on keeping everyone else out.
    #[tokio::test]
    async fn a_rest_delete_lets_nobody_in() {
        let (ingress, egress) = (TunnelDirection::Ingress, TunnelDirection::Egress);
        let refused = Some("bind authentication failed".to_string());
        for require_bind_auth in [false, true] {
            let (relay, cert, ctx) = start_relay_with(require_bind_auth, 64);
            let api = serve_api(&ctx).await;
            let id = Uuid::new_v4();
            let action = serde_json::json!({
                "tunnel_id": id, "ingress_token": "for ingress", "egress_token": "for egress",
            });
            execute_command("authorize_tunnel", &action, &ctx).await.unwrap();
            let mut one = edge(relay, &cert, 100).await;
            let mut other = edge(relay, &cert, 100).await;
            let mut stranger = edge(relay, &cert, 100).await;
            for _ in 0..2 {
                assert_eq!(ask(&mut one, id, ingress, Some("for ingress")).await, None);
                assert_eq!(ask(&mut other, id, egress, Some("for egress")).await, None);
                rest_delete(api, id).await;
                assert!(ctx.router.tunnel(&id).is_none());
                for (side, token) in [(ingress, None), (egress, None), (ingress, Some("for egress"))] {
                    assert_eq!(ask(&mut stranger, id, side, token).await, refused);
                }
                if require_bind_auth {
                    assert_eq!(ask(&mut one, id, ingress, Some("for ingress")).await, refused);
                    execute_command("authorize_tunnel", &action, &ctx).await.unwrap();
                }
            }
        }
    }
}

#[cfg(test)]
mod stopped_distribution_push_tests {
    //! relay#15 review: once the distribution subsystem has stopped, a
    //! `configure_distribution` push is refused rather than acked. Acked, the
    //! manager settled drop debts and deleted expired sessions' rows for drops
    //! that went into a queue nothing reads.
    use super::rotation_tests::{Relay, manager_config};
    use super::*;
    use crate::config::DistributionConfig;
    use crate::distribution_control::{DistributionControl, RuntimeDistConfig};
    use futures_util::StreamExt;
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::Role;

    fn control() -> Arc<DistributionControl> {
        let cfg = DistributionConfig::default();
        DistributionControl::new(RuntimeDistConfig::from_config(&cfg, None), vec![])
    }

    /// Run one `configure_distribution` push through the real handler and
    /// return the ack the manager would read.
    async fn push(relay: &Relay, control: &Arc<DistributionControl>, body: serde_json::Value) -> serde_json::Value {
        let mut creds = relay.credentials();
        let (relay_io, manager_io) = tokio::io::duplex(1 << 20);
        let relay_ws = WebSocketStream::from_raw_socket(relay_io, Role::Client, None).await;
        let mut manager_ws = WebSocketStream::from_raw_socket(manager_io, Role::Server, None).await;
        let (mut ws_write, _ws_read) = relay_ws.split();
        let command = serde_json::json!({
            "type": "command",
            "payload": { "command_id": "c1", "action": body },
        });
        handle_manager_message(
            &command.to_string(),
            &relay.ctx,
            &relay.relay_config,
            &relay.config_path,
            &mut ws_write,
            Some(control),
            &mut creds,
        )
        .await
        .expect("the ack is written");
        let msg = manager_ws.next().await.expect("an ack").expect("a frame");
        let ack: serde_json::Value = serde_json::from_str(msg.to_text().unwrap()).unwrap();
        ack["payload"].clone()
    }

    #[tokio::test]
    async fn a_push_to_a_stopped_subsystem_is_refused_and_queues_nothing() {
        let relay = Relay::new(manager_config(Some("s"), None));
        let control = control();
        relay.relay_stats.mark_distribution_stopped("Permission denied (os error 13)".into());

        let ack = push(
            &relay,
            &control,
            serde_json::json!({ "type": "configure_distribution", "drop_origin_streams": ["show"] }),
        )
        .await;
        assert_eq!(ack["success"], false, "{ack}");
        let error = ack["error"].as_str().unwrap();
        assert!(error.contains("has stopped") && error.contains("Permission denied"), "{error}");
        let mut drops = control.take_drops().expect("never taken");
        assert!(drops.try_recv().is_err(), "a refused push must queue no drop");
    }

    #[tokio::test]
    async fn a_push_after_the_origin_let_go_of_its_drops_is_refused() {
        let relay = Relay::new(manager_config(Some("s"), None));
        let control = control();
        drop(control.take_drops());
        assert!(control.drops_closed());

        let ack = push(
            &relay,
            &control,
            serde_json::json!({ "type": "configure_distribution", "retire_origin_streams": ["show"] }),
        )
        .await;
        assert_eq!(ack["success"], false, "{ack}");
    }

    #[tokio::test]
    async fn a_running_subsystem_still_takes_the_push() {
        let relay = Relay::new(manager_config(Some("s"), None));
        let control = control();
        let mut drops = control.take_drops().unwrap();

        let ack = push(
            &relay,
            &control,
            serde_json::json!({ "type": "configure_distribution", "drop_origin_streams": ["show"] }),
        )
        .await;
        assert_eq!(ack["success"], true, "{ack}");
        assert_eq!(drops.try_recv().unwrap(), "show");
    }
}
