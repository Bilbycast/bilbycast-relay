// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! QUIC server: accepts connections from edge nodes.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use quinn::ServerConfig;

use crate::config::RelayConfig;
use crate::manager::events::EventSender;
use crate::protocol::{ALPN_RELAY, CLOSE_SHUTTING_DOWN, RELAY_SHUTTING_DOWN};
use crate::session::{self, SessionContext};
use crate::stats::RelayStats;
use crate::tunnel_router::TunnelRouter;

/// The relay's QUIC listeners: one `quinn::Endpoint` per address in
/// [`RelayConfig::effective_quic_addrs`] — dual-stack on a fresh install. v6
/// entries are bound with `IPV6_V6ONLY=1` so they coexist with v4 listeners on
/// the same port. All endpoints share one `ServerConfig`.
pub struct QuicServer {
    endpoints: Vec<(std::net::SocketAddr, quinn::Endpoint)>,
}

impl QuicServer {
    /// Bind every listener, or none.
    pub fn bind(config: &RelayConfig) -> Result<Self> {
        let server_config = build_server_config(config)?;
        let keys = EndpointKeys::of(config);
        let bind_entries = config.effective_quic_addrs();
        if bind_entries.is_empty() {
            anyhow::bail!("quic listener address list resolved to empty");
        }
        let mut endpoints = Vec::with_capacity(bind_entries.len());
        for raw in &bind_entries {
            let addr: std::net::SocketAddr = raw
                .parse()
                .with_context(|| format!("invalid QUIC bind address '{raw}'"))?;
            let udp_socket = build_udp_socket(addr)
                .with_context(|| format!("failed to bind QUIC socket on {addr}"))?;
            let runtime = quinn::default_runtime()
                .context("no compatible async runtime found for quinn")?;
            let endpoint = quinn::Endpoint::new(
                keys.endpoint_config(&udp_socket)?,
                Some(server_config.clone()),
                udp_socket,
                runtime,
            )
            .with_context(|| format!("failed to start QUIC endpoint on {addr}"))?;
            tracing::info!("QUIC server listening on {addr}");
            endpoints.push((addr, endpoint));
        }
        Ok(Self { endpoints })
    }

    /// Where each listener is bound: its port, where one was asked for as 0.
    pub fn local_addrs(&self) -> Vec<std::net::SocketAddr> {
        self.endpoints
            .iter()
            .filter_map(|(_, endpoint)| endpoint.local_addr().ok())
            .collect()
    }

    /// Accept edges until `stop` resolves, or a listener stops accepting (a
    /// fatal accept error), which ends the relay. Either way every edge's
    /// connection is then closed ([`close`]) before this returns.
    pub async fn run(self, ctx: Arc<SessionContext>, stop: impl Future<Output = ()>) {
        let mut endpoint_set: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        for (addr, endpoint) in &self.endpoints {
            let (endpoint, ctx, addr) = (endpoint.clone(), ctx.clone(), *addr);
            endpoint_set.spawn(async move {
                run_quic_endpoint(endpoint, ctx, addr).await;
            });
        }

        tokio::select! {
            _ = endpoint_set.join_next() => {}
            _ = stop => {}
        }
        // What the sessions do as their connections close is not news: no
        // edge left, and their peers are being closed too.
        ctx.set_stopping();
        let endpoints: Vec<quinn::Endpoint> =
            self.endpoints.into_iter().map(|(_, endpoint)| endpoint).collect();
        close(&endpoints, CLOSE_SHUTTING_DOWN, RELAY_SHUTTING_DOWN, crate::shutdown::GRACE).await;
        // Dropping the JoinSet aborts the accept loops that are left.
    }
}

/// Close every connection on `endpoints` with the application close `code`
/// and `reason`, refuse new ones, and wait up to `within` for them to be gone.
/// A stopping relay closes the forwarder's with
/// [`CLOSE_SHUTTING_DOWN`](crate::protocol::CLOSE_SHUTTING_DOWN).
///
/// The CONNECTION_CLOSE goes to each edge at once. What is waited for is quinn
/// holding each closed connection for three probe timeouts, to send the close
/// again to an edge that did not hear it. Without the close, a restarted relay
/// with no node secret — which draws new stateless-reset and connection-ID keys
/// ([`EndpointKeys`]) — cannot tell an edge that its connection has gone, and
/// every QUIC tunnel through it was down until the edges' 25 s idle timeout.
///
/// The distribution ingest's endpoints are closed here too, when distribution
/// stops (`distribution::ingest::run_ingest`).
pub async fn close(endpoints: &[quinn::Endpoint], code: u32, reason: &[u8], within: Duration) {
    let code = quinn::VarInt::from_u32(code);
    for endpoint in endpoints {
        endpoint.close(code, reason);
    }
    let idle = futures_util::future::join_all(endpoints.iter().map(|e| e.wait_idle()));
    if tokio::time::timeout(within, idle).await.is_err() {
        tracing::info!("QUIC connections still closing after {within:?}, stopping anyway");
    }
}

/// The keys behind what a QUIC endpoint of this relay answers a packet for a
/// connection it does not hold: the stateless-reset key (RFC 9000 §10.3), and
/// the key it recognises its own connection IDs by.
///
/// quinn draws both at random for each endpoint (`EndpointConfig::default`).
/// So a relay that crashed or was killed — SIGKILL, the OOM killer, a power
/// cut, anything that skips the close of § Stopping — came back unable either
/// to recognise the connection IDs it had issued or to sign a reset an edge
/// would accept, and every edge's connection through it waited out the 25 s
/// idle timeout. Derived with HKDF-SHA256 from the node secret the relay keeps
/// in its config file, both are the same after a restart, and an edge's
/// connection ends at its first packet to the restarted endpoint.
///
/// Each endpoint's keys are its own, derived for the address it is bound to.
/// An endpoint that shared another's key, but not its connections, would
/// answer anybody who sent it a live connection's ID — copied off the wire —
/// with the token that ends that connection (RFC 9000 §10.3.2, §21.11). So the
/// IPv4 and IPv6 listeners on `:4433` and the distribution ingest on `:4486`
/// each answer only for themselves, as they did with random keys. A relay with
/// no node secret (never registered, or run without a manager) keeps random
/// keys. A rotated secret, or a listener moved to another address, changes the
/// keys at the next start, so that one restart goes without the reset.
#[derive(Clone)]
pub struct EndpointKeys {
    /// HKDF-SHA256 extract of the node secret, or `None` without one.
    secret: Option<aws_lc_rs::hkdf::Prk>,
}

/// HKDF `info` prefixes, one per key, each followed by the endpoint's bound
/// address. Changing one changes the key, which costs one restart the reset.
const RESET_KEY_INFO: &[u8] = b"bilbycast-relay quic stateless-reset v1 ";
const CID_KEY_INFO: &[u8] = b"bilbycast-relay quic connection-id v1 ";

/// An HKDF output length, for the connection-ID key (`u64`).
struct OutputLen(usize);

impl aws_lc_rs::hkdf::KeyType for OutputLen {
    fn len(&self) -> usize {
        self.0
    }
}

impl EndpointKeys {
    /// The keys of a relay whose node secret is `node_secret`.
    pub fn new(node_secret: Option<&str>) -> Self {
        let secret = node_secret.filter(|s| !s.is_empty()).map(|s| {
            aws_lc_rs::hkdf::Salt::new(aws_lc_rs::hkdf::HKDF_SHA256, &[]).extract(s.as_bytes())
        });
        Self { secret }
    }

    /// The keys of a relay started with `config`: from the node secret in its
    /// `manager` block, whether or not the manager link is enabled.
    pub fn of(config: &RelayConfig) -> Self {
        Self::new(config.manager.as_ref().and_then(|m| m.node_secret.as_deref()))
    }

    /// The configuration for an endpoint on `socket`.
    pub fn endpoint_config(&self, socket: &std::net::UdpSocket) -> Result<quinn::EndpointConfig> {
        let bound = socket.local_addr().context("QUIC socket address")?;
        let (Some(reset_key), Some(cid_key)) = (self.reset_key(bound), self.cid_key(bound)) else {
            return Ok(quinn::EndpointConfig::default());
        };
        let mut config = quinn::EndpointConfig::new(Arc::new(reset_key));
        // quinn's own generator, given a key rather than drawing one: the
        // restarted endpoint answers only a connection ID its predecessor
        // could have issued, and drops anything else unanswered.
        config.cid_generator(move || {
            Box::new(quinn_proto::HashedConnectionIdGenerator::from_key(cid_key))
        });
        // Answer every such packet, not one per 20 ms (quinn's default). quinn
        // reads the clock once for all the datagrams waiting at its socket, so
        // any spacing at all answers one of them, and after a crash every
        // tunnel's probes arrive together: measured on loopback, 32 edges were
        // not all reset within 3 s at 20 ms, and 64 took up to 7.6 s at 1 ms,
        // each one unanswered waiting twice as long for its next probe. With
        // none, all 64 were reset within 5 ms. The key does not stand in for
        // the spacing: a packet is answered only when its connection ID
        // carries this key's signature (a forged one does one time in 2^40),
        // but any client is handed such an ID in the answer to its handshake,
        // and once that connection is gone each packet carrying it draws a
        // reset to whatever source address it bears, across restarts too. What
        // makes answering every one safe is that a reset is always smaller
        // than the packet that drew it (quinn keeps it at least a byte
        // shorter): it amplifies nothing, gives a sender no more bytes than it
        // sends, and a loop of resets dies out. Given up is quinn's bound of 50
        // a second on that reflection (`docs/ARCHITECTURE.md` § A Relay That
        // Did Not Stop).
        config.min_reset_interval(Duration::ZERO);
        Ok(config)
    }

    /// The stateless-reset key of an endpoint bound to `bound`.
    fn reset_key(&self, bound: std::net::SocketAddr) -> Option<aws_lc_rs::hmac::Key> {
        let bound = bound.to_string();
        let info = [RESET_KEY_INFO, bound.as_bytes()];
        let okm = self
            .secret
            .as_ref()?
            .expand(&info, aws_lc_rs::hmac::HMAC_SHA256)
            .expect("HKDF-SHA256 gives 32 bytes");
        Some(aws_lc_rs::hmac::Key::from(okm))
    }

    /// The connection-ID key of an endpoint bound to `bound`.
    fn cid_key(&self, bound: std::net::SocketAddr) -> Option<u64> {
        let bound = bound.to_string();
        let mut key = [0u8; 8];
        self.secret
            .as_ref()?
            .expand(&[CID_KEY_INFO, bound.as_bytes()], OutputLen(key.len()))
            .and_then(|okm| okm.fill(&mut key))
            .expect("HKDF-SHA256 gives 8 bytes");
        Some(u64::from_le_bytes(key))
    }
}

async fn run_quic_endpoint(
    endpoint: quinn::Endpoint,
    ctx: Arc<SessionContext>,
    bind_addr: std::net::SocketAddr,
) {
    loop {
        let incoming = match endpoint.accept().await {
            Some(inc) => inc,
            None => {
                tracing::info!("QUIC endpoint on {bind_addr} closed");
                break;
            }
        };

        let ctx = ctx.clone();
        tokio::spawn(async move {
            match incoming.await {
                Ok(connection) => {
                    session::handle_edge_connection(ctx, connection).await;
                }
                // One that came as the relay stops is closed with the rest.
                Err(_) if ctx.is_stopping() => {}
                Err(e) => {
                    tracing::warn!("Failed to accept QUIC connection on {bind_addr}: {e}");
                    ctx.event_sender.emit_with_details(
                        crate::manager::events::EventSeverity::Warning,
                        crate::manager::events::category::EDGE,
                        format!("QUIC connection accept failed: {e}"),
                        serde_json::json!({ "error": e.to_string(), "bind_addr": bind_addr.to_string() }),
                    );
                }
            }
        });
    }
}

/// Build a `std::net::UdpSocket` with the dual-stack contract applied:
/// v6 sockets get `IPV6_V6ONLY=1` so they don't claim the v4 address
/// space, both families get `SO_REUSEADDR`, and the socket is set to
/// non-blocking for quinn.
///
/// Sized like the native-UDP plane's sockets (`udp_relay::SOCK_BUF_BYTES`,
/// best-effort — the kernel clamps to `net.core.{r,w}mem_max`). It used to be
/// left at the kernel default (~208 KB) and was seen dropping datagrams under
/// the same 8.5 Mbit/s feed the 32 MiB native-UDP listener beside it carried
/// clean (bilbycast-edge#165).
fn build_udp_socket(addr: std::net::SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = match addr.ip() {
        std::net::IpAddr::V4(_) => Domain::IPV4,
        std::net::IpAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if matches!(addr.ip(), std::net::IpAddr::V6(_)) {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    let _ = socket.set_recv_buffer_size(crate::udp_relay::SOCK_BUF_BYTES);
    let _ = socket.set_send_buffer_size(crate::udp_relay::SOCK_BUF_BYTES);
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// Create the SessionContext shared state.
///
/// `require_bind_auth` flips the router into fail-closed mode: binds for
/// tunnels without a pre-registered `authorize_tunnel` entry are rejected.
/// Pass `false` for the default backwards-compatible behaviour.
///
/// `max_connections_per_ip` and `max_tunnels_per_connection` are the
/// DoS-mitigation caps; pass the values from `RelayConfig`. Generous
/// defaults (64 / 100) accommodate any realistic legitimate workload.
pub fn create_session_context(
    relay_stats: Arc<RelayStats>,
    event_sender: EventSender,
    require_bind_auth: bool,
    max_connections_per_ip: u32,
    max_tunnels_per_connection: u32,
) -> Arc<SessionContext> {
    Arc::new(SessionContext {
        router: Arc::new(TunnelRouter::with_auth_policy(require_bind_auth)),
        // Reuse the per-IP cap for native-UDP session creation too.
        udp_sessions: Arc::new(crate::udp_relay::UdpSessionRouter::new(
            max_connections_per_ip,
        )),
        edge_connections: dashmap::DashMap::new(),
        connections_by_ip: crate::util::IpCounts::default(),
        relay_stats,
        event_sender,
        max_connections_per_ip,
        max_tunnels_per_connection,
        stopping: std::sync::atomic::AtomicBool::new(false),
    })
}

fn build_server_config(config: &RelayConfig) -> Result<ServerConfig> {
    let (cert_chain, key) = match (&config.tls_cert_path, &config.tls_key_path) {
        (Some(cert_path), Some(key_path)) => {
            let cert_pem = std::fs::read(cert_path)
                .with_context(|| format!("failed to read TLS cert: {cert_path}"))?;
            let key_pem = std::fs::read(key_path)
                .with_context(|| format!("failed to read TLS key: {key_path}"))?;

            let certs = rustls_pemfile::certs(&mut &cert_pem[..])
                .collect::<Result<Vec<_>, _>>()
                .context("failed to parse TLS certs")?;
            let key = rustls_pemfile::private_key(&mut &key_pem[..])
                .context("failed to parse TLS key")?
                .context("no private key found")?;

            (certs, key)
        }
        _ => {
            // Generate self-signed certificate for development
            tracing::info!("No TLS cert configured, generating self-signed certificate");
            let cert = crate::tls::self_signed_cert(vec!["localhost".into(), "bilbycast-relay".into()])
                .context("failed to generate self-signed cert")?;
            let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
            let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
            (vec![cert_der], rustls::pki_types::PrivateKeyDer::Pkcs8(key_der))
        }
    };

    let mut tls_config = crate::tls::server_config_builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .context("failed to build TLS config")?;

    tls_config.alpn_protocols = vec![ALPN_RELAY.to_vec()];

    let mut server_config = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
            .context("failed to create QUIC server config")?,
    ));

    // Configure transport
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(1024u32.into());
    transport.max_concurrent_uni_streams(256u32.into());
    // Enable QUIC datagrams for UDP tunnel forwarding.
    // Buffer must be large enough for bursty traffic (e.g., SRT at 10 Mbps).
    // 2 MB accommodates ~1500 max-size datagrams in-flight.
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    // Failover tuning: 5 missed keep-alives before declaring dead (matches edge side).
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(5)));
    transport.max_idle_timeout(Some(
        std::time::Duration::from_secs(25)
            .try_into()
            .context("max_idle_timeout conversion")?,
    ));

    server_config.transport_config(Arc::new(transport));

    Ok(server_config)
}

#[cfg(all(test, target_os = "linux"))]
mod quic_socket_buffer_tests {
    /// bilbycast-edge#165: the QUIC listener asks for the native-UDP plane's
    /// buffers; the kernel keeps the request or `net.core.rmem_max`.
    #[test]
    fn the_quic_listener_asks_for_the_native_plane_buffers() {
        let rmem_max: usize = std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(crate::udp_relay::SOCK_BUF_BYTES);
        let sock = super::build_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        // Linux reports twice what it stored.
        let stored = socket2::SockRef::from(&sock).recv_buffer_size().unwrap() / 2;
        assert_eq!(stored, crate::udp_relay::SOCK_BUF_BYTES.min(rmem_max));
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;
    use crate::manager::events::Event;
    use crate::protocol::{
        read_message, write_message, EdgeMessage, RelayMessage, TunnelDirection, TunnelProtocol,
    };
    use crate::session::test_relay::edge;
    use rustls::pki_types::CertificateDer;
    use tokio::sync::mpsc;
    use tokio::time::{timeout, Instant};

    /// A relay on loopback whose certificate is in files, as a packaged one's
    /// is, and the certificate an edge must trust to reach it.
    fn relay(
        dir: &std::path::Path,
    ) -> (QuicServer, Arc<SessionContext>, mpsc::Receiver<Event>, CertificateDer<'static>) {
        let cert = crate::tls::self_signed_cert(vec!["localhost".into()]).unwrap();
        let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
        let config = RelayConfig {
            quic_addrs: Some(vec!["127.0.0.1:0".into()]),
            tls_cert_path: Some(cert_path.display().to_string()),
            tls_key_path: Some(key_path.display().to_string()),
            ..Default::default()
        };
        let (events_tx, events) = crate::manager::event_channel();
        let ctx = create_session_context(Arc::new(RelayStats::new()), events_tx, false, 64, 100);
        let server = QuicServer::bind(&config).unwrap();
        (server, ctx, events, CertificateDer::from(cert.cert.der().to_vec()))
    }

    /// A relay that stops closes every edge's connection itself, saying it is
    /// stopping, refuses new ones, and is done well inside its grace. It
    /// raises nothing for the edges it closes. Up to v0.21.0 a SIGTERM killed
    /// it with every connection open, and each edge found out at its 25 s idle
    /// timeout.
    #[tokio::test]
    async fn a_stopping_relay_closes_every_edge_connection_saying_why() {
        let dir = tempfile::tempdir().unwrap();
        let (server, ctx, mut events, cert) = relay(dir.path());
        let addr = server.local_addrs()[0];
        // Held past the run, so that a late edge reaches the closed endpoint.
        let endpoints: Vec<quinn::Endpoint> =
            server.endpoints.iter().map(|(_, endpoint)| endpoint.clone()).collect();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let run = tokio::spawn(server.run(ctx.clone(), async {
            let _ = stopped.await;
        }));

        // Both sides of a tunnel, which an edge that left would leave waiting.
        let tunnel_id = uuid::Uuid::new_v4();
        let mut edges = Vec::new();
        for direction in [TunnelDirection::Ingress, TunnelDirection::Egress] {
            let (endpoint, conn, mut send, mut recv) = edge(addr, &cert, 100).await;
            let bind = EdgeMessage::TunnelBind {
                tunnel_id,
                direction,
                protocol: TunnelProtocol::Udp,
                bind_token: None,
            };
            write_message(&mut send, &bind).await.unwrap();
            let answer: RelayMessage = read_message(&mut recv).await.unwrap();
            assert!(
                matches!(answer, RelayMessage::TunnelWaiting { .. } | RelayMessage::TunnelReady { .. }),
                "{answer:?}"
            );
            edges.push((endpoint, conn, send, recv));
        }
        while timeout(Duration::from_millis(200), events.recv()).await.is_ok() {}

        let since = Instant::now();
        stop.send(()).unwrap();
        for (_, conn, _, _) in &edges {
            let why = timeout(Duration::from_secs(1), conn.closed())
                .await
                .expect("the edge was not told that the relay stops");
            match why {
                quinn::ConnectionError::ApplicationClosed(close) => {
                    assert_eq!(close.error_code, quinn::VarInt::from_u32(CLOSE_SHUTTING_DOWN));
                    assert_eq!(&close.reason[..], RELAY_SHUTTING_DOWN);
                }
                other => panic!("{other:?}"),
            }
        }
        timeout(crate::shutdown::GRACE + Duration::from_secs(1), run)
            .await
            .expect("the QUIC server did not stop within its grace")
            .unwrap();
        assert!(since.elapsed() < crate::shutdown::GRACE + Duration::from_millis(500));

        // An edge that comes now is turned away rather than kept waiting.
        let late = timeout(Duration::from_secs(5), edges[0].0.connect(addr, "localhost").unwrap())
            .await
            .expect("a late edge was not turned away");
        match late {
            Err(quinn::ConnectionError::ConnectionClosed(close)) => {
                assert_eq!(close.error_code, quinn::TransportErrorCode::CONNECTION_REFUSED);
            }
            other => panic!("{other:?}"),
        }

        // Nobody left, and no tunnel went down: the relay closed them.
        if let Ok(Some(event)) = timeout(Duration::from_millis(200), events.recv()).await {
            panic!("{}", event.message);
        }
        drop(endpoints);
    }
}

#[cfg(test)]
pub(crate) mod reset_tests {
    use super::*;
    use crate::config::ManagerConfig;
    use crate::protocol::{write_message, EdgeMessage};
    use crate::session::test_relay::edge;
    use quinn_proto::ConnectionIdGenerator;
    use rustls::pki_types::CertificateDer;
    use std::net::SocketAddr;
    use tokio::time::timeout;

    /// A relay bound to `addr`, whose node secret is `node_secret`, with the
    /// certificate in `dir`: the same certificate for every relay given the
    /// same `dir`, as a packaged relay's is across restarts.
    pub(crate) fn config(
        dir: &std::path::Path,
        addr: SocketAddr,
        node_secret: Option<&str>,
    ) -> RelayConfig {
        let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
        if !cert_path.exists() {
            let cert = crate::tls::self_signed_cert(vec!["localhost".into()]).unwrap();
            std::fs::write(&cert_path, cert.cert.pem()).unwrap();
            std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
        }
        RelayConfig {
            quic_addrs: Some(vec![addr.to_string()]),
            tls_cert_path: Some(cert_path.display().to_string()),
            tls_key_path: Some(key_path.display().to_string()),
            // A relay run without its manager link still keeps its secret.
            manager: Some(ManagerConfig {
                enabled: false,
                urls: Vec::new(),
                accept_self_signed_cert: false,
                cert_fingerprint: None,
                registration_token: None,
                node_id: Some("relay-1".into()),
                node_secret: node_secret.map(str::to_owned),
            }),
            ..Default::default()
        }
    }

    pub(crate) fn certificate(dir: &std::path::Path) -> CertificateDer<'static> {
        let pem = std::fs::read(dir.join("cert.pem")).unwrap();
        rustls_pemfile::certs(&mut &pem[..]).next().unwrap().unwrap()
    }

    fn context() -> Arc<SessionContext> {
        let (events, _) = crate::manager::event_channel();
        create_session_context(Arc::new(RelayStats::new()), events, false, 64, 100)
    }

    /// Run a relay with `config` on a runtime of its own, connect `edges`
    /// edges to it, each on an endpoint of its own as an edge dials each
    /// tunnel, and then kill it: its runtime is dropped with the connections
    /// open, so no CONNECTION_CLOSE leaves, as when the process is killed. Then
    /// start a relay with `restarted` on the same address, and send it every
    /// edge's next packet at once. What ends each edge's connection, if
    /// anything does within `within`.
    async fn killed_and_restarted(
        dir: &std::path::Path,
        config: RelayConfig,
        restarted: RelayConfig,
        edges: usize,
        within: Duration,
    ) -> Vec<Option<quinn::ConnectionError>> {
        let server = QuicServer::bind(&config).unwrap();
        let addr = server.local_addrs()[0];
        let (kill, killed) = tokio::sync::oneshot::channel::<()>();
        let relay = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                // Ends on the kill with the server's future dropped
                // unfinished: nothing it holds is polled again.
                tokio::select! {
                    _ = server.run(context(), std::future::pending()) => {}
                    _ = killed => {}
                }
            });
            drop(runtime);
        });

        let mut connected = Vec::with_capacity(edges);
        for _ in 0..edges {
            let (endpoint, conn, mut control, recv) = edge(addr, &certificate(dir), 100).await;
            write_message(&mut control, &EdgeMessage::Ping).await.unwrap();
            connected.push((endpoint, conn, control, recv));
        }
        kill.send(()).unwrap();
        relay.join().unwrap();

        // The address is free again: the killed relay's socket went with it.
        let restarted = QuicServer::bind(&RelayConfig {
            quic_addrs: Some(vec![addr.to_string()]),
            ..restarted
        })
        .unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let run = tokio::spawn(restarted.run(context(), async {
            let _ = stopped.await;
        }));

        for (_, _, control, _) in &mut connected {
            write_message(control, &EdgeMessage::Ping).await.unwrap();
        }
        let ended = futures_util::future::join_all(
            connected
                .iter()
                .map(|(_, conn, _, _)| async { timeout(within, conn.closed()).await.ok() }),
        )
        .await;
        let _ = stop.send(());
        run.await.unwrap();
        ended
    }

    /// A relay that was killed — SIGKILL, the OOM killer, a power cut: no
    /// close reaches its edges — and comes back on the same address with the
    /// same node secret ends each edge's connection at the edge's first
    /// packet to it, with a stateless reset, so the edge connects again at
    /// once. Up to v0.21.0 the restarted relay drew new keys, dropped the
    /// packet unanswered, and the edge waited out its 25 s idle timeout.
    #[tokio::test]
    async fn a_killed_relay_restarted_with_its_secret_resets_its_edges_connections() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path(), "127.0.0.1:0".parse().unwrap(), Some("s3cret"));
        let within = Duration::from_secs(3);
        let ended = killed_and_restarted(dir.path(), config.clone(), config, 1, within).await;
        assert!(
            matches!(ended[..], [Some(quinn::ConnectionError::Reset)]),
            "the edge's connection was not reset: {ended:?}"
        );
    }

    /// Every edge's, when their packets reach the restarted relay together, as
    /// the probes of a relay's tunnels fall due together after a crash: each
    /// tunnel is a connection on an endpoint of its own, and all of them lost
    /// the relay at the same moment. With quinn's default spacing between
    /// resets, one per 20 ms, the restarted relay left most of these packets
    /// unanswered, and each of those connections waited for its next probe,
    /// twice as long each time: some of 32 edges past 3 s. With 1 ms, some of
    /// 64 waited 7.6 s.
    #[tokio::test]
    async fn a_killed_relay_restarted_with_its_secret_resets_every_edge_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path(), "127.0.0.1:0".parse().unwrap(), Some("s3cret"));
        let within = Duration::from_secs(1);
        let ended = killed_and_restarted(dir.path(), config.clone(), config, 48, within).await;
        let reset = ended
            .iter()
            .filter(|e| matches!(e, Some(quinn::ConnectionError::Reset)))
            .count();
        assert_eq!(reset, ended.len(), "{ended:?}");
    }

    /// The reset is the relay's own: a relay with another secret, or none,
    /// cannot end a connection it did not hold, and the edge's packet goes
    /// unanswered. This is also what shows that the killed relay sent no
    /// close the restarted one could be credited with.
    #[tokio::test]
    async fn a_relay_with_another_secret_does_not_reset_them() {
        let dir = tempfile::tempdir().unwrap();
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        for (secret, restarted) in [
            (Some("s3cret"), Some("another")),
            (Some("s3cret"), None),
            (None, None),
        ] {
            let ended = killed_and_restarted(
                dir.path(),
                config(dir.path(), any, secret),
                config(dir.path(), any, restarted),
                1,
                Duration::from_secs(2),
            )
            .await;
            assert!(matches!(ended[..], [None]), "{secret:?} then {restarted:?}: {ended:?}");
        }
    }

    /// The keys are the secret's and the address's: the same for both after a
    /// restart, another for another secret or address, and quinn's random
    /// ones with no secret (an empty one is none).
    #[test]
    fn the_keys_follow_the_secret_and_the_address() {
        let a: SocketAddr = "0.0.0.0:4433".parse().unwrap();
        let b: SocketAddr = "[::]:4433".parse().unwrap();
        let tag = |keys: &EndpointKeys, at: SocketAddr| {
            keys.reset_key(at).map(|k| aws_lc_rs::hmac::sign(&k, b"cid").as_ref().to_vec())
        };
        let one = EndpointKeys::new(Some("s3cret"));
        assert_eq!(tag(&one, a), tag(&EndpointKeys::new(Some("s3cret")), a));
        assert_eq!(one.cid_key(a), EndpointKeys::new(Some("s3cret")).cid_key(a));
        assert!(tag(&one, a).is_some());
        assert_ne!(tag(&one, a), tag(&one, b));
        assert_ne!(one.cid_key(a), one.cid_key(b));
        assert_ne!(tag(&one, a), tag(&EndpointKeys::new(Some("another")), a));
        assert_ne!(one.cid_key(a), EndpointKeys::new(Some("another")).cid_key(a));
        // And of no crypto library: a relay upgraded to a release on another one
        // still resets its predecessor's connections. Worked out by hand from
        // RFC 5869.
        for (at, reset, cid) in [
            (a, "b9f44a47f103ef669bb373ce1636c904e58164c74662bcb61db8f7e2488548cf", 0x19901f114f920a1e),
            (b, "3f34f0c8971919aebca91955190896a54a21347a58d184b6401d530fb8b304db", 0x86801c9dbddec88d),
        ] {
            let hex: String = tag(&one, at).unwrap().iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!((hex.as_str(), one.cid_key(at)), (reset, Some(cid)));
        }
        for none in [EndpointKeys::new(None), EndpointKeys::new(Some(""))] {
            assert!(tag(&none, a).is_none());
            assert!(none.cid_key(a).is_none());
        }

        // A connection ID one generator issued, the next with that key
        // recognises, and one with another key does not.
        let mut issued = quinn_proto::HashedConnectionIdGenerator::from_key(one.cid_key(a).unwrap());
        let cid = issued.generate_cid();
        let again = quinn_proto::HashedConnectionIdGenerator::from_key(one.cid_key(a).unwrap());
        assert!(again.validate(&cid).is_ok());
        let other = quinn_proto::HashedConnectionIdGenerator::from_key(one.cid_key(b).unwrap());
        assert!(other.validate(&cid).is_err());
    }
}
