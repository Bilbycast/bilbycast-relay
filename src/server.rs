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
                quinn::EndpointConfig::default(),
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
        close(&endpoints, crate::shutdown::GRACE).await;
        // Dropping the JoinSet aborts the accept loops that are left.
    }
}

/// Close every connection on `endpoints` with
/// [`CLOSE_SHUTTING_DOWN`](crate::protocol::CLOSE_SHUTTING_DOWN), refuse new
/// ones, and wait up to `within` for them to be gone.
///
/// The CONNECTION_CLOSE goes to each edge at once. What is waited for is quinn
/// holding each closed connection for three probe timeouts, to send the close
/// again to an edge that did not hear it. Without the close, a restarted relay
/// — which draws new stateless-reset and connection-ID keys — cannot tell an
/// edge that its connection has gone, and every QUIC tunnel through it was down
/// until the edges' 25 s idle timeout.
pub async fn close(endpoints: &[quinn::Endpoint], within: Duration) {
    let code = quinn::VarInt::from_u32(CLOSE_SHUTTING_DOWN);
    for endpoint in endpoints {
        endpoint.close(code, RELAY_SHUTTING_DOWN);
    }
    let idle = futures_util::future::join_all(endpoints.iter().map(|e| e.wait_idle()));
    if tokio::time::timeout(within, idle).await.is_err() {
        tracing::info!("QUIC connections still closing after {within:?}, stopping anyway");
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
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "bilbycast-relay".into()])
                .context("failed to generate self-signed cert")?;
            let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
            let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
            (vec![cert_der], rustls::pki_types::PrivateKeyDer::Pkcs8(key_der))
        }
    };

    let mut tls_config = rustls::ServerConfig::builder()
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
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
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
