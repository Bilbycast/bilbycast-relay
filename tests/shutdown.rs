// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The relay binary stopped as systemd stops it, with SIGTERM
//! (`packaging/bilbycast-relay.service`), killed with SIGKILL, and started again.
//!
//! `server::shutdown_tests` drives the close itself; this is the whole path,
//! from the signal to the edge being told and the process exiting 0. Up to
//! v0.21.0 SIGTERM killed the relay with every connection open, and each edge
//! found out at its 25 s idle timeout. A relay that is killed closes nothing,
//! and `server::reset_tests` drives what its restart tells the edge instead;
//! here it is the binary, keyed by the node secret in its config file. Either
//! way an edge is back at once, before the manager has sent the started relay
//! its tunnels' tokens again, and `session::held_bind_tests` drives what a
//! strict relay does with its bind; here is only that the binary holds it when
//! a manager is to send the tokens, after a stop and after a kill.

#![cfg(unix)]

use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::{ClientConfig, ConnectionError, Endpoint, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use bilbycast_relay::protocol::{
    ALPN_RELAY, CLOSE_SHUTTING_DOWN, EdgeMessage, RELAY_SHUTTING_DOWN, RelayMessage,
    TunnelDirection, TunnelProtocol, read_message, write_message,
};

/// The relay makes its own certificate when it is given none.
#[derive(Debug)]
struct AnyCert;

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        bilbycast_relay::tls::crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// An edge's endpoint.
fn edge() -> Endpoint {
    client(ALPN_RELAY)
}

/// A QUIC client endpoint speaking `alpn`.
fn client(alpn: &[u8]) -> Endpoint {
    let mut crypto = bilbycast_relay::tls::client_config_builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![alpn.to_vec()];
    let config = ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
    ));
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    endpoint
}

/// The relay's process, killed if a test leaves it running.
struct Relay(Child);

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Relay {
    /// The relay binary with `config`, run in `dir`, once its REST API on
    /// `api` takes connections. The relay listens for a stop before it binds
    /// anything, so a relay that answers there is one that hears SIGTERM.
    fn start(dir: &std::path::Path, config: &serde_json::Value, api: std::net::SocketAddr) -> Self {
        let path = dir.join("relay.json");
        std::fs::write(&path, config.to_string()).unwrap();
        let mut relay = Relay(
            Command::new(env!("CARGO_BIN_EXE_bilbycast-relay"))
                .arg("--config")
                .arg(&path)
                .current_dir(dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let until = Instant::now() + Duration::from_secs(20);
        while std::net::TcpStream::connect(api).is_err() {
            if let Some(status) = relay.0.try_wait().unwrap() {
                panic!("the relay did not start: {status}");
            }
            assert!(Instant::now() < until, "the relay did not listen");
            std::thread::sleep(Duration::from_millis(20));
        }
        relay
    }

    /// Send the process `signal`.
    fn signal(&self, signal: &str) {
        let pid = self.0.id().to_string();
        assert!(Command::new("kill").args([signal, &pid]).status().unwrap().success());
    }

    /// The process's exit, by `until`.
    fn exits_by(&mut self, until: Instant) -> std::process::ExitStatus {
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < until, "the relay did not exit in time");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[tokio::test]
async fn sigterm_closes_every_edge_connection_and_exits_0() {
    let (quic, api) = free_ports();
    let dir = tempfile::tempdir().unwrap();
    let config = serde_json::json!({
        "quic_addrs": [quic.to_string()],
        "api_addrs": [api.to_string()],
        "udp_relay_enabled": false,
    });
    let mut relay = Relay::start(dir.path(), &config, api);

    // One dial, which quinn sends again until the relay is there: a dial given
    // up would be left on the relay half made, which it waits on at its stop for
    // up to `GRACE`.
    let endpoint = edge();
    let conn = tokio::time::timeout(Duration::from_secs(20), endpoint.connect(quic, "relay").unwrap())
        .await
        .expect("the relay did not answer")
        .unwrap();
    confirmed(&conn).await;

    let pid = relay.0.id().to_string();
    let killed = Instant::now();
    assert!(Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
    let why = tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("the edge was not told that the relay stops");
    match why {
        ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, VarInt::from_u32(CLOSE_SHUTTING_DOWN));
            assert_eq!(&close.reason[..], RELAY_SHUTTING_DOWN);
        }
        other => panic!("{other:?}"),
    }
    // Within the grace, and well within it with nothing half made: the closed
    // connection is drained in a few round trips.
    let by = killed + bilbycast_relay::shutdown::GRACE + Duration::from_millis(1500);
    let status = tokio::task::spawn_blocking(move || relay.exits_by(by)).await.unwrap();
    assert!(status.success(), "{status}");
}

/// Until the relay has finished the handshake, which it tells the client with
/// a HANDSHAKE_DONE frame. `connect` returns once the client's half is done, a
/// round trip earlier, and a stop in that gap closes the half-made connection
/// at the handshake level, where an application's close code cannot go yet:
/// the client is told `APPLICATION_ERROR`, not `CLOSE_SHUTTING_DOWN`. A relay
/// killed in that gap and started again cannot reset the connection either: a
/// client still in its handshake repeats handshake packets, and only a packet
/// sent after it draws a reset (RFC 9000 §10.3).
async fn confirmed(conn: &quinn::Connection) {
    let until = Instant::now() + Duration::from_secs(5);
    while conn.stats().frame_rx.handshake_done == 0 {
        assert!(Instant::now() < until, "the relay did not finish the handshake");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A free loopback UDP port and a free loopback TCP port.
fn free_ports() -> (std::net::SocketAddr, std::net::SocketAddr) {
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    (udp, tcp)
}

/// A relay that was killed — no close reaches its edges — and is started again
/// with the node secret in its config file ends each edge's connection at the
/// edge's first packet to it, with a stateless reset, so the edge connects
/// again at once (`server::EndpointKeys`). The manager link need not be
/// enabled: the secret is what keys it. Up to v0.21.0 the restarted relay drew
/// new keys and dropped the packet unanswered, and the edge waited out its
/// 25 s idle timeout.
#[tokio::test]
async fn a_relay_killed_and_restarted_resets_every_edge_connection() {
    let (quic, api) = free_ports();
    let dir = tempfile::tempdir().unwrap();
    let config = serde_json::json!({
        "quic_addrs": [quic.to_string()],
        "api_addrs": [api.to_string()],
        "udp_relay_enabled": false,
        "manager": {
            "enabled": false,
            "urls": [],
            "node_id": "relay-1",
            "node_secret": "a-secret-the-manager-issued",
        },
    });
    let mut relay = Relay::start(dir.path(), &config, api);
    let endpoint = edge();
    let conn = tokio::time::timeout(Duration::from_secs(20), endpoint.connect(quic, "relay").unwrap())
        .await
        .expect("the relay did not answer")
        .unwrap();
    confirmed(&conn).await;

    relay.signal("-KILL");
    let killed = relay.exits_by(Instant::now() + Duration::from_secs(5));
    assert!(!killed.success(), "{killed}");
    let _restarted = Relay::start(dir.path(), &config, api);

    let restarted = Instant::now();
    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(b"anyone there?").await.unwrap();
    let why = tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("the edge's connection outlived the relay that held it");
    assert!(matches!(why, ConnectionError::Reset), "{why:?}");
    assert!(restarted.elapsed() < Duration::from_secs(5));
}

/// The distribution ingest's endpoint is keyed by the node secret too, for its
/// own address: a QUIC ES ingest connection through a relay that was killed
/// and started again is reset at its next packet.
#[cfg(feature = "viewer-distribution")]
#[tokio::test]
async fn a_relay_killed_and_restarted_resets_every_distribution_ingest_connection() {
    use bilbycast_relay::distribution::ingest::{ALPN_DISTRIBUTION, IngestHello, encode_hello};

    let (quic, api) = free_ports();
    let (ingest, http) = free_ports();
    let dir = tempfile::tempdir().unwrap();
    let config = serde_json::json!({
        "quic_addrs": [quic.to_string()],
        "api_addrs": [api.to_string()],
        "udp_relay_enabled": false,
        "manager": {
            "enabled": false,
            "urls": [],
            "node_id": "relay-1",
            "node_secret": "a-secret-the-manager-issued",
        },
        "distribution": {
            "enabled": true,
            "http_addrs": [http.to_string()],
            "ingest_addrs": [ingest.to_string()],
            "origin_storage_dir": dir.path().join("origin").display().to_string(),
            "require_ingest_token": false,
        },
    });
    let distributing = |relay: &mut Relay| {
        let until = Instant::now() + Duration::from_secs(20);
        while std::net::TcpStream::connect(http).is_err() {
            assert!(relay.0.try_wait().unwrap().is_none(), "the relay exited");
            assert!(Instant::now() < until, "distribution did not listen");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let mut relay = Relay::start(dir.path(), &config, api);
    distributing(&mut relay);
    let endpoint = client(ALPN_DISTRIBUTION);
    let conn = tokio::time::timeout(
        Duration::from_secs(20),
        endpoint.connect(ingest, "bilbycast-distribution").unwrap(),
    )
    .await
    .expect("the ingest did not answer")
    .unwrap();
    confirmed(&conn).await;
    let mut uni = conn.open_uni().await.unwrap();
    let hello = IngestHello { v: 1, stream: "show".into(), token: None, has_audio: false };
    uni.write_all(&encode_hello(&hello)).await.unwrap();

    relay.signal("-KILL");
    let killed = relay.exits_by(Instant::now() + Duration::from_secs(5));
    assert!(!killed.success(), "{killed}");
    let mut restarted = Relay::start(dir.path(), &config, api);
    distributing(&mut restarted);

    let since = Instant::now();
    uni.write_all(&[0xff]).await.unwrap();
    let why = tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("the ingest's connection outlived the relay that held it");
    assert!(matches!(why, ConnectionError::Reset), "{why:?}");
    assert!(since.elapsed() < Duration::from_secs(5));
}

/// With viewer distribution on, SIGTERM also closes each QUIC ES ingest
/// connection with `CLOSE_SHUTTING_DOWN`, and the relay still exits 0 inside
/// the same bound. Up to v0.21.0 distribution was left to the process's exit,
/// and an ingest client waited out its 25 s idle timeout.
#[cfg(feature = "viewer-distribution")]
#[tokio::test]
async fn sigterm_closes_every_distribution_ingest_connection_and_exits_0() {
    use bilbycast_relay::distribution::ingest::{ALPN_DISTRIBUTION, IngestHello, encode_hello};

    let (quic, api) = free_ports();
    let (ingest, http) = free_ports();
    let dir = tempfile::tempdir().unwrap();
    let config = serde_json::json!({
        "quic_addrs": [quic.to_string()],
        "api_addrs": [api.to_string()],
        "udp_relay_enabled": false,
        "distribution": {
            "enabled": true,
            "http_addrs": [http.to_string()],
            "ingest_addrs": [ingest.to_string()],
            "origin_storage_dir": dir.path().join("origin").display().to_string(),
            "require_ingest_token": false,
        },
    });
    let mut relay = Relay::start(dir.path(), &config, api);
    let until = Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect(http).is_err() {
        assert!(Instant::now() < until, "distribution did not listen");
        std::thread::sleep(Duration::from_millis(20));
    }
    let endpoint = client(ALPN_DISTRIBUTION);
    let conn = tokio::time::timeout(
        Duration::from_secs(20),
        endpoint.connect(ingest, "bilbycast-distribution").unwrap(),
    )
    .await
    .expect("the ingest did not answer")
    .unwrap();
    confirmed(&conn).await;
    let mut uni = conn.open_uni().await.unwrap();
    let hello = IngestHello { v: 1, stream: "show".into(), token: None, has_audio: false };
    uni.write_all(&encode_hello(&hello)).await.unwrap();

    let stopped = Instant::now();
    relay.signal("-TERM");
    let why = tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("the ingest was not told that the relay stops");
    match why {
        ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, VarInt::from_u32(CLOSE_SHUTTING_DOWN));
            assert_eq!(&close.reason[..], RELAY_SHUTTING_DOWN);
        }
        other => panic!("{other:?}"),
    }
    let by = stopped + bilbycast_relay::shutdown::GRACE + Duration::from_millis(1500);
    let status = tokio::task::spawn_blocking(move || relay.exits_by(by)).await.unwrap();
    assert!(status.success(), "{status}");
}

/// A relay with `require_bind_auth` that a manager is to send its tokens holds
/// a bind it has no tokens for, where one with no manager refuses it at once:
/// the bind goes unanswered while the ping after it is answered.
#[tokio::test]
async fn a_strict_relay_holds_a_bind_until_its_manager_sends_the_tokens() {
    // A manager nobody answers at, so no tokens come during the test.
    let manager = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    for (with_manager, first) in [(false, "tunnel_down"), (true, "pong")] {
        let (quic, api) = free_ports();
        let dir = tempfile::tempdir().unwrap();
        let mut config = serde_json::json!({
            "quic_addrs": [quic.to_string()],
            "api_addrs": [api.to_string()],
            "udp_relay_enabled": false,
            "require_bind_auth": true,
        });
        if with_manager {
            config["manager"] = serde_json::json!({
                "enabled": true,
                "urls": [format!("wss://{manager}/ws/node")],
                "registration_token": "a registration token",
            });
        }
        let _relay = Relay::start(dir.path(), &config, api);

        let endpoint = edge();
        let conn = tokio::time::timeout(Duration::from_secs(20), endpoint.connect(quic, "relay").unwrap())
            .await
            .expect("the relay did not answer")
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let bind = EdgeMessage::TunnelBind {
            tunnel_id: uuid::Uuid::new_v4(),
            direction: TunnelDirection::Egress,
            protocol: TunnelProtocol::Udp,
            bind_token: Some("a bind token".into()),
        };
        write_message(&mut send, &bind).await.unwrap();
        write_message(&mut send, &EdgeMessage::Ping).await.unwrap();
        let answer: RelayMessage = tokio::time::timeout(Duration::from_secs(5), read_message(&mut recv))
            .await
            .expect("no answer")
            .unwrap();
        let answer = serde_json::to_value(&answer).unwrap();
        assert_eq!(answer["type"], first, "with a manager: {with_manager}: {answer}");
    }
}

/// Both at once, on the binary: a strict relay with a manager to send its
/// tokens and a node secret in its config file is killed and started again.
/// The edge's connection from before is reset at its next packet, and the bind
/// it makes on its next connection, back before any token could have come, is
/// held rather than refused: `main` opens the hold at every start, a start
/// after a kill included, and derives the keys from the config file, both
/// before the QUIC listener is up.
#[tokio::test]
async fn a_strict_relay_killed_and_restarted_resets_its_edges_and_holds_their_binds() {
    // A manager nobody answers at, so no tokens come during the test.
    let manager = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let (quic, api) = free_ports();
    let dir = tempfile::tempdir().unwrap();
    let config = serde_json::json!({
        "quic_addrs": [quic.to_string()],
        "api_addrs": [api.to_string()],
        "udp_relay_enabled": false,
        "require_bind_auth": true,
        "manager": {
            "enabled": true,
            "urls": [format!("wss://{manager}/ws/node")],
            "node_id": "relay-1",
            "node_secret": "a-secret-the-manager-issued",
        },
    });
    let mut relay = Relay::start(dir.path(), &config, api);
    let endpoint = edge();
    let dial = endpoint.connect(quic, "relay").unwrap();
    let conn = tokio::time::timeout(Duration::from_secs(20), dial)
        .await
        .expect("the relay did not answer")
        .unwrap();
    confirmed(&conn).await;

    relay.signal("-KILL");
    let killed = relay.exits_by(Instant::now() + Duration::from_secs(5));
    assert!(!killed.success(), "{killed}");
    let _restarted = Relay::start(dir.path(), &config, api);

    let (mut send, _recv) = conn.open_bi().await.unwrap();
    send.write_all(b"anyone there?").await.unwrap();
    let why = tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("the edge's connection outlived the relay that held it");
    assert!(matches!(why, ConnectionError::Reset), "{why:?}");

    let dial = endpoint.connect(quic, "relay").unwrap();
    let conn = tokio::time::timeout(Duration::from_secs(20), dial)
        .await
        .expect("the restarted relay did not answer")
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let bind = EdgeMessage::TunnelBind {
        tunnel_id: uuid::Uuid::new_v4(),
        direction: TunnelDirection::Egress,
        protocol: TunnelProtocol::Udp,
        bind_token: Some("a bind token".into()),
    };
    write_message(&mut send, &bind).await.unwrap();
    write_message(&mut send, &EdgeMessage::Ping).await.unwrap();
    let answer: RelayMessage = tokio::time::timeout(Duration::from_secs(5), read_message(&mut recv))
        .await
        .expect("no answer")
        .unwrap();
    let answer = serde_json::to_value(&answer).unwrap();
    assert_eq!(answer["type"], "pong", "{answer}");
}
