// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The relay binary stopped as systemd stops it, with SIGTERM
//! (`packaging/bilbycast-relay.service`).
//!
//! `server::shutdown_tests` drives the close itself; this is the whole path,
//! from the signal to the edge being told and the process exiting 0. Up to
//! v0.21.0 SIGTERM killed the relay with every connection open, and each edge
//! found out at its 25 s idle timeout.

#![cfg(unix)]

use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::{ClientConfig, ConnectionError, Endpoint, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use bilbycast_relay::protocol::{ALPN_RELAY, CLOSE_SHUTTING_DOWN, RELAY_SHUTTING_DOWN};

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
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// An edge's endpoint.
fn edge() -> Endpoint {
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyCert))
    .with_no_client_auth();
    crypto.alpn_protocols = vec![ALPN_RELAY.to_vec()];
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
    let quic = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let api = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut relay = Relay(
        Command::new(env!("CARGO_BIN_EXE_bilbycast-relay"))
            .args(["--quic-addrs", &quic.to_string(), "--api-addrs", &api.to_string(), "--no-udp-relay"])
            .current_dir(dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    // The relay listens for a stop before it binds anything, so an edge that
    // reaches it is one whose relay hears SIGTERM. One dial, which quinn sends
    // again until the relay is there: a dial given up would be left on the relay
    // half made, which it waits on at its stop for up to `GRACE`.
    let until = Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect(api).is_err() {
        if let Some(status) = relay.0.try_wait().unwrap() {
            panic!("the relay did not start: {status}");
        }
        assert!(Instant::now() < until, "the relay did not listen");
        std::thread::sleep(Duration::from_millis(20));
    }
    let endpoint = edge();
    let conn = tokio::time::timeout(Duration::from_secs(20), endpoint.connect(quic, "relay").unwrap())
        .await
        .expect("the relay did not answer")
        .unwrap();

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
