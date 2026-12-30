// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The TLS crypto provider every connection of the relay's and the portal's
//! uses, and the certificates the relay makes for itself. The provider is
//! named rather than left to rustls's process default: rustls 0.23.49
//! deprecates the config builders that read that default.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier};

/// aws-lc-rs, whose first choice of key exchange is X25519MLKEM768: X25519 and
/// the post-quantum ML-KEM together, so that a link recorded today stays closed
/// to whoever can break elliptic curves later. The peer has to offer it too: an
/// edge from before the move (bilbycast-edge#251) meets the relay on an elliptic
/// curve alone, while a manager that terminates its own TLS offered it already.
///
/// Its key share makes a ClientHello about 1.2 KB larger than ring's was, so a
/// QUIC client's first flight is two datagrams, where one held it.
pub fn crypto_provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// What `ClientConfig::builder()` gave: rustls's default protocol versions, on
/// [`crypto_provider`].
pub fn client_config_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default protocol versions")
}

/// [`client_config_builder`] for a server.
pub fn server_config_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default protocol versions")
}

/// The public authorities the relay and the portal trust: the webpki roots, so
/// a host with an empty `/etc/ssl/certs` reaches the manager too.
pub fn webpki_root_store() -> rustls::RootCertStore {
    rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
}

/// A self-signed certificate for `names` on a P-256 key. rcgen picks the key by
/// default, and 0.14.12 moved that from P-256 to P-384, which an
/// older client that lists the signatures it takes may not accept.
pub fn self_signed_cert(names: Vec<String>) -> Result<rcgen::CertifiedKey<rcgen::KeyPair>, rcgen::Error> {
    let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = rcgen::CertificateParams::new(names)?.self_signed(&signing_key)?;
    Ok(rcgen::CertifiedKey { cert, signing_key })
}
