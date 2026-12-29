// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The TLS crypto provider every connection of the relay's and the portal's
//! uses, and the certificates the relay makes for itself. The provider is
//! named rather than left to rustls's process default: rustls 0.23.49
//! deprecates the config builders that read that default.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier};

/// ring.
///
/// rustls 0.23.48 deprecates it for having no post-quantum key exchange. The
/// relay stays on it because the provider rustls recommends, aws-lc-rs, would be
/// a second crypto library in a build that has only ring, and its key exchange
/// makes every ClientHello on the tunnels about 1.2 KB larger. That is a change
/// to make for itself, with the edge.
///
/// ring's own first choice moved from X25519 to P-384 in 0.23.48, and from
/// 0.23.49 a server takes P-384 from any client that lists it. Every mix of
/// releases still connects; an older client reaching a newer server is asked
/// for a second key share, one more round trip.
#[allow(deprecated)]
pub fn crypto_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// What `ClientConfig::builder()` gave: rustls's default protocol versions, on
/// [`crypto_provider`].
pub fn client_config_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
}

/// [`client_config_builder`] for a server.
pub fn server_config_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
}

/// A self-signed certificate for `names` on a P-256 key. rcgen picks the key by
/// default, and 0.14.12 moved that from P-256 to P-384, which an
/// older client that lists the signatures it takes may not accept.
pub fn self_signed_cert(names: Vec<String>) -> Result<rcgen::CertifiedKey<rcgen::KeyPair>, rcgen::Error> {
    let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = rcgen::CertificateParams::new(names)?.self_signed(&signing_key)?;
    Ok(rcgen::CertifiedKey { cert, signing_key })
}
