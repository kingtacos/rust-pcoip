//! Native macOS wire identity reconstructed from the supplied 26.05.5 artifacts.
//! Local app branding/build version remains Rust; wire values use this profile.
use crate::{Error, Result};
use serde_json::Value;
use std::sync::OnceLock;

pub fn profile() -> &'static Value {
    static PROFILE: OnceLock<Value> = OnceLock::new();
    PROFILE.get_or_init(|| {
        serde_json::from_str(include_str!("../../native/client-profile.json"))
            .expect("valid bundled client profile")
    })
}
pub fn text(name: &str) -> &'static str {
    profile()[name].as_str().expect("client profile string")
}
/// Install before reqwest constructs a client, preserving its native CA loader.
/// This fixes supported suite selection, not wolfSSL fingerprint equivalence.
pub fn install_broker_tls_provider() -> Result<()> {
    use rustls::{CipherSuite, crypto::CryptoProvider};
    let allowed = |suite: &rustls::SupportedCipherSuite| {
        matches!(
            suite.suite(),
            CipherSuite::TLS13_AES_256_GCM_SHA384
                | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        )
    };
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites.retain(allowed);
    let _ = provider.install_default();
    let selected =
        CryptoProvider::get_default().ok_or(Error::Invalid("cannot configure broker TLS"))?;
    if selected.cipher_suites.len() != 3 || !selected.cipher_suites.iter().all(allowed) {
        return Err(Error::Invalid(
            "broker TLS provider does not match the configured compatibility profile",
        ));
    }
    Ok(())
}
