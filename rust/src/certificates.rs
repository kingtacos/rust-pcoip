//! Broker-provided encryption certificate parsing. Certificate input must arrive
//! through an authenticated broker transport; parsing alone establishes no trust.
use crate::{Error, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use der::{Decode, DecodePem, Encode};
use rsa::{RsaPublicKey, pkcs8::DecodePublicKey, traits::PublicKeyParts};
use x509_cert::Certificate;

pub fn encryption_key(certificate: &str) -> Result<RsaPublicKey> {
    if certificate.len() > 64 * 1024 {
        return Err(Error::Limit);
    }
    let parsed = if certificate
        .trim_start()
        .starts_with("-----BEGIN CERTIFICATE-----")
    {
        Certificate::from_pem(certificate)
            .map_err(|_| Error::Invalid("invalid session certificate PEM"))?
    } else {
        let compact: String = certificate
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = STANDARD
            .decode(compact)
            .map_err(|_| Error::Invalid("invalid session certificate encoding"))?;
        Certificate::from_der(&der)
            .map_err(|_| Error::Invalid("invalid session certificate DER"))?
    };
    let spki = parsed
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| Error::Invalid("invalid session public key"))?;
    let key = RsaPublicKey::from_public_key_der(&spki)
        .map_err(|_| Error::Invalid("session encryption requires an RSA certificate"))?;
    if !(2048..=8192).contains(&key.n().bits()) {
        return Err(Error::Invalid("unsupported session RSA key size"));
    }
    Ok(key)
}
