//! Broker V2.2 encrypted blobs: 16-byte IV || AES-256-GCM ciphertext || 16-byte tag.
//! The AES key is wrapped with RSA PKCS#1 v1.5 (wolfSSL padding enum value 0).
//! Evidence: BrokerClient ARM64 0x17d0c8, 0x17d3b4, 0x17dbcc, 0x67288.
use crate::{Error, Result};
use aes::Aes256;
use aes_gcm::{
    AesGcm, KeyInit, Nonce,
    aead::{Aead, consts::U16},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rand::{CryptoRng, RngCore};
use rsa::{Pkcs1v15Encrypt, RsaPublicKey, pkcs1::DecodeRsaPublicKey, pkcs8::DecodePublicKey};
use zeroize::Zeroizing;

type BrokerAesGcm = AesGcm<Aes256, U16>;
pub const IV_LENGTH: usize = 16;
pub const TAG_LENGTH: usize = 16;

pub struct Envelope {
    pub authentication_blob: Zeroizing<String>,
    pub session_encryption_key: Zeroizing<String>,
    key: Zeroizing<[u8; 32]>,
}
impl Envelope {
    /// Retain the AES key for encrypted broker responses and subsequent PSDP
    /// exchange. The key is zeroized when the authentication envelope is dropped.
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }
}
// No Debug on this type: ciphertext and wrapped session keys should not enter logs.
pub fn seal_with_iv(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = BrokerAesGcm::new_from_slice(key).map_err(|_| Error::Crypto)?;
    let encrypted = cipher
        .encrypt(Nonce::<U16>::from_slice(iv), plaintext)
        .map_err(|_| Error::Crypto)?;
    let mut out = Vec::with_capacity(16 + encrypted.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(&encrypted);
    Ok(out)
}
pub fn open(key: &[u8; 32], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < IV_LENGTH + TAG_LENGTH {
        return Err(Error::Truncated);
    }
    let cipher = BrokerAesGcm::new_from_slice(key).map_err(|_| Error::Crypto)?;
    let clear = cipher
        .decrypt(Nonce::<U16>::from_slice(&blob[..16]), &blob[16..])
        .map_err(|_| Error::Crypto)?;
    Ok(Zeroizing::new(clear))
}
pub fn seal<R: RngCore + CryptoRng>(
    rng: &mut R,
    public_key: &RsaPublicKey,
    plaintext: &[u8],
) -> Result<Envelope> {
    let mut key = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(key.as_mut());
    seal_with_key(rng, public_key, &key, plaintext)
}

/// The native broker retains its AES DEK across password and dialog steps.
/// Each request still has a fresh IV and a freshly randomized RSA wrapping.
pub fn seal_with_key<R: RngCore + CryptoRng>(
    rng: &mut R,
    public_key: &RsaPublicKey,
    key: &[u8; 32],
    plaintext: &[u8],
) -> Result<Envelope> {
    let key = Zeroizing::new(*key);
    let mut iv = [0u8; 16];
    rng.fill_bytes(&mut iv);
    let blob = seal_with_iv(&key, &iv, plaintext)?;
    let wrapped = public_key
        .encrypt(rng, Pkcs1v15Encrypt, key.as_ref())
        .map_err(|_| Error::Crypto)?;
    Ok(Envelope {
        authentication_blob: Zeroizing::new(STANDARD.encode(blob)),
        session_encryption_key: Zeroizing::new(STANDARD.encode(wrapped)),
        key,
    })
}
pub fn parse_public_key(pem: &str) -> Result<RsaPublicKey> {
    RsaPublicKey::from_public_key_pem(pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
        .map_err(|_| Error::Invalid("invalid RSA public key PEM"))
}
