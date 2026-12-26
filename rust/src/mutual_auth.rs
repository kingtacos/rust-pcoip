//! Desktop session mutual-authentication cryptography recovered from the ARM64 core.
//! Peer identity and VERSION signatures must be checked by the session handshake.
use crate::{Error, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use p256::{
    PublicKey, SecretKey,
    ecdh::diffie_hellman,
    elliptic_curve::sec1::ToEncodedPoint,
    pkcs8::{DecodePublicKey, EncodePublicKey, LineEnding},
};
use rand::{CryptoRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

pub struct MutualAuthentication {
    secret: SecretKey,
    salt: Zeroizing<[u8; 16]>,
    connect_tag: Zeroizing<String>,
}
impl MutualAuthentication {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R, connect_tag: &str) -> Result<Self> {
        let mut salt = [0; 16];
        rng.fill_bytes(&mut salt);
        Self::with_key(SecretKey::random(rng), connect_tag, salt)
    }
    pub fn with_key(secret: SecretKey, connect_tag: &str, salt: [u8; 16]) -> Result<Self> {
        if connect_tag.is_empty() || connect_tag.len() > 4096 {
            return Err(Error::Invalid("invalid mutual-authentication connect tag"));
        }
        Ok(Self {
            secret,
            salt: Zeroizing::new(salt),
            connect_tag: Zeroizing::new(connect_tag.to_owned()),
        })
    }
    pub fn public_key_pem(&self) -> Result<String> {
        self.secret
            .public_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|_| Error::Crypto)
    }
    /// Validate the modern SECURITY signed_nonce and return the negotiated key.
    /// Evidence: Core 0x451e2c/0x452e38. Bind the raw session ID and both
    /// uncompressed SEC1 public points, ordered lexicographically.
    pub fn verify_peer(
        &self,
        peer_public_key: &str,
        peer_salt: &str,
        session_id: &[u8; 8],
        token: &str,
    ) -> Result<Zeroizing<[u8; 32]>> {
        let key = self.derive_key(peer_public_key, peer_salt)?;
        let peer = parse_peer_key(peer_public_key)?;
        let peer_salt: [u8; 16] = STANDARD
            .decode(peer_salt)
            .map_err(|_| Error::Invalid("invalid peer salt"))?
            .try_into()
            .map_err(|_| Error::Invalid("invalid peer salt length"))?;
        let xor_salt = std::array::from_fn(|i| self.salt[i] ^ peer_salt[i]);
        let own_point = self.secret.public_key().to_encoded_point(false);
        let peer_point = peer.to_encoded_point(false);
        let expected = verification_token(
            &key,
            &xor_salt,
            session_id,
            own_point.as_bytes(),
            peer_point.as_bytes(),
        )?;
        if token.len() > 128 {
            return Err(Error::Limit);
        }
        let received = STANDARD
            .decode(token)
            .map_err(|_| Error::Invalid("invalid peer verification token"))?;
        let expected = STANDARD.decode(&expected).map_err(|_| Error::Crypto)?;
        if received.len() != 32
            || received
                .iter()
                .zip(expected)
                .fold(0u8, |d, (a, b)| d | (a ^ b))
                != 0
        {
            return Err(Error::Crypto);
        }
        Ok(key)
    }
    pub fn salt_base64(&self) -> String {
        STANDARD.encode(*self.salt)
    }
    /// Evidence: Core 0x45190c (P-256), 0x453f1c (ECDH), 0x4527bc (KDF).
    pub fn derive_key(
        &self,
        peer_public_key_pem: &str,
        peer_salt_base64: &str,
    ) -> Result<Zeroizing<[u8; 32]>> {
        if peer_public_key_pem.len() > 4096 || peer_salt_base64.len() > 128 {
            return Err(Error::Limit);
        }
        let peer = parse_peer_key(peer_public_key_pem)?;
        let peer_salt: [u8; 16] = STANDARD
            .decode(peer_salt_base64)
            .map_err(|_| Error::Invalid("invalid peer salt encoding"))?
            .try_into()
            .map_err(|_| Error::Invalid("invalid peer salt length"))?;
        let shared = diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
        let shared_bytes: &[u8; 32] = shared.raw_secret_bytes().as_ref();
        derive_from_shared_secret(shared_bytes, &self.connect_tag, &self.salt, &peer_salt)
    }
}
/// PBKDF2-HMAC-SHA256(shared_secret || connect_tag || xor_salt, xor_salt,
/// 10,000 iterations), producing 32 bytes. This is not HKDF.
pub fn derive_from_shared_secret(
    shared: &[u8; 32],
    connect_tag: &str,
    local_salt: &[u8; 16],
    peer_salt: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>> {
    if connect_tag.is_empty() || connect_tag.len() > 4096 {
        return Err(Error::Invalid("invalid mutual-authentication connect tag"));
    }
    let salt: [u8; 16] = std::array::from_fn(|i| local_salt[i] ^ peer_salt[i]);
    let mut password = Zeroizing::new(Vec::with_capacity(48 + connect_tag.len()));
    password.extend_from_slice(shared);
    password.extend_from_slice(connect_tag.as_bytes());
    password.extend_from_slice(&salt);
    let mut key = Zeroizing::new([0; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(&password, &salt, 10000, key.as_mut());
    Ok(key)
}

/// Normalize whitespace altered by XML attribute parsing before decoding SPKI.
/// Native sanitization helper: Core 0x45424c.
fn parse_peer_key(pem: &str) -> Result<PublicKey> {
    if pem.len() > 4096 {
        return Err(Error::Limit);
    }
    let body = pem
        .trim()
        .strip_prefix("-----BEGIN PUBLIC KEY-----")
        .and_then(|v| v.strip_suffix("-----END PUBLIC KEY-----"))
        .ok_or(Error::Invalid("invalid peer public key envelope"))?;
    let encoded: Vec<u8> = body.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let der = STANDARD
        .decode(encoded)
        .map_err(|_| Error::Invalid("invalid peer public key encoding"))?;
    PublicKey::from_public_key_der(&der)
        .map_err(|_| Error::Invalid("invalid peer P-256 public key"))
}
pub fn verification_token(
    key: &[u8; 32],
    xor_salt: &[u8; 16],
    session_id: &[u8; 8],
    own_point: &[u8],
    peer_point: &[u8],
) -> Result<String> {
    use sha2::Digest;
    if session_id == &[0; 8] || own_point.len() != 65 || peer_point.len() != 65 {
        return Err(Error::Invalid("invalid verification token identity"));
    }
    PublicKey::from_sec1_bytes(own_point)
        .map_err(|_| Error::Invalid("invalid local public point"))?;
    PublicKey::from_sec1_bytes(peer_point)
        .map_err(|_| Error::Invalid("invalid peer public point"))?;
    let (first, second) = if own_point <= peer_point {
        (own_point, peer_point)
    } else {
        (peer_point, own_point)
    };
    let mut plaintext = Zeroizing::new(Vec::with_capacity(138));
    plaintext.extend_from_slice(session_id);
    plaintext.extend_from_slice(first);
    plaintext.extend_from_slice(second);
    let encrypted = crate::crypto::seal_with_iv(key, xor_salt, &plaintext)?;
    Ok(STANDARD.encode(Sha256::digest(encrypted)))
}
