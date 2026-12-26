//! Janus/SCS connection tags recovered from ARM64 0x47c80 and 0x48828.
use crate::{Error, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

/// Secrets deliberately have no Debug implementation.
pub struct JanusIdentity {
    pub session_id: [u8; 8],
    pub signaling_tag: Zeroizing<String>,
    pub first_key: Zeroizing<[u8; 32]>,
    pub second_key: Zeroizing<[u8; 32]>,
    pub scramble: Zeroizing<[u8; 32]>,
    pub flags: u16,
    /// Native SCS1 peers without the Janus magic use the compatibility path.
    pub janus_compatible: bool,
}

impl JanusIdentity {
    pub fn parse(tag: &str) -> Result<Self> {
        if !tag.is_ascii() || tag.len() < 104 || tag.len() > 128 || !tag.starts_with("SCS") {
            return Err(Error::Invalid("invalid SCS connection tag"));
        }
        let first = Zeroizing::new(STANDARD.decode(&tag[4..48]).map_err(|_| Error::Crypto)?);
        let second = Zeroizing::new(STANDARD.decode(&tag[48..92]).map_err(|_| Error::Crypto)?);
        if first.len() != 33 || second.len() != 33 {
            return Err(Error::Invalid("invalid SCS key length"));
        }
        // Native 0x47c80 decodes these 12 characters into a 9-byte buffer and
        // keeps the first 8 bytes. Real tags (captured official session) carry
        // no '=' padding here, so the decode is 9 bytes.
        let decoded = Zeroizing::new(STANDARD.decode(&tag[92..104]).map_err(|_| Error::Crypto)?);
        if !(8..=9).contains(&decoded.len()) {
            return Err(Error::Invalid("invalid SCS session ID"));
        }
        let session_id: [u8; 8] = decoded[..8].try_into().unwrap();
        let raw_flags = u16::from_le_bytes([first[32], second[32]]);
        let janus_compatible = !tag.starts_with("SCS1") || raw_flags & 0xffc0 == 0x5a80;
        let mut scramble = Zeroizing::new([0; 32]);
        scramble[..16].copy_from_slice(&second[16..32]);
        scramble[16..].copy_from_slice(&first[16..32]);
        Ok(Self {
            session_id,
            signaling_tag: Zeroizing::new(tag[92..104].to_owned()),
            first_key: Zeroizing::new(first[..32].try_into().unwrap()),
            second_key: Zeroizing::new(second[..32].try_into().unwrap()),
            scramble,
            flags: if janus_compatible {
                raw_flags & 0xa57f
            } else {
                0
            },
            janus_compatible,
        })
    }
}
