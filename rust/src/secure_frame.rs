//! Framing for binary SSIG data written to the secure channel.
//! Evidence: PCoIPCore ARM64 tera_mgmt_schan_send at 0x12afc4.
use crate::{Error, Result};
pub const MAX_APDU: usize = 4096;
pub fn encode(apdu: &[u8]) -> Result<Vec<u8>> {
    if !apdu.starts_with(b"ssig") {
        return Err(Error::Invalid("not a binary SSIG message"));
    }
    if apdu.len() > MAX_APDU {
        return Err(Error::Limit);
    }
    let mut result = Vec::with_capacity(8 + apdu.len());
    result.extend_from_slice(&[0; 4]);
    result.extend_from_slice(&(apdu.len() as u32).to_be_bytes());
    result.extend_from_slice(apdu);
    Ok(result)
}
/// Returns None for an incomplete frame and the consumed byte count otherwise.
/// XML session messages use their HTTP content length, not this binary framing.
pub fn decode(bytes: &[u8]) -> Result<Option<(&[u8], usize)>> {
    if bytes.len() < 8 {
        return Ok(None);
    }
    if bytes[..4] != [0; 4] {
        return Err(Error::Invalid("unexpected secure binary frame prefix"));
    }
    let length = u32::from_be_bytes(bytes[4..8].try_into().unwrap()) as usize;
    if length > MAX_APDU {
        return Err(Error::Limit);
    }
    if length < 12 {
        return Err(Error::Invalid("short SSIG APDU"));
    }
    if bytes.len() < 8 + length {
        return Ok(None);
    }
    let apdu = &bytes[8..8 + length];
    if !apdu.starts_with(b"ssig") {
        return Err(Error::Invalid("missing SSIG frame payload"));
    }
    Ok(Some((apdu, 8 + length)))
}
