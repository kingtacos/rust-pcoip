//! Sixteen-byte subheader recovered at link/IP frame offsets 0x24–0x33.
//! Evidence: PCoIPCore ARM64 0x1247f0 and 0x124908.
//! Field semantics are deliberately unspecified until the transport is recovered.
//! This is not yet a complete IP frame or a PCoIP UDP packet.
use crate::{Error, Result};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataHeader {
    pub bytes: [u8; 4],
    pub words: [u16; 2],
    pub dwords: [u32; 2],
}
impl DataHeader {
    pub const LENGTH: usize = 16;
    pub fn encode(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..4].copy_from_slice(&self.bytes);
        out[4..6].copy_from_slice(&self.words[0].to_be_bytes());
        out[6..8].copy_from_slice(&self.words[1].to_be_bytes());
        out[8..12].copy_from_slice(&self.dwords[0].to_be_bytes());
        out[12..16].copy_from_slice(&self.dwords[1].to_be_bytes());
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let h = bytes.get(..16).ok_or(Error::Truncated)?;
        Ok(Self {
            bytes: h[..4].try_into().unwrap(),
            words: [
                u16::from_be_bytes(h[4..6].try_into().unwrap()),
                u16::from_be_bytes(h[6..8].try_into().unwrap()),
            ],
            dwords: [
                u32::from_be_bytes(h[8..12].try_into().unwrap()),
                u32::from_be_bytes(h[12..16].try_into().unwrap()),
            ],
        })
    }
}
