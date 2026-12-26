//! Four-byte tag, big-endian u32 length, value padded to a four-byte boundary.
//! Evidence: PCoIPCore ARM64 0x4f73c, 0x4f900, 0x4f968.
use crate::{Error, Result};

pub const MAX_WIRE_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field<'a> {
    pub tag: u32,
    pub value: &'a [u8],
}
impl Field<'_> {
    pub fn u32(&self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.value
                .try_into()
                .map_err(|_| Error::Invalid("expected u32 TLV"))?,
        ))
    }
}

pub fn write(out: &mut Vec<u8>, tag: u32, value: &[u8]) -> Result<()> {
    // The original serializer rejects zero-length values.
    if value.is_empty() {
        return Err(Error::Invalid("empty TLV"));
    }
    let padded = value.len().checked_add(3).ok_or(Error::Limit)? & !3;
    let end = out
        .len()
        .checked_add(8)
        .and_then(|n| n.checked_add(padded))
        .ok_or(Error::Limit)?;
    if end > MAX_WIRE_BYTES {
        return Err(Error::Limit);
    }
    let length = u32::try_from(value.len()).map_err(|_| Error::Limit)?;
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(value);
    out.resize(end, 0);
    Ok(())
}
pub fn write_u32(out: &mut Vec<u8>, tag: u32, value: u32) -> Result<()> {
    write(out, tag, &value.to_be_bytes())
}

pub struct Reader<'a> {
    remaining: &'a [u8],
}
impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_WIRE_BYTES {
            return Err(Error::Limit);
        }
        Ok(Self { remaining: bytes })
    }
    pub fn remaining(&self) -> &'a [u8] {
        self.remaining
    }
    pub fn read(&mut self) -> Result<Option<Field<'a>>> {
        if self.remaining.is_empty() {
            return Ok(None);
        }
        if self.remaining.len() < 8 {
            return Err(Error::Truncated);
        }
        let tag = u32::from_be_bytes(self.remaining[..4].try_into().unwrap());
        let length = u32::from_be_bytes(self.remaining[4..8].try_into().unwrap()) as usize;
        let padded = length.checked_add(3).ok_or(Error::Limit)? & !3;
        let end = 8usize.checked_add(padded).ok_or(Error::Limit)?;
        if end > MAX_WIRE_BYTES {
            return Err(Error::Limit);
        }
        if end > self.remaining.len() {
            return Err(Error::Truncated);
        }
        let value = &self.remaining[8..8 + length];
        self.remaining = &self.remaining[end..];
        Ok(Some(Field { tag, value }))
    }
}
