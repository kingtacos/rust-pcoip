//! SAR segmentation recovered from Core 0x49a30. Reliable delivery is separate.
use crate::{Error, Result, tlv::MAX_WIRE_BYTES};

/// Build user-header/SAR-header/payload segments. `reserved` supplies the eighth
/// SAR header byte, which the recovered function leaves unwritten; its meaning
/// and compatibility constraints require live capture validation.
pub fn segment(
    payload: &[u8],
    user_header: &[u8],
    mtu: usize,
    reserved: u8,
) -> Result<Vec<Vec<u8>>> {
    if payload.len() > MAX_WIRE_BYTES || user_header.len() > MAX_WIRE_BYTES {
        return Err(Error::Limit);
    }
    let overhead = user_header.len().checked_add(8).ok_or(Error::Limit)?;
    let capacity = mtu
        .checked_sub(overhead)
        .filter(|n| *n > 0 && *n <= u16::MAX as usize)
        .ok_or(Error::Invalid("invalid segmentation MTU"))?;
    let total = (payload.len() as u32).to_be_bytes();
    let count = payload.len().div_ceil(capacity).max(1);
    let allocation = overhead
        .checked_mul(count)
        .and_then(|headers| headers.checked_add(payload.len()))
        .ok_or(Error::Limit)?;
    if allocation > 16 * MAX_WIRE_BYTES || count > 65536 {
        return Err(Error::Limit);
    }
    let mut segments = Vec::with_capacity(count);
    for index in 0..count {
        let start = index * capacity;
        let end = start.saturating_add(capacity).min(payload.len());
        let part = &payload[start..end];
        let kind = if count == 1 {
            4
        } else if index == 0 {
            1
        } else if index + 1 == count {
            3
        } else {
            2
        };
        let mut packet = Vec::with_capacity(overhead + part.len());
        packet.extend_from_slice(user_header);
        packet.extend_from_slice(&total);
        packet.extend_from_slice(&(part.len() as u16).to_be_bytes());
        packet.extend_from_slice(&[kind, reserved]);
        packet.extend_from_slice(part);
        segments.push(packet);
    }
    Ok(segments)
}

/// Reassemble one ordered SAR stream. Packet reordering/retransmission must be
/// resolved by the reliable channel before passing fragments to this object.
#[derive(Default)]
pub struct Reassembler {
    pending: Option<(usize, Vec<u8>)>,
}
impl Reassembler {
    pub fn reset(&mut self) {
        self.pending = None;
    }
    pub fn push(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>> {
        let result = self.push_checked(packet);
        if result.is_err() {
            self.reset();
        }
        result
    }
    fn push_checked(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>> {
        if packet.len() < 8 {
            return Err(Error::Truncated);
        }
        let total = u32::from_be_bytes(packet[..4].try_into().unwrap()) as usize;
        let length = usize::from(u16::from_be_bytes(packet[4..6].try_into().unwrap()));
        if total > MAX_WIRE_BYTES {
            return Err(Error::Limit);
        }
        if length != packet.len() - 8 || length > total {
            return Err(Error::Invalid("invalid SAR fragment length"));
        }
        let kind = packet[6];
        let fragment = &packet[8..];
        match kind {
            4 => {
                if self.pending.is_some() || length != total {
                    return Err(Error::Invalid("out of order complete SAR fragment"));
                }
                Ok(Some(fragment.to_vec()))
            }
            1 => {
                if self.pending.is_some() || length == 0 || length >= total {
                    return Err(Error::Invalid("out of order SAR start"));
                }
                let mut payload = Vec::with_capacity(total);
                payload.extend_from_slice(fragment);
                self.pending = Some((total, payload));
                Ok(None)
            }
            2 | 3 => {
                let (expected, payload) = self
                    .pending
                    .as_mut()
                    .ok_or(Error::Invalid("SAR continuation without start"))?;
                let end = payload.len().checked_add(length).ok_or(Error::Limit)?;
                if *expected != total
                    || length == 0
                    || end > total
                    || (kind == 2 && end >= total)
                    || (kind == 3 && end != total)
                {
                    return Err(Error::Invalid("invalid SAR continuation"));
                }
                payload.extend_from_slice(fragment);
                if kind == 3 {
                    Ok(Some(self.pending.take().unwrap().1))
                } else {
                    Ok(None)
                }
            }
            _ => Err(Error::Invalid("unknown SAR fragment type")),
        }
    }
}
