//! Offline URBoIP codecs; deliberately not connected to the session runtime.
//!
//! Static binary evidence: work/local-macos/usb-redirect/README.md.
//! Segment layout: agent 25.10.2 0x90f700/0x916930, ARM64 26.05.5 0x21a8d0.
//! No USB identity, authorization decision, device announcement or mount is implied.
use crate::{Error, Result};

pub mod control;
pub mod enumeration;

pub const CHANNEL: u8 = 16;
pub const HEADER_LEN: usize = 16;
pub const CLIENT_PARAMETER2: u32 = 3;
pub const HOST_PARAMETER: u32 = 2;
pub const PLUGIN_ACK: u32 = 0x11;
pub const REQUEST_CANCEL: u32 = 0x20;

#[derive(Clone, PartialEq, Eq)]
pub struct Apdu {
    pub kind: u32,
    pub device: u32,
    // Deliberately no Debug derive: USB payloads can contain user data.
    pub payload: Vec<u8>,
}

/// Native sender flags are 1=FIRST, 2=MIDDLE, 4=LAST, 5=SINGLE.
/// `mtu` includes the USB header, excludes the outer PCoIP transport.
/// Size/segment-count budgets are explicit local policy, not negotiated defaults.
pub fn segment(
    apdu: &Apdu,
    mtu: usize,
    max_payload: usize,
    max_segments: usize,
) -> Result<Vec<Vec<u8>>> {
    if mtu <= HEADER_LEN || mtu - HEADER_LEN > u16::MAX as usize {
        return Err(Error::Invalid("URBoIP MTU"));
    }
    if apdu.payload.len() > max_payload || apdu.payload.len() > u32::MAX as usize {
        return Err(Error::Limit);
    }
    let capacity = mtu - HEADER_LEN;
    let count = apdu.payload.len().div_ceil(capacity).max(1);
    if count > max_segments {
        return Err(Error::Limit);
    }
    let mut out = Vec::with_capacity(count);
    for n in 0..count {
        let start = n * capacity;
        let end = (start + capacity).min(apdu.payload.len());
        let mut packet = Vec::with_capacity(HEADER_LEN + end - start);
        packet.extend_from_slice(&apdu.kind.to_be_bytes());
        packet.extend_from_slice(&apdu.device.to_be_bytes());
        packet.extend_from_slice(&(apdu.payload.len() as u32).to_be_bytes());
        packet.extend_from_slice(&((end - start) as u16).to_be_bytes());
        packet.push(if count == 1 {
            5
        } else if n == 0 {
            1
        } else if n + 1 == count {
            4
        } else {
            2
        });
        packet.push(0);
        packet.extend_from_slice(&apdu.payload[start..end]);
        out.push(packet);
    }
    Ok(out)
}

struct Pending {
    apdu: Apdu,
    total: usize,
    segments: usize,
}

/// One ordered APDU at a time; reliable ordering belongs to the data transport.
/// Local hardening: exact flags/length, zero reserved byte, constant total,
/// bounded allocation, no empty continuation, and discard partial state on error.
/// Native malformed-input acceptance and native allocation limits can differ.
pub struct Reassembler {
    mtu: usize,
    max_payload: usize,
    max_segments: usize,
    pending: Option<Pending>,
}

impl Reassembler {
    pub fn new(mtu: usize, max_payload: usize, max_segments: usize) -> Result<Self> {
        if mtu <= HEADER_LEN || mtu - HEADER_LEN > u16::MAX as usize || max_segments == 0 {
            return Err(Error::Invalid("URBoIP receive limits"));
        }
        Ok(Self {
            mtu,
            max_payload,
            max_segments,
            pending: None,
        })
    }

    /// Reset on disconnect/revocation/timeout; a runtime must supply the timeout.
    pub fn reset(&mut self) {
        self.pending = None;
    }

    pub fn receive(&mut self, packet: &[u8]) -> Result<Option<Apdu>> {
        let result = self.receive_inner(packet);
        if result.is_err() {
            self.reset();
        }
        result
    }

    fn receive_inner(&mut self, packet: &[u8]) -> Result<Option<Apdu>> {
        if packet.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        if packet.len() > self.mtu {
            return Err(Error::Limit);
        }
        let kind = be32(&packet[0..4]);
        let device = be32(&packet[4..8]);
        let total = be32(&packet[8..12]) as usize;
        let length = u16::from_be_bytes([packet[12], packet[13]]) as usize;
        let flag = packet[14];
        if packet.len() != HEADER_LEN + length || packet[15] != 0 || !matches!(flag, 1 | 2 | 4 | 5)
        {
            return Err(Error::Invalid("URBoIP segment header"));
        }
        if total > self.max_payload {
            return Err(Error::Limit);
        }
        if flag & 1 != 0 {
            if self.pending.is_some() {
                return Err(Error::Invalid("URBoIP overlapping APDU"));
            }
            if (flag == 5 && total != length) || (flag == 1 && (length == 0 || length >= total)) {
                return Err(Error::Invalid("URBoIP first segment length"));
            }
            if flag == 5 {
                return Ok(Some(Apdu {
                    kind,
                    device,
                    payload: packet[HEADER_LEN..].to_vec(),
                }));
            }
            self.pending = Some(Pending {
                apdu: Apdu {
                    kind,
                    device,
                    payload: packet[HEADER_LEN..].to_vec(),
                },
                total,
                segments: 1,
            });
            return Ok(None);
        }
        let pending = self
            .pending
            .as_mut()
            .ok_or(Error::Invalid("URBoIP orphan segment"))?;
        if kind != pending.apdu.kind
            || device != pending.apdu.device
            || total != pending.total
            || length == 0
        {
            return Err(Error::Invalid("URBoIP continuation identity"));
        }
        if pending.segments >= self.max_segments {
            return Err(Error::Limit);
        }
        let accumulated = pending
            .apdu
            .payload
            .len()
            .checked_add(length)
            .ok_or(Error::Limit)?;
        if (flag == 4 && accumulated != total) || (flag == 2 && accumulated >= total) {
            return Err(Error::Invalid("URBoIP continuation length"));
        }
        pending
            .apdu
            .payload
            .extend_from_slice(&packet[HEADER_LEN..]);
        pending.segments += 1;
        if flag == 4 {
            Ok(self.pending.take().map(|p| p.apdu))
        } else {
            Ok(None)
        }
    }
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().expect("four bytes"))
}

/// ARM64 FSM 0x218840: five big-endian words; size units are KiB.
/// No defaults: callers must supply budgets supported by their implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientParameter2 {
    pub total_urbs: u32,
    pub max_urb_header_kib: u32,
    pub max_urb_buffer_kib: u32,
    pub total_memory_blocks: u32,
    pub memory_block_kib: u32,
}

impl ClientParameter2 {
    pub fn encode(&self) -> Result<[u8; 20]> {
        // Agent 0x910760 bounds first three fields. Reject zero budgets locally.
        if self.total_urbs == 0
            || self.total_urbs > 0xffff
            || self.max_urb_header_kib == 0
            || self.max_urb_header_kib > 0x40
            || self.max_urb_buffer_kib == 0
            || self.max_urb_buffer_kib > 0x8000
            || self.total_memory_blocks == 0
            || self.memory_block_kib == 0
            || self.memory_block_kib > u32::MAX >> 10
        {
            return Err(Error::Limit);
        }
        let mut bytes = [0; 20];
        for (i, value) in [
            self.total_urbs,
            self.max_urb_header_kib,
            self.max_urb_buffer_kib,
            self.total_memory_blocks,
            self.memory_block_kib,
        ]
        .iter()
        .enumerate()
        {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&value.to_be_bytes());
        }
        Ok(bytes)
    }
}

/// ARM64 0x21ad88 consumes four BE words; agent 0x90fad0 emits 20 bytes.
/// Preserve the fifth word and unnamed fields without inventing interpretations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostParameter {
    pub status: u32,
    pub words: [u32; 4],
}

impl HostParameter {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 20 {
            return Err(Error::Invalid("HostParameter length"));
        }
        Ok(Self {
            status: be32(&bytes[..4]),
            words: std::array::from_fn(|i| be32(&bytes[4 + i * 4..8 + i * 4])),
        })
    }
}

/// ARM64 0x21ad88 process_plugin_ack; direct LE load, corroborated by agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginAck {
    Success,
    Failed,
    Blocked,
}

impl PluginAck {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 4 {
            return Err(Error::Invalid("PluginAck length"));
        }
        match u32::from_le_bytes(bytes.try_into().expect("four bytes")) {
            0 => Ok(Self::Success),
            1 => Ok(Self::Failed),
            2 => Ok(Self::Blocked),
            _ => Err(Error::Invalid("PluginAck status")),
        }
    }
}

/// ARM64 0x21ad88 process_request_cancel reads the outstanding ID directly LE.
pub fn cancel_request_id(bytes: &[u8]) -> Result<u32> {
    if bytes.len() != 4 {
        return Err(Error::Invalid("RequestCancel length"));
    }
    Ok(u32::from_le_bytes(bytes.try_into().expect("four bytes")))
}

/// Limited to the exact control/bulk shapes generated by the recovered 25.10.2
/// agent. Select configuration, interface changes, isochronous and reset URBs
/// remain unsupported. This codec alone cannot enumerate a USB device.
pub struct TransferRequest<'a> {
    request_id: u32,
    function: u16,
    endpoint_handle: u32,
    flags: u32,
    requested: usize,
    setup: Option<[u8; 8]>,
    out_data: &'a [u8],
    header: &'a [u8],
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("four bytes"))
}

impl<'a> TransferRequest<'a> {
    pub fn request_id(&self) -> u32 {
        self.request_id
    }
    pub fn function(&self) -> u16 {
        self.function
    }
    pub fn endpoint_handle(&self) -> u32 {
        self.endpoint_handle
    }
    pub fn flags(&self) -> u32 {
        self.flags
    }
    pub fn requested(&self) -> usize {
        self.requested
    }
    pub fn setup(&self) -> Option<[u8; 8]> {
        self.setup
    }
    pub fn out_data(&self) -> &'a [u8] {
        self.out_data
    }

    /// Agent generateControlUrb 0x926ca0, generateBulkUrb 0x927d00;
    /// ARM64 process_urb_control_request 0x21e60c / bulk_or_interrupt 0x21eccc.
    pub fn decode(bytes: &'a [u8], max_transfer: usize) -> Result<Self> {
        if bytes.len() < 0x20 {
            return Err(Error::Truncated);
        }
        let function = u16::from_le_bytes([bytes[0x1a], bytes[0x1b]]);
        let header_len = match function {
            8 => 0x50,
            9 => 0x48,
            _ => return Err(Error::Invalid("unsupported USB transfer function")),
        };
        if le32(&bytes[4..8]) != 3
            || le32(&bytes[8..12]) as usize != header_len
            || u16::from_le_bytes([bytes[0x18], bytes[0x19]]) as usize != header_len
        {
            return Err(Error::Invalid("USB transfer header length/version"));
        }
        let data_offset = 0x18 + header_len;
        if bytes.len() < data_offset {
            return Err(Error::Truncated);
        }
        let requested = le32(&bytes[0x10..0x14]) as usize;
        if requested > max_transfer {
            return Err(Error::Limit);
        }
        let flags = le32(&bytes[0x2c..0x30]);
        // Only generated flags 0..3 are supported here; no default-pipe inference.
        if flags & !3 != 0 || le32(&bytes[0x30..0x34]) as usize != requested {
            return Err(Error::Invalid("USB transfer flags/buffer length"));
        }
        let input = flags & 1 != 0;
        let envelope_direction = le32(&bytes[0xc..0x10]);
        if envelope_direction
            != if function == 8 {
                0
            } else if input {
                1
            } else {
                2
            }
        {
            return Err(Error::Invalid("USB transfer envelope direction"));
        }
        let appended = if input { 0 } else { requested };
        if bytes.len() != data_offset.checked_add(appended).ok_or(Error::Limit)? {
            return Err(Error::Invalid("USB transfer appended length"));
        }
        let setup = if function == 8 {
            let setup: [u8; 8] = bytes[0x60..0x68].try_into().expect("setup bytes");
            if u16::from_le_bytes([setup[6], setup[7]]) as usize > requested
                || (setup[0] & 0x80 != 0) != input
            {
                return Err(Error::Invalid("USB control setup length/direction"));
            }
            Some(setup)
        } else {
            None
        };
        Ok(Self {
            request_id: le32(&bytes[..4]),
            function,
            endpoint_handle: le32(&bytes[0x28..0x2c]),
            flags,
            requested,
            setup,
            out_data: &bytes[data_offset..],
            header: &bytes[0x18..data_offset],
        })
    }

    /// Completion is an 8-byte envelope plus the retained URB header, then IN
    /// data. Raw status words stay distinct; this codec does not invent mappings.
    /// ARM64 done queue 0x218840 and agent 0x928040/0x9282a0 corroborate offsets.
    pub fn complete(
        &self,
        apdu_status: u32,
        urb_status: u32,
        actual: usize,
        in_data: &[u8],
    ) -> Result<Vec<u8>> {
        let input = self.flags & 1 != 0;
        if actual > self.requested
            || (input && in_data.len() != actual)
            || (!input && !in_data.is_empty())
        {
            return Err(Error::Invalid("USB completion transfer length"));
        }
        let mut bytes = Vec::with_capacity(8 + self.header.len() + in_data.len());
        bytes.extend_from_slice(&self.request_id.to_le_bytes());
        bytes.extend_from_slice(&apdu_status.to_le_bytes());
        bytes.extend_from_slice(self.header);
        bytes[0xc..0x10].copy_from_slice(&urb_status.to_le_bytes());
        bytes[0x20..0x24].copy_from_slice(&(actual as u32).to_le_bytes());
        bytes.extend_from_slice(in_data);
        Ok(bytes)
    }
}
