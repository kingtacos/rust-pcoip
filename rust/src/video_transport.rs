//! Media-channel video slice assembly recovered from ARM64 0x104430.
//! Packet ordering and retransmission requests belong to the transport layer.
use crate::{Error, Result, data_header::DataHeader};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

/// Age past which an incomplete slice is taken to be from before the slice
/// sequence wrapped. A slice's fragments arrive within milliseconds (video
/// is never retransmitted).
const STALE_SLICE: Duration = Duration::from_millis(250);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub port: u8,
    pub codec: u8,
    pub sub_session: u8,
    pub slice_sequence: u8,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fragment {
    pub route: Route,
    pub index: u16,
    pub end: bool,
    pub packet_sequence: u16,
    pub tag: u64,
}
impl Fragment {
    pub fn from_header(h: DataHeader) -> Result<Self> {
        Self::from_header_with_codec_id(h, true)
    }
    /// Native DataTagRouter0xf8e00 routes all packets to slot zero when
    /// negotiated icif is false; the tag bits then have no codec meaning.
    pub fn from_header_with_codec_id(h: DataHeader, codec_id_field: bool) -> Result<Self> {
        if h.bytes[0] != 2 || h.bytes[1] & 1 == 0 {
            return Err(Error::Invalid("not a video data packet"));
        }
        let [low, high] = h.dwords;
        Ok(Self {
            route: Route {
                port: ((low >> 22) & 3) as u8,
                codec: if codec_id_field {
                    ((high >> 21) & 3) as u8
                } else {
                    0
                },
                sub_session: ((high >> 16) & 15) as u8,
                slice_sequence: (high >> 8) as u8,
            },
            index: (low & 0x7fff) as u16,
            end: low & 0x8000 != 0,
            packet_sequence: h.words[0],
            tag: ((high as u64 & 0xffffff) << 32) | low as u64,
        })
    }
}
#[derive(Debug)]
pub struct Slice {
    pub route: Route,
    pub tag: u64,
    pub payload: Vec<u8>,
}
struct Pending {
    fragments: BTreeMap<u16, (u16, Vec<u8>)>,
    end: Option<u16>,
    tag: u64,
    created: Instant,
}
impl Default for Pending {
    fn default() -> Self {
        Self {
            fragments: BTreeMap::new(),
            end: None,
            tag: 0,
            created: Instant::now(),
        }
    }
}
/// Bounds are local resource policy, not recovered server-advertised limits.
/// Each completed slice contains all indices zero through the marked final index.
pub struct Assembler {
    pending: BTreeMap<Route, Pending>,
    bytes: usize,
    max_bytes: usize,
    max_slices: usize,
}
impl Default for Assembler {
    fn default() -> Self {
        Self::new(32 * 1024 * 1024, 128)
    }
}
impl Assembler {
    pub fn new(max_bytes: usize, max_slices: usize) -> Self {
        Self {
            pending: BTreeMap::new(),
            bytes: 0,
            max_bytes,
            max_slices,
        }
    }
    pub fn clear(&mut self) {
        self.pending.clear();
        self.bytes = 0;
    }
    pub fn discard(&mut self, route: Route) {
        if let Some(p) = self.pending.remove(&route) {
            self.bytes -= p.fragments.values().map(|(_, b)| b.len()).sum::<usize>();
        }
    }
    /// Expiry is local policy; native timeout is negotiated elsewhere.
    pub fn expire(&mut self, maximum_age: Duration) {
        self.pending.retain(|_, p| {
            if p.created.elapsed() <= maximum_age {
                return true;
            }
            self.bytes -= p.fragments.values().map(|(_, b)| b.len()).sum::<usize>();
            false
        });
    }
    pub fn push(&mut self, f: Fragment, payload: &[u8]) -> Result<Option<Slice>> {
        self.expire(Duration::from_secs(5));
        let result = self.push_inner(f, payload);
        if result.is_err() {
            self.discard(f.route);
        }
        result
    }
    fn push_inner(&mut self, f: Fragment, payload: &[u8]) -> Result<Option<Slice>> {
        if payload.is_empty() {
            return Err(Error::Invalid("empty video fragment"));
        }
        // An incomplete slice this old under the same 8-bit sequence is from
        // before the sequence wrapped (about 1 s at 240 slices/s): replace it.
        // Kept for the 5 s expiry, it made the new slice a "conflicting
        // duplicate", whose rest then became the next stale entry, losing a
        // picture at every wrap after one lost fragment (latency audit 3,
        // decode.md 5). Acks are unchanged.
        if self.pending.get(&f.route).is_some_and(|p| p.created.elapsed() > STALE_SLICE) {
            self.discard(f.route);
        }
        if !self.pending.contains_key(&f.route) && self.pending.len() >= self.max_slices {
            return Err(Error::Limit);
        }
        let p = self.pending.entry(f.route).or_default();
        if let Some(end) = p.end
            && (f.index > end || (f.end && f.index != end))
        {
            return Err(Error::Invalid("inconsistent video end marker"));
        }
        if f.end && p.fragments.keys().any(|i| *i > f.index) {
            return Err(Error::Invalid("video fragment beyond end"));
        }
        if let Some((sequence, old)) = p.fragments.get(&f.index) {
            if *sequence != f.packet_sequence || old != payload || f.end != (p.end == Some(f.index))
            {
                return Err(Error::Invalid("conflicting video duplicate"));
            }
            return Ok(None);
        }
        if self
            .bytes
            .checked_add(payload.len())
            .is_none_or(|n| n > self.max_bytes)
        {
            return Err(Error::Limit);
        }
        if f.end {
            p.end = Some(f.index);
            p.tag = f.tag;
        }
        p.fragments
            .insert(f.index, (f.packet_sequence, payload.to_vec()));
        self.bytes += payload.len();
        let Some(end) = p.end else {
            return Ok(None);
        };
        if p.fragments.len() != end as usize + 1 {
            return Ok(None);
        }
        // The native joins chains only when both fragment and packet sequences are contiguous.
        let mut previous: Option<u16> = None;
        for (sequence, _) in p.fragments.values() {
            if previous.is_some_and(|last| last.wrapping_add(1) != *sequence) {
                return Err(Error::Invalid("video packet sequence discontinuity"));
            }
            previous = Some(*sequence);
        }
        let p = self.pending.remove(&f.route).unwrap();
        let length = p.fragments.values().map(|(_, b)| b.len()).sum();
        let mut payload = Vec::with_capacity(length);
        for (_, fragment) in p.fragments.into_values() {
            payload.extend_from_slice(&fragment);
        }
        self.bytes -= length;
        Ok(Some(Slice {
            route: f.route,
            tag: p.tag,
            payload,
        }))
    }
}

/// View of authenticated plaintext after outer AES framing/padding is removed.
/// Native RX places plaintext at physical frame offset 0x24; body begins 0x34.
/// Descriptor length is plaintext length + 0x22, so the RX body length
/// subtraction (descriptor length - inner padding - 0x32) yields this formula.
pub struct MediaPacket<'a> {
    pub header: DataHeader,
    pub body: &'a [u8],
}
impl<'a> MediaPacket<'a> {
    /// Encrypted-mode inner padding recovered from ARM64 FUN_00127270.
    /// Body length rounds up to 12 modulo 16; outer AES adds its own trailer.
    pub fn encode(mut header: DataHeader, body: &[u8]) -> Result<Vec<u8>> {
        let padding = (12usize.wrapping_sub(body.len())) & 15;
        let length = DataHeader::LENGTH
            .checked_add(body.len())
            .and_then(|n| n.checked_add(padding))
            .ok_or(Error::Limit)?;
        if length > 32 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        header.bytes[2] = padding as u8;
        let mut plaintext = Vec::with_capacity(length);
        plaintext.extend_from_slice(&header.encode());
        plaintext.extend_from_slice(body);
        plaintext.resize(length, 0);
        Ok(plaintext)
    }
    pub fn parse(plaintext: &'a [u8]) -> Result<Self> {
        let header = DataHeader::decode(plaintext)?;
        let body_end = plaintext
            .len()
            .checked_sub(header.bytes[2] as usize)
            .filter(|end| *end >= DataHeader::LENGTH)
            .ok_or(Error::Invalid("media inner padding exceeds body"))?;
        Ok(Self {
            header,
            body: &plaintext[DataHeader::LENGTH..body_end],
        })
    }
}
/// Select the H.264 slot from negotiated codec IDs, rather than assuming a fixed slot.
pub struct H264Stream {
    assembler: Assembler,
    /// The display port accepted, or every port (multi-display sessions:
    /// native `DataTagRouter::processData` 0xf8e00 picks a handler per
    /// (port = tag bits 22..24, codec slot) pair, one per display).
    port: Option<u8>,
    codec: u8,
    codec_id_field: bool,
    /// Video packets for another port or codec slot. The captured server also
    /// kept pcoip_video_3, which this client cannot decode; a nonzero count
    /// shows the server sent video outside the H.264 path.
    foreign_packets: u64,
}
impl H264Stream {
    pub fn foreign_packets(&self) -> u64 {
        self.foreign_packets
    }
    pub fn new(port: u8, negotiated_h264_slot: u8) -> Result<Self> {
        Self::with_codec_id(port, negotiated_h264_slot, true)
    }
    pub fn with_codec_id(port: u8, negotiated_h264_slot: u8, codec_id_field: bool) -> Result<Self> {
        if port > 3 || negotiated_h264_slot > 3 {
            return Err(Error::Invalid("invalid video route"));
        }
        if !codec_id_field && negotiated_h264_slot != 0 {
            return Err(Error::Invalid("codec slot requires negotiated codec IDs"));
        }
        Ok(Self {
            assembler: Assembler::default(),
            port: Some(port),
            codec: negotiated_h264_slot,
            codec_id_field,
            foreign_packets: 0,
        })
    }
    /// Accept H.264 video for every display port; slices keep their port.
    pub fn all_ports(negotiated_h264_slot: u8, codec_id_field: bool) -> Result<Self> {
        let mut stream = Self::with_codec_id(0, negotiated_h264_slot, codec_id_field)?;
        stream.port = None;
        Ok(stream)
    }
    pub fn reset(&mut self) {
        self.assembler.clear();
    }
    /// Authentication is the caller's responsibility; use push_encrypted for raw packets.
    pub fn push_plaintext(&mut self, plaintext: &[u8]) -> Result<Option<Slice>> {
        let packet = MediaPacket::parse(plaintext)?;
        if packet.header.bytes[0] != 2 || packet.header.bytes[1] & 1 == 0 {
            return Ok(None);
        }
        let fragment = Fragment::from_header_with_codec_id(packet.header, self.codec_id_field)?;
        if self.port.is_some_and(|port| fragment.route.port != port)
            || fragment.route.codec != self.codec
        {
            self.foreign_packets = self.foreign_packets.saturating_add(1);
            return Ok(None);
        }
        self.assembler.push(fragment, packet.body)
    }
    pub fn push_encrypted(
        &mut self,
        receiver: &mut crate::data_crypto::Receiver,
        packet: &[u8],
    ) -> Result<Option<Slice>> {
        let plaintext = receiver.decrypt(packet)?;
        self.push_plaintext(&plaintext)
    }
    /// Convert only a complete validated slice into complete Annex B access units.
    /// Codec negotiation and TCP/UDP packet receive scheduling are separate layers.
    #[cfg(target_os = "macos")]
    pub fn decode_slice(
        decoder: &mut crate::vt_video::Decoder,
        slice: &Slice,
    ) -> Result<Vec<crate::video::Frame>> {
        let nals = crate::video::annex_b_nals(&slice.payload)?;
        let units = crate::video::access_units(&nals)?;
        let mut frames = Vec::new();
        for unit in units {
            frames.extend(decoder.decode_access_unit(&unit)?);
        }
        Ok(frames)
    }
}
