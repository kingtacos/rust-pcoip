//! Imaging management APDUs and the client slice-ack table.
//!
//! The native imaging manager (Core `TIC2::mgmt_img_*`, which covers H.264 as
//! well as TIC2) uses FCC user 2 on reliable channel 8 and UFCC user 2 on
//! unreliable channel 9. Slice acks travel on UFCC. Evidence and open
//! questions: `work/local-macos/video-feedback/README.md`.
use crate::{Error, Result};

/// APDU type word, big-endian in the first four bytes (encoders 0xf4dac..0xf51e0).
pub mod apdu {
    pub const CFG: u32 = 0x00;
    pub const QUAD_CFG_ACK: u32 = 0x01;
    pub const QUAD_DMT: u32 = 0x02;
    pub const QUAD_DMT_ACK: u32 = 0x03;
    pub const IMG_RESET_REQ: u32 = 0x06;
    pub const SLICE_ACK: u32 = 0x08;
    pub const DECODER_CAPABILITY: u32 = 0x09;
    pub const TOPOLOGY_SET: u32 = 0x0a;
    pub const CFG_UPDATE: u32 = 0x0b;
    pub const PKT_RETRANS_REQ: u32 = 0x14;
    pub const STANDBY_REPLY: u32 = 0x1a;
}

pub fn apdu_type(apdu: &[u8]) -> Result<u32> {
    let word = apdu.get(..4).ok_or(Error::Truncated)?;
    Ok(u32::from_be_bytes(word.try_into().unwrap()))
}

/// One display entry in TOPOLOGY_SET and QUAD_CFG_ACK: native 16-byte
/// little-endian `{i32 x, i32 y, u16 width, u16 height, u32 rotation}`.
/// Field names come from the adjacent "display %d, %dx%d, x:%d, y:%d, rot %d"
/// log call in `mgmt_img_fcc_client_tx_topology` (0x1008d0).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Display {
    pub x: i32,
    pub y: i32,
    pub width: u16,
    pub height: u16,
    pub rotation: u32,
}
impl Display {
    /// One display of the requested size (local policy): scaled down keeping
    /// the aspect ratio to fit 4096×2160, at least 640×480, both sides a
    /// multiple of 8. The workstation rounds each display down to a multiple of
    /// 8 but keeps the positions we send (a 860-wide request became 856 at
    /// x = 0 with its neighbour still at x = 860: a 4-pixel gap and clicks 4 px
    /// off, seen live 2026-10-11), so asking for exact sizes keeps the layout
    /// gap-free. A larger screen shows the desktop scaled up, never stretched.
    pub fn single(width: u32, height: u32) -> Display {
        let (mut w, mut h) = (f64::from(width.max(1)), f64::from(height.max(1)));
        let fit = (4096.0 / w).min(2160.0 / h).min(1.0);
        w *= fit;
        h *= fit;
        let eighth = |value: f64, low: u32, high: u32| ((value as u32).clamp(low, high) & !7) as u16;
        Display {
            x: 0,
            y: 0,
            width: eighth(w, 640, 4096),
            height: eighth(h, 480, 2160),
            rotation: 0,
        }
    }
    /// Up to four displays of the requested sizes, each fitted like `single`,
    /// side by side left to right with their tops aligned (local policy). The
    /// remote X screen spans their bounding box, over which the absolute
    /// pointer's 0..65535 range is spread.
    pub fn layout(sizes: &[(u32, u32)]) -> Vec<Display> {
        Arrangement::default().place(sizes)
    }
    /// Width and height of the layout's bounding box.
    pub fn bounds(list: &[Display]) -> (u32, u32) {
        list.iter().fold((0, 0), |(w, h), d| {
            (
                w.max((d.x + i32::from(d.width)).max(0) as u32),
                h.max((d.y + i32::from(d.height)).max(0) as u32),
            )
        })
    }
    /// The single display announced by `display_topology::single_1080p_startup`.
    pub const SINGLE_1080P: [Display; 1] = [Display {
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
        rotation: 0,
    }];
    fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.x.to_le_bytes());
        out.extend_from_slice(&self.y.to_le_bytes());
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.rotation.to_le_bytes());
    }
}
pub const MAX_DISPLAYS: usize = 4;

/// One display's place relative to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Right,
    Below,
}
/// How the display windows lie relative to each other on the Mac, so the
/// remote displays can follow. Windows can be any size and anywhere — on
/// different screens and pixel densities, apart or overlapping — while
/// remote displays must tile without gaps or overlaps. So only directions are
/// kept: each pair of windows is related along the axis that separates them
/// most (centre distance in units of their mean size: side by side, or one
/// above the other; windows mostly over each other keep index order), and
/// `place` packs the displays as far left and up as
/// those relations allow. Display 2 to the left of display 1 on the Mac is to
/// its left on the workstation too, and fullscreen windows follow the Mac's
/// monitor arrangement. Entries are (first, second, side): the second lies
/// to the right of / below the first. Missing pairs mean "side by side, in
/// index order" (the default: a row).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Arrangement(pub Vec<(usize, usize, Side)>);
impl Arrangement {
    /// From window frames in screen points as (x, y, width, height) with y
    /// growing upwards (Cocoa), primary first.
    pub fn from_frames(frames: &[(f64, f64, f64, f64)]) -> Self {
        let mut pairs = Vec::new();
        let count = frames.len().min(MAX_DISPLAYS);
        for first in 0..count {
            for second in first + 1..count {
                let (a, b) = (frames[first], frames[second]);
                let across = (b.0 + b.2 / 2.0) - (a.0 + a.2 / 2.0);
                // Downwards, as on the workstation.
                let down = (a.1 + a.3 / 2.0) - (b.1 + b.3 / 2.0);
                let mean = |one: f64, two: f64| ((one + two) / 2.0).max(1.0);
                let (sideways, upright) = (across.abs() / mean(a.2, b.2), down.abs() / mean(a.3, b.3));
                // Windows mostly over each other (a cascade) say nothing
                // about direction: keep the row.
                let pair = if sideways.max(upright) < 0.5 {
                    (first, second, Side::Right)
                } else if sideways >= upright {
                    // Side by side (index order when the centres coincide).
                    if across >= 0.0 { (first, second, Side::Right) } else { (second, first, Side::Right) }
                } else if down > 0.0 {
                    (first, second, Side::Below)
                } else {
                    (second, first, Side::Below)
                };
                pairs.push(pair);
            }
        }
        Self(pairs)
    }
    /// Displays of these sizes (each fitted like `Display::single`) placed by
    /// the arrangement: the smallest non-negative positions that keep every
    /// related pair apart (longest path along each axis), so displays touch
    /// and the desktop's top-left display starts at 0,0.
    pub fn place(&self, sizes: &[(u32, u32)]) -> Vec<Display> {
        let mut displays: Vec<Display> = sizes
            .iter()
            .take(MAX_DISPLAYS)
            .map(|&(width, height)| Display::single(width, height))
            .collect();
        let count = displays.len();
        let side = |first: usize, second: usize| {
            self.0.iter().find_map(|&(a, b, side)| (a == first && b == second).then_some((a, b, side)))
                .or_else(|| self.0.iter().find_map(|&(a, b, side)| (a == second && b == first).then_some((a, b, side))))
                .unwrap_or((first, second, Side::Right))
        };
        let pairs: Vec<_> = (0..count)
            .flat_map(|first| (first + 1..count).map(move |second| (first, second)))
            .map(|(first, second)| side(first, second))
            .collect();
        // Relations follow the centres' order, so they never form a cycle and
        // `count` passes settle every chain.
        for _ in 0..count {
            for &(a, b, side) in &pairs {
                let (before, after) = (displays[a], displays[b]);
                match side {
                    Side::Right => displays[b].x = after.x.max(before.x + i32::from(before.width)),
                    Side::Below => displays[b].y = after.y.max(before.y + i32::from(before.height)),
                }
            }
        }
        displays
    }
}
fn displays(out: &mut Vec<u8>, list: &[Display]) -> Result<()> {
    if list.len() > MAX_DISPLAYS {
        return Err(Error::Limit);
    }
    // Unused native entries come from a zero-initialised desktop topology;
    // zero is assumed for absent displays.
    for index in 0..MAX_DISPLAYS {
        list.get(index).copied().unwrap_or_default().encode(out);
    }
    Ok(())
}

/// Client TOPOLOGY_SET (68 bytes), from `mgmt_img_fcc_client_tx_topology`.
pub fn topology(list: &[Display]) -> Result<Vec<u8>> {
    let mut out = apdu::TOPOLOGY_SET.to_be_bytes().to_vec();
    displays(&mut out, list)?;
    Ok(out)
}

/// Native quality defaults when no client configuration is set
/// (`mgmt_img_get_quality_setting` 0x1001b0): `pcoip.minimum_image_quality`
/// 40 and `pcoip.maximum_initial_image_quality` 80.
pub const DEFAULT_QUALITY: (u32, u32) = (40, 80);

/// Basic QUAD_CFG_ACK (76 bytes) from `mgmt_img_fcc_client_rx_cfg` (0x100328):
/// quality min, quality max, then the four display entries. The extended
/// TLV form is used only when PSDP enabled user extended configuration.
pub fn cfg_ack(quality: (u32, u32), list: &[Display]) -> Result<Vec<u8>> {
    let mut out = apdu::QUAD_CFG_ACK.to_be_bytes().to_vec();
    out.extend_from_slice(&quality.0.to_le_bytes());
    out.extend_from_slice(&quality.1.to_le_bytes());
    displays(&mut out, list)?;
    Ok(out)
}

const QUAD_DMT_LENGTH: usize = 0x12c;
/// Basic QUAD_DMT_ACK (296 bytes) from `mgmt_img_fcc_client_rx_dmt` (0x100bd0):
/// the received 300-byte QUAD_DMT echoed without its bytes 8..12. Per-display
/// timings at 0xc + 56·i move to 8 + 56·i; the 64-byte tail at 0xec moves to 0xe8.
pub fn dmt_ack(dmt: &[u8]) -> Result<Vec<u8>> {
    if dmt.len() != QUAD_DMT_LENGTH || apdu_type(dmt)? != apdu::QUAD_DMT {
        return Err(Error::Invalid("invalid QUAD_DMT"));
    }
    let mut out = apdu::QUAD_DMT_ACK.to_be_bytes().to_vec();
    out.extend_from_slice(&dmt[4..8]);
    out.extend_from_slice(&dmt[0xc..]);
    Ok(out)
}

/// Decoder rate estimate, bytes per second. Native `DecoderCapsImpl` starts at
/// 100,000 kbit/s × 125 bytes/kbit (bounds 25,000–900,000 kbit/s). The value is
/// read from the frozen official 26.05.4 session, where it was still the
/// initial estimate (work/local-macos/video-feedback/decoder-rate). The native
/// estimator adapts this from decode queue depth and latency; that is not
/// reproduced, so this stays constant.
pub const INITIAL_DECODER_RATE: u32 = 12_500_000;
/// The lowest rate the client advertises (1 Mbit/s): bandwidth limits and
/// "pause video while hidden" (the server holds encoding to the advertised
/// rate: "Decoder rate limited"). Below the native estimator's 25 Mbit/s
/// floor; the server's handling of it is to be seen live.
pub const MIN_DECODER_RATE: u32 = 125_000;

/// Native `clear_rate_estimate_lsb_bits` (0x10441c), also applied in slice acks.
fn rounded_rate(rate: u32) -> u32 {
    rate.wrapping_add(0x10) & !0x1f
}

/// Basic DECODER_CAPABILITY (8 bytes, UFCC): type then the rounded rate, LE.
pub fn decoder_capability(rate: u32) -> [u8; 8] {
    let mut out = [0; 8];
    out[..4].copy_from_slice(&apdu::DECODER_CAPABILITY.to_be_bytes());
    out[4..].copy_from_slice(&rounded_rate(rate).to_le_bytes());
    out
}

/// Native `mgmt_img_decoder_capability_update` (0xff0e4) basic path: advertise
/// when the estimate differs from the last advertised value by at least 11%
/// of the current estimate. The last value starts at 0 after reset.
pub fn capability_due(rate: u32, last_sent: u32) -> bool {
    rate != 0 && u64::from(rate.abs_diff(last_sent)) * 100 / u64::from(rate) >= 11
}

/// Settings appended to the extended QUAD_CFG_ACK when user extended
/// configuration is negotiated (`mgmt_img_apdu_tlv_bstream_encode` 0xf4c24,
/// type 0). Defaults are the official session's values (imaging master
/// +0x344c in the frozen 26.05.4 core).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CfgSettings {
    /// `pcoip.frame_rate_vs_quality_factor` (tag `fvsq`).
    pub quality_preference: u32,
    /// `pcoip.enable_build_to_lossless` (tag `lsbe`).
    pub build_to_lossless: u32,
    /// `pcoip.maximum_frame_rate` (tag `pmfr`).
    pub max_frame_rate: u32,
    /// Settings struct +0x18 (tag `pcfg`); 0 in the captured session.
    pub client_config: u32,
}
pub const CAPTURED_CFG_SETTINGS: CfgSettings = CfgSettings {
    quality_preference: 50,
    build_to_lossless: 0,
    max_frame_rate: 60,
    client_config: 0,
};
/// Extended QUAD_DMT_ACK value (tag `mtid`): imaging master +0x140 minus one,
/// 50 − 1 in the captured session. Its meaning is not established.
pub const CAPTURED_DMT_EXTENSION: u32 = 49;

/// One settings TLV as written by the native encoder: tag bytes, big-endian
/// length 4, big-endian value (`tera_tlv_set_tlv32`).
fn settings_tlv(out: &mut Vec<u8>, tag: &[u8; 4], value: u32) {
    out.extend_from_slice(tag);
    out.extend_from_slice(&4u32.to_be_bytes());
    out.extend_from_slice(&value.to_be_bytes());
}

/// Extended QUAD_CFG_ACK (124 bytes): the basic ack followed by the type-0
/// settings block (`mgmt_img_extended_quad_cfg_ack_encode` 0xf5154). Used when
/// the answer enables user extended configuration; the captured session did.
pub fn cfg_ack_extended(
    quality: (u32, u32),
    list: &[Display],
    settings: CfgSettings,
) -> Result<Vec<u8>> {
    let mut out = cfg_ack(quality, list)?;
    settings_tlv(&mut out, b"fvsq", settings.quality_preference);
    settings_tlv(&mut out, b"lsbe", settings.build_to_lossless);
    settings_tlv(&mut out, b"pmfr", settings.max_frame_rate);
    settings_tlv(&mut out, b"pcfg", settings.client_config);
    Ok(out)
}

/// Extended QUAD_DMT_ACK (308 bytes): the basic echo followed by the type-1
/// settings block (`mgmt_img_extended_quad_dmt_ack_encode` 0xf51b8).
pub fn dmt_ack_extended(dmt: &[u8], extension: u32) -> Result<Vec<u8>> {
    let mut out = dmt_ack(dmt)?;
    settings_tlv(&mut out, b"mtid", extension);
    Ok(out)
}

/// Decode results passed to native `process_one_slice_result` (0x10656c).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SliceResult {
    Success,
    Loss,
    BadReference,
    BadDecode,
}

/// Native per-slot ack states (`cblk+0x1847 + seq*0x18`).
mod state {
    pub const SENT: u8 = 0;
    pub const OK: u8 = 1;
    pub const LOSS: u8 = 2;
    pub const BAD_REF: u8 = 3;
    pub const BAD_DECODE: u8 = 4;
    pub const AWAITING: u8 = 0x0b;
}

const SLICE_ACK_LENGTH: usize = 44;
const MAX_PAIRS: usize = 16;

#[derive(Clone, Copy, Default)]
struct Slot {
    state: u8,
    pending: bool,
    /// Imaging sub-session of the slice (packet header high word bits 16..19,
    /// tag bits 48..51), copied into ack byte 10. Native rx (0x1050f8..0x10511c)
    /// stores it when a slice's first packet arrives; the agent ignores acks
    /// whose byte 10 differs from `ImagingController::getSubSessionId`
    /// (`MgmtImgUFCC::processSliceAckMessage` 0x715590), a 4-bit counter.
    aux: u8,
}

/// 256-entry table indexed by the 8-bit slice sequence (tag bits 40..47).
pub struct AckTable {
    slots: [Slot; 256],
    expected: u8,
    counter: u16,
}
impl Default for AckTable {
    /// The native control block is zeroed before use, so the expected index
    /// and ack counter are assumed to start at 0.
    fn default() -> Self {
        Self {
            slots: [Slot::default(); 256],
            expected: 0,
            counter: 0,
        }
    }
}
impl AckTable {
    /// Build a table in an arbitrary state, for comparison with native fixtures.
    #[doc(hidden)]
    pub fn with_state(expected: u8, counter: u16, aux: u8, slots: &[(u8, u8, bool)]) -> Self {
        let mut table = Self {
            expected,
            counter,
            ..Self::default()
        };
        for &(sequence, state, pending) in slots {
            table.slots[usize::from(sequence)].state = state;
            table.slots[usize::from(sequence)].pending = pending;
        }
        table.slots[usize::from(expected)].aux = aux;
        table
    }
    #[doc(hidden)]
    pub fn state(&self, sequence: u8) -> u8 {
        self.slots[usize::from(sequence)].state
    }
    pub fn counter(&self) -> u16 {
        self.counter
    }

    /// Record one slice result and return the ack APDU when native would send one.
    ///
    /// Follows `DataTagRouter::ackDataTag` (0xf94bc) and `process_one_slice_result`
    /// (0x10656c), read statically: tag bit 39 sets the slot's pending flag,
    /// skipped sequences become losses, and a no-gap success with no pending
    /// flag sends nothing. `rate` is the decoder rate estimate in bytes per
    /// second (`mgmt_img_decoder_capability_rate_get`); see INITIAL_DECODER_RATE.
    pub fn record(&mut self, tag: u64, result: SliceResult, rate: u32) -> Result<Option<Vec<u8>>> {
        let sequence = (tag >> 40) as u8;
        self.slots[usize::from(sequence)].pending = (tag >> 39) & 1 != 0;
        self.slots[usize::from(sequence)].aux = ((tag >> 48) & 0xf) as u8;
        let gap = sequence.wrapping_sub(self.expected);
        for _ in 0..gap {
            let slot = &mut self.slots[usize::from(self.expected)];
            slot.state = state::LOSS;
            slot.pending = true;
            self.expected = self.expected.wrapping_add(1);
        }
        if gap != 0 {
            self.slots[usize::from(sequence)].pending = true;
        }
        let slot = &mut self.slots[usize::from(self.expected)];
        let ack = match result {
            SliceResult::Success => {
                slot.state = state::OK;
                if !slot.pending && gap == 0 {
                    None
                } else {
                    Some(self.encode(rate, &[])?)
                }
            }
            failure => {
                slot.state = match failure {
                    SliceResult::Loss => state::LOSS,
                    SliceResult::BadReference => state::BAD_REF,
                    _ => state::BAD_DECODE,
                };
                slot.pending = true;
                Some(self.encode(rate, &[])?)
            }
        };
        self.expected = self.expected.wrapping_add(1);
        Ok(ack)
    }

    /// Native `send_ack_msg` (0x106a50) packing, confirmed by Unicorn execution
    /// (`tests/fixtures/arm64-slice-ack.json`). Walks back from the expected
    /// index over pending slots (at most 16 pairs), stopping at a sent or
    /// awaiting slot, then clears older non-terminal states.
    pub fn encode(&mut self, rate: u32, extra: &[u32]) -> Result<Vec<u8>> {
        if extra.len() > 0x40 {
            return Err(Error::Limit);
        }
        let start = self.expected;
        let terminal = |slot: &Slot| slot.state == state::SENT || slot.state == state::AWAITING;
        let mut pairs = Vec::with_capacity(MAX_PAIRS);
        let mut index = start;
        loop {
            let slot = self.slots[usize::from(index)];
            if slot.pending {
                pairs.push([index, slot.state]);
            }
            index = index.wrapping_sub(1);
            if pairs.len() == MAX_PAIRS
                || terminal(&self.slots[usize::from(index)])
                || index == start
            {
                break;
            }
        }
        while !terminal(&self.slots[usize::from(index)]) && index != start {
            self.slots[usize::from(index)].state = state::SENT;
            index = index.wrapping_sub(1);
        }
        let mut out = vec![0; SLICE_ACK_LENGTH];
        out[..4].copy_from_slice(&apdu::SLICE_ACK.to_be_bytes());
        out[4..8].copy_from_slice(&rounded_rate(rate).to_le_bytes());
        out[8..10].copy_from_slice(&self.counter.to_le_bytes());
        out[10] = self.slots[usize::from(start)].aux;
        for (position, pair) in pairs.iter().enumerate() {
            out[11 + 2 * position..13 + 2 * position].copy_from_slice(pair);
        }
        if !extra.is_empty() {
            out.push(extra.len() as u8);
            for word in extra {
                out.extend_from_slice(&word.to_le_bytes());
            }
        }
        self.counter = self.counter.wrapping_add(1);
        Ok(out)
    }
}
