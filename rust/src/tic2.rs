//! Recovered TIC2 parsing and normal inverse-wavelet primitives.
//!
//! The live session still advertises H.264 only. These decoder prerequisites
//! must not be used to advertise TIC2 support.
mod wavelet;
pub use wavelet::inverse_wavelet;

use crate::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderVersion {
    V1006,
    V1007,
    V1008,
}

impl TryFrom<u32> for HeaderVersion {
    type Error = Error;

    fn try_from(value: u32) -> Result<Self> {
        match value {
            1006 => Ok(Self::V1006),
            1007 => Ok(Self::V1007),
            1008 => Ok(Self::V1008),
            _ => Err(Error::Invalid("unsupported TIC2 header version")),
        }
    }
}

impl HeaderVersion {
    pub fn config_len(self) -> usize {
        match self {
            Self::V1007 => 32,
            Self::V1006 | Self::V1008 => 40,
        }
    }
}

/// Fields copied by native CODEC_CONFIG::updateFromDataTag (ARM64 0x33c938).
/// Names with known meaning come from configDecoder's diagnostic arguments.
/// No decoder limits, pixel-format enum or colour-space enum are inferred here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodecConfig {
    pub sos_dwt_enabled: bool,
    pub change_l1_uv_dwt_coeff_enable_qset: u16,
    pub build_l1_uv_dwt_coeff_enable_qset: u16,
    pub max_qset_for_l1_sos: u64,
    /// Native state +0x10; meaning unresolved. Only version 1006 updates it.
    pub legacy_parameter: u64,
    pub drop_frame_on_data_tag_loss: bool,
    pub pixel_format: u8,
    pub colour_space: u8,
    /// Native state +0x1b; meaning unresolved, copied from one low wire bit.
    pub auxiliary_flag: bool,
    pub max_recovery_frame_count_delay: u64,
}

impl CodecConfig {
    /// Consume one configuration block at the current DataTag cursor.
    /// Tile bytes can follow it. Truncation never changes the previous state.
    /// Versions 1007/1008 retain the earlier legacy_parameter, as native does.
    pub fn apply_update(&mut self, version: HeaderVersion, bytes: &[u8]) -> Result<usize> {
        let length = version.config_len();
        let wire = bytes.get(..length).ok_or(Error::Truncated)?;
        let u16_at = |offset| u16::from_le_bytes(wire[offset..offset + 2].try_into().unwrap());
        let u64_at = |offset| u64::from_le_bytes(wire[offset..offset + 8].try_into().unwrap());
        let (flag_offset, recovery_offset) = match version {
            HeaderVersion::V1006 => (24, 32),
            HeaderVersion::V1007 | HeaderVersion::V1008 => (16, 24),
        };
        self.sos_dwt_enabled = wire[0] & 1 != 0;
        self.change_l1_uv_dwt_coeff_enable_qset = u16_at(2);
        self.build_l1_uv_dwt_coeff_enable_qset = u16_at(4);
        self.max_qset_for_l1_sos = u64_at(8);
        if version == HeaderVersion::V1006 {
            self.legacy_parameter = u64_at(16);
        }
        self.drop_frame_on_data_tag_loss = wire[flag_offset] & 1 != 0;
        self.auxiliary_flag = wire[flag_offset + 1] & 1 != 0;
        self.max_recovery_frame_count_delay = u64_at(recovery_offset);
        (self.pixel_format, self.colour_space) = if version == HeaderVersion::V1008 {
            (wire[32], wire[33])
        } else {
            (0, 0)
        };
        Ok(length)
    }
}

/// Native BGRAFrameSizing's bounded 64x64 tile layout (ARM64 0x33c754).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameGeometry {
    pub width: usize,
    pub height: usize,
    pub pixel_count: usize,
    pub tile_columns: usize,
    pub tile_rows: usize,
    pub padded_width: usize,
    pub padded_height: usize,
    /// Native sizing +0x28: the next power of two strictly above tile count.
    pub index_capacity: u32,
    /// Native sizing +0x60. Its unit is not assumed to be a pixel stride.
    pub native_row_stride: usize,
}

impl FrameGeometry {
    pub fn new(width: usize, height: usize) -> Result<Self> {
        if width == 0 || height == 0 || width > 8192 || height > 8192 {
            return Err(Error::Limit);
        }
        let pixel_count = width.checked_mul(height).ok_or(Error::Limit)?;
        let padded_width = (width + 63) & !63;
        let padded_height = (height + 63) & !63;
        if pixel_count > crate::video::MAX_PIXELS
            || padded_width * padded_height > crate::video::MAX_PIXELS
        {
            return Err(Error::Limit);
        }
        let tile_columns = padded_width / 64;
        let tile_rows = padded_height / 64;
        let tile_count = tile_columns * tile_rows;
        Ok(Self {
            width,
            height,
            pixel_count,
            tile_columns,
            tile_rows,
            padded_width,
            padded_height,
            index_capacity: (tile_count as u32 + 1).next_power_of_two(),
            native_row_stride: tile_columns * 8,
        })
    }
}

/// The first slice's seven bytes, consumed by native networkQueueDecThread.
/// Metadata is kept opaque until its complete downstream use is recovered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub flags: u8,
    pub frame_metadata: u32,
    pub timing_metadata: u16,
}

impl FrameHeader {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let wire = bytes.get(..7).ok_or(Error::Truncated)?;
        Ok(Self {
            flags: wire[0],
            frame_metadata: u32::from_le_bytes(wire[1..5].try_into().unwrap()),
            timing_metadata: u16::from_le_bytes(wire[5..7].try_into().unwrap()),
        })
    }

    pub fn has_config(self) -> bool {
        self.flags & 0x20 != 0
    }
}

#[derive(Debug)]
pub struct ParsedSlice<'a> {
    pub frame_header: Option<FrameHeader>,
    pub config_updated: bool,
    pub tile_data: &'a [u8],
}

/// Parse at the decoder's DataTag boundary. slice_index is the native Identity
/// slice index; no equivalence to Fragment::route.slice_sequence is asserted.
/// Only index zero carries a prefix/config block. This does not decode tiles or
/// implement session initialization, loss recovery, or decoder acknowledgments.
pub fn parse_slice<'a>(
    slice_index: u8,
    version: HeaderVersion,
    config: &mut CodecConfig,
    bytes: &'a [u8],
) -> Result<ParsedSlice<'a>> {
    if slice_index != 0 {
        return Ok(ParsedSlice {
            frame_header: None,
            config_updated: false,
            tile_data: bytes,
        });
    }
    let header = FrameHeader::parse(bytes)?;
    let mut consumed = 7;
    if header.has_config() {
        consumed += config.apply_update(version, &bytes[consumed..])?;
    }
    Ok(ParsedSlice {
        frame_header: Some(header),
        config_updated: header.has_config(),
        tile_data: &bytes[consumed..],
    })
}

/// Scalar form of the native sixteen-lane packed-word reader. Each lane reads
/// least-significant bits first. Refill words are little endian and assigned
/// to the crossing lanes in ascending lane order, rather than fixed groups.
///
/// Native +0xb80 masks mark the last consumed bit, so 0x8000 means exhausted.
/// +0xba0 holds cached words and +0xbc0 advances by two bytes per refill. Native
/// shuffle instructions also load ahead; this reader bounds actual consumption.
/// Tile commands, coefficient coding and slice termination are separate layers.
#[derive(Clone, Debug)]
pub struct LaneBitReader<'a> {
    bytes: &'a [u8],
    cursor: usize,
    cached_words: [u16; 16],
    used_bits: [u8; 16],
}

impl<'a> LaneBitReader<'a> {
    /// Start with empty lanes. The first nonzero read refills each active lane.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            cursor: 0,
            cached_words: [0; 16],
            used_bits: [16; 16],
        }
    }

    /// Resume from validated native lane state; bytes begins at its refill
    /// cursor. Every position mask must contain exactly one bit.
    pub fn from_state(
        bytes: &'a [u8],
        cached_words: [u16; 16],
        position_masks: [u16; 16],
    ) -> Result<Self> {
        if position_masks.iter().any(|mask| !mask.is_power_of_two()) {
            return Err(Error::Invalid("invalid TIC2 lane position mask"));
        }
        Ok(Self {
            bytes,
            cursor: 0,
            cached_words,
            used_bits: position_masks.map(|mask| mask.trailing_zeros() as u8 + 1),
        })
    }

    /// Read zero through sixteen bits in each lane. All widths and refill bytes
    /// are checked before modifying any state, so failure is atomic.
    pub fn read(&mut self, widths: [u8; 16]) -> Result<[u16; 16]> {
        if widths.iter().any(|width| *width > 16) {
            return Err(Error::Invalid("TIC2 lane read exceeds sixteen bits"));
        }
        let refill_count = widths
            .iter()
            .zip(self.used_bits)
            .filter(|(width, used)| **width + *used > 16)
            .count();
        let end = self
            .cursor
            .checked_add(refill_count * 2)
            .ok_or(Error::Limit)?;
        let refill = self.bytes.get(self.cursor..end).ok_or(Error::Truncated)?;
        let mut offset = 0;
        let mut values = [0; 16];
        for (lane, width) in widths.into_iter().enumerate() {
            let used = self.used_bits[lane];
            let mut value = u32::from(self.cached_words[lane]) >> used;
            if used + width > 16 {
                let next = u16::from_le_bytes([refill[offset], refill[offset + 1]]);
                offset += 2;
                value |= u32::from(next) << (16 - used);
                self.cached_words[lane] = next;
            }
            values[lane] = (value & ((1u32 << width) - 1)) as u16;
            self.used_bits[lane] = (used + width - 1) % 16 + 1;
        }
        self.cursor = end;
        Ok(values)
    }

    pub fn consumed_bytes(&self) -> usize {
        self.cursor
    }

    pub fn cached_words(&self) -> [u16; 16] {
        self.cached_words
    }

    pub fn position_masks(&self) -> [u16; 16] {
        self.used_bits.map(|used| 1u16 << (used - 1))
    }

    fn read_lane_zero(&mut self, width: u8) -> Result<u16> {
        let mut widths = [0; 16];
        widths[0] = width;
        Ok(self.read(widths)?[0])
    }
}

/// State already established by setupTileDecode. The enhanced_update switch
/// represents decoder+0x88 && TileSetState+0x4d; its feature meaning is unresolved.
#[derive(Clone, Copy, Debug)]
pub struct TileControlContext {
    pub change_enabled: bool,
    pub build_enabled: bool,
    pub auxiliary_command: bool,
    pub previous_auxiliary_present: bool,
    pub enhanced_update: bool,
    pub change_quantizer: u16,
    pub change_sos_threshold: i16,
    pub retained_flag: bool,
}

/// Persistent native TILE_STATE fields updated by readTileControlInfo.
/// Their values and offsets are recovered; pixel-level meanings remain opaque.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TileParameters {
    /// Native +0x1b0..0x1b8.
    pub auxiliary_bytes: [u8; 8],
    /// Native +0x1dc, stored as three little-endian bytes plus a zero byte.
    pub enhanced_triplet: u32,
    /// Native +0x1e0..0x200, read as all low bytes then all high bytes.
    pub enhanced_words: [u16; 16],
    /// Native +0x200 and +0x204, each with a zero high byte.
    pub enhanced_pair: [u32; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileControlInfo {
    /// Native DECODER_CTRL +0x18 and +0x30: low mode bit plus shared bit.
    pub change_mode: u8,
    pub build_mode: u8,
    pub shared_mode: bool,
    pub change_uses_sos: bool,
    pub auxiliary_present: bool,
    pub has_updates: bool,
    /// Native TileSetState +0x79/+0x7a and their conjunction into +0x4f.
    pub build_eligible: bool,
    pub change_eligible: bool,
    pub retained_flag: bool,
}

/// Scalar port of native readTileControlInfo (ARM64 0x2e8c9c). This parses
/// per-tile parameters, not tile-set setup commands or coefficient entropy.
/// Reader and persistent parameters remain unchanged if any field is truncated.
pub fn read_tile_controls(
    reader: &mut LaneBitReader<'_>,
    context: TileControlContext,
    parameters: &mut TileParameters,
) -> Result<TileControlInfo> {
    if context.change_quantizer > 100 {
        return Err(Error::Invalid("TIC2 quantizer exceeds one hundred"));
    }
    let mut pending = reader.clone();
    let mut updated = parameters.clone();
    let mut auxiliary_present = context.previous_auxiliary_present;
    if context.auxiliary_command {
        auxiliary_present = pending.read_lane_zero(1)? != 0;
        if auxiliary_present {
            let values = pending.read([8, 8, 8, 8, 8, 8, 8, 8, 0, 0, 0, 0, 0, 0, 0, 0])?;
            updated.auxiliary_bytes = std::array::from_fn(|i| values[i] as u8);
        }
    }
    let mode = pending.read_lane_zero(3)? as u8;
    let change_bit = mode & 1;
    let build_bit = (mode >> 1) & 1;
    let shared_bit = mode >> 2;
    if context.enhanced_update && context.change_enabled {
        let values = pending.read([8, 8, 8, 0, 8, 8, 8, 0, 8, 8, 8, 0, 0, 0, 0, 0])?;
        let triplet = |first| {
            u32::from(values[first])
                | (u32::from(values[first + 1]) << 8)
                | (u32::from(values[first + 2]) << 16)
        };
        updated.enhanced_triplet = triplet(8);
        updated.enhanced_pair = [triplet(4), triplet(0)];
        // These must be two parallel eight-bit operations. Reading sixteen in
        // each lane in one operation changes the shared refill-word assignment.
        let low = pending.read([8; 16])?;
        let high = pending.read([8; 16])?;
        updated.enhanced_words = std::array::from_fn(|i| low[i] | (high[i] << 8));
    }
    let has_updates = context.change_enabled || context.build_enabled;
    let change_eligible = !context.change_enabled || change_bit == 0;
    let build_eligible = !context.build_enabled || build_bit == 0;
    let result = TileControlInfo {
        change_mode: change_bit + shared_bit,
        build_mode: build_bit + shared_bit,
        shared_mode: shared_bit != 0,
        change_uses_sos: context.change_quantizer as i16 >= context.change_sos_threshold,
        auxiliary_present,
        has_updates,
        build_eligible,
        change_eligible,
        retained_flag: context.retained_flag && has_updates && change_eligible && build_eligible,
    };
    *reader = pending;
    *parameters = updated;
    Ok(result)
}
