//! Owned desktop frames and H.264 Annex B extraction.
use crate::{Error, Result};
pub const MAX_PIXELS: usize = 16 * 1024 * 1024;
pub struct Frame {
    pub width: usize,
    pub height: usize,
    /// Packed 0x00RRGGBB / 0xAARRGGBB pixels; alpha is ignored for desktop
    /// display. Empty when the picture is a hardware `surface`.
    pub pixels: Vec<u32>,
    /// A hardware-decoded picture still in GPU-visible memory (drawn by the
    /// window's shader, never copied to `pixels`).
    pub surface: Option<Surface>,
}
impl Frame {
    /// A picture in CPU memory.
    pub fn from_pixels(width: usize, height: usize, pixels: Vec<u32>) -> Self {
        Self {
            width,
            height,
            pixels,
            surface: None,
        }
    }
    /// A small copy of the picture (the Dock icon): at most `max_width` wide,
    /// each pixel the average of a 2×2 grid of samples from its area.
    pub fn thumbnail(&self, max_width: usize) -> (usize, usize, Vec<u32>) {
        self.thumbnail_of(max_width, (0, 0, self.width, self.height))
    }
    /// A square of the picture, at most `size` pixels on a side: the middle
    /// square of `focus` ([x, y, width, height]) when given, else of the
    /// whole picture.
    pub fn square_thumbnail(&self, size: usize, focus: Option<[i32; 4]>) -> (usize, usize, Vec<u32>) {
        if self.width == 0 || self.height == 0 {
            return (0, 0, Vec::new());
        }
        let [x, y, width, height] = focus.map_or([0, 0, self.width, self.height], |area| area.map(|value| value.max(0) as usize));
        let (x, y) = (x.min(self.width - 1), y.min(self.height - 1));
        let (width, height) = (width.clamp(1, self.width - x), height.clamp(1, self.height - y));
        let side = width.min(height);
        self.thumbnail_of(size, (x + (width - side) / 2, y + (height - side) / 2, side, side))
    }
    /// `thumbnail` of one area (left, top, width, height) of the picture.
    fn thumbnail_of(&self, max_width: usize, area: (usize, usize, usize, usize)) -> (usize, usize, Vec<u32>) {
        let (left, top) = (area.0, area.1);
        let (width, height) = (area.2.max(1), area.3.max(1));
        let out_width = max_width.clamp(1, width);
        let out_height = (height * out_width / width).max(1);
        #[cfg(target_os = "macos")]
        let sampler = self.surface.as_ref().map(Surface::sampler);
        #[cfg(not(target_os = "macos"))]
        let sampler: Option<()> = None;
        let pixel = |x: usize, y: usize| -> u32 {
            #[cfg(target_os = "macos")]
            if let Some(sampler) = &sampler {
                return sampler.at(x, y);
            }
            let _ = &sampler;
            self.pixels.get(y * self.width + x).copied().unwrap_or(0)
        };
        let mut pixels = Vec::with_capacity(out_width * out_height);
        for row in 0..out_height {
            for column in 0..out_width {
                let (mut red, mut green, mut blue) = (0, 0, 0);
                for (dx, dy) in [(1, 1), (3, 1), (1, 3), (3, 3)] {
                    let x = ((column * 4 + dx) * width / (out_width * 4)).min(width - 1);
                    let y = ((row * 4 + dy) * height / (out_height * 4)).min(height - 1);
                    let value = pixel(left + x, top + y);
                    red += value >> 16 & 0xff;
                    green += value >> 8 & 0xff;
                    blue += value & 0xff;
                }
                pixels.push(0xff00_0000 | (red / 4) << 16 | (green / 4) << 8 | blue / 4);
            }
        }
        (out_width, out_height, pixels)
    }
    /// Brightness at a point, from either kind of picture, for comparing
    /// pictures (scroll prediction). Hold the view while reading many points.
    pub fn luma(&self) -> Luma<'_> {
        match &self.surface {
            Some(surface) => Luma::Plane(surface.luma()),
            None => Luma::Pixels(&self.pixels, self.width),
        }
    }
    pub fn validate(&self) -> Result<()> {
        let count = self.width.checked_mul(self.height).ok_or(Error::Limit)?;
        if self.width == 0
            || self.height == 0
            || self.width > 8192
            || self.height > 8192
            || count > MAX_PIXELS
        {
            return Err(Error::Limit);
        }
        match &self.surface {
            Some(surface) if surface.size() == (self.width, self.height) => {}
            Some(_) => return Err(Error::Invalid("desktop surface size mismatch")),
            None if count != self.pixels.len() => {
                return Err(Error::Invalid("desktop frame size mismatch"));
            }
            None => {}
        }
        Ok(())
    }
}

/// Brightness of a picture's pixels (0–255).
pub enum Luma<'a> {
    Pixels(&'a [u32], usize),
    Plane(LockedPlane),
}
impl Luma<'_> {
    #[inline]
    pub fn at(&self, x: usize, y: usize) -> i32 {
        match self {
            Self::Pixels(pixels, width) => {
                let pixel = pixels[y * width + x];
                let (r, g, b) = ((pixel >> 16) & 255, (pixel >> 8) & 255, pixel & 255);
                ((r * 54 + g * 183 + b * 19) >> 8) as i32
            }
            Self::Plane(plane) => i32::from(plane.at(x, y)),
        }
    }
}

/// The luma plane of a surface, locked for reading while this lives.
pub struct LockedPlane {
    #[cfg(target_os = "macos")]
    buffer: *mut std::ffi::c_void,
    data: *const u8,
    stride: usize,
    width: usize,
    height: usize,
    /// Video-range luma (16–235) is expanded to 0–255 like RGB-derived luma.
    full_range: bool,
    /// The lock succeeded and the plane has an address; otherwise reads are 0.
    locked: bool,
}
impl LockedPlane {
    #[inline]
    pub fn at(&self, x: usize, y: usize) -> u8 {
        if !self.locked || x >= self.width || y >= self.height {
            return 0;
        }
        let value = unsafe { *self.data.add(y * self.stride + x) };
        if self.full_range {
            value
        } else {
            ((i32::from(value) - 16) * 255 / 219).clamp(0, 255) as u8
        }
    }
}

#[cfg(target_os = "macos")]
mod surface {
    use super::LockedPlane;
    use std::ffi::c_void;

    #[link(name = "CoreVideo", kind = "framework")]
    unsafe extern "C" {
        fn CVPixelBufferGetWidth(buffer: *mut c_void) -> usize;
        fn CVPixelBufferGetHeight(buffer: *mut c_void) -> usize;
        fn CVPixelBufferGetPixelFormatType(buffer: *mut c_void) -> u32;
        fn CVPixelBufferGetWidthOfPlane(buffer: *mut c_void, plane: usize) -> usize;
        fn CVPixelBufferGetHeightOfPlane(buffer: *mut c_void, plane: usize) -> usize;
        fn CVPixelBufferGetBaseAddressOfPlane(buffer: *mut c_void, plane: usize) -> *mut c_void;
        fn CVPixelBufferGetBytesPerRowOfPlane(buffer: *mut c_void, plane: usize) -> usize;
        fn CVPixelBufferLockBaseAddress(buffer: *mut c_void, flags: u64) -> i32;
        fn CVPixelBufferUnlockBaseAddress(buffer: *mut c_void, flags: u64) -> i32;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRetain(object: *mut c_void) -> *mut c_void;
        fn CFRelease(object: *mut c_void);
    }
    const READ_ONLY: u64 = 1;

    /// A retained VideoToolbox picture (IOSurface-backed CVPixelBuffer with a
    /// Y plane and an interleaved CbCr plane, 4:4:4 or 4:2:0, 8-bit).
    pub struct Surface {
        buffer: *mut c_void,
        /// From the stream (SPS video_full_range_flag); VideoToolbox passes
        /// the samples through unchanged whatever its format code says.
        pub full_range: bool,
    }
    // A CVPixelBuffer may be retained, released and read from any thread.
    unsafe impl Send for Surface {}
    unsafe impl Sync for Surface {}
    impl Surface {
        /// Retain `buffer` (a CVPixelBufferRef).
        ///
        /// # Safety
        /// `buffer` must be a valid bi-planar 8-bit CVPixelBuffer.
        pub unsafe fn retain(buffer: *mut c_void, full_range: bool) -> Self {
            Self {
                buffer: unsafe { CFRetain(buffer) },
                full_range,
            }
        }
        pub fn raw(&self) -> *mut c_void {
            self.buffer
        }
        pub fn size(&self) -> (usize, usize) {
            unsafe { (CVPixelBufferGetWidth(self.buffer), CVPixelBufferGetHeight(self.buffer)) }
        }
        pub fn format(&self) -> u32 {
            unsafe { CVPixelBufferGetPixelFormatType(self.buffer) }
        }
        /// (width, height) of plane 0 (Y) or 1 (CbCr).
        pub fn plane_size(&self, plane: usize) -> (usize, usize) {
            unsafe {
                (
                    CVPixelBufferGetWidthOfPlane(self.buffer, plane),
                    CVPixelBufferGetHeightOfPlane(self.buffer, plane),
                )
            }
        }
        pub fn luma(&self) -> LockedPlane {
            unsafe {
                let status = CVPixelBufferLockBaseAddress(self.buffer, READ_ONLY);
                let data: *const u8 = CVPixelBufferGetBaseAddressOfPlane(self.buffer, 0).cast();
                let locked = status == 0 && !data.is_null();
                if status == 0 && !locked {
                    CVPixelBufferUnlockBaseAddress(self.buffer, READ_ONLY);
                }
                let (width, height) = self.plane_size(0);
                LockedPlane {
                    buffer: CFRetain(self.buffer),
                    data,
                    stride: CVPixelBufferGetBytesPerRowOfPlane(self.buffer, 0),
                    width,
                    height,
                    full_range: self.full_range,
                    locked,
                }
            }
        }
        /// The picture as 0xAARRGGBB pixels with the same BT.709 fixed-point
        /// arithmetic as the FFmpeg path (tests and screenshots; the window
        /// converts on the GPU).
        pub fn to_pixels(&self) -> Vec<u32> {
            let (width, height) = self.size();
            let sampler = self.sampler();
            let mut pixels = Vec::with_capacity(width * height);
            for y in 0..height {
                for x in 0..width {
                    pixels.push(sampler.at(x, y));
                }
            }
            pixels
        }
        /// Read single pixels (as 0xAARRGGBB) while the sampler lives.
        pub fn sampler(&self) -> Sampler {
            let (width, height) = self.size();
            let (chroma_width, chroma_height) = self.plane_size(1);
            let coefficients = if self.full_range {
                [65536, 0, 103206, 12277, 30679, 121609]
            } else {
                [76309, 16, 117489, 13975, 34925, 138438]
            };
            unsafe {
                let status = CVPixelBufferLockBaseAddress(self.buffer, READ_ONLY);
                let luma = CVPixelBufferGetBaseAddressOfPlane(self.buffer, 0) as *const u8;
                let chroma = CVPixelBufferGetBaseAddressOfPlane(self.buffer, 1) as *const u8;
                let locked = status == 0 && !luma.is_null() && !chroma.is_null();
                if status == 0 && !locked {
                    CVPixelBufferUnlockBaseAddress(self.buffer, READ_ONLY);
                }
                let shift = usize::from(chroma_width < width);
                Sampler {
                    buffer: CFRetain(self.buffer),
                    locked,
                    luma,
                    chroma,
                    luma_stride: CVPixelBufferGetBytesPerRowOfPlane(self.buffer, 0),
                    chroma_stride: CVPixelBufferGetBytesPerRowOfPlane(self.buffer, 1),
                    width: width.min(chroma_width << shift),
                    height: height.min(chroma_height << shift),
                    shift,
                    coefficients,
                }
            }
        }
    }
    /// A surface locked for reading pixels (BT.709, as `to_pixels`).
    pub struct Sampler {
        buffer: *mut c_void,
        luma: *const u8,
        chroma: *const u8,
        luma_stride: usize,
        chroma_stride: usize,
        width: usize,
        height: usize,
        /// 1 for 4:2:0 (half-size chroma), 0 for 4:4:4.
        shift: usize,
        /// scale, offset, rv, gu, gv, bu (16.16 fixed point).
        coefficients: [i32; 6],
        /// The lock succeeded and both planes have addresses; otherwise black.
        locked: bool,
    }
    impl Sampler {
        #[inline]
        pub fn at(&self, x: usize, y: usize) -> u32 {
            if !self.locked || x >= self.width || y >= self.height {
                return 0xff00_0000;
            }
            let [scale, offset, rv, gu, gv, bu] = self.coefficients;
            unsafe {
                let c = self.chroma.add((y >> self.shift) * self.chroma_stride + 2 * (x >> self.shift));
                let l = (i32::from(*self.luma.add(y * self.luma_stride + x)) - offset) * scale + 32768;
                let (u, v) = (i32::from(*c) - 128, i32::from(*c.add(1)) - 128);
                let r = ((l + rv * v) >> 16).clamp(0, 255) as u32;
                let g = ((l - gu * u - gv * v) >> 16).clamp(0, 255) as u32;
                let b = ((l + bu * u) >> 16).clamp(0, 255) as u32;
                0xff00_0000 | r << 16 | g << 8 | b
            }
        }
    }
    impl Drop for Sampler {
        fn drop(&mut self) {
            unsafe {
                if self.locked {
                    CVPixelBufferUnlockBaseAddress(self.buffer, READ_ONLY);
                }
                CFRelease(self.buffer);
            }
        }
    }
    impl Clone for Surface {
        fn clone(&self) -> Self {
            Self {
                buffer: unsafe { CFRetain(self.buffer) },
                full_range: self.full_range,
            }
        }
    }
    impl Drop for Surface {
        fn drop(&mut self) {
            unsafe { CFRelease(self.buffer) }
        }
    }
    impl Drop for LockedPlane {
        fn drop(&mut self) {
            unsafe {
                if self.locked {
                    CVPixelBufferUnlockBaseAddress(self.buffer, READ_ONLY);
                }
                CFRelease(self.buffer);
            }
        }
    }
}
#[cfg(target_os = "macos")]
pub use surface::Surface;

/// Hardware surfaces exist only on macOS.
#[cfg(not(target_os = "macos"))]
#[derive(Clone)]
pub enum Surface {}
#[cfg(not(target_os = "macos"))]
impl Surface {
    pub fn size(&self) -> (usize, usize) {
        match *self {}
    }
    pub fn luma(&self) -> LockedPlane {
        match *self {}
    }
}

/// What the decoder must know from a sequence parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequenceInfo {
    /// 1 = 4:2:0, 2 = 4:2:2, 3 = 4:4:4.
    pub chroma_format: u32,
    /// VUI video_full_range_flag (limited when absent).
    pub full_range: bool,
}
/// Read chroma format and range from an SPS NAL unit (with header byte).
pub fn sequence_info(sps: &[u8]) -> Result<SequenceInfo> {
    struct Bits {
        data: Vec<u8>,
        at: usize,
    }
    impl Bits {
        fn bit(&mut self) -> Result<u32> {
            let byte = *self.data.get(self.at / 8).ok_or(Error::Truncated)?;
            let bit = (byte >> (7 - self.at % 8)) & 1;
            self.at += 1;
            Ok(u32::from(bit))
        }
        fn bits(&mut self, count: u32) -> Result<u32> {
            (0..count).try_fold(0, |value, _| Ok((value << 1) | self.bit()?))
        }
        fn ue(&mut self) -> Result<u32> {
            let mut zeros = 0;
            while self.bit()? == 0 {
                zeros += 1;
                if zeros > 31 {
                    return Err(Error::Invalid("invalid H.264 exp-Golomb code"));
                }
            }
            Ok(((1u64 << zeros) - 1 + u64::from(self.bits(zeros)?)) as u32)
        }
        fn se(&mut self) -> Result<i32> {
            let value = self.ue()?;
            Ok(if value & 1 == 1 { value.div_ceil(2) as i32 } else { -((value / 2) as i32) })
        }
    }
    if sps.first().map(|header| header & 31) != Some(7) {
        return Err(Error::Invalid("not an H.264 SPS"));
    }
    // RBSP: drop emulation-prevention bytes.
    let mut data = Vec::with_capacity(sps.len());
    let mut zeros = 0;
    for &byte in &sps[1..] {
        if zeros >= 2 && byte == 3 {
            zeros = 0;
            continue;
        }
        data.push(byte);
        zeros = if byte == 0 { zeros + 1 } else { 0 };
    }
    let mut bits = Bits { data, at: 0 };
    let profile = bits.bits(8)?;
    bits.bits(16)?; // constraint flags, level
    bits.ue()?; // seq_parameter_set_id
    let mut chroma_format = 1;
    if matches!(profile, 100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135) {
        chroma_format = bits.ue()?;
        if chroma_format == 3 {
            bits.bit()?; // separate_colour_plane_flag
        }
        bits.ue()?; // bit_depth_luma_minus8
        bits.ue()?; // bit_depth_chroma_minus8
        bits.bit()?; // qpprime_y_zero_transform_bypass_flag
        if bits.bit()? == 1 {
            for list in 0..if chroma_format == 3 { 12 } else { 8 } {
                if bits.bit()? == 1 {
                    let size = if list < 6 { 16 } else { 64 };
                    let (mut last, mut next) = (8i32, 8i32);
                    for _ in 0..size {
                        if next != 0 {
                            next = (i64::from(last) + i64::from(bits.se()?)).rem_euclid(256) as i32;
                        }
                        last = if next == 0 { last } else { next };
                    }
                }
            }
        }
    }
    bits.ue()?; // log2_max_frame_num_minus4
    match bits.ue()? {
        0 => {
            bits.ue()?;
        }
        1 => {
            bits.bit()?;
            bits.se()?;
            bits.se()?;
            for _ in 0..bits.ue()?.min(255) {
                bits.se()?;
            }
        }
        _ => {}
    }
    bits.ue()?; // max_num_ref_frames
    bits.bit()?; // gaps_in_frame_num_value_allowed_flag
    bits.ue()?; // pic_width_in_mbs_minus1
    bits.ue()?; // pic_height_in_map_units_minus1
    if bits.bit()? == 0 {
        bits.bit()?; // mb_adaptive_frame_field_flag
    }
    bits.bit()?; // direct_8x8_inference_flag
    if bits.bit()? == 1 {
        for _ in 0..4 {
            bits.ue()?; // frame cropping offsets
        }
    }
    let mut full_range = false;
    if bits.bit()? == 1 {
        // VUI
        if bits.bit()? == 1 && bits.bits(8)? == 255 {
            bits.bits(32)?; // sar_width, sar_height
        }
        if bits.bit()? == 1 {
            bits.bit()?; // overscan_appropriate_flag
        }
        if bits.bit()? == 1 {
            bits.bits(3)?; // video_format
            full_range = bits.bit()? == 1;
        }
    }
    Ok(SequenceInfo {
        chroma_format,
        full_range,
    })
}
/// Split a complete Annex B buffer into NAL units without start codes. Network
/// fragments must first be reassembled into complete data tags / access units.
pub fn annex_b_nals(bytes: &[u8]) -> Result<Vec<&[u8]>> {
    if bytes.len() > 32 * 1024 * 1024 {
        return Err(Error::Limit);
    }
    // (start code, first NAL byte). Skip-ahead scan for the `01` ending a
    // start code: a byte above 1 rules out the next two positions too
    // (FFmpeg's ff_avc_find_startcode idea; keyframes 0.27 → 0.04 ms at 3K,
    // latency audit 3, decode.md 3).
    let mut starts = Vec::new();
    let mut index = 2;
    while index < bytes.len() {
        if bytes[index] > 1 {
            index += 3;
        } else if bytes[index - 1] != 0 {
            index += 2;
        } else if bytes[index] == 1 && bytes[index - 2] == 0 {
            if starts.len() == 65536 {
                return Err(Error::Limit);
            }
            let code = if index >= 3 && bytes[index - 3] == 0 { index - 3 } else { index - 2 };
            starts.push((code, index + 1));
            index += 3;
        } else {
            index += 1;
        }
    }
    if starts.is_empty() || bytes[..starts[0].0].iter().any(|b| *b != 0) {
        return Err(Error::Invalid("missing H.264 Annex B start code"));
    }
    let mut result = Vec::with_capacity(starts.len());
    for (position, (_, begin)) in starts.iter().enumerate() {
        let mut end = starts.get(position + 1).map_or(bytes.len(), |v| v.0);
        while end > *begin && bytes[end - 1] == 0 {
            end -= 1;
        }
        let nal = &bytes[*begin..end];
        if nal.is_empty() || nal[0] & 0x80 != 0 || nal[0] & 31 == 0 {
            return Err(Error::Invalid("invalid H.264 NAL unit"));
        }
        result.push(nal);
    }
    Ok(result)
}

fn first_macroblock(nal: &[u8]) -> Result<u32> {
    let mut rbsp = Vec::with_capacity(8);
    let mut zeros = 0;
    for &byte in nal.iter().skip(1) {
        if zeros >= 2 && byte == 3 {
            zeros = 0;
            continue;
        }
        rbsp.push(byte);
        zeros = if byte == 0 { zeros + 1 } else { 0 };
        if rbsp.len() == 8 {
            break;
        }
    }
    let mut bits = rbsp
        .iter()
        .flat_map(|b| (0..8).rev().map(move |bit| (b >> bit) & 1));
    let mut leading = 0;
    loop {
        match bits.next() {
            Some(1) => break,
            Some(0) if leading < 31 => leading += 1,
            _ => return Err(Error::Invalid("invalid H.264 first macroblock")),
        }
    }
    let mut suffix = 0u32;
    for _ in 0..leading {
        suffix = (suffix << 1) | u32::from(bits.next().ok_or(Error::Truncated)?);
    }
    Ok(((1u64 << leading) - 1 + u64::from(suffix)) as u32)
}
/// Baseline/main Annex B access unit grouping. Unsupported partitioned and
/// auxiliary slice types are rejected rather than decoded as ordinary slices.
pub fn access_units<'a>(nals: &[&'a [u8]]) -> Result<Vec<Vec<&'a [u8]>>> {
    let mut units = Vec::new();
    let mut current = Vec::new();
    let mut slice = false;
    for &nal in nals {
        let kind = nal.first().ok_or(Error::Truncated)? & 31;
        if matches!(kind, 2..=4 | 19..=21) {
            return Err(Error::Invalid("unsupported H.264 slice extension"));
        }
        let boundary = kind == 9
            || (slice && matches!(kind, 6..=8))
            || (slice && matches!(kind, 1 | 5) && first_macroblock(nal)? == 0);
        if boundary && !current.is_empty() {
            units.push(std::mem::take(&mut current));
            slice = false;
        }
        slice |= matches!(kind, 1 | 5);
        current.push(nal);
    }
    if !current.is_empty() {
        units.push(current);
    }
    Ok(units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn square_thumbnail_is_the_middle_square() {
        // 8×4: columns 2..6 white (the middle square), the sides black.
        let pixels = (0..32).map(|i| if (2..6).contains(&(i % 8)) { 0xffffff } else { 0 }).collect();
        let (width, height, thumb) = Frame::from_pixels(8, 4, pixels).square_thumbnail(4, None);
        assert_eq!((width, height), (4, 4));
        assert!(thumb.iter().all(|&pixel| pixel == 0xffff_ffff));
        // Focused on the right half (columns 4..8), its middle square is
        // columns 4..8, half white and half black.
        let pixels = (0..32).map(|i| if (2..6).contains(&(i % 8)) { 0xffffff } else { 0 }).collect();
        let (_, _, thumb) = Frame::from_pixels(8, 4, pixels).square_thumbnail(4, Some([4, 0, 4, 4]));
        assert_eq!(&thumb[..4], &[0xffff_ffff, 0xffff_ffff, 0xff00_0000, 0xff00_0000]);
    }

    /// The byte-by-byte scan `annex_b_nals` used before the skip-ahead one.
    fn reference(bytes: &[u8]) -> Result<Vec<&[u8]>> {
        let mut starts = Vec::new();
        let mut index = 0;
        while index + 3 <= bytes.len() {
            let length = if bytes[index..].starts_with(&[0, 0, 0, 1]) {
                4
            } else if bytes[index..].starts_with(&[0, 0, 1]) {
                3
            } else {
                index += 1;
                continue;
            };
            starts.push((index, index + length));
            index += length;
        }
        if starts.is_empty() || bytes[..starts[0].0].iter().any(|b| *b != 0) {
            return Err(Error::Invalid("missing H.264 Annex B start code"));
        }
        let mut result = Vec::new();
        for (position, (_, begin)) in starts.iter().enumerate() {
            let mut end = starts.get(position + 1).map_or(bytes.len(), |v| v.0);
            while end > *begin && bytes[end - 1] == 0 {
                end -= 1;
            }
            let nal = &bytes[*begin..end];
            if nal.is_empty() || nal[0] & 0x80 != 0 || nal[0] & 31 == 0 {
                return Err(Error::Invalid("invalid H.264 NAL unit"));
            }
            result.push(nal);
        }
        Ok(result)
    }

    /// Same NAL units (or the same refusal) as the byte-by-byte scan, over
    /// random buffers rich in zeros, ones and start codes.
    #[test]
    fn skip_ahead_scan_matches_byte_scan() {
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x2026_1012);
        let pieces: [&[u8]; 6] = [&[0, 0, 1], &[0, 0, 0, 1], &[0], &[1], &[0x65], &[0x41, 0x9a]];
        for _ in 0..200_000 {
            let mut bytes = Vec::new();
            if rng.gen_bool(0.8) {
                bytes.extend_from_slice(pieces[rng.gen_range(0..2)]);
            }
            for _ in 0..rng.gen_range(0..24) {
                if rng.gen_bool(0.5) {
                    bytes.extend_from_slice(pieces[rng.gen_range(0..pieces.len())]);
                } else {
                    bytes.push(rng.r#gen());
                }
            }
            let (fast, slow) = (annex_b_nals(&bytes), reference(&bytes));
            assert_eq!(fast.is_ok(), slow.is_ok(), "{bytes:02x?}");
            if let (Ok(fast), Ok(slow)) = (fast, slow) {
                assert_eq!(fast, slow, "{bytes:02x?}");
            }
        }
    }
}
