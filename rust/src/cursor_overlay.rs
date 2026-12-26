//! Software cursor composition for an opaque desktop frame.
//!
//! This describes a local rendering representation, not a cursor wire format.
use crate::{Error, Result, video::Frame};

pub const MAX_CURSOR_EXTENT: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorShape {
    pub width: usize,
    pub height: usize,
    pub hotspot_x: usize,
    pub hotspot_y: usize,
    /// Straight-alpha 0xAARRGGBB pixels (not premultiplied).
    pub pixels: Vec<u32>,
}

impl CursorShape {
    /// A fingerprint of the exact image (size, hotspot, pixels; FNV-1a 64):
    /// the same cursor from the same theme or app always gives the same value.
    pub fn fingerprint(&self) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        let mut add = |value: u64| {
            for byte in value.to_le_bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        for value in [self.width, self.height, self.hotspot_x, self.hotspot_y] {
            add(value as u64);
        }
        for &pixel in &self.pixels {
            add(u64::from(pixel));
        }
        hash
    }
    /// Every pixel is fully transparent: an invisible pointer.
    pub fn is_blank(&self) -> bool {
        self.pixels.iter().all(|pixel| pixel >> 24 == 0)
    }
    pub fn validate(&self) -> Result<()> {
        if self.width == 0
            || self.height == 0
            || self.width > MAX_CURSOR_EXTENT
            || self.height > MAX_CURSOR_EXTENT
        {
            return Err(Error::Limit);
        }
        if self.pixels.len() != self.width * self.height {
            return Err(Error::Invalid("cursor shape size mismatch"));
        }
        if self.hotspot_x >= self.width || self.hotspot_y >= self.height {
            return Err(Error::Invalid("cursor hotspot outside shape"));
        }
        Ok(())
    }
}

/// Copy the original frame into `destination`, then draw a cursor whose hotspot
/// is at `(x, y)` in desktop pixels. Offscreen cursor pixels are clipped.
///
/// Each call starts from the original frame so moving a cursor leaves no trail.
/// The frame's ignored high byte is retained; RGB is blended against an opaque
/// desktop using native floor division by 255 (ARM64 0x15ce6c). Invalid inputs leave the
/// destination unchanged.
pub fn blend_into(
    frame: &Frame,
    destination: &mut Vec<u32>,
    shape: &CursorShape,
    x: i32,
    y: i32,
) -> Result<()> {
    frame.validate()?;
    shape.validate()?;
    if frame.pixels.len() != frame.width.saturating_mul(frame.height) {
        return Err(crate::Error::Invalid(
            "cursor overlay requires a CPU-backed frame",
        ));
    }
    destination.clone_from(&frame.pixels);

    // Wider arithmetic also handles i32::MIN and a nonzero hotspot safely.
    let left = i64::from(x) - shape.hotspot_x as i64;
    let top = i64::from(y) - shape.hotspot_y as i64;
    let start_x = left.max(0);
    let start_y = top.max(0);
    let end_x = (left + shape.width as i64).min(frame.width as i64);
    let end_y = (top + shape.height as i64).min(frame.height as i64);
    if start_x >= end_x || start_y >= end_y {
        return Ok(());
    }

    for desktop_y in start_y..end_y {
        let cursor_row = (desktop_y - top) as usize * shape.width;
        let desktop_row = desktop_y as usize * frame.width;
        for desktop_x in start_x..end_x {
            let foreground = shape.pixels[cursor_row + (desktop_x - left) as usize];
            let alpha = foreground >> 24;
            if alpha == 0 {
                continue;
            }
            let index = desktop_row + desktop_x as usize;
            let background = destination[index];
            let inverse = 255 - alpha;
            let channel = |shift: u32| -> u32 {
                let source = (foreground >> shift) & 255;
                let target = (background >> shift) & 255;
                ((source * alpha + target * inverse) / 255) << shift
            };
            destination[index] = (background & 0xff00_0000) | channel(16) | channel(8) | channel(0);
        }
    }
    Ok(())
}
