//! Legacy KMP cursor APDUs recovered from ARM64 handlers 0x115860,
//! 0x115a64, 0x11658c and 0x11638c. Only raw alpha format zero is supported.
use crate::{Error, Result, cursor_overlay::CursorShape};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub enum Update {
    /// None falls back to the local arrow when the native cache would use its default.
    Shape(Option<Arc<CursorShape>>),
    Visibility(bool),
    Position {
        x: u16,
        y: u16,
    },
}

#[derive(Default)]
pub struct Decoder {
    cache: [Option<Arc<CursorShape>>; 16],
}
impl Decoder {
    pub fn receive(&mut self, apdu: &[u8]) -> Result<Option<Update>> {
        let header = apdu.get(..4).ok_or(Error::Truncated)?;
        match header {
            [0, 10, 0, 3] => {
                let fields = apdu.get(..16).ok_or(Error::Truncated)?;
                if fields[8] != 0 {
                    return Err(Error::Invalid("unsupported cursor bitmap format"));
                }
                let cache = fields[9];
                let slot = usize::from(cache & 0x7f);
                if cache & 0x80 != 0 && slot >= self.cache.len() {
                    return Err(Error::Invalid("invalid cursor cache index"));
                }
                let width = usize::from(fields[12]);
                let height = usize::from(fields[13]);
                if width == 0 || height == 0 || width > 128 || height > 128 {
                    return Err(Error::Invalid("invalid cursor dimensions"));
                }
                if apdu.len() != 16 + width * height * 4 {
                    return Err(Error::Invalid("cursor bitmap size mismatch"));
                }
                let shape = Arc::new(CursorShape {
                    width,
                    height,
                    hotspot_x: usize::from(fields[10]),
                    hotspot_y: usize::from(fields[11]),
                    // Native raw alpha pixels retain their little-endian BGRA words.
                    pixels: apdu[16..]
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|pixel| u32::from_le_bytes(*pixel))
                        .collect(),
                });
                shape.validate()?;
                if cache & 0x80 != 0 {
                    self.cache[slot] = Some(shape.clone());
                }
                Ok(Some(Update::Shape(Some(shape))))
            }
            [0, 10, 0, 4] => {
                if apdu.len() != 12 {
                    return Err(Error::Invalid("invalid cursor selection APDU"));
                }
                let shape = self
                    .cache
                    .get(usize::from(apdu[8]))
                    .and_then(|shape| shape.clone());
                Ok(Some(Update::Shape(shape)))
            }
            [0, 10, 0, 5] => {
                if apdu.len() != 12 {
                    return Err(Error::Invalid("invalid cursor position APDU"));
                }
                Ok(Some(Update::Position {
                    x: u16::from_be_bytes(apdu[8..10].try_into().unwrap()),
                    y: u16::from_be_bytes(apdu[10..12].try_into().unwrap()),
                }))
            }
            [0, 10, 0, 8] => {
                if apdu.len() != 12 {
                    return Err(Error::Invalid("invalid cursor visibility APDU"));
                }
                Ok(Some(Update::Visibility(apdu[8] != 0)))
            }
            _ => Ok(None),
        }
    }
}
