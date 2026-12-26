//! Twenty-byte KMP queue records recovered at Core 0x1139c0 and 0x11388c.
//! Send through input_transport SCP/SAR framing on reliable channel 10.

/// Encode a key value and its low eight flag bits. Callers must negotiate
/// Unicode support before using flag bit 1. Timestamps are wrapping monotonic milliseconds.
pub fn keyboard_record(timestamp: u32, code: u32, flags: u8) -> [u8; 20] {
    let mut out = [0; 20];
    out[..4].copy_from_slice(&[0, 10, 0, 1]);
    out[4..8].copy_from_slice(&timestamp.to_be_bytes());
    out[8..12].copy_from_slice(&code.to_be_bytes());
    out[16] = flags;
    out
}

/// Encode five low sixteen-bit fields and two byte fields. Their interpretation
/// depends on the negotiated mouse mode; field names remain neutral until verified.
pub fn mouse_record(timestamp: u32, words: [u16; 5], bytes: [u8; 2]) -> [u8; 20] {
    let mut out = [0; 20];
    out[..4].copy_from_slice(&[0, 10, 0, 2]);
    out[4..8].copy_from_slice(&timestamp.to_be_bytes());
    for (chunk, value) in out[8..18].as_chunks_mut::<2>().0.iter_mut().zip(words) {
        chunk.copy_from_slice(&value.to_be_bytes());
    }
    out[18..].copy_from_slice(&bytes);
    out
}

/// Tracks transmitted scan-code state so focus loss can release every key.
/// Flag meanings come from the original client's bundled keyboard API header.
#[derive(Default)]
pub struct KeyboardState {
    pressed: std::collections::BTreeSet<(u32, bool)>,
    pub numpad_negotiated: bool,
}
impl KeyboardState {
    pub fn event(
        &mut self,
        timestamp: u32,
        scancode: u32,
        down: bool,
        numpad: bool,
    ) -> Option<[u8; 20]> {
        let identity = (scancode, numpad);
        let changed = if down {
            self.pressed.insert(identity)
        } else {
            self.pressed.remove(&identity)
        };
        if !changed {
            return None;
        }
        Some(keyboard_record(
            timestamp,
            scancode,
            u8::from(down)
                | if self.numpad_negotiated && numpad {
                    4
                } else {
                    0
                },
        ))
    }
    pub fn release_all(&mut self, timestamp: u32) -> Vec<[u8; 20]> {
        let pressed = std::mem::take(&mut self.pressed);
        pressed
            .into_iter()
            .map(|(code, numpad)| {
                keyboard_record(
                    timestamp,
                    code,
                    if self.numpad_negotiated && numpad {
                        4
                    } else {
                        0
                    },
                )
            })
            .collect()
    }
}
/// Normalized absolute coordinates with relative pixel deltas, native mode 5.
/// Timestamp units and input channel activation still require session negotiation.
#[derive(Default)]
pub struct AbsolutePointer {
    previous: Option<(i32, i32)>,
}
impl AbsolutePointer {
    pub fn event(
        &mut self,
        timestamp: u32,
        position: [u32; 2],
        size: [u32; 2],
        wheel: i16,
        buttons: u8,
    ) -> crate::Result<[u8; 20]> {
        if size.contains(&0)
            // Up to four 4096-wide displays side by side.
            || size.iter().any(|v| *v > 16384)
            || position[0] >= size[0]
            || position[1] >= size[1]
        {
            return Err(crate::Error::Invalid("invalid desktop pointer coordinates"));
        }
        let x = position[0] as i32;
        let y = position[1] as i32;
        let (dx, dy) = self.previous.map_or((0, 0), |(px, py)| (x - px, y - py));
        self.previous = Some((x, y));
        let normalized = |value: u32, extent: u32| -> u16 {
            ((u64::from(value) * 65535) / u64::from(extent)) as u16
        };
        Ok(mouse_record(
            timestamp,
            [
                normalized(position[0], size[0]),
                normalized(position[1], size[1]),
                dx as i16 as u16,
                dy as i16 as u16,
                wheel as u16,
            ],
            [buttons, 5],
        ))
    }
}
