//! Convert native window events into KMP records for an active session worker.
use crate::{
    Result,
    desktop::{self, LocalInput},
    input::{AbsolutePointer, KeyboardState, keyboard_record},
};
#[derive(Default)]
pub struct EncodedInput {
    pub records: Vec<[u8; 20]>,
    pub unsupported_keys: u64,
    /// Pointer events with a desktop size the agent cannot take.
    pub dropped_pointer_events: u64,
    /// Wheel notches sent (either direction).
    pub wheel_notches: u64,
    /// Middle-button presses sent.
    pub middle_presses: u64,
    pub closed: bool,
}
pub struct InputEncoder {
    keyboard: KeyboardState,
    pointer: AbsolutePointer,
    position: [u32; 2],
    size: [u32; 2],
    buttons: u8,
    /// Scroll carried between events in 1/120 notches (Qt's angle-delta
    /// units, which the official client divides by 120).
    scroll: i32,
    client_auto_repeat: bool,
}
impl Default for InputEncoder {
    fn default() -> Self {
        Self {
            keyboard: KeyboardState::default(),
            pointer: AbsolutePointer::default(),
            position: [0; 2],
            size: [1; 2],
            buttons: 0,
            scroll: 0,
            client_auto_repeat: true,
        }
    }
}
impl InputEncoder {
    pub fn configure(&mut self, client_auto_repeat: bool, numpad_flag: bool) {
        self.client_auto_repeat = client_auto_repeat;
        self.keyboard.numpad_negotiated = numpad_flag;
    }
    pub fn process(&mut self, event: LocalInput, timestamp: u32) -> Result<EncodedInput> {
        let mut output = EncodedInput::default();
        match event {
            LocalInput::Key { code: key, pressed } => {
                if let Some((code, numpad)) = desktop::scancode(key) {
                    if let Some(record) = self.keyboard.event(timestamp, code, pressed, numpad) {
                        output.records.push(record);
                    } else if pressed && self.client_auto_repeat {
                        // kmpa=0 selects client-generated repeat. A repeat key-down
                        // leaves the held-key state intact so focus loss still releases it.
                        let flags = 1 | if numpad && self.keyboard.numpad_negotiated {
                            4
                        } else {
                            0
                        };
                        output.records.push(keyboard_record(timestamp, code, flags));
                    }
                } else {
                    output.unsupported_keys += 1;
                }
            }
            LocalInput::Pointer {
                x,
                y,
                buttons,
                width,
                height,
            } => {
                // A point off the desktop (a display mid-resize) is clamped
                // onto it rather than ending the session; a desktop size the
                // agent cannot take drops the event.
                if width == 0 || height == 0 || width > 16384 || height > 16384 || !x.is_finite() || !y.is_finite() {
                    output.dropped_pointer_events += 1;
                    return Ok(output);
                }
                self.position = [
                    (x.max(0.0) as u32).min(width as u32 - 1),
                    (y.max(0.0) as u32).min(height as u32 - 1),
                ];
                self.size = [width as u32, height as u32];
                output.middle_presses = u64::from(buttons & 2 != 0 && self.buttons & 2 == 0);
                self.buttons = buttons;
                output.records.push(self.pointer.event(
                    timestamp,
                    self.position,
                    self.size,
                    0,
                    buttons,
                )?);
            }
            LocalInput::Scroll {
                horizontal: _,
                vertical,
            } => {
                // The Linux agent injects REL_WHEEL = -wheel, one detent per
                // unit (sendMouseEvent 0x626b60), so wheel -1 scrolls up.
                // `vertical` is in notches, positive for scrolling up; whole
                // 1/120ths keep the remainder exact.
                if vertical.is_finite() {
                    self.scroll = (self.scroll + (vertical * 120.0).round() as i32).clamp(-120_000, 120_000);
                }
                let notches = self.scroll / 120;
                if notches != 0 {
                    self.scroll -= notches * 120;
                    output.wheel_notches = u64::from(notches.unsigned_abs());
                    output.records.push(self.pointer.event(
                        timestamp,
                        self.position,
                        self.size,
                        -(notches as i16),
                        self.buttons,
                    )?);
                }
            }
            // Display size changes are handled by the data plane.
            LocalInput::Displays { .. } | LocalInput::DecoderRate { .. } => {}
            LocalInput::FocusLost | LocalInput::Closed => {
                output.records.extend(self.keyboard.release_all(timestamp));
                if self.buttons != 0 {
                    self.buttons = 0;
                    output.records.push(self.pointer.event(
                        timestamp,
                        self.position,
                        self.size,
                        0,
                        0,
                    )?);
                }
                if matches!(event, LocalInput::Closed) {
                    output.closed = true;
                }
            }
        }
        Ok(output)
    }
}
