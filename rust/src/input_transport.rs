//! KMP records through HDC/SCP/SAR, recovered from ARM64 0x114a48,
//! 0xef254, 0xef80c, 0x1a6628, 0x1a7910, and 0xefa70.
use crate::{Error, Result, segmentation};
use std::time::Duration;
/// Native HDC uses reliable PCoIP media channel 10; input is SCP subchannel zero.
pub const CHANNEL: u8 = 10;
pub const TAG: u64 = 0;
pub const DEFAULT_MTU: usize = 1000;
pub const MAX_BATCH_BYTES: usize = 32760;
/// Native clock conversion is monotonic seconds*1000 + nanoseconds/1,000,000,
/// truncated to u32. Supply elapsed monotonic time, not UNIX wall-clock time.
pub fn timestamp(elapsed: Duration) -> u32 {
    elapsed.as_millis() as u32
}
/// Reserved bytes are caller-selected because native serializers leave them
/// unwritten. Zero is the default Rust policy; live captures have not validated it.
pub struct Encoder {
    pub mtu: usize,
    pub scp_reserved: u8,
    pub sar_reserved: u8,
}
impl Default for Encoder {
    fn default() -> Self {
        Self {
            mtu: DEFAULT_MTU,
            scp_reserved: 0,
            sar_reserved: 0,
        }
    }
}
impl Encoder {
    /// Returned bodies go into channel 10 reliable packets with application tag zero.
    /// The transport adds the DataHeader, inner padding, and authenticated framing.
    pub fn encode(&self, records: &[[u8; 20]]) -> Result<Vec<Vec<u8>>> {
        let size = records.len().checked_mul(20).ok_or(Error::Limit)?;
        if size > MAX_BATCH_BYTES {
            return Err(Error::Limit);
        }
        if records.is_empty() {
            return Ok(Vec::new());
        }
        let mut payload = Vec::with_capacity(size);
        for record in records {
            if record[..4] != [0, 10, 0, 1] && record[..4] != [0, 10, 0, 2] {
                return Err(Error::Invalid("unsupported KMP input record"));
            }
            payload.extend_from_slice(record);
        }
        self.encode_payload(&payload)
    }
    pub fn encode_payload(&self, payload: &[u8]) -> Result<Vec<Vec<u8>>> {
        if payload.len() > MAX_BATCH_BYTES {
            return Err(Error::Limit);
        }
        segmentation::segment(
            payload,
            &[0, 0, 0, self.scp_reserved],
            self.mtu,
            self.sar_reserved,
        )
    }
}
/// Ordered reliable channel payloads only; retransmits/reordering are transport work.
#[derive(Default)]
pub struct Decoder {
    sar: segmentation::Reassembler,
}
impl Decoder {
    pub fn reset(&mut self) {
        self.sar.reset();
    }
    pub fn push(&mut self, body: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(header) = body.get(..4) else {
            self.reset();
            return Err(Error::Truncated);
        };
        if header[..3] != [0, 0, 0] {
            self.reset();
            return Err(Error::Invalid("not a KMP SCP data fragment"));
        }
        self.sar.push(&body[4..])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Ready,
    Connecting,
    Open,
}
pub struct Session {
    pub encoder: Encoder,
    client_auto_repeat: bool,
    decoder: Decoder,
    state: State,
    active: bool,
    cursor: crate::cursor::Decoder,
}
/// Server typematic timing in milliseconds. A native 0xffff/0xffff pair disables repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyboardRate {
    pub interval_ms: u16,
    pub delay_ms: u16,
}
impl KeyboardRate {
    pub fn disabled(self) -> bool {
        self.interval_ms == u16::MAX && self.delay_ms == u16::MAX
    }
}
pub fn parse_keyboard_rate(apdu: &[u8], client_auto_repeat: bool) -> Result<KeyboardRate> {
    if apdu.len() != 12 || apdu[..4] != [0, 10, 0, 6] {
        return Err(Error::Invalid("invalid KMP keyboard rate APDU"));
    }
    if !client_auto_repeat {
        return Ok(KeyboardRate {
            interval_ms: u16::MAX,
            delay_ms: u16::MAX,
        });
    }
    Ok(KeyboardRate {
        interval_ms: u16::from_be_bytes(apdu[8..10].try_into().unwrap()).max(30),
        delay_ms: u16::from_be_bytes(apdu[10..12].try_into().unwrap()).max(200),
    })
}
/// SET_KBD_LOCK lock bits (byte 8), HID LED order: NUM=bit 0, CAPS=bit 1,
/// SCROLL=bit 2, KANA=bit 3. The official handler (PCoIPCore 0x116284) passes
/// its log's variadic arguments on the stack as bit 1 (CAPS), bit 0 (NUM),
/// bit 2, bit 3; the agent reports `Num | Caps<<1 | Scroll<<2 | Kana<<3`
/// (`updateLedState` 0x640970). Until 2026-10-12 these two were swapped here.
pub const LOCK_NUM: u8 = 1;
pub const LOCK_CAPS: u8 = 2;
/// Host SET_KBD_LOCK (KMP APDU type 7, dispatched by the official
/// `mgmt_kmp_app_process_fcc_rx_event` jump table): 12 bytes, a big-endian
/// timestamp in bytes 4..8 and the lock bits in byte 8. The Linux agent sends
/// it when an X keyboard indicator changes (`syncClientKeyboard`).
pub fn parse_keyboard_locks(apdu: &[u8]) -> Result<u8> {
    if apdu.len() != 12 || apdu[..4] != [0, 10, 0, 7] {
        return Err(Error::Invalid("invalid KMP keyboard lock APDU"));
    }
    Ok(apdu[8])
}
pub struct Received {
    pub keyboard_rate: Option<KeyboardRate>,
    pub keyboard_locks: Option<u8>,
    pub outgoing: Vec<Vec<u8>>,
    pub apdu: Option<Vec<u8>>,
    pub cursor: Option<crate::cursor::Update>,
}
impl Default for Session {
    fn default() -> Self {
        Self {
            encoder: Encoder::default(),
            client_auto_repeat: true,
            decoder: Decoder::default(),
            state: State::Ready,
            active: false,
            cursor: Default::default(),
        }
    }
}
impl Session {
    /// Apply the selected kmpa auto-repeat capability before receiving server timing.
    pub fn configure_auto_repeat(&mut self, enabled: bool) {
        self.client_auto_repeat = enabled;
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn active(&self) -> bool {
        self.state == State::Open && self.active
    }
    fn control(&self, kind: u8) -> Result<Vec<Vec<u8>>> {
        segmentation::segment(
            &[kind],
            &[0, 0, kind, self.encoder.scp_reserved],
            self.encoder.mtu,
            self.encoder.sar_reserved,
        )
    }
    pub fn begin(&mut self) -> Result<Vec<Vec<u8>>> {
        if self.state != State::Ready {
            return Err(Error::Invalid("KMP SCP already started"));
        }
        let bodies = self.control(1)?;
        self.state = State::Connecting;
        Ok(bodies)
    }
    /// Re-send the invitation on the caller's negotiated SCP timer.
    pub fn retry_invite(&self) -> Result<Vec<Vec<u8>>> {
        if self.state != State::Connecting {
            return Err(Error::Invalid("KMP SCP not connecting"));
        }
        self.control(1)
    }
    pub fn reset(&mut self) {
        self.state = State::Ready;
        self.active = false;
        self.decoder.reset();
        self.cursor = Default::default();
    }
    pub fn input(&self, records: &[[u8; 20]]) -> Result<Vec<Vec<u8>>> {
        if !self.active() {
            return Err(Error::Invalid("server has not activated KMP input"));
        }
        self.encoder.encode(records)
    }
    /// Feed ordered reliable channel 10 bodies. Other SCP users are ignored.
    pub fn receive(&mut self, body: &[u8]) -> Result<Received> {
        let h = body.get(..4).ok_or(Error::Truncated)?;
        if h[1] != 0 || h[2] > 2 {
            return Err(Error::Invalid("invalid SCP header"));
        }
        if h[0] > 7 {
            return Err(Error::Invalid("invalid SCP user"));
        }
        let mut result = Received {
            keyboard_rate: None,
            keyboard_locks: None,
            outgoing: Vec::new(),
            apdu: None,
            cursor: None,
        };
        if h[0] != 0 {
            return Ok(result);
        }
        match h[2] {
            1 => {
                // Native resets SAR and acknowledges peer invitations while connecting/open.
                self.decoder.reset();
                result.outgoing = self.control(2)?;
                self.state = State::Open;
            }
            2 => {
                if self.state == State::Connecting {
                    self.state = State::Open;
                }
            }
            0 => {
                if self.state != State::Open {
                    return Err(Error::Invalid("SCP data before open"));
                }
                let Some(apdu) = self.decoder.push(body)? else {
                    return Ok(result);
                };
                if apdu.len() < 4 {
                    return Err(Error::Truncated);
                }
                match &apdu[..4] {
                    [0, 10, 0, 3 | 4 | 5 | 8] => {
                        // Unsupported or malformed cursor updates must not terminate
                        // video/input. No cache mutation occurs on decode failure.
                        result.cursor = self.cursor.receive(&apdu).ok().flatten();
                    }
                    [0, 10, 0, 0] => {
                        if apdu.len() != 8 {
                            return Err(Error::Invalid("invalid KMP feature activation"));
                        }
                        // Native stores the low byte of the supplied activation value.
                        self.active = apdu[7] != 0;
                    }
                    [0, 10, 0, 6] => {
                        result.keyboard_rate =
                            Some(parse_keyboard_rate(&apdu, self.client_auto_repeat)?);
                    }
                    // Malformed lock reports are ignored, as cursor updates are.
                    [0, 10, 0, 7] => result.keyboard_locks = parse_keyboard_locks(&apdu).ok(),
                    [0, 10, 0, 10] => {
                        if apdu.len() != 4 {
                            return Err(Error::Invalid("invalid KMP feature query"));
                        }
                        result.outgoing =
                            self.encoder.encode_payload(&[0, 10, 0, 11, 0, 0, 0, 0])?;
                    }
                    _ => (),
                }
                result.apdu = Some(apdu);
            }
            _ => unreachable!(),
        }
        Ok(result)
    }
}
