//! Reliable FCC/SCP/SAR for DDC and KMP control. Original ARM64 e2778,
//! e2c88, e2d6c and e300c establish channel8 and a 1000-byte MTU.
use crate::{Error, Result, segmentation};
pub const CHANNEL: u8 = 8;
pub const DDC_USER: u8 = 0;
/// Native FCC mapping tables map keyboard/mouse user4 to SCP subchannel4.
pub const KMP_USER: u8 = 4;
/// Imaging manager user on both FCC (channel 8) and UFCC (channel 9). The
/// native imaging FSM connects both at INIT (Core 0x103398, 0x1033c8).
pub const IMAGING_USER: u8 = 2;
pub const DEFAULT_MTU: usize = 1000;
/// UFCC SCP MTU set by tera_mgmt_ufcc_init (Core 0x146848).
pub const UFCC_MTU: usize = 450;
pub const MAX_APDU: usize = 4000;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Ready,
    Connecting,
    Open,
}
pub struct Session {
    user: u8,
    state: State,
    sar: segmentation::Reassembler,
    pub mtu: usize,
    pub scp_reserved: u8,
    pub sar_reserved: u8,
}
#[derive(Default)]
pub struct Received {
    pub outgoing: Vec<Vec<u8>>,
    pub apdu: Option<Vec<u8>>,
    pub opened: bool,
}
impl Default for Session {
    fn default() -> Self {
        Self {
            user: DDC_USER,
            state: State::Ready,
            sar: Default::default(),
            mtu: DEFAULT_MTU,
            scp_reserved: 0,
            sar_reserved: 0,
        }
    }
}
impl Session {
    /// Separate control session for native KMP comm_control messages.
    /// Opening this FCC session precedes the HDC input-channel invitation.
    pub fn kmp_control() -> Self {
        Self {
            user: KMP_USER,
            ..Self::default()
        }
    }
    /// Imaging FCC session on reliable channel 8.
    pub fn imaging() -> Self {
        Self {
            user: IMAGING_USER,
            ..Self::default()
        }
    }
    /// Imaging UFCC session. UFCC is the same SCP framing carried on
    /// unreliable data channel 9 with a 450-byte MTU.
    pub fn ufcc_imaging() -> Self {
        Self {
            user: IMAGING_USER,
            mtu: UFCC_MTU,
            ..Self::default()
        }
    }
    /// A session that only completes the SCP open and discards APDUs. Used for
    /// media the server enabled whose open it waits for (`TEARDOWN` on
    /// `EVENT_*_OPEN_TIMEOUT`) but which this client does not implement:
    /// FCC user 1 USB and user 3 HDA audio on channel 8, and VCHAN management
    /// user 0 on channel 6 (MTU 1000, `mgmt_vchan_transport_init` 0x158448).
    pub fn stand_in(user: u8, mtu: usize) -> Self {
        Self {
            user,
            mtu,
            ..Self::default()
        }
    }
    pub fn user(&self) -> u8 {
        self.user
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn open(&self) -> bool {
        self.state == State::Open
    }
    pub fn reset(&mut self) {
        self.state = State::Ready;
        self.sar.reset();
    }
    fn control(&self, kind: u8) -> Result<Vec<Vec<u8>>> {
        segmentation::segment(
            &[kind],
            &[self.user, 0, kind, self.scp_reserved],
            self.mtu,
            self.sar_reserved,
        )
    }
    pub fn begin(&mut self) -> Result<Vec<Vec<u8>>> {
        if self.state != State::Ready {
            return Err(Error::Invalid("FCC SCP already started"));
        }
        let packets = self.control(1)?;
        self.state = State::Connecting;
        Ok(packets)
    }
    pub fn retry_invite(&self) -> Result<Vec<Vec<u8>>> {
        if self.state != State::Connecting {
            return Err(Error::Invalid("FCC SCP not connecting"));
        }
        self.control(1)
    }
    /// FCC APDUs use application tag zero. The reliable media channel adds its
    /// own header/padding, followed by negotiated AES encryption.
    pub fn send(&self, apdu: &[u8]) -> Result<Vec<Vec<u8>>> {
        if !self.open() {
            return Err(Error::Invalid("FCC SCP not open"));
        }
        if apdu.is_empty() || apdu.len() > MAX_APDU {
            return Err(Error::Limit);
        }
        segmentation::segment(
            apdu,
            &[self.user, 0, 0, self.scp_reserved],
            self.mtu,
            self.sar_reserved,
        )
    }
    /// Feed ordered channel8 bodies. Other FCC users are ignored.
    pub fn receive(&mut self, body: &[u8]) -> Result<Received> {
        let header = body.get(..4).ok_or(Error::Truncated)?;
        if header[0] > 7 || header[1] != 0 || header[2] > 2 {
            return Err(Error::Invalid("invalid FCC SCP header"));
        }
        let mut result = Received {
            outgoing: Vec::new(),
            apdu: None,
            opened: false,
        };
        if header[0] != self.user {
            return Ok(result);
        }
        match header[2] {
            1 => {
                self.sar.reset();
                result.outgoing = self.control(2)?;
                self.state = State::Open;
                result.opened = true;
            }
            2 => {
                if self.state == State::Connecting {
                    self.state = State::Open;
                    result.opened = true;
                }
            }
            0 => {
                if !self.open() {
                    return Err(Error::Invalid("FCC data before SCP open"));
                }
                let total = body.get(4..8).ok_or(Error::Truncated)?;
                if u32::from_be_bytes(total.try_into().unwrap()) as usize > MAX_APDU {
                    self.sar.reset();
                    return Err(Error::Limit);
                }
                result.apdu = self.sar.push(&body[4..])?;
            }
            _ => unreachable!(),
        }
        Ok(result)
    }
}

/// Native KMP FCC comm_control is an eight-byte APDU: type1 and a
/// big-endian open-channel flag. Unknown APDU types do not alter input state.
/// The supported flags are exactly0(close) and1(open); no application-level
/// reply is sent. Normal FCC/SCP transport acknowledgments still apply.
pub fn parse_kmp_comm_control(apdu: &[u8]) -> Result<Option<bool>> {
    let header = apdu.get(..4).ok_or(Error::Truncated)?;
    if header != [0, 0, 0, 1] {
        return Ok(None);
    }
    if apdu.len() != 8 {
        return Err(Error::Invalid("invalid KMP comm_control length"));
    }
    match u32::from_be_bytes(apdu[4..8].try_into().unwrap()) {
        0 => Ok(Some(false)),
        1 => Ok(Some(true)),
        _ => Err(Error::Invalid("unsupported KMP comm_control flag")),
    }
}

/// Serializer matching server0x88e1f0; useful for local protocol fixtures.
pub fn kmp_comm_control(open: bool) -> [u8; 8] {
    [0, 0, 0, 1, 0, 0, 0, u8::from(open)]
}
