//! Data-manager control packets recovered from Core ARM64 0x11bdb4,
//! 0x1212b8 and 0x127270. This does not implement reliable media retransmission.
use crate::{Error, Result, data_header::DataHeader, video_transport::MediaPacket};
use std::time::Duration;
pub const CONTROL_CHANNEL: u8 = 9;
/// Clear transport word from Core 0x127b0c. ECN here signals support through
/// the transport header; L3 ECN is disabled as in the frozen native session.
pub fn transport_header(header: DataHeader, priority: u8, ecn: bool) -> Result<u32> {
    let base = if ecn { 0x9000_0000 } else { 0x8000_0000 };
    let session = u32::from(priority & 3) << 25;
    if header.bytes[1] & 8 != 0 {
        return Ok(if matches!(header.dwords[0], 2 | 4) {
            base | session | 0x0120_0000
        } else {
            base | 0x07a0_0000
        });
    }
    let channel = match header.bytes[0] {
        2 => 0x0100_0000,
        4 | 5 | 16 => 0x00c7_0000,
        6 => 0x00c9_0000,
        7 => 0x0108_0000,
        8 => return Ok(base | 0x0781_0000),
        9 => 0x0102_0000,
        10 | 11 => 0x0143_0000,
        12 => 0, // Native falls through its unexpected-channel branch.
        13 => 0x0144_0000,
        _ => return Err(Error::Invalid("unsupported transport header channel")),
    };
    Ok(base | session | channel)
}

/// Byte 3: low nibble missing, high nibble arrived, starting at ACK+1.
/// Native 0x124300 clears the arrived count when the gap exceeds 15.
pub fn encode_piggyback_sack(missing: u8, arrived: u8) -> u8 {
    if missing > 15 {
        15
    } else {
        missing | (arrived.min(15) << 4)
    }
}
/// ACK-only byte 3 counts body bytes (even, at most 254); piggybacked
/// data/control uses nibbles. Invalid ACK-only extensions fall back to the
/// cumulative ACK, as native update_received_acks 0x127c50 does.
pub fn decode_sack(header: DataHeader, body: &[u8]) -> Vec<[u8; 2]> {
    let count = header.bytes[3];
    if header.bytes[1] & 2 == 0 || count == 0 {
        Vec::new()
    } else if header.bytes[1] & 9 != 0 {
        vec![[count & 15, count >> 4]]
    } else if count & 1 == 0 && usize::from(count) == body.len() {
        body.chunks_exact(2).map(|p| [p[0], p[1]]).collect()
    } else {
        Vec::new()
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Control {
    Ping = 2,
    Pong = 4,
    Invite = 0x100,
    InviteOk = 0x200,
    Bye = 0x400,
    ByeOk = 0x800,
    NoEcnSupport = 0x1000,
    /// "Notifying peer of activation state": native
    /// tera_mgmt_pcoip_data_send_app_packet(9, 0x20, 0) at Core 0x11f614,
    /// sent once the client session reaches OPEN.ACTIVE. The peer answers
    /// with its own 0x20 and only then starts KMP/imaging/VCHAN traffic.
    ActivationState = 0x20,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Waiting,
    Active,
    Closed,
}
pub struct Activation {
    state: State,
    attempts: u8,
    control_sequence: u16,
    timeout: Duration,
}
impl Default for Activation {
    fn default() -> Self {
        Self {
            state: State::Waiting,
            attempts: 0,
            control_sequence: 0,
            timeout: Duration::from_millis(125),
        }
    }
}
impl Activation {
    pub fn state(&self) -> State {
        self.state
    }
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
    /// Native initial retry interval 125 ms (constant0x4c1ce8), doubled per
    /// attempt; the eighth unacknowledged transmission terminates activation.
    pub fn invite(&mut self) -> Result<Vec<u8>> {
        if self.state != State::Waiting || self.attempts >= 8 {
            return Err(Error::Invalid("data activation is not pending"));
        }
        self.attempts += 1;
        let packet = self.packet(Control::Invite, 0)?;
        self.timeout = self.timeout.saturating_mul(2);
        Ok(packet)
    }
    pub fn exhausted(&self) -> bool {
        self.state == State::Waiting && self.attempts >= 8
    }
    /// Control packets use a global sequence counter independent of reliable
    /// per-media data sequences. Native increments before writing the header.
    pub fn packet(&mut self, control: Control, value: u32) -> Result<Vec<u8>> {
        self.control_sequence = self.control_sequence.wrapping_add(1);
        MediaPacket::encode(
            DataHeader {
                bytes: [CONTROL_CHANNEL, 8, 0, 0],
                words: [self.control_sequence, u16::MAX],
                dwords: [control as u32, value],
            },
            &[],
        )
    }
    /// Return an immediate response, if needed. Input has already passed the
    /// authenticated media packet parser; reject non-control channel records.
    pub fn receive(&mut self, header: DataHeader) -> Result<Option<Vec<u8>>> {
        if header.bytes[0] != CONTROL_CHANNEL || header.bytes[1] & 8 == 0 {
            return Err(Error::Invalid("not a data-manager control packet"));
        }
        match header.dwords[0] {
            0x200 => {
                if self.state == State::Waiting {
                    self.state = State::Active;
                }
                Ok(None)
            }
            2 => self.packet(Control::Pong, header.dwords[1]).map(Some),
            0x400 => {
                self.state = State::Closed;
                self.packet(Control::ByeOk, 0).map(Some)
            }
            0x800 => {
                self.state = State::Closed;
                Ok(None)
            }
            // A client logs a received INVITE and otherwise ignores it.
            _ => Ok(None),
        }
    }
}

use std::{collections::BTreeMap, time::Instant};
/// A bounded cumulative-ACK channel. Wire flags/sequence fields are recovered;
/// queue bounds and retransmission interval are caller policy.
pub struct ReliableChannel {
    channel: u8,
    tx_next: u16,
    tx_ack_next: u16,
    rx_next: u16,
    control_sequence: u16,
    pending: BTreeMap<u16, (Vec<u8>, Instant, bool)>,
    reordered: BTreeMap<u16, (DataHeader, Vec<u8>)>,
    rto: Duration,
    selective_ack: bool,
    /// Smoothed time from sending a packet to the server acknowledging it
    /// (1/8 weighting, as TCP), including any ack delay at the server.
    rtt: Option<Duration>,
    /// Mean deviation of the round trip (1/4 weighting, as TCP).
    rtt_deviation: Duration,
    /// Sequences sent more than once: their acks are ambiguous and do not
    /// time the round trip (Karn).
    resent: std::collections::BTreeSet<u16>,
}
/// Lower bound of the adaptive retransmission timeout. The native timer for
/// reliable channels is not recovered; the configured one (125 ms, the data
/// manager's native retry interval) stays the upper bound, so the client
/// never resends later than before. Resends are deduplicated by sequence.
const MIN_RTO: Duration = Duration::from_millis(40);
pub struct Receive {
    pub delivered: Vec<(DataHeader, Vec<u8>)>,
    pub responses: Vec<Vec<u8>>,
}
impl ReliableChannel {
    /// Initial sequence numbers must come from session/channel initialization.
    pub fn new(channel: u8, tx_initial: u16, rx_initial: u16, rto: Duration) -> Result<Self> {
        if channel > 16 || rto.is_zero() {
            return Err(Error::Invalid("invalid reliable channel parameters"));
        }
        Ok(Self {
            channel,
            tx_next: tx_initial,
            tx_ack_next: tx_initial,
            rx_next: rx_initial,
            control_sequence: 0,
            pending: BTreeMap::new(),
            reordered: BTreeMap::new(),
            rto,
            selective_ack: false,
            rtt: None,
            rtt_deviation: Duration::ZERO,
            resent: std::collections::BTreeSet::new(),
        })
    }
    pub fn rtt(&self) -> Option<Duration> {
        self.rtt
    }
    /// Retransmission timeout: smoothed round trip plus four deviations (as
    /// TCP) within [`MIN_RTO`, configured], the configured one until the
    /// first round trip is measured. A lost keystroke or click waited the
    /// full 125 ms before (latency audit 3, item 6).
    pub fn rto(&self) -> Duration {
        self.rtt
            .map_or(self.rto, |rtt| (rtt + self.rtt_deviation * 4).clamp(MIN_RTO, self.rto.max(MIN_RTO)))
    }
    pub fn with_selective_ack(mut self, enabled: bool) -> Self {
        self.selective_ack = enabled;
        self
    }
    /// Native packet-run order is relative to the cumulative ACK, including
    /// wrap. Stop at a capped gap/run instead of asserting arrival beyond it.
    fn sack_runs(&self) -> Vec<[u8; 2]> {
        let mut distances: Vec<u16> = self
            .reordered
            .keys()
            .map(|s| s.wrapping_sub(self.rx_next))
            .collect();
        distances.sort_unstable();
        let mut runs = Vec::new();
        let mut next = 0u16;
        let mut i = 0;
        while i < distances.len() && runs.len() < 127 {
            let start = distances[i];
            let missing = start - next;
            if missing > 255 {
                runs.push([255, 0]);
                break;
            }
            let mut end = start + 1;
            i += 1;
            while i < distances.len() && distances[i] == end && end - start < 255 {
                end += 1;
                i += 1;
            }
            runs.push([missing as u8, (end - start) as u8]);
            next = end;
        }
        runs
    }
    pub fn outstanding(&self) -> usize {
        self.pending.len()
    }
    pub fn send(&mut self, body: &[u8], tag: [u32; 2], now: Instant) -> Result<Vec<u8>> {
        if body.len() > 1548
            || self.pending.len() >= 256
            || self.pending.contains_key(&self.tx_next)
        {
            return Err(Error::Limit);
        }
        let sack = if self.selective_ack {
            self.sack_runs()
                .first()
                .map_or(0, |r| encode_piggyback_sack(r[0], r[1]))
        } else {
            0
        };
        let packet = MediaPacket::encode(
            DataHeader {
                bytes: [self.channel, 3, 0, sack],
                words: [self.tx_next, self.rx_next.wrapping_sub(1)],
                dwords: tag,
            },
            body,
        )?;
        self.pending
            .insert(self.tx_next, (packet.clone(), now, false));
        self.tx_next = self.tx_next.wrapping_add(1);
        Ok(packet)
    }
    pub fn ack(&mut self, request_retransmit: bool) -> Result<Vec<u8>> {
        self.control_sequence = self.control_sequence.wrapping_add(1);
        let runs = if self.selective_ack {
            self.sack_runs()
        } else {
            Vec::new()
        };
        let body: Vec<u8> = runs.into_iter().flatten().collect();
        MediaPacket::encode(
            DataHeader {
                bytes: [
                    self.channel,
                    if request_retransmit { 6 } else { 2 },
                    0,
                    body.len() as u8,
                ],
                words: [self.control_sequence, self.rx_next.wrapping_sub(1)],
                dwords: [0, 0],
            },
            &body,
        )
    }
    pub fn receive(&mut self, header: DataHeader, body: &[u8], now: Instant) -> Result<Receive> {
        if body.len() > 1548 {
            return Err(Error::Limit);
        }
        if header.bytes[0] != self.channel {
            return Err(Error::Invalid("wrong reliable channel"));
        }
        let mut result = Receive {
            delivered: Vec::new(),
            responses: Vec::new(),
        };
        if header.bytes[1] & 2 != 0 {
            let ack = header.words[1];
            let runs = if self.selective_ack {
                decode_sack(header, body)
            } else {
                Vec::new()
            };
            // Never let an ACK beyond the last assigned TX sequence free data.
            let last = self.tx_next.wrapping_sub(1);
            let ack_advances = if self.selective_ack {
                // Native 0x127c50 accepts ACK in [next unacked, next TX),
                // including wrapped windows; repeats/initial ACK=-1 do not advance.
                ack.wrapping_sub(self.tx_ack_next) < self.tx_next.wrapping_sub(self.tx_ack_next)
            } else {
                last.wrapping_sub(ack) < 0x8000
                    && ack.wrapping_add(1).wrapping_sub(self.tx_ack_next) < 0x8000
            };
            // Duplicate ACKs (including initial ACK = tx_ack_next - 1) still
            // carry SACK blocks and retransmit requests for unacked packets.
            let dup_ack = self.selective_ack
                && self.tx_ack_next != self.tx_next
                && ack == self.tx_ack_next.wrapping_sub(1);
            if ack_advances {
                // The newest packet this ack covers times the round trip.
                if let Some((_, sent, _)) = self.pending.get(&ack)
                    && !self.resent.contains(&ack)
                {
                    let sample = now.saturating_duration_since(*sent);
                    match self.rtt {
                        None => {
                            self.rtt = Some(sample);
                            self.rtt_deviation = sample / 2;
                        }
                        Some(old) => {
                            self.rtt_deviation = (self.rtt_deviation * 3 + old.abs_diff(sample)) / 4;
                            self.rtt = Some((old * 7 + sample) / 8);
                        }
                    }
                }
                self.tx_ack_next = ack.wrapping_add(1);
                self.pending
                    .retain(|sequence, _| ack.wrapping_sub(*sequence) >= 0x8000);
                let pending = &self.pending;
                self.resent.retain(|sequence| pending.contains_key(sequence));
            }
            if ack_advances || dup_ack {
                let mut offset = 0u16;
                for [missing, arrived] in &runs {
                    let start = offset + u16::from(*missing);
                    let end = start + u16::from(*arrived);
                    for (sequence, (_, _, received)) in &mut self.pending {
                        let distance = sequence.wrapping_sub(ack.wrapping_add(1));
                        if (start..end).contains(&distance) {
                            *received = true;
                        }
                    }
                    offset = end;
                }
                if header.bytes[1] & 4 != 0 {
                    // With SACK, native requests only explicitly missing runs.
                    // A zero extension does not request every outstanding packet.
                    let refresh = self.retransmit_ack_fields();
                    for sequence in self.pending_sequences() {
                        let (packet, sent, received) = self.pending.get_mut(&sequence).unwrap();
                        let distance = sequence.wrapping_sub(ack.wrapping_add(1));
                        let missing = if self.selective_ack {
                            let mut offset = 0u16;
                            runs.iter().any(|[gap, arrived]| {
                                let end = offset + u16::from(*gap);
                                let matches = (offset..end).contains(&distance);
                                offset = end + u16::from(*arrived);
                                matches
                            })
                        } else {
                            true
                        };
                        if !*received && missing {
                            *sent = now;
                            self.resent.insert(sequence);
                            if let Some((ack, sack)) = refresh {
                                packet[3] = sack;
                                packet[6..8].copy_from_slice(&ack.to_be_bytes());
                            }
                            result.responses.push(packet.clone());
                        }
                    }
                }
            }
        }
        if header.bytes[1] & 1 == 0 {
            return Ok(result);
        }
        let sequence = header.words[0];
        let distance = sequence.wrapping_sub(self.rx_next);
        if distance == 0 {
            result.delivered.push((header, body.to_vec()));
            self.rx_next = self.rx_next.wrapping_add(1);
            while let Some(packet) = self.reordered.remove(&self.rx_next) {
                result.delivered.push(packet);
                self.rx_next = self.rx_next.wrapping_add(1);
            }
        } else if distance < 0x8000 {
            if distance <= 1024
                && (self.reordered.len() < 256 || self.reordered.contains_key(&sequence))
            {
                self.reordered
                    .entry(sequence)
                    .or_insert_with(|| (header, body.to_vec()));
            } else {
                // Keep the channel alive and request the missing prefix. Never
                // allocate arbitrary amounts of reorder state for a distant packet.
                result.responses.push(self.ack(true)?);
                return Ok(result);
            }
        }
        result.responses.push(self.ack(!self.reordered.is_empty())?);
        Ok(result)
    }
    /// Returned plaintext must be encrypted anew: never reuse an AES packet IV.
    pub fn retransmit_due(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let refresh = self.retransmit_ack_fields();
        let rto = self.rto();
        for sequence in self.pending_sequences() {
            let (packet, sent, received) = self.pending.get_mut(&sequence).unwrap();
            if !*received && now.saturating_duration_since(*sent) >= rto {
                *sent = now;
                self.resent.insert(sequence);
                if let Some((ack, sack)) = refresh {
                    packet[3] = sack;
                    packet[6..8].copy_from_slice(&ack.to_be_bytes());
                }
                packets.push(packet.clone());
            }
        }
        packets
    }
    /// Native pending-list traversal follows assignment order across wrap.
    fn pending_sequences(&self) -> Vec<u16> {
        let mut sequences: Vec<_> = self.pending.keys().copied().collect();
        sequences.sort_unstable_by_key(|s| s.wrapping_sub(self.tx_ack_next));
        sequences
    }
    /// Native retransmission refreshes ACK/SACK without changing media sequence.
    fn retransmit_ack_fields(&self) -> Option<(u16, u8)> {
        self.selective_ack.then(|| {
            (
                self.rx_next.wrapping_sub(1),
                self.sack_runs()
                    .first()
                    .map_or(0, |r| encode_piggyback_sack(r[0], r[1])),
            )
        })
    }
}

/// Unreliable, in-order data channel such as UFCC channel 9 (native config
/// `[9,0,0,0,0,0]` in tera_mgmt_pcoip_data_init 0x11b1c8).
///
/// TX follows the unreliable-data branch of encoder 0x127270 (static trace,
/// not yet emulated): flags 3, word0 = per-channel post-increment sequence,
/// word1 = 0, zero tag. The initial sequence is assumed to be 0 (zeroed
/// channel state). RX drops stale and duplicate sequences because the
/// channel's out-of-order flag is clear; there is no ACK or retransmission.
pub struct UnreliableChannel {
    channel: u8,
    tx_next: u16,
    rx_last: Option<u16>,
}
impl UnreliableChannel {
    pub fn new(channel: u8) -> Result<Self> {
        if channel > 16 {
            return Err(Error::Invalid("invalid unreliable channel"));
        }
        Ok(Self {
            channel,
            tx_next: 0,
            rx_last: None,
        })
    }
    pub fn send(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        self.send_with_metadata(body, 0)
    }
    /// Send with the caller's metadata in the header's first dword (native
    /// `tera_pcoip_data_send` 0x11f788 takes it as an argument; the
    /// microphone puts its volume there).
    pub fn send_with_metadata(&mut self, body: &[u8], metadata: u32) -> Result<Vec<u8>> {
        if body.len() > 1548 {
            return Err(Error::Limit);
        }
        let packet = MediaPacket::encode(
            DataHeader {
                bytes: [self.channel, 3, 0, 0],
                words: [self.tx_next, 0],
                dwords: [metadata, 0],
            },
            body,
        )?;
        self.tx_next = self.tx_next.wrapping_add(1);
        Ok(packet)
    }
    /// Return whether a data packet should be delivered.
    pub fn accept(&mut self, header: DataHeader) -> bool {
        if header.bytes[0] != self.channel || header.bytes[1] & 1 == 0 {
            return false;
        }
        let sequence = header.words[0];
        if let Some(last) = self.rx_last
            && sequence.wrapping_sub(last).wrapping_sub(1) >= 0x8000
        {
            return false;
        }
        self.rx_last = Some(sequence);
        true
    }
}
