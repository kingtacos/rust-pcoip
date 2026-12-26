//! Workstation sound: the server's audio stream on data channel 13 ("soft
//! audio"), decoded and played on the Mac (IDEAS.md J3).
//!
//! Recovered from the official client (`work/local-macos/audio/README.md`):
//! each datagram is a 12-byte RTP-like header — version bits `01`, payload
//! type, little-endian sequence and timestamp (the timestamp steps by the
//! frame size, 480 or 960 samples), stream id (0 = the one playback stream) —
//! then the encoded audio. With Opus and multichannel negotiated (our offer
//! is the official client's), the server sends standard stereo Opus packets
//! (`opus_multistream` with one coupled stream) as payload type 69, 68 when
//! the decoder must be reset first. A header-only datagram stands for a lost
//! frame. Nothing has to be sent back: soft audio only needs the HDA control
//! session open (already a stand-in) and channel 13 read. While the
//! workstation is silent the server stops sending (audio standby).
//!
//! Decoding uses macOS's own Opus decoder (AudioToolbox, variable frames per
//! packet), playback a Core Audio output unit on the Mac's default output,
//! fed through a lock-free ring buffer with a small jitter allowance.
//!
//! The microphone goes the other way on the same channel and header
//! (`OutboundMonoAudioHandler`): the workstation starts and stops it, mutes
//! it and sets its volume over the HDA control session (`MicControl`); the
//! client captures the Mac's default input at 48 kHz mono and sends Opus
//! (20 ms) when Opus was negotiated, 16-bit PCM (10 ms) otherwise.

/// The soft-audio data channel.
pub const CHANNEL: u8 = 13;
/// Sound ▸ Play Sound turned off (the desktop window sets it; playback
/// keeps decoding, so turning it back on is instant).
pub static MUTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub const SAMPLE_RATE: u32 = 48_000;
pub const CHANNELS: usize = 2;
/// Sound ▸ Uncompressed Audio, read when a session is negotiated: offer the
/// encodings without Opus, so the server sends L16 (16-bit PCM) when the
/// connection allows (`media::AudioOffer::Uncompressed`). Kept in
/// `~/Library/Application Support/Rust PCoIP/uncompressed-audio` ("on");
/// `RUST_PCOIP_UNCOMPRESSED_AUDIO=1/0` overrides it.
pub fn uncompressed_wanted() -> bool {
    if let Ok(value) = std::env::var("RUST_PCOIP_UNCOMPRESSED_AUDIO") {
        return value == "1";
    }
    std::env::var_os("HOME")
        .map(|home| std::path::Path::new(&home).join("Library/Application Support/Rust PCoIP/uncompressed-audio"))
        .and_then(|path| std::fs::read_to_string(path).ok())
        .is_some_and(|value| value.trim() == "on")
}
/// Sound ▸ MCP Bridge: read ADPCM 48 kHz stereo packets as a byte stream
/// (`mcp_bridge::adpcm`) for the Houdini MCP instead of playing them, when
/// the agent falls back to ADPCM. Off unless turned on; kept in
/// `~/Library/Application Support/Rust PCoIP/mcp-bridge` ("on");
/// `RUST_PCOIP_MCP_BRIDGE=1/0` overrides it.
pub fn mcp_bridge_wanted() -> bool {
    if let Ok(value) = std::env::var("RUST_PCOIP_MCP_BRIDGE") {
        return value == "1";
    }
    std::env::var_os("HOME")
        .map(|home| std::path::Path::new(&home).join("Library/Application Support/Rust PCoIP/mcp-bridge"))
        .and_then(|path| std::fs::read_to_string(path).ok())
        .is_some_and(|value| value.trim() == "on")
}
/// Sound ▸ Use Microphone turned off: nothing is captured or sent, whatever
/// the workstation asks (the desktop window sets it).
pub static MIC_OFF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Payload types (`InboundAudioHandler::handleAudio`, `verifyPayloadToCapabilities`).
pub mod payload {
    pub const OPUS_RESET: u8 = 0x44;
    pub const OPUS: u8 = 0x45;
    pub const SILENCE: u8 = 0x46;
    pub const L16_STEREO: u8 = 11;
    pub const L16_MONO: u8 = 10;
    pub const ADPCM_48K_STEREO: u8 = 0x47;
    pub const ADPCM_16K_MONO: u8 = 6;
    pub const ADPCM_8K_MONO: u8 = 7;
}

/// One audio datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioPacket<'a> {
    pub payload_type: u8,
    pub sequence: u16,
    pub timestamp: u32,
    pub stream: u32,
    /// Empty: a lost frame to conceal.
    pub payload: &'a [u8],
}
impl<'a> AudioPacket<'a> {
    pub const HEADER: usize = 12;
    pub fn parse(datagram: &'a [u8]) -> Option<Self> {
        let header = datagram.get(..Self::HEADER)?;
        if header[0] & 0xc0 != 0x40 {
            return None;
        }
        Some(Self {
            payload_type: header[1] & 0x7f,
            sequence: u16::from_le_bytes([header[2], header[3]]),
            timestamp: u32::from_le_bytes(header[4..8].try_into().ok()?),
            stream: u32::from_le_bytes(header[8..12].try_into().ok()?),
            payload: &datagram[Self::HEADER..],
        })
    }
    /// Build one for stream 0 (tests and the offline desktop's simulated server).
    pub fn encode(payload_type: u8, sequence: u16, timestamp: u32, payload: &[u8]) -> Vec<u8> {
        Self::encode_stream(payload_type, sequence, timestamp, 0, payload)
    }
    /// Build one (`OutboundMonoAudioHandler::constructPacket` 0x1b73f0).
    pub fn encode_stream(payload_type: u8, sequence: u16, timestamp: u32, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x40, payload_type & 0x7f];
        out.extend_from_slice(&sequence.to_le_bytes());
        out.extend_from_slice(&timestamp.to_le_bytes());
        out.extend_from_slice(&stream.to_le_bytes());
        out.extend_from_slice(payload);
        out
    }
}

/// Samples per channel in an Opus packet at 48 kHz, from its TOC byte
/// (RFC 6716 section 3.1); None for a malformed packet.
pub fn opus_frames(packet: &[u8]) -> Option<u32> {
    let toc = *packet.first()?;
    let config = toc >> 3;
    // Frame duration in units of 2.5 ms.
    let units = match config {
        0..=11 => [4, 8, 16, 24][usize::from(config % 4)],
        12..=15 => [4, 8][usize::from(config % 2)],
        _ => [1, 2, 4, 8][usize::from((config - 16) % 4)],
    };
    let frames = match toc & 3 {
        0 => 1,
        1 | 2 => 2,
        _ => u32::from(*packet.get(1)? & 0x3f),
    };
    let samples = units * 120 * frames;
    (frames > 0 && samples <= 5760).then_some(samples)
}

/// Decoded interleaved stereo samples waiting to be played: one producer
/// (the session worker), one consumer (Core Audio's render thread), no
/// locks. Starts once `target` frames are buffered, so network jitter does
/// not cause gaps; skips ahead when more than `limit` frames have piled up,
/// so delay never grows.
pub struct SampleRing {
    samples: Box<[std::cell::UnsafeCell<f32>]>,
    /// Total samples written / read (monotonic; index = value % capacity).
    written: std::sync::atomic::AtomicUsize,
    read: std::sync::atomic::AtomicUsize,
    playing: std::sync::atomic::AtomicBool,
    /// Linear gain as f32 bits (mute = 0).
    gain: std::sync::atomic::AtomicU32,
    target: usize,
    limit: usize,
    pub underruns: std::sync::atomic::AtomicU64,
    pub skipped: std::sync::atomic::AtomicU64,
}
// The producer only writes slots past `written`, the consumer only reads
// slots before it; the atomics order the hand-over.
unsafe impl Sync for SampleRing {}
unsafe impl Send for SampleRing {}
impl SampleRing {
    /// `target` and `limit` in frames (per channel).
    pub fn new(capacity_frames: usize, target: usize, limit: usize) -> Self {
        Self {
            samples: (0..capacity_frames * CHANNELS).map(|_| std::cell::UnsafeCell::new(0.0)).collect(),
            written: Default::default(),
            read: Default::default(),
            playing: Default::default(),
            gain: std::sync::atomic::AtomicU32::new(1.0f32.to_bits()),
            target: target * CHANNELS,
            limit: (limit * CHANNELS).min((capacity_frames - 1) * CHANNELS),
            underruns: Default::default(),
            skipped: Default::default(),
        }
    }
    pub fn buffered_frames(&self) -> usize {
        use std::sync::atomic::Ordering::Acquire;
        let read = self.read.load(Acquire);
        self.written.load(Acquire).saturating_sub(read) / CHANNELS
    }
    pub fn set_gain(&self, gain: f32) {
        self.gain.store(gain.to_bits(), std::sync::atomic::Ordering::Relaxed);
    }
    /// Producer: append interleaved samples; drops what does not fit.
    pub fn push(&self, interleaved: &[f32]) {
        use std::sync::atomic::Ordering::{Acquire, Release};
        let written = self.written.load(Acquire);
        let free = self.samples.len() - (written - self.read.load(Acquire));
        let count = interleaved.len().min(free) / CHANNELS * CHANNELS;
        for (offset, &sample) in interleaved[..count].iter().enumerate() {
            unsafe { *self.samples[(written + offset) % self.samples.len()].get() = sample };
        }
        self.written.store(written + count, Release);
    }
    /// Consumer: fill `out` (interleaved) with buffered samples or silence.
    pub fn pull(&self, out: &mut [f32]) {
        use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};
        let written = self.written.load(Acquire);
        let mut read = self.read.load(Relaxed);
        let mut available = written - read;
        if !self.playing.load(Relaxed) {
            if available < self.target {
                out.fill(0.0);
                return;
            }
            self.playing.store(true, Relaxed);
        }
        if available > self.limit {
            // Too far behind: drop the oldest, keep `target`.
            let skip = (available - self.target) / CHANNELS * CHANNELS;
            read += skip;
            available -= skip;
            self.skipped.fetch_add((skip / CHANNELS) as u64, Relaxed);
        }
        let gain = f32::from_bits(self.gain.load(Relaxed));
        let count = out.len().min(available);
        for (offset, sample) in out[..count].iter_mut().enumerate() {
            *sample = unsafe { *self.samples[(read + offset) % self.samples.len()].get() } * gain;
        }
        out[count..].fill(0.0);
        if count < out.len() {
            // Ran dry: wait for `target` again before resuming.
            self.playing.store(false, Relaxed);
            if count > 0 || available == 0 {
                self.underruns.fetch_add(1, Relaxed);
            }
        }
        self.read.store(read + count, Release);
    }
}

/// What the audio stream did, for the session log.
#[derive(Debug, Default, Clone)]
pub struct AudioStats {
    pub packets: u64,
    pub decoded_frames: u64,
    pub concealed: u64,
    pub gaps: u64,
    pub late: u64,
    pub decode_errors: u64,
    pub resets: u64,
    pub silence: u64,
    /// Payload types seen other than Opus/silence (L16, ADPCM, unknown).
    pub unsupported: std::collections::BTreeMap<u8, u64>,
    pub frame_sizes: std::collections::BTreeSet<u32>,
    /// The first distinct data-header (words, dwords) seen on channel 13:
    /// one of them carries the server's playback volume (to identify).
    pub headers: Vec<String>,
    /// The last volume the server sent (left, right dB).
    pub volume_db: Option<(i16, i16)>,
    /// Packets not played because they were loud white noise (`noise_like`).
    pub noise_muted: u64,
    /// Loudest decoded sample per side, before the volume (0..1 of full scale).
    pub peak: [f32; CHANNELS],
    /// Sum of |sample| per side over `level_frames`, for the average level.
    pub level_sum: [f64; CHANNELS],
    pub level_frames: u64,
    pub output: &'static str,
}
impl AudioStats {
    /// Note decoded audio's level (before the volume is applied).
    pub fn measure(&mut self, interleaved: &[f32]) {
        for frame in interleaved.chunks_exact(CHANNELS) {
            for (side, &sample) in frame.iter().enumerate() {
                self.peak[side] = self.peak[side].max(sample.abs());
                self.level_sum[side] += f64::from(sample.abs());
            }
        }
        self.level_frames += (interleaved.len() / CHANNELS) as u64;
    }
    /// Peak and average level per side in dB of full scale.
    fn levels(&self) -> String {
        let db = |value: f64| if value > 0.0 { format!("{:.0}", 20.0 * value.log10()) } else { "-inf".into() };
        (0..CHANNELS)
            .map(|side| {
                let average = self.level_sum[side] / self.level_frames.max(1) as f64;
                format!("{}/{}", db(f64::from(self.peak[side])), db(average))
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}
impl AudioStats {
    pub fn summary(&self, ring: Option<&SampleRing>) -> String {
        use std::sync::atomic::Ordering::Relaxed;
        let unsupported: Vec<String> = self.unsupported.iter().map(|(t, n)| format!("{t}:{n}")).collect();
        format!(
            "audio[output={} volume_db={:?} level_db=[{}] packets={} decoded={}ms concealed={} gaps={} late={} errors={} resets={} silence={} sizes={:?} types=[{}] underruns={} skipped_ms={} noise_muted={} headers=[{}]]",
            self.output,
            self.volume_db,
            self.levels(),
            self.packets,
            self.decoded_frames / u64::from(SAMPLE_RATE / 1000),
            self.concealed,
            self.gaps,
            self.late,
            self.decode_errors,
            self.resets,
            self.silence,
            self.frame_sizes,
            unsupported.join(" "),
            ring.map_or(0, |ring| ring.underruns.load(Relaxed)),
            ring.map_or(0, |ring| ring.skipped.load(Relaxed) / u64::from(SAMPLE_RATE / 1000)),
            self.noise_muted,
            self.headers.join(" "),
        )
    }
}

/// The workstation's playback volume from a channel-13 data header
/// (`dwords[0]`: left = low 16 bits, right = high 16 bits, signed whole dB;
/// `InboundAudioHandler::updateVolume` 0x1ab0ac, gain = 10^(dB/20) as in
/// `MacAudioManager::outputSetVolume` 0x2b5c0). 0x7fff carries no volume
/// (unity); gain is capped at +12 dB.
pub fn volume_gains(dword: u32) -> (f32, f32) {
    let gain = |value: u16| -> f32 {
        if value == 0x7fff {
            return 1.0;
        }
        let db = f32::from(value as i16);
        10f32.powf(db / 20.0).min(4.0)
    };
    (gain(dword as u16), gain((dword >> 16) as u16))
}

/// IMA ADPCM steps (89 entries), as in `adpcmCoderDecode`.
/// Microphone control from the workstation: HDA FCC user 3 APDUs of type
/// 0x52 (`mgmt_hda_apdu_fcc_receive_and_decode` 0xedf64), big-endian words:
/// type, subtype, value. Standby (0x53/0x54) and agent status (0x55) are not
/// microphone control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MicControl {
    /// Start sending; the value is the stream id for the packet headers (0
    /// with one device, `audio_input_ctrl_start_process` 0xed7c4).
    Start { stream: u32 },
    Stop { stream: u32 },
    Mute(bool),
    /// Microphone boost: logged, not applied.
    Boost(bool),
    /// The workstation's input volume in 16.16 fixed-point dB (`i32::MIN`:
    /// silence; `process_audio_input_ctrl_change_mic_volume` 0xedd70).
    Volume(i32),
}
impl MicControl {
    pub const APDU_TYPE: u32 = 0x52;
    pub fn parse(apdu: &[u8]) -> Option<Self> {
        let word = |at: usize| apdu.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
        if word(0)? != Self::APDU_TYPE {
            return None;
        }
        let value = word(8).unwrap_or(0);
        Some(match word(4)? {
            0 => Self::Start { stream: value },
            1 => Self::Stop { stream: value },
            2 => Self::Mute(true),
            3 => Self::Mute(false),
            4 => Self::Boost(true),
            5 => Self::Boost(false),
            6 => Self::Volume(value as i32),
            _ => return None,
        })
    }
    /// The APDU (tests and the offline desktop's simulated server).
    pub fn encode(self) -> Vec<u8> {
        let (subtype, value) = match self {
            Self::Start { stream } => (0, stream),
            Self::Stop { stream } => (1, stream),
            Self::Mute(on) => (if on { 2 } else { 3 }, 0),
            Self::Boost(on) => (if on { 4 } else { 5 }, 0),
            Self::Volume(volume) => (6, volume as u32),
        };
        [Self::APDU_TYPE, subtype, value].iter().flat_map(|word| word.to_be_bytes()).collect()
    }
}
/// Linear gain for a `MicControl::Volume`: 10^(v / 1310700), the 16.16 dB
/// conversion of `MacAudioManager::outputSetVolume`, applied in software and
/// clamped to 0..1 as `MacAudioDevices::volumeIn` 0x233948 does (no boost).
pub fn mic_gain(volume: i32) -> f32 {
    if volume == i32::MIN {
        return 0.0;
    }
    10f32.powf(volume as f32 / 1_310_700.0).min(1.0)
}
/// What the microphone sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MicCodec {
    /// Mono Opus, 20 ms per packet (the official client's choice when Opus
    /// is negotiated).
    Opus,
    /// 16-bit little-endian PCM, 10 ms per packet (960 bytes, inside the
    /// 1072-byte soft-audio MTU): without Opus (Sound ▸ Uncompressed Audio).
    L16,
}
impl MicCodec {
    /// Opus when the answer kept encoding 6 (`media::VideoInputAnswer::audio_encodings`).
    pub fn negotiated(audio_encodings: &[u32]) -> Self {
        if audio_encodings.contains(&6) { Self::Opus } else { Self::L16 }
    }
    /// Samples per packet at 48 kHz.
    pub fn frame(self) -> usize {
        match self {
            Self::Opus => 960,
            Self::L16 => 480,
        }
    }
}
/// Microphone samples in (mono, 48 kHz), channel-13 datagrams out:
/// fixed-size frames at the workstation's volume, the 12-byte header with
/// the sequence and timestamp stepping per frame (`OutboundMonoAudioHandler`
/// 0x1b7a6c / 0x1b73f0).
pub struct MicSender {
    codec: MicCodec,
    stream: u32,
    sequence: u16,
    timestamp: u32,
    frame: Vec<i16>,
    gain: f32,
    muted: bool,
    #[cfg(target_os = "macos")]
    opus: Option<OpusEncoder>,
    pub packets: u64,
    pub failures: u64,
}
impl MicSender {
    pub fn new(codec: MicCodec, stream: u32) -> Self {
        Self {
            codec,
            stream,
            sequence: 0,
            timestamp: 0,
            frame: Vec::with_capacity(codec.frame()),
            gain: 1.0,
            muted: false,
            #[cfg(target_os = "macos")]
            opus: if codec == MicCodec::Opus { OpusEncoder::new(1, codec.frame() as u32) } else { None },
            packets: 0,
            failures: 0,
        }
    }
    pub fn codec(&self) -> MicCodec {
        self.codec
    }
    pub fn set_level(&mut self, gain: f32, muted: bool) {
        (self.gain, self.muted) = (gain, muted);
    }
    /// Add captured samples; each finished frame's datagram goes to `out`.
    pub fn push(&mut self, samples: &[i16], out: &mut Vec<Vec<u8>>) {
        let size = self.codec.frame();
        let mut rest = samples;
        while !rest.is_empty() {
            let take = (size - self.frame.len()).min(rest.len());
            self.frame.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if self.frame.len() == size {
                if let Some(datagram) = self.finish_frame() {
                    out.push(datagram);
                }
                self.frame.clear();
            }
        }
    }
    fn finish_frame(&mut self) -> Option<Vec<u8>> {
        if self.muted || self.gain == 0.0 {
            self.frame.fill(0);
        } else if self.gain != 1.0 {
            for sample in &mut self.frame {
                *sample = (f32::from(*sample) * self.gain).round().clamp(-32768.0, 32767.0) as i16;
            }
        }
        let timestamp = self.timestamp;
        self.timestamp = self.timestamp.wrapping_add(self.frame.len() as u32);
        let (payload_type, payload) = match self.codec {
            MicCodec::L16 => (payload::L16_MONO, self.frame.iter().flat_map(|s| s.to_le_bytes()).collect::<Vec<u8>>()),
            MicCodec::Opus => {
                #[cfg(target_os = "macos")]
                let packet = self.opus.as_mut().and_then(|encoder| {
                    let pcm: Vec<f32> = self.frame.iter().map(|&s| f32::from(s) / 32768.0).collect();
                    encoder.encode(&pcm)
                });
                #[cfg(not(target_os = "macos"))]
                let packet: Option<Vec<u8>> = None;
                let Some(packet) = packet else {
                    self.failures += 1;
                    return None;
                };
                // The decoder starts fresh with the first packet.
                (if self.packets == 0 { payload::OPUS_RESET } else { payload::OPUS }, packet)
            }
        };
        let datagram = AudioPacket::encode_stream(payload_type, self.sequence, timestamp, self.stream, &payload);
        self.sequence = self.sequence.wrapping_add(1);
        self.packets += 1;
        Some(datagram)
    }
}

const ADPCM_STEPS: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
    130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658, 724, 796, 876, 963, 1060,
    1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484,
    7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];
const ADPCM_INDEX: [i32; 8] = [-1, -1, -1, -1, 2, 4, 6, 8];

/// The PCoIP ADPCM coder's state, as sent in each packet's header: IMA
/// steps with a second-order predictor (the next prediction is
/// 2·sample − previous sample). Recovered from the agent's
/// `adpcmCoderDecode` 0x574c90 and checked against the official client's
/// ARM64 coder run in Unicorn (`tests/fixtures/arm64-adpcm.json`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdpcmState {
    pub predicted: i16,
    pub previous: i16,
    pub index: u8,
}
impl AdpcmState {
    /// Five header bytes: prediction, previous sample (little-endian), step index.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.get(..5)?;
        Some(Self {
            predicted: i16::from_le_bytes([bytes[0], bytes[1]]),
            previous: i16::from_le_bytes([bytes[2], bytes[3]]),
            index: bytes[4],
        })
    }
    /// Decode `samples` 4-bit codes from `data` (high nibble first).
    pub fn decode(&mut self, data: &[u8], samples: usize, out: &mut Vec<i16>) {
        let mut predicted = i32::from(self.predicted);
        let mut previous = i32::from(self.previous);
        let mut index = usize::from(self.index.min(88));
        for n in 0..samples.min(data.len() * 2) {
            let byte = data[n / 2];
            let code = if n % 2 == 0 { byte >> 4 } else { byte & 0xf };
            let step = ADPCM_STEPS[index];
            let mut difference = step >> 3;
            if code & 4 != 0 {
                difference += step;
            }
            if code & 2 != 0 {
                difference += step >> 1;
            }
            if code & 1 != 0 {
                difference += step >> 2;
            }
            let sample = if code & 8 != 0 { predicted - difference } else { predicted + difference }.clamp(-32768, 32767);
            out.push(sample as i16);
            index = (index as i32 + ADPCM_INDEX[usize::from(code & 7)]).clamp(0, 88) as usize;
            predicted = (2 * sample - previous).clamp(-32768, 32767);
            previous = sample;
        }
        *self = Self { predicted: predicted as i16, previous: previous as i16, index: index as u8 };
    }
}

/// Linear upsampling of 8/16 kHz mono ADPCM to 48 kHz, continued across
/// packets.
#[derive(Debug, Default, Clone, Copy)]
pub struct Upsampler {
    last: f32,
}
impl Upsampler {
    pub fn push(&mut self, sample: f32, factor: usize, out: &mut Vec<f32>) {
        for step in 1..=factor {
            let value = self.last + (sample - self.last) * step as f32 / factor as f32;
            out.extend_from_slice(&[value, value]);
        }
        self.last = sample;
    }
}

/// Decode an uncompressed or ADPCM payload (`AdpcmDecoder::decode` 0x5720f0)
/// into interleaved 48 kHz stereo; None when malformed.
pub fn decode_pcm_family(payload_type: u8, data: &[u8], upsampler: &mut Upsampler, out: &mut Vec<f32>) -> Option<usize> {
    const SCALE: f32 = 1.0 / 32768.0;
    let start = out.len();
    let le = |pair: &[u8]| f32::from(i16::from_le_bytes([pair[0], pair[1]])) * SCALE;
    match payload_type {
        // L16 stereo: all left samples, then all right (planar), little-endian.
        payload::L16_STEREO => {
            if data.is_empty() || data.len() % 4 != 0 {
                return None;
            }
            let (left, right) = data.split_at(data.len() / 2);
            for (l, r) in left.chunks_exact(2).zip(right.chunks_exact(2)) {
                out.extend_from_slice(&[le(l), le(r)]);
            }
        }
        payload::L16_MONO => {
            if data.is_empty() || data.len() % 2 != 0 {
                return None;
            }
            for sample in data.chunks_exact(2) {
                let value = le(sample);
                out.extend_from_slice(&[value, value]);
            }
        }
        // ADPCM 48 kHz stereo: right then left state, then left codes, right codes.
        payload::ADPCM_48K_STEREO => {
            let codes = data.get(10..).filter(|codes| codes.len() >= 2)?;
            let (mut right, mut left) = (AdpcmState::read(&data[..5])?, AdpcmState::read(&data[5..10])?);
            let half = codes.len() / 2;
            let (mut l, mut r) = (Vec::with_capacity(half * 2), Vec::with_capacity(half * 2));
            left.decode(&codes[..half], half * 2, &mut l);
            right.decode(&codes[half..half * 2], half * 2, &mut r);
            for (l, r) in l.iter().zip(&r) {
                out.extend_from_slice(&[f32::from(*l) * SCALE, f32::from(*r) * SCALE]);
            }
        }
        // ADPCM 16/8 kHz mono, brought up to 48 kHz.
        payload::ADPCM_16K_MONO | payload::ADPCM_8K_MONO => {
            let codes = data.get(5..).filter(|codes| !codes.is_empty())?;
            let mut state = AdpcmState::read(&data[..5])?;
            let mut samples = Vec::with_capacity(codes.len() * 2);
            state.decode(codes, codes.len() * 2, &mut samples);
            let factor = if payload_type == payload::ADPCM_16K_MONO { 3 } else { 6 };
            for sample in samples {
                upsampler.push(f32::from(sample) * SCALE, factor, out);
            }
        }
        _ => return None,
    }
    Some((out.len() - start) / CHANNELS)
}

/// Audio MCP bridge probe (IDEAS J8): does the workstation's 16-bit audio
/// arrive bit for bit? The workstation plays the pattern below (made by
/// `scripts/mcp_bridge_pattern.py` with the same arithmetic); each stereo
/// frame is an invertible hash of its own index, so every received frame
/// names its place in the pattern — no alignment search — and all 32 bits
/// of every frame are checked. Playback hands it each L16 stereo packet's
/// raw samples (before the volume) and does not play pattern frames.
pub mod mcp_bridge {
    /// Mixed into the index so silence and simple signals are not pattern frames.
    pub const SEED: u32 = 0x5043_6f49;
    /// Indices recognized: up to ten minutes of pattern.
    pub const PATTERN_FRAMES: u32 = 48_000 * 600;
    /// Consecutive mismatches (10 ms) after which the pattern is taken to
    /// have ended rather than to be arriving corrupted.
    const LOST_SYNC: u32 = 480;

    /// lowbias32 (C. Wellons): a bijection on 32 bits.
    fn mix(mut x: u32) -> u32 {
        x ^= x >> 16;
        x = x.wrapping_mul(0x7feb_352d);
        x ^= x >> 15;
        x = x.wrapping_mul(0x846c_a68b);
        x ^ (x >> 16)
    }
    fn unmix(mut x: u32) -> u32 {
        x ^= x >> 16;
        x = x.wrapping_mul(0x4302_1123);
        x ^= (x >> 15) ^ (x >> 30);
        x = x.wrapping_mul(0x1d69_e2a5);
        x ^ (x >> 16)
    }
    /// Pattern frame `index`: (left, right).
    pub fn frame(index: u32) -> (i16, i16) {
        let value = mix(index.wrapping_add(SEED));
        (value as u16 as i16, (value >> 16) as u16 as i16)
    }
    /// The index a frame would have in the pattern (any frame has one;
    /// only indices below `PATTERN_FRAMES` in sequence count).
    pub fn index(left: i16, right: i16) -> u32 {
        unmix(u32::from(right as u16) << 16 | u32::from(left as u16)).wrapping_sub(SEED)
    }
    /// Mono pattern sample `index` (the return path's bit-exactness probe: the
    /// Mac sends these, the workstation records and compares). An invertible
    /// 16-bit ramp (× an odd stride, mod 2^16) so each recorded sample's index
    /// is recoverable (×30599 mod 2^16), sweeping all 16-bit values.
    pub fn mono_sample(index: u32) -> i16 {
        (index.wrapping_mul(0x9E37) & 0xffff) as u16 as i16
    }
    /// An L16 stereo payload as the agent sends it: all left samples, then
    /// all right, little-endian.
    pub fn l16_stereo(frames: &[(i16, i16)]) -> Vec<u8> {
        let left = frames.iter().flat_map(|f| f.0.to_le_bytes());
        let right = frames.iter().flat_map(|f| f.1.to_le_bytes());
        left.chain(right).collect()
    }
    /// The frames of an L16 stereo payload.
    pub fn frames(payload: &[u8]) -> Option<Vec<(i16, i16)>> {
        if payload.is_empty() || payload.len() % 4 != 0 {
            return None;
        }
        let (left, right) = payload.split_at(payload.len() / 2);
        Some(
            left.chunks_exact(2)
                .zip(right.chunks_exact(2))
                .map(|(l, r)| (i16::from_le_bytes([l[0], l[1]]), i16::from_le_bytes([r[0], r[1]])))
                .collect(),
        )
    }

    /// Mismatches waiting to be judged: corruption if the pattern resumes,
    /// the pattern's end if it does not.
    #[derive(Debug, Default, Clone)]
    struct Mismatches {
        count: u64,
        bits: [u64; 16],
        max_error: u32,
        examples: Vec<String>,
    }
    impl Mismatches {
        fn add(&mut self, expected: u32, got: (i16, i16)) {
            let want = frame(expected);
            for (w, g) in [(want.0, got.0), (want.1, got.1)] {
                let flipped = (w ^ g) as u16;
                for (bit, count) in self.bits.iter_mut().enumerate() {
                    *count += u64::from(flipped >> bit & 1);
                }
                self.max_error = self.max_error.max((i32::from(w) - i32::from(g)).unsigned_abs());
            }
            if self.examples.len() < 4 {
                self.examples.push(format!("{expected}:{},{}≠{},{}", got.0, got.1, want.0, want.1));
            }
            self.count += 1;
        }
        fn commit(&mut self, into: &mut Mismatches) {
            into.count += self.count;
            for (total, bits) in into.bits.iter_mut().zip(self.bits) {
                *total += bits;
            }
            into.max_error = into.max_error.max(self.max_error);
            for example in self.examples.drain(..) {
                if into.examples.len() < 4 {
                    into.examples.push(example);
                }
            }
            *self = Mismatches::default();
        }
    }

    #[derive(Debug, Default, Clone)]
    pub struct Probe {
        expected: Option<u32>,
        pending: Mismatches,
        wrong: Mismatches,
        /// Frames that were exactly the pattern frame expected.
        pub matched: u64,
        /// Frames jumped over when the pattern resumed further on (lost).
        pub skipped: u64,
        /// Times the pattern resumed at or before a frame already seen.
        pub repeated: u64,
        pub resyncs: u64,
        /// Silent frames (0, 0) while in step: before, between and after.
        pub silent: u64,
        /// Packets holding pattern frames (not played).
        pub packets: u64,
        pub first: Option<u32>,
        pub last: Option<u32>,
        /// L16 frames that sounded like noise but matched no pattern frame
        /// (the pattern altered on the way, e.g. by a volume), and the first
        /// few of them for working out how.
        pub noise_frames: u64,
        noise_sample: Vec<(i16, i16)>,
    }
    impl Probe {
        /// An L16 stereo packet that was noise-like but not pattern.
        pub fn note_noise(&mut self, frames: &[(i16, i16)]) {
            self.noise_frames += frames.len() as u64;
            if self.noise_sample.is_empty() {
                self.noise_sample = frames.iter().take(4).copied().collect();
            }
        }
        /// Check one packet's frames; true when they hold pattern frames.
        pub fn check(&mut self, frames: &[(i16, i16)]) -> bool {
            let mut pattern = false;
            for (at, &(left, right)) in frames.iter().enumerate() {
                if (left, right) == (0, 0) {
                    if self.expected.is_some() {
                        self.silent += 1;
                    }
                    continue;
                }
                let index = index(left, right);
                if self.expected == Some(index) {
                    self.accept(index);
                    pattern = true;
                    continue;
                }
                let follows = frames.get(at + 1).is_some_and(|&(l, r)| self::index(l, r) == index.wrapping_add(1));
                if index < PATTERN_FRAMES && follows {
                    // In step again (or for the first time).
                    match self.expected {
                        Some(expected) if index > expected => self.skipped += u64::from(index - expected),
                        Some(_) => self.repeated += 1,
                        None => (),
                    }
                    if self.first.is_some() {
                        self.resyncs += 1;
                    }
                    self.accept(index);
                    pattern = true;
                    continue;
                }
                let Some(expected) = self.expected else { continue };
                // In step, but not the frame expected: count it in its place.
                self.pending.add(expected, (left, right));
                self.expected = Some(expected.wrapping_add(1));
                pattern = true;
                if self.pending.count >= u64::from(LOST_SYNC) {
                    self.pending = Mismatches::default();
                    self.expected = None;
                }
            }
            self.packets += u64::from(pattern);
            pattern
        }
        fn accept(&mut self, index: u32) {
            let mut pending = std::mem::take(&mut self.pending);
            pending.commit(&mut self.wrong);
            self.matched += 1;
            self.first.get_or_insert(index);
            self.last = Some(index);
            self.expected = Some(index.wrapping_add(1));
        }
        /// Frames that arrived different from the pattern, with the bits
        /// that differed (bit 0 = least significant) and the largest
        /// difference in sample value.
        pub fn wrong(&self) -> u64 {
            self.wrong.count
        }
        pub fn summary(&self) -> String {
            if self.first.is_none() && self.noise_frames == 0 {
                return String::new();
            }
            format!(
                " mcp_bridge[matched={} wrong={} bits={:?} max_error={} examples=[{}] skipped={} repeated={} resyncs={} silent={} trailing={} range={}..{} packets={} noise_frames={} noise_sample={:?}]",
                self.matched,
                self.wrong.count,
                self.wrong.bits,
                self.wrong.max_error,
                self.wrong.examples.join(" "),
                self.skipped,
                self.repeated,
                self.resyncs,
                self.silent,
                self.pending.count,
                self.first.unwrap_or(0),
                self.last.unwrap_or(0),
                self.packets,
                self.noise_frames,
                self.noise_sample,
            )
        }
    }

    /// Reading the workstation's ADPCM (type 0x47) codes as a byte stream for
    /// the MCP bridge. When `pcoip.audio_bandwidth_limit` is below 1600 the
    /// agent sends ADPCM 48 kHz stereo rather than L16 (the README's live
    /// run 1), so the bit-exact L16 path is unavailable; the 4-bit codes
    /// travel verbatim instead. Data rides in the **sign bit** of each code:
    /// per stereo frame the left code's sign, then the right's (2 bits per
    /// frame, 96 kbit/s). The bits form one stream across packets, so the
    /// agent's packet boundaries need not line up with the data: the reader
    /// joins the packets and searches for each frame's sync word.
    ///
    /// Frame (both bridge directions): sync `1A CF FC 1D`, length (LE u16,
    /// at most 1024; bit 15 = START, the frame begins a message), sequence
    /// (LE u16, per sender, wrapping), payload XOR a keystream restarted per
    /// frame, CRC-16 (LE) over length, sequence and scrambled payload. The
    /// workstation generator (`scripts/mcp_bridge_workstation.py`) makes PCM
    /// that the agent's encoder (modelled; matched code for code live on
    /// 2026-10-11) turns into exactly these signs. This is the Mac (reading) end.
    pub mod adpcm {
        /// The frame's sync word (the CCSDS attached sync marker).
        pub const SYNC: [u8; 4] = [0x1a, 0xcf, 0xfc, 0x1d];
        /// sync + length (u16) + sequence (u16) + CRC-16 around the payload.
        pub const FRAME_OVERHEAD: usize = 10;
        pub const MAX_PAYLOAD: usize = 1024;
        /// Length-field flag: this frame begins a message.
        pub const START: u16 = 0x8000;
        /// With START: the message is binary — its u32 LE length, then that
        /// many bytes (zlib-compressed JSON) — instead of a newline-ended
        /// base64 line (2026-10-12; saves base64's third on the air).
        pub const BINARY: u16 = 0x4000;
        const SYNC_WORD: u32 = u32::from_be_bytes(SYNC);

        /// One received frame.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct Frame {
            pub sequence: u16,
            pub start: bool,
            /// The message this frame starts is binary (`BINARY`).
            pub binary: bool,
            pub payload: Vec<u8>,
        }

        /// CRC-16/CCITT-FALSE (polynomial 0x1021, initial 0xffff).
        pub fn crc16(data: &[u8]) -> u16 {
            let mut crc: u16 = 0xffff;
            for &byte in data {
                crc ^= u16::from(byte) << 8;
                for _ in 0..8 {
                    crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x1021 } else { crc << 1 };
                }
            }
            crc
        }

        /// XOR with the per-frame keystream (an LCG's top byte); its own
        /// inverse. Keeps long runs of equal bits, which the generator cannot
        /// follow, out of the payload.
        pub fn scramble(data: &[u8]) -> Vec<u8> {
            let mut state: u32 = 0x9e37_79b9;
            data.iter()
                .map(|&byte| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    byte ^ (state >> 24) as u8
                })
                .collect()
        }

        /// One frame's bytes; None when the payload is too long.
        pub fn frame(sequence: u16, start: bool, payload: &[u8]) -> Option<Vec<u8>> {
            frame_flags(sequence, if start { START } else { 0 }, payload)
        }

        /// One frame with explicit flags (`START`, `START | BINARY`, or 0).
        pub fn frame_flags(sequence: u16, flags: u16, payload: &[u8]) -> Option<Vec<u8>> {
            if payload.len() > MAX_PAYLOAD {
                return None;
            }
            let length = payload.len() as u16 | flags;
            let mut body = length.to_le_bytes().to_vec();
            body.extend_from_slice(&sequence.to_le_bytes());
            body.extend_from_slice(&scramble(payload));
            let crc = crc16(&body);
            let mut out = SYNC.to_vec();
            out.extend_from_slice(&body);
            out.extend_from_slice(&crc.to_le_bytes());
            Some(out)
        }

        /// The frame at the start of `bytes` (which begin with the sync word):
        /// Ok((frame, its length)), Err(true) for a bad length or CRC,
        /// Err(false) when more bytes are needed.
        pub fn parse(bytes: &[u8]) -> Result<(Frame, usize), bool> {
            let header = bytes.get(4..8).ok_or(false)?;
            let flags = u16::from_le_bytes([header[0], header[1]]);
            let length = usize::from(flags & !(START | BINARY));
            if length > MAX_PAYLOAD {
                return Err(true);
            }
            let total = FRAME_OVERHEAD + length;
            let frame = bytes.get(..total).ok_or(false)?;
            let (body, crc) = frame[4..].split_at(total - 6);
            if crc16(body) != u16::from_le_bytes([crc[0], crc[1]]) {
                return Err(true);
            }
            Ok((
                Frame {
                    sequence: u16::from_le_bytes([header[2], header[3]]),
                    start: flags & START != 0,
                    binary: flags & (START | BINARY) == START | BINARY,
                    payload: scramble(&body[4..]),
                },
                total,
            ))
        }

        /// The data bits of an ADPCM 48 kHz stereo payload's codes (after the
        /// 10-byte state header: left codes, then right, high nibble first):
        /// per frame the left sign, then the right sign.
        pub fn sign_bits(payload: &[u8], out: &mut Vec<u8>) {
            let Some(codes) = payload.get(10..) else { return };
            let half = codes.len() / 2;
            let code = |bytes: &[u8], n: usize| if n % 2 == 0 { bytes[n / 2] >> 4 } else { bytes[n / 2] & 0xf };
            for n in 0..half * 2 {
                out.push(code(&codes[..half], n) >> 3);
                out.push(code(&codes[half..], n) >> 3);
            }
        }

        /// ADPCM 48 kHz stereo payloads carrying messages (tests and the
        /// offline self-test): sign codes 1 / 9, idle code 0, `frames` stereo
        /// frames per packet. Not what the agent emits (its magnitudes follow
        /// the carrier), but the same signs. `frames` must be even, as the
        /// agent's are: codes pack two to a byte.
        #[derive(Debug, Default)]
        pub struct Packer {
            bits: std::collections::VecDeque<u8>,
            sequence: u16,
        }
        impl Packer {
            /// Queue one message (its frames, the first marked START).
            pub fn push(&mut self, message: &[u8]) {
                for (n, chunk) in message.chunks(MAX_PAYLOAD).enumerate() {
                    self.push_frame(&frame(self.sequence, n == 0, chunk).unwrap_or_default());
                    self.sequence = self.sequence.wrapping_add(1);
                }
            }
            /// Queue raw frame bytes (tests: a corrupted or out-of-order frame).
            pub fn push_frame(&mut self, bytes: &[u8]) {
                for &byte in bytes {
                    self.bits.extend((0..8).map(|bit| byte >> (7 - bit) & 1));
                }
            }
            pub fn pending(&self) -> bool {
                !self.bits.is_empty()
            }
            pub fn packet(&mut self, frames: usize) -> Vec<u8> {
                let mut left = Vec::with_capacity(frames);
                let mut right = Vec::with_capacity(frames);
                for _ in 0..frames {
                    for side in [&mut left, &mut right] {
                        side.push(match self.bits.pop_front() {
                            Some(1) => 9,
                            Some(_) => 1,
                            None => 0,
                        });
                    }
                }
                let pack = |codes: &[u8]| codes.chunks(2).map(|pair| pair[0] << 4 | pair.get(1).copied().unwrap_or(0)).collect::<Vec<u8>>();
                let mut out = vec![0u8; 10];
                out.extend(pack(&left));
                out.extend(pack(&right));
                out
            }
        }

        /// The Mac (reading) end: hand it each ADPCM 48 kHz stereo packet's
        /// payload in order (and `lost` for packets missing before one); it
        /// returns the frames completed with a good CRC.
        #[derive(Debug, Default, Clone)]
        pub struct Reader {
            /// Bits not yet consumed, one per byte, oldest first.
            bits: Vec<u8>,
            /// Dense coding (`dense`) instead of one sign bit per code.
            dense: bool,
            pub packets: u64,
            /// Frames whose CRC checked.
            pub frames: u64,
            /// Sync words followed by a bad length or CRC.
            pub crc_failures: u64,
            /// Audio packets lost (from the playback sequence numbers); each
            /// loss restarts the search, dropping any frame across it.
            pub lost: u64,
            pub bytes: u64,
        }
        impl Reader {
            /// A reader of the dense coding (`dense`), run beside the sign-bit one.
            pub fn dense() -> Self {
                Self { dense: true, ..Self::default() }
            }
            /// Packets lost in the audio stream: the bits on either side are
            /// not contiguous.
            pub fn lost(&mut self, packets: u64) {
                self.lost += packets;
                self.bits.clear();
            }
            pub fn push(&mut self, payload: &[u8]) -> Vec<Frame> {
                self.packets += 1;
                let mut out = Vec::new();
                if self.dense {
                    // Frames complete before a cut are taken before the bits go.
                    for piece in dense::bits(payload) {
                        match piece {
                            dense::Piece::Bits(bits) => self.bits.extend(bits),
                            dense::Piece::Cut => {
                                self.extract(&mut out);
                                self.bits.clear();
                            }
                        }
                    }
                } else {
                    sign_bits(payload, &mut self.bits);
                }
                self.extract(&mut out);
                out
            }
            /// Take every complete frame from the bits so far.
            fn extract(&mut self, out: &mut Vec<Frame>) {
                let mut from = 0;
                loop {
                    let Some(at) = find_sync(&self.bits[from..]).map(|at| from + at) else {
                        // Keep a partial sync word.
                        let keep = self.bits.len().saturating_sub(31);
                        self.bits.drain(..keep);
                        break;
                    };
                    self.bits.drain(..at);
                    from = 0;
                    // Enough bits for the header, then for the whole frame.
                    let available = pack(&self.bits[..self.bits.len() / 8 * 8]);
                    match parse(&available) {
                        Ok((frame, total)) => {
                            self.frames += 1;
                            self.bytes += frame.payload.len() as u64;
                            out.push(frame);
                            self.bits.drain(..8 * total);
                        }
                        Err(true) => {
                            self.crc_failures += 1;
                            from = 1;
                        }
                        Err(false) => break,
                    }
                }
            }
            pub fn summary(&self) -> String {
                if self.packets == 0 {
                    return String::new();
                }
                format!(
                    " mcp_bridge_adpcm{}[packets={} frames={} bytes={} crc_failures={} lost={}]",
                    if self.dense { "_dense" } else { "" },
                    self.packets, self.frames, self.bytes, self.crc_failures, self.lost,
                )
            }
        }

        /// Dense coding (step 4, 2026-10-12; `work/local-macos/audio/dense-coding`):
        /// about 2 data bits per code instead of 1. At step index 0 the agent's
        /// encoder can be steered to 7 codes, each a fixed move of the
        /// signal's slope (−4 −3 −1 0 +1 +3 +4). Both ends compute, from the
        /// decoded position x and slope v alone, a target slope (a ±8000
        /// triangle wave, so the agent never sees silence) and the codes the
        /// data picks from: within BAND of the target the 4 whose moves are
        /// nearest the needed change (2 bits), else the 2 largest moves toward
        /// it (1 bit), so no data can hold the signal still. The symbol is the
        /// code's place among them in move order, MSB first; per stereo frame
        /// the left code's bits, then the right's. The state comes from each
        /// packet's header, so a lost packet costs only its own bits.
        /// `scripts/mcp_bridge_workstation.py` (`dense_choices`) is the other end.
        pub mod dense {
            pub const AMP: i32 = 8000;
            pub const SLOPE: i32 = 40;
            pub const BAND: i32 = 6;
            /// (code, move) at step index 0, in move order.
            pub const MOVES: [(u8, i32); 7] = [(11, -4), (10, -3), (9, -1), (0, 0), (1, 1), (2, 3), (3, 4)];

            pub fn target(x: i32, v: i32) -> i32 {
                if x > AMP {
                    -SLOPE
                } else if x < -AMP {
                    SLOPE
                } else if v >= 0 {
                    SLOPE
                } else {
                    -SLOPE
                }
            }

            /// The codes the data picks from in state (x, v), in move order
            /// (2 or 4 of them).
            pub fn choices(x: i32, v: i32) -> Vec<(u8, i32)> {
                let gap = target(x, v) - v;
                if gap.abs() > BAND {
                    return MOVES.iter().copied().filter(|&(_, m)| m * gap > 0 && m.abs() >= 3).collect();
                }
                let desired = gap.clamp(-4, 4);
                let mut near: Vec<(u8, i32)> = MOVES.to_vec();
                near.sort_by_key(|&(_, m)| ((m - desired).abs(), m));
                near.truncate(4);
                near.sort_by_key(|&(_, m)| m);
                near
            }

            /// Pieces of a payload's dense data: bits, or a cut where the
            /// stream is not dense data (the lead-in before a message, the
            /// return to rest after it, sign-coded data, silence), across which
            /// nothing joins.
            #[derive(Debug, PartialEq, Eq)]
            pub enum Piece {
                Bits(Vec<u8>),
                Cut,
            }

            /// The dense data of one ADPCM 48 kHz stereo payload (10-byte state
            /// header - right channel, then left - then left codes and right
            /// codes, high nibble first; the header order found live 2026-10-12). A
            /// code outside step index 0 ends the packet with a cut.
            pub fn bits(payload: &[u8]) -> Vec<Piece> {
                use crate::audio::AdpcmState;
                // The header is the right channel's state, then the left's (as
                // in decode_pcm_family); the codes are left, then right.
                let (Some(right), Some(left), Some(codes)) =
                    (AdpcmState::read(payload), payload.get(5..).and_then(AdpcmState::read), payload.get(10..))
                else {
                    return vec![Piece::Cut];
                };
                if left.index != 0 || right.index != 0 {
                    return vec![Piece::Cut];
                }
                let half = codes.len() / 2;
                let code = |bytes: &[u8], n: usize| if n % 2 == 0 { bytes[n / 2] >> 4 } else { bytes[n / 2] & 0xf };
                let mut states = [left, right].map(|s| (i32::from(s.previous), i32::from(s.predicted) - i32::from(s.previous)));
                let mut pieces = Vec::new();
                let mut bits = Vec::new();
                for n in 0..half * 2 {
                    for (side, state) in states.iter_mut().enumerate() {
                        let c = code(if side == 0 { &codes[..half] } else { &codes[half..] }, n);
                        let Some(&(_, step)) = MOVES.iter().find(|&&(o, _)| o == c) else {
                            if !bits.is_empty() {
                                pieces.push(Piece::Bits(std::mem::take(&mut bits)));
                            }
                            pieces.push(Piece::Cut); // the step index moves: not this coding
                            return pieces;
                        };
                        let options = choices(state.0, state.1);
                        match options.iter().position(|&(o, _)| o == c) {
                            Some(symbol) => {
                                let width = if options.len() == 4 { 2 } else { 1 };
                                bits.extend((0..width).rev().map(|bit| (symbol >> bit) as u8 & 1));
                            }
                            None => {
                                if !bits.is_empty() {
                                    pieces.push(Piece::Bits(std::mem::take(&mut bits)));
                                }
                                if pieces.last() != Some(&Piece::Cut) {
                                    pieces.push(Piece::Cut);
                                }
                            }
                        }
                        let slope = state.1 + step;
                        *state = (state.0 + slope, slope);
                    }
                }
                if !bits.is_empty() {
                    pieces.push(Piece::Bits(bits));
                }
                pieces
            }
        }

        /// Where the sync word starts in `bits`, if it does.
        fn find_sync(bits: &[u8]) -> Option<usize> {
            let mut word = 0u32;
            for (at, &bit) in bits.iter().enumerate() {
                word = word << 1 | u32::from(bit);
                if at >= 31 && word == SYNC_WORD {
                    return Some(at - 31);
                }
            }
            None
        }

        /// Bits (MSB first) to bytes.
        fn pack(bits: &[u8]) -> Vec<u8> {
            bits.chunks_exact(8).map(|byte| byte.iter().fold(0, |acc, &bit| acc << 1 | bit)).collect()
        }
    }

    /// The MCP bridge return path (Mac → workstation): the microphone channel.
    /// With the L16 mic codec (Sound ▸ Uncompressed Audio) the client sends
    /// L16 mono (payload 10), so frame bytes go straight into the 16-bit
    /// samples. Measured live 2026-10-11: value-exact (0 corrupted samples in
    /// 274,367), but packets can be dropped, repeated or reordered at stream
    /// start — so each packet carries one `adpcm::frame` (sync, START flag,
    /// sequence, CRC), zero padded to 480 samples = 960 bytes per 10 ms, and
    /// the workstation agent (`scripts/mcp_bridge_agent.py`) reorders and
    /// drops repeats by sequence.
    pub mod l16 {
        use super::adpcm;
        use crate::audio::{AudioPacket, payload};
        /// Samples per L16 mono packet (10 ms; 960 bytes ≤ the 1072 MTU).
        pub const SAMPLES_PER_PACKET: usize = 480;

        /// Data bytes per packet (two per 16-bit sample).
        pub fn data_capacity() -> usize {
            SAMPLES_PER_PACKET * 2
        }
        pub fn max_payload() -> usize {
            data_capacity() - adpcm::FRAME_OVERHEAD
        }

        /// One packet's sample bytes: the frame, zero padding. None if too long.
        pub fn frame(sequence: u16, start: bool, payload: &[u8]) -> Option<Vec<u8>> {
            frame_flags(sequence, if start { adpcm::START } else { 0 }, payload)
        }
        fn frame_flags(sequence: u16, flags: u16, payload: &[u8]) -> Option<Vec<u8>> {
            if payload.len() > max_payload() {
                return None;
            }
            let mut buf = adpcm::frame_flags(sequence, flags, payload)?;
            buf.resize(data_capacity(), 0);
            Some(buf)
        }

        /// Chunks messages into L16 mono channel-13 datagrams for the return
        /// path, one frame per packet. `stream` is the mic stream id; the audio
        /// sequence and timestamp step per packet as the official sender does.
        #[derive(Debug, Default)]
        pub struct Sender {
            /// (frame flags, payload) per frame still to send.
            queue: std::collections::VecDeque<(u16, Vec<u8>)>,
            queued: usize,
            stream: u32,
            sequence: u16,
            timestamp: u32,
            /// The bridge frame sequence (continues across messages).
            frame_sequence: u16,
            pub packets: u64,
            pub bytes: u64,
            /// Messages not queued because the queue was full.
            pub dropped: u64,
            /// Control lines sent ahead of messages.
            pub controls: u64,
        }
        /// Bytes queued at most (about 45 s at the line rate).
        pub const MAX_QUEUE: usize = 4 << 20;
        impl Sender {
            /// The frame sequence starts at a random value, so the workstation
            /// agent tells a new session from repeats of the last one.
            pub fn new(stream: u32) -> Self {
                let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |time| time.subsec_nanos());
                Self { stream, frame_sequence: (seed ^ seed >> 16) as u16, ..Default::default() }
            }
            /// Use the stream id the agent assigned at mic start.
            pub fn set_stream(&mut self, stream: u32) {
                self.stream = stream;
            }
            /// Queue one message (a newline-terminated line); dropped and
            /// counted when the queue is full.
            pub fn push_message(&mut self, message: &[u8]) {
                if self.queued + message.len() > MAX_QUEUE {
                    self.dropped += 1;
                    return;
                }
                self.queued += message.len();
                for (n, chunk) in message.chunks(max_payload()).enumerate() {
                    self.queue.push_back((if n == 0 { adpcm::START } else { 0 }, chunk.to_vec()));
                }
            }
            /// Queue one binary message (the zlib bytes): sent as its u32 LE
            /// length and the bytes, the first frame marked START | BINARY.
            pub fn push_binary(&mut self, message: &[u8]) {
                let Ok(length) = u32::try_from(message.len()) else { return };
                if self.queued + message.len() + 4 > MAX_QUEUE {
                    self.dropped += 1;
                    return;
                }
                let mut bytes = length.to_le_bytes().to_vec();
                bytes.extend_from_slice(message);
                self.queued += bytes.len();
                for (n, chunk) in bytes.chunks(max_payload()).enumerate() {
                    self.queue.push_back((if n == 0 { adpcm::START | adpcm::BINARY } else { 0 }, chunk.to_vec()));
                }
            }
            /// Queue a short control line (a frame "!resend" request) ahead of
            /// queued messages, at the first message boundary, so it never
            /// splits a message being sent.
            pub fn push_control(&mut self, line: &[u8]) {
                if line.len() > max_payload() {
                    return;
                }
                let at = self.queue.iter().position(|(flags, _)| flags & adpcm::START != 0).unwrap_or(self.queue.len());
                self.queued += line.len();
                self.queue.insert(at, (adpcm::START, line.to_vec()));
                self.controls += 1;
            }
            pub fn pending(&self) -> bool {
                !self.queue.is_empty()
            }
            /// The next datagram, or None when nothing is queued.
            pub fn next_datagram(&mut self) -> Option<Vec<u8>> {
                let (flags, chunk) = self.queue.pop_front()?;
                self.queued -= chunk.len();
                let sample_bytes = frame_flags(self.frame_sequence, flags, &chunk)?;
                self.frame_sequence = self.frame_sequence.wrapping_add(1);
                let datagram = AudioPacket::encode_stream(payload::L16_MONO, self.sequence, self.timestamp, self.stream, &sample_bytes);
                self.sequence = self.sequence.wrapping_add(1);
                self.timestamp = self.timestamp.wrapping_add(SAMPLES_PER_PACKET as u32);
                self.packets += 1;
                self.bytes += chunk.len() as u64;
                Some(datagram)
            }
            pub fn summary(&self) -> String {
                if self.packets == 0 && self.dropped == 0 {
                    return String::new();
                }
                format!(
                    " mcp_return[packets={} bytes={} queued={} dropped={} controls={}]",
                    self.packets, self.bytes, self.queued, self.dropped, self.controls
                )
            }
        }

        /// One L16 mono datagram of the mono pattern (the return bit-exactness
        /// probe): 480 samples starting at `start_index`, little-endian.
        pub fn pattern_datagram(start_index: u32, stream: u32, sequence: u16) -> Vec<u8> {
            let samples: Vec<u8> = (0..SAMPLES_PER_PACKET as u32)
                .flat_map(|i| super::mono_sample(start_index.wrapping_add(i)).to_le_bytes())
                .collect();
            AudioPacket::encode_stream(payload::L16_MONO, sequence, start_index, stream, &samples)
        }
    }

    /// One line from a local client (socket or tx file, with its newline)
    /// onto the return path: `*<base64>` goes binary (the decoded bytes, no
    /// base64 on the air; dropped if it does not decode), anything else as
    /// the line it is.
    pub fn queue_local_line(sender: &mut l16::Sender, line: &[u8]) {
        if let Some(encoded) = line.strip_prefix(b"*") {
            use base64::Engine;
            let encoded = encoded.strip_suffix(b"\n").unwrap_or(encoded);
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) {
                sender.push_binary(&bytes);
            } else {
                sender.dropped += 1;
            }
        } else {
            sender.push_message(line);
        }
    }

    /// Reassembling bridge messages from received frames. A message is one
    /// line (the bridge sends base64 of zlib-compressed JSON) whose first
    /// frame is marked START. A frame whose sequence is not the one expected
    /// means frames were lost: the partial message is dropped and frames are
    /// discarded until the next START, so a gap never merges or corrupts
    /// messages. Nothing is accepted before the first START. One producer
    /// (the session worker), drained by the same thread.
    #[derive(Debug, Default)]
    pub struct Messages {
        buffer: Vec<u8>,
        ready: std::collections::VecDeque<Vec<u8>>,
        expected: Option<u16>,
        /// Inside a message whose start was received.
        accepting: bool,
        /// That message is binary (length-prefixed; handed on as base64).
        binary: bool,
        pub messages: u64,
        pub bytes: u64,
        /// Sequence gaps (lost frames).
        pub gaps: u64,
        /// Bytes dropped: partial messages after a gap, frames before a
        /// START, unterminated messages past the cap.
        pub discarded: u64,
        /// Complete messages dropped because the consumer fell behind.
        pub dropped: u64,
        // Frame recovery (2026-10-12; `set_recovery`, only while the return
        // path can carry a request): frames after a hole are held and the
        // missing ones are asked for again (`take_request` → "!resend" to the
        // agent, which replays them by sequence); only a hole still open after
        // GIVE_UP counts as a gap.
        recovery: bool,
        held: std::collections::HashMap<u16, adpcm::Frame>,
        /// When the hole at `expected` (or a stalled message tail) was seen.
        hole_since: Option<std::time::Instant>,
        last_request: Option<std::time::Instant>,
        last_frame: Option<std::time::Instant>,
        requests: std::collections::VecDeque<(u16, Option<u16>)>,
        /// Resend requests made, holes filled by replayed frames, frames seen twice.
        pub resend_requests: u64,
        pub recovered: u64,
        pub repeats: u64,
    }
    impl Messages {
        /// Largest unterminated message kept before discarding.
        const CAP: usize = 4 << 20;
        /// Complete messages held for the consumer before the oldest is dropped.
        const MAX_READY: usize = 256;
        /// Frames held behind a hole at most (about 1 MB; the agent keeps more).
        const WINDOW: u16 = 1024;
        /// A message's tail missing this long (no frames while inside a message) is asked for.
        const STALL: std::time::Duration = std::time::Duration::from_millis(300);
        /// A request not answered this long is made again.
        const RETRY: std::time::Duration = std::time::Duration::from_millis(1000);
        /// A hole open this long is given up (the Mac client then re-asks the message).
        const GIVE_UP: std::time::Duration = std::time::Duration::from_millis(3500);

        /// Hold and ask for missing frames (true) or drop the partial message
        /// at once (false, the first version's behaviour; also when the return
        /// path cannot carry a request). Turning it off gives up any hole.
        pub fn set_recovery(&mut self, on: bool) {
            if self.recovery && !on && (!self.held.is_empty() || self.hole_since.is_some()) {
                self.give_up(None);
            }
            self.recovery = on;
        }
        /// Inside a message (frames of it have arrived, it is not complete).
        pub fn in_message(&self) -> bool {
            self.accepting || !self.held.is_empty()
        }
        /// The next resend request: (first missing sequence, end exclusive or
        /// None for "everything after it you sent").
        pub fn take_request(&mut self) -> Option<(u16, Option<u16>)> {
            self.requests.pop_front()
        }
        pub fn push_frame(&mut self, frame: &adpcm::Frame) {
            self.push_frame_at(frame, std::time::Instant::now());
        }
        pub fn push_frame_at(&mut self, frame: &adpcm::Frame, now: std::time::Instant) {
            if !self.recovery {
                if self.expected.is_some_and(|expected| expected != frame.sequence) {
                    self.gaps += 1;
                    self.discard();
                }
                self.accept(frame);
                return;
            }
            let previous_frame = self.last_frame;
            self.last_frame = Some(now);
            let Some(expected) = self.expected else {
                self.accept(frame);
                return;
            };
            let ahead = frame.sequence.wrapping_sub(expected);
            let recent = previous_frame
                .is_some_and(|at| now.saturating_duration_since(at) < std::time::Duration::from_secs(5));
            if ahead >= 0u16.wrapping_sub(Self::WINDOW) && recent {
                self.repeats += 1; // just behind: already taken (a replay that crossed, or a repeat)
                return;
            }
            if ahead > Self::WINDOW {
                // Far ahead or far behind (or after a restart pause): reset to
                // the new sender's sequence.
                self.give_up(None);
                self.expected = Some(frame.sequence);
            }
            self.held.insert(frame.sequence, frame.clone());
            self.drain(now);
        }
        /// Timers: ask again, give up, ask for a stalled tail. Call every pass.
        pub fn poll(&mut self, now: std::time::Instant) {
            if !self.recovery {
                return;
            }
            let stalled = self.held.is_empty()
                && self.accepting
                && self.last_frame.is_some_and(|at| now.duration_since(at) >= Self::STALL);
            if self.held.is_empty() && !stalled {
                self.hole_since = None;
                return;
            }
            let since = *self.hole_since.get_or_insert(now);
            if now.duration_since(since) >= Self::GIVE_UP {
                self.give_up(Some(now));
                return;
            }
            if self.last_request.is_none_or(|at| now.duration_since(at) >= Self::RETRY) {
                self.request(now);
            }
        }
        fn first_held(&self) -> Option<u16> {
            let expected = self.expected?;
            self.held.keys().copied().min_by_key(|sequence| sequence.wrapping_sub(expected))
        }
        fn request(&mut self, now: std::time::Instant) {
            let Some(expected) = self.expected else { return };
            self.requests.push_back((expected, self.first_held()));
            while self.requests.len() > 8 {
                self.requests.pop_front();
            }
            self.last_request = Some(now);
            self.resend_requests += 1;
        }
        /// Take held frames in order; ask for the hole before the first one left.
        fn drain(&mut self, now: std::time::Instant) {
            let mut filled = false;
            while let Some(frame) = self.expected.and_then(|expected| self.held.remove(&expected)) {
                filled |= self.hole_since.is_some();
                self.accept(&frame);
            }
            if filled {
                self.recovered += 1;
            }
            if self.held.is_empty() {
                self.hole_since = None;
                self.last_request = None;
            } else if self.hole_since.is_none() || filled {
                self.hole_since = Some(now);
                self.request(now);
            }
        }
        /// Skip the hole: drop the partial message (a gap, reported to the
        /// Mac client as "!gap") and go on from the first frame held. With
        /// `now`, frames behind a further hole stay held and that hole is
        /// asked for; without, they are dropped too.
        fn give_up(&mut self, now: Option<std::time::Instant>) {
            self.gaps += 1;
            self.discard();
            if let Some(first) = self.first_held() {
                self.expected = Some(first);
            }
            self.hole_since = None;
            self.last_request = None;
            self.requests.clear();
            while let Some(frame) = self.expected.and_then(|expected| self.held.remove(&expected)) {
                self.accept(&frame);
            }
            match now {
                Some(now) if !self.held.is_empty() => {
                    self.hole_since = Some(now);
                    self.request(now);
                }
                _ => self.held.clear(),
            }
        }
        /// One frame in sequence order.
        fn accept(&mut self, frame: &adpcm::Frame) {
            self.expected = Some(frame.sequence.wrapping_add(1));
            if frame.start {
                // An unterminated message before a START never ends.
                self.discard();
                self.accepting = true;
                self.binary = frame.binary;
            }
            if !self.accepting {
                self.discarded += frame.payload.len() as u64;
                return;
            }
            self.buffer.extend_from_slice(&frame.payload);
            if self.binary {
                // Its length, then the bytes; handed on as the same base64
                // line a line message is, so local clients read both alike.
                if let Some(length) = self.buffer.get(..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize) {
                    if length > Self::CAP {
                        self.discard();
                    } else if self.buffer.len() >= 4 + length {
                        use base64::Engine;
                        let line = base64::engine::general_purpose::STANDARD.encode(&self.buffer[4..4 + length]).into_bytes();
                        self.messages += 1;
                        self.bytes += length as u64;
                        self.ready.push_back(line);
                        while self.ready.len() > Self::MAX_READY {
                            self.ready.pop_front();
                            self.dropped += 1;
                        }
                        self.buffer.clear();
                        self.accepting = false; // one message per START
                    }
                }
                return;
            }
            let mut completed_line = false;
            while let Some(at) = self.buffer.iter().position(|&byte| byte == b'\n') {
                completed_line = true;
                let mut line: Vec<u8> = self.buffer.drain(..=at).collect();
                line.pop(); // the newline
                if line.is_empty() {
                    continue;
                }
                self.messages += 1;
                self.bytes += line.len() as u64;
                self.ready.push_back(line);
                while self.ready.len() > Self::MAX_READY {
                    self.ready.pop_front();
                    self.dropped += 1;
                }
            }
            if completed_line && self.buffer.is_empty() {
                self.accepting = false;
            } else if self.buffer.len() > Self::CAP {
                self.discard();
            }
        }
        fn discard(&mut self) {
            self.discarded += self.buffer.len() as u64;
            self.buffer.clear();
            self.accepting = false;
        }
        /// The next complete message, oldest first.
        pub fn pop(&mut self) -> Option<Vec<u8>> {
            self.ready.pop_front()
        }
        pub fn summary(&self) -> String {
            if self.messages == 0 && self.discarded == 0 {
                return String::new();
            }
            format!(
                " mcp_messages[messages={} bytes={} buffered={} gaps={} discarded={} dropped={} resend_requests={} recovered={} repeats={}]",
                self.messages, self.bytes, self.buffer.len(), self.gaps, self.discarded, self.dropped,
                self.resend_requests, self.recovered, self.repeats,
            )
        }
    }
}

/// Loud white noise on either side (a data pattern played as sound, in any
/// encoding, at any balance): a channel with an average level above a
/// quarter of full scale (full-scale white noise is about half) and no
/// correlation between neighbouring samples at lags 1 and 2 (a pure tone
/// cannot have both near zero; natural noise is strongly correlated).
/// Not played.
pub fn noise_like(interleaved: &[f32]) -> bool {
    let frames = interleaved.len() / CHANNELS;
    if frames < 64 {
        return false;
    }
    (0..CHANNELS).any(|channel| {
        let sample = |i: usize| interleaved[i * CHANNELS + channel];
        let mean_abs = (0..frames).map(|i| sample(i).abs()).sum::<f32>() / frames as f32;
        if mean_abs < 0.25 {
            return false;
        }
        let power: f32 = (0..frames).map(|i| sample(i) * sample(i)).sum();
        let lag = |by: usize| (0..frames - by).map(|i| sample(i) * sample(i + by)).sum::<f32>() / power.max(1e-9);
        lag(1).abs() < 0.3 && lag(2).abs() < 0.3
    })
}

/// A soft two-note chime (offline desktop's sound test): interleaved stereo.
pub fn chime() -> Vec<f32> {
    let frames = SAMPLE_RATE as usize * 3 / 2;
    (0..frames)
        .flat_map(|i| {
            let t = i as f32 / SAMPLE_RATE as f32;
            let note = |start: f32, hz: f32| {
                let at = t - start;
                if at < 0.0 { 0.0 } else { (2.0 * std::f32::consts::PI * hz * at).sin() * (-3.0 * at).exp() * (at * 200.0).min(1.0) }
            };
            let sample = 0.2 * (note(0.0, 659.25) + note(0.25, 987.77));
            [sample, sample]
        })
        .collect()
}

/// Is `sequence` older than `expected` (16-bit wrap-around)?
fn is_late(sequence: u16, expected: u16) -> bool {
    (expected.wrapping_sub(sequence) as i16) > 0
}

#[cfg(target_os = "macos")]
pub use macos::{MicSession, Microphone, OpusDecoder, OpusEncoder, Playback, Speaker, encode_opus};

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::ffi::c_void;
    use std::sync::Arc;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct StreamDescription {
        sample_rate: f64,
        format: u32,
        flags: u32,
        bytes_per_packet: u32,
        frames_per_packet: u32,
        bytes_per_frame: u32,
        channels: u32,
        bits_per_channel: u32,
        reserved: u32,
    }
    #[repr(C)]
    struct PacketDescription {
        start: i64,
        variable_frames: u32,
        size: u32,
    }
    #[repr(C)]
    struct Buffer {
        channels: u32,
        size: u32,
        data: *mut c_void,
    }
    #[repr(C)]
    struct BufferList {
        count: u32,
        buffers: [Buffer; 1],
    }
    #[repr(C)]
    struct ComponentDescription {
        kind: u32,
        subtype: u32,
        manufacturer: u32,
        flags: u32,
        mask: u32,
    }
    #[repr(C)]
    struct RenderCallback {
        callback: extern "C" fn(*mut c_void, *mut u32, *const c_void, u32, u32, *mut BufferList) -> i32,
        context: *mut c_void,
    }
    type InputProc = extern "C" fn(*mut c_void, *mut u32, *mut BufferList, *mut *mut PacketDescription, *mut c_void) -> i32;
    #[link(name = "AudioToolbox", kind = "framework")]
    unsafe extern "C" {
        fn AudioConverterNew(source: *const StreamDescription, target: *const StreamDescription, out: *mut *mut c_void) -> i32;
        fn AudioConverterDispose(converter: *mut c_void) -> i32;
        fn AudioConverterReset(converter: *mut c_void) -> i32;
        fn AudioConverterFillComplexBuffer(
            converter: *mut c_void,
            input: InputProc,
            context: *mut c_void,
            packets: *mut u32,
            output: *mut BufferList,
            descriptions: *mut PacketDescription,
        ) -> i32;
        fn AudioComponentFindNext(after: *mut c_void, description: *const ComponentDescription) -> *mut c_void;
        fn AudioComponentInstanceNew(component: *mut c_void, out: *mut *mut c_void) -> i32;
        fn AudioComponentInstanceDispose(unit: *mut c_void) -> i32;
        fn AudioUnitSetProperty(unit: *mut c_void, id: u32, scope: u32, element: u32, data: *const c_void, size: u32) -> i32;
        fn AudioUnitInitialize(unit: *mut c_void) -> i32;
        fn AudioUnitUninitialize(unit: *mut c_void) -> i32;
        fn AudioOutputUnitStart(unit: *mut c_void) -> i32;
        fn AudioOutputUnitStop(unit: *mut c_void) -> i32;
        fn AudioQueueNewInput(
            format: *const StreamDescription,
            callback: QueueInput,
            user: *mut c_void,
            run_loop: *const c_void,
            mode: *const c_void,
            flags: u32,
            out: *mut *mut c_void,
        ) -> i32;
        fn AudioQueueAllocateBuffer(queue: *mut c_void, size: u32, out: *mut *mut QueueBuffer) -> i32;
        fn AudioQueueEnqueueBuffer(queue: *mut c_void, buffer: *mut QueueBuffer, count: u32, descriptions: *const PacketDescription) -> i32;
        fn AudioQueueStart(queue: *mut c_void, at: *const c_void) -> i32;
        fn AudioQueueStop(queue: *mut c_void, immediate: u8) -> i32;
        fn AudioQueueDispose(queue: *mut c_void, immediate: u8) -> i32;
    }
    #[repr(C)]
    struct QueueBuffer {
        capacity: u32,
        data: *mut c_void,
        size: u32,
        user: *mut c_void,
        description_capacity: u32,
        descriptions: *mut PacketDescription,
        description_count: u32,
    }
    type QueueInput = extern "C" fn(*mut c_void, *mut c_void, *mut QueueBuffer, *const c_void, u32, *const PacketDescription);
    const fn four(code: &[u8; 4]) -> u32 {
        u32::from_be_bytes(*code)
    }
    const FLOAT_PACKED: u32 = 1 | 8; // kAudioFormatFlagIsFloat | IsPacked
    const SIGNED_PACKED: u32 = 4 | 8; // kAudioFormatFlagIsSignedInteger | IsPacked
    fn float_stereo() -> StreamDescription {
        float_pcm(CHANNELS as u32)
    }
    fn float_pcm(channels: u32) -> StreamDescription {
        StreamDescription {
            sample_rate: f64::from(SAMPLE_RATE),
            format: four(b"lpcm"),
            flags: FLOAT_PACKED,
            bytes_per_packet: 4 * channels,
            frames_per_packet: 1,
            bytes_per_frame: 4 * channels,
            channels,
            bits_per_channel: 32,
            reserved: 0,
        }
    }
    /// "No more input" from the input proc (any nonzero status).
    const NO_MORE_INPUT: i32 = i32::from_be_bytes(*b"done");

    /// macOS's own Opus decoder, one per stream: stereo, 48 kHz, any frame
    /// size per packet (the server mixes 10 and 20 ms frames).
    pub struct OpusDecoder {
        converter: *mut c_void,
    }
    unsafe impl Send for OpusDecoder {}
    struct Feed<'a> {
        packet: &'a [u8],
        frames: u32,
        description: PacketDescription,
        used: bool,
    }
    extern "C" fn feed_packet(
        _: *mut c_void,
        packets: *mut u32,
        data: *mut BufferList,
        descriptions: *mut *mut PacketDescription,
        context: *mut c_void,
    ) -> i32 {
        unsafe {
            let feed = &mut *(context as *mut Feed);
            if feed.used {
                *packets = 0;
                return NO_MORE_INPUT;
            }
            feed.used = true;
            *packets = 1;
            feed.description = PacketDescription { start: 0, variable_frames: feed.frames, size: feed.packet.len() as u32 };
            (*data).buffers[0] = Buffer {
                channels: CHANNELS as u32,
                size: feed.packet.len() as u32,
                data: feed.packet.as_ptr() as *mut c_void,
            };
            if !descriptions.is_null() {
                *descriptions = &mut feed.description;
            }
            0
        }
    }
    impl OpusDecoder {
        pub fn new() -> Option<Self> {
            let opus = StreamDescription {
                sample_rate: f64::from(SAMPLE_RATE),
                format: four(b"opus"),
                flags: 0,
                bytes_per_packet: 0,
                // Variable: each packet says how many frames it holds.
                frames_per_packet: 0,
                bytes_per_frame: 0,
                channels: CHANNELS as u32,
                bits_per_channel: 0,
                reserved: 0,
            };
            let pcm = float_stereo();
            let mut converter = std::ptr::null_mut();
            let status = unsafe { AudioConverterNew(&opus, &pcm, &mut converter) };
            (status == 0 && !converter.is_null()).then_some(Self { converter })
        }
        /// Decode one packet into `out` (interleaved stereo). Returns the
        /// frames decoded, None when the packet was rejected.
        pub fn decode(&mut self, packet: &[u8], out: &mut Vec<f32>) -> Option<u32> {
            let frames = opus_frames(packet)?;
            let start = out.len();
            out.resize(start + frames as usize * CHANNELS, 0.0);
            let mut feed = Feed { packet, frames, description: PacketDescription { start: 0, variable_frames: 0, size: 0 }, used: false };
            let mut produced = frames;
            let mut list = BufferList {
                count: 1,
                buffers: [Buffer {
                    channels: CHANNELS as u32,
                    size: (frames as usize * CHANNELS * 4) as u32,
                    data: out[start..].as_mut_ptr() as *mut c_void,
                }],
            };
            let status = unsafe {
                AudioConverterFillComplexBuffer(
                    self.converter,
                    feed_packet,
                    &mut feed as *mut Feed as *mut c_void,
                    &mut produced,
                    &mut list,
                    std::ptr::null_mut(),
                )
            };
            if status == 0 || status == NO_MORE_INPUT {
                out.truncate(start + produced as usize * CHANNELS);
                Some(produced)
            } else {
                out.truncate(start);
                None
            }
        }
        /// Start a new stream (payload type 68).
        pub fn reset(&mut self) {
            unsafe { AudioConverterReset(self.converter) };
        }
    }
    impl Drop for OpusDecoder {
        fn drop(&mut self) {
            unsafe { AudioConverterDispose(self.converter) };
        }
    }

    /// macOS's own Opus encoder: `channels` (1 or 2) at 48 kHz, `frames`
    /// per packet, keeping its state from packet to packet.
    pub struct OpusEncoder {
        converter: *mut c_void,
        channels: u32,
        frames: u32,
    }
    unsafe impl Send for OpusEncoder {}
    struct Source<'a> {
        pcm: &'a [f32],
        frames: u32,
        channels: u32,
        used: bool,
    }
    extern "C" fn feed_pcm(
        _: *mut c_void,
        packets: *mut u32,
        data: *mut BufferList,
        _: *mut *mut PacketDescription,
        context: *mut c_void,
    ) -> i32 {
        unsafe {
            let source = &mut *(context as *mut Source);
            if source.used {
                *packets = 0;
                return NO_MORE_INPUT;
            }
            source.used = true;
            *packets = source.frames;
            (*data).buffers[0] = Buffer {
                channels: source.channels,
                size: (source.pcm.len() * 4) as u32,
                data: source.pcm.as_ptr() as *mut c_void,
            };
            0
        }
    }
    impl OpusEncoder {
        pub fn new(channels: u32, frames: u32) -> Option<Self> {
            let pcm = float_pcm(channels);
            let opus = StreamDescription {
                sample_rate: f64::from(SAMPLE_RATE),
                format: four(b"opus"),
                flags: 0,
                bytes_per_packet: 0,
                frames_per_packet: frames,
                bytes_per_frame: 0,
                channels,
                bits_per_channel: 0,
                reserved: 0,
            };
            let mut converter = std::ptr::null_mut();
            let status = unsafe { AudioConverterNew(&pcm, &opus, &mut converter) };
            (status == 0 && !converter.is_null()).then_some(Self { converter, channels, frames })
        }
        /// One packet from `frames` interleaved samples per channel.
        pub fn encode(&mut self, pcm: &[f32]) -> Option<Vec<u8>> {
            if pcm.len() != self.frames as usize * self.channels as usize {
                return None;
            }
            let mut source = Source { pcm, frames: self.frames, channels: self.channels, used: false };
            let mut out = vec![0u8; 4000];
            let mut count = 1u32;
            let mut description = PacketDescription { start: 0, variable_frames: 0, size: 0 };
            let mut list = BufferList { count: 1, buffers: [Buffer { channels: self.channels, size: 4000, data: out.as_mut_ptr() as *mut c_void }] };
            let status = unsafe {
                AudioConverterFillComplexBuffer(self.converter, feed_pcm, &mut source as *mut Source as *mut c_void, &mut count, &mut list, &mut description)
            };
            if status != 0 || count != 1 {
                return None;
            }
            let start = usize::try_from(description.start).ok()?;
            let size = description.size as usize;
            let end = start.checked_add(size)?;
            (size > 0 && end <= out.len()).then(|| out[start..end].to_vec())
        }
    }
    impl Drop for OpusEncoder {
        fn drop(&mut self) {
            unsafe { AudioConverterDispose(self.converter) };
        }
    }

    /// Opus packets from interleaved stereo, `frames` per packet: a
    /// stand-in for the server's encoder (tests, the offline desktop).
    pub fn encode_opus(pcm: &[f32], frames: u32) -> Vec<Vec<u8>> {
        let Some(mut encoder) = OpusEncoder::new(CHANNELS as u32, frames) else {
            return Vec::new();
        };
        pcm.chunks_exact(frames as usize * CHANNELS).filter_map(|chunk| encoder.encode(chunk)).collect()
    }

    /// The Mac's default output (it follows the user's choice in Control
    /// Center), playing from a `SampleRing`.
    pub struct Speaker {
        unit: *mut c_void,
        ring: Arc<SampleRing>,
        /// Owned by the render callback while the unit runs.
        context: *mut Arc<SampleRing>,
    }
    unsafe impl Send for Speaker {}
    extern "C" fn render(
        context: *mut c_void,
        _: *mut u32,
        _: *const c_void,
        _: u32,
        frames: u32,
        data: *mut BufferList,
    ) -> i32 {
        unsafe {
            let ring = &*(context as *const Arc<SampleRing>);
            let buffer = &mut (*data).buffers[0];
            let samples = (frames as usize * CHANNELS).min(buffer.size as usize / 4);
            let out = std::slice::from_raw_parts_mut(buffer.data as *mut f32, samples);
            ring.pull(out);
        }
        0
    }
    impl Speaker {
        pub fn open(ring: Arc<SampleRing>) -> Option<Self> {
            unsafe {
                let description = ComponentDescription {
                    kind: four(b"auou"),
                    subtype: four(b"def "),
                    manufacturer: four(b"appl"),
                    flags: 0,
                    mask: 0,
                };
                let component = AudioComponentFindNext(std::ptr::null_mut(), &description);
                if component.is_null() {
                    return None;
                }
                let mut unit = std::ptr::null_mut();
                if AudioComponentInstanceNew(component, &mut unit) != 0 || unit.is_null() {
                    return None;
                }
                let context = Box::into_raw(Box::new(ring.clone()));
                let format = float_stereo();
                let callback = RenderCallback { callback: render, context: context as *mut c_void };
                // kAudioUnitProperty_StreamFormat / SetRenderCallback, input scope.
                let ok = AudioUnitSetProperty(unit, 8, 1, 0, &format as *const _ as *const c_void, std::mem::size_of::<StreamDescription>() as u32) == 0
                    && AudioUnitSetProperty(unit, 23, 1, 0, &callback as *const _ as *const c_void, std::mem::size_of::<RenderCallback>() as u32) == 0
                    && AudioUnitInitialize(unit) == 0
                    && AudioOutputUnitStart(unit) == 0;
                if !ok {
                    AudioComponentInstanceDispose(unit);
                    drop(Box::from_raw(context));
                    return None;
                }
                Some(Self { unit, ring, context })
            }
        }
        pub fn ring(&self) -> &Arc<SampleRing> {
            &self.ring
        }
    }
    impl Drop for Speaker {
        fn drop(&mut self) {
            unsafe {
                AudioOutputUnitStop(self.unit);
                AudioUnitUninitialize(self.unit);
                AudioComponentInstanceDispose(self.unit);
                drop(Box::from_raw(self.context));
            }
        }
    }

    /// Channel 13 in, sound out: the session worker hands every audio
    /// datagram to `push`.
    pub struct Playback {
        decoder: Option<OpusDecoder>,
        speaker: Option<Speaker>,
        ring: Arc<SampleRing>,
        expected: Option<u16>,
        last_frames: u32,
        decoded: Vec<f32>,
        upsampler: Upsampler,
        pub stats: AudioStats,
        /// Audio MCP bridge check on L16 stereo (`mcp_bridge::Probe`).
        pub probe: mcp_bridge::Probe,
        /// Read ADPCM packets as MCP bridge data instead of playing them.
        bridge_enabled: bool,
        /// The MCP bridge's ADPCM readers (`mcp_bridge::adpcm::Reader`): sign
        /// bits, and the dense coding beside it (the agent uses dense only for
        /// clients that accept it; each reader finds nothing in the other's).
        pub bridge: mcp_bridge::adpcm::Reader,
        pub bridge_dense: mcp_bridge::adpcm::Reader,
        /// MCP messages reassembled from the bridge bytes (`mcp_bridge::Messages`).
        pub mcp: mcp_bridge::Messages,
    }
    /// Start after 40 ms buffered; never more than 150 ms behind.
    const TARGET_FRAMES: usize = 1920;
    const LIMIT_FRAMES: usize = 7200;
    impl Playback {
        /// `speaker`: play on the Mac (false in tests: decode only).
        pub fn new(speaker: bool) -> Self {
            Self::with_ring(speaker, SampleRing::new(SAMPLE_RATE as usize, TARGET_FRAMES, LIMIT_FRAMES))
        }
        pub fn with_ring(speaker: bool, ring: SampleRing) -> Self {
            let ring = Arc::new(ring);
            let speaker = if speaker { Speaker::open(ring.clone()) } else { None };
            let decoder = OpusDecoder::new();
            let output = match (&decoder, &speaker) {
                (None, _) => "no-opus-decoder",
                (Some(_), None) => "no-output",
                (Some(_), Some(_)) => "default-output",
            };
            Self {
                decoder,
                speaker,
                ring,
                expected: None,
                last_frames: 960,
                decoded: Vec::with_capacity(5760 * CHANNELS),
                upsampler: Upsampler::default(),
                stats: AudioStats { output, ..Default::default() },
                probe: mcp_bridge::Probe::default(),
                bridge_enabled: mcp_bridge_wanted(),
                bridge: mcp_bridge::adpcm::Reader::default(),
                bridge_dense: mcp_bridge::adpcm::Reader::dense(),
                mcp: mcp_bridge::Messages::default(),
            }
        }
        /// Force MCP bridge mode (the offline self-test and unit tests).
        pub fn set_bridge(&mut self, on: bool) {
            self.bridge_enabled = on;
        }
        pub fn ring(&self) -> &Arc<SampleRing> {
            &self.ring
        }
        pub fn playing(&self) -> bool {
            self.speaker.is_some()
        }
        /// One channel-13 datagram (its data header for the log).
        pub fn push(&mut self, header: &crate::data_header::DataHeader, datagram: &[u8]) {
            self.stats.packets += 1;
            let muted = MUTED.load(std::sync::atomic::Ordering::Relaxed);
            self.ring.set_gain(if muted { 0.0 } else { 1.0 });
            if self.stats.headers.len() < 4 {
                let seen = format!("{:04x}/{:04x}/{:08x}/{:08x}", header.words[0], header.words[1], header.dwords[0], header.dwords[1]);
                if !self.stats.headers.contains(&seen) {
                    self.stats.headers.push(seen);
                }
            }
            // The workstation's volume travels in the data header.
            let volume = header.dwords[0];
            if (volume as u16, (volume >> 16) as u16) != (0x7fff, 0x7fff) {
                self.stats.volume_db = Some((volume as u16 as i16, (volume >> 16) as u16 as i16));
            }
            let (left_gain, right_gain) = volume_gains(volume);
            let Some(packet) = AudioPacket::parse(datagram) else {
                self.stats.decode_errors += 1;
                return;
            };
            if let Some(expected) = self.expected {
                if is_late(packet.sequence, expected) {
                    self.stats.late += 1;
                    return;
                }
                if packet.sequence != expected {
                    self.stats.gaps += 1;
                    if self.bridge_enabled {
                        self.bridge.lost(u64::from(packet.sequence.wrapping_sub(expected)));
                        self.bridge_dense.lost(u64::from(packet.sequence.wrapping_sub(expected)));
                    }
                }
            }
            self.expected = Some(packet.sequence.wrapping_add(1));
            if packet.payload.is_empty() {
                // A lost frame: keep the timing with silence.
                self.stats.concealed += 1;
                if self.bridge_enabled {
                    self.bridge.lost(1);
                    self.bridge_dense.lost(1);
                }
                self.decoded.clear();
                self.decoded.resize(self.last_frames as usize * CHANNELS, 0.0);
                self.ring.push(&self.decoded);
                return;
            }
            match packet.payload_type {
                payload::OPUS | payload::OPUS_RESET => {
                    let Some(decoder) = self.decoder.as_mut() else { return };
                    if packet.payload_type == payload::OPUS_RESET {
                        self.stats.resets += 1;
                        decoder.reset();
                    }
                    self.decoded.clear();
                    match decoder.decode(packet.payload, &mut self.decoded) {
                        Some(frames) => {
                            // The packet's own size (the first one comes out
                            // shorter: the decoder drops its start-up delay).
                            let nominal = opus_frames(packet.payload).unwrap_or(frames);
                            self.last_frames = nominal;
                            self.stats.frame_sizes.insert(nominal);
                            self.stats.decoded_frames += u64::from(frames);
                            self.play(left_gain, right_gain);
                        }
                        None => self.stats.decode_errors += 1,
                    }
                }
                payload::SILENCE => self.stats.silence += 1,
                // Pattern frames are checked and replaced by silence.
                payload::L16_STEREO
                    if mcp_bridge::frames(packet.payload).is_some_and(|frames| self.probe.check(&frames)) =>
                {
                    *self.stats.unsupported.entry(payload::L16_STEREO).or_default() += 1;
                    let frames = packet.payload.len() / 4;
                    self.last_frames = frames as u32;
                    self.stats.decoded_frames += frames as u64;
                    self.decoded.clear();
                    self.decoded.resize(frames * CHANNELS, 0.0);
                    self.ring.push(&self.decoded);
                }
                // MCP bridge: ADPCM codes carry data, not sound; read them
                // and keep the timing with silence rather than playing.
                payload::ADPCM_48K_STEREO if self.bridge_enabled => {
                    *self.stats.unsupported.entry(payload::ADPCM_48K_STEREO).or_default() += 1;
                    for frame in self.bridge.push(packet.payload) {
                        self.mcp.push_frame(&frame);
                    }
                    for frame in self.bridge_dense.push(packet.payload) {
                        self.mcp.push_frame(&frame);
                    }
                    let frames = packet.payload.len().saturating_sub(10);
                    self.last_frames = frames as u32;
                    self.stats.frame_sizes.insert(frames as u32);
                    self.stats.decoded_frames += frames as u64;
                    self.decoded.clear();
                    self.decoded.resize(frames * CHANNELS, 0.0);
                    self.ring.push(&self.decoded);
                }
                other => {
                    *self.stats.unsupported.entry(other).or_default() += 1;
                    self.decoded.clear();
                    match decode_pcm_family(other, packet.payload, &mut self.upsampler, &mut self.decoded) {
                        Some(frames) => {
                            if other == payload::L16_STEREO
                                && noise_like(&self.decoded)
                                && let Some(frames) = mcp_bridge::frames(packet.payload)
                            {
                                self.probe.note_noise(&frames);
                            }
                            self.last_frames = frames as u32;
                            self.stats.frame_sizes.insert(frames as u32);
                            self.stats.decoded_frames += frames as u64;
                            self.play(left_gain, right_gain);
                        }
                        None => self.stats.decode_errors += 1,
                    }
                }
            }
        }
        /// Queue `decoded` at the workstation's volume.
        fn play(&mut self, left: f32, right: f32) {
            self.stats.measure(&self.decoded);
            if noise_like(&self.decoded) {
                self.stats.noise_muted += 1;
                self.decoded.fill(0.0);
            } else if (left, right) != (1.0, 1.0) {
                for frame in self.decoded.chunks_exact_mut(CHANNELS) {
                    frame[0] *= left;
                    frame[1] *= right;
                }
            }
            self.ring.push(&self.decoded);
        }
        pub fn summary(&self) -> String {
            self.stats.summary(Some(&self.ring)) + &self.probe.summary() + &self.bridge.summary() + &self.bridge_dense.summary() + &self.mcp.summary()
        }
        /// The next MCP message reassembled from the bridge, oldest first.
        pub fn next_mcp_message(&mut self) -> Option<Vec<u8>> {
            self.mcp.pop()
        }
    }

    /// Datagrams waiting for the session worker; older ones are dropped
    /// beyond this (half a second of 10 ms packets).
    const MIC_QUEUE: usize = 50;
    /// Shared between the capture callback and the session worker.
    struct MicShared {
        sender: std::sync::Mutex<MicSender>,
        out: std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>,
        dropped: std::sync::atomic::AtomicU64,
        /// Loudest captured sample before the workstation's volume: 0 means
        /// the Mac delivered only silence (no permission, or a muted input).
        peak: std::sync::atomic::AtomicU32,
    }
    extern "C" fn captured(
        user: *mut c_void,
        queue: *mut c_void,
        buffer: *mut QueueBuffer,
        _: *const c_void,
        _: u32,
        _: *const PacketDescription,
    ) {
        use std::sync::atomic::Ordering::Relaxed;
        unsafe {
            let shared = &*(user as *const Arc<MicShared>);
            let buffer_ref = &*buffer;
            let samples = std::slice::from_raw_parts(buffer_ref.data as *const i16, buffer_ref.size as usize / 2);
            let loudest = samples.iter().map(|s| u32::from(s.unsigned_abs())).max().unwrap_or(0);
            shared.peak.fetch_max(loudest, Relaxed);
            let mut datagrams = Vec::new();
            if let Ok(mut sender) = shared.sender.lock() {
                sender.push(samples, &mut datagrams);
            }
            if !datagrams.is_empty()
                && let Ok(mut out) = shared.out.lock()
            {
                out.extend(datagrams);
                while out.len() > MIC_QUEUE {
                    out.pop_front();
                    shared.dropped.fetch_add(1, Relaxed);
                }
            }
            AudioQueueEnqueueBuffer(queue, buffer, 0, std::ptr::null());
        }
    }
    /// The Mac's default input (it follows the user's choice in Control
    /// Center), captured at 48 kHz mono 16-bit by an audio queue, which
    /// converts from the device's own format. macOS asks the user for
    /// microphone access the first time (the app's Info.plists carry
    /// `NSMicrophoneUsageDescription`); until it is granted the queue
    /// delivers silence.
    pub struct Microphone {
        queue: *mut c_void,
        shared: Arc<MicShared>,
        /// Owned by the capture callback while the queue runs.
        context: *mut Arc<MicShared>,
    }
    impl Microphone {
        pub fn open(sender: MicSender) -> Option<Self> {
            // 10 ms per buffer, a few in flight.
            const BUFFER_FRAMES: u32 = 480;
            const BUFFERS: usize = 4;
            let shared = Arc::new(MicShared {
                sender: std::sync::Mutex::new(sender),
                out: Default::default(),
                dropped: Default::default(),
                peak: Default::default(),
            });
            let format = StreamDescription {
                sample_rate: f64::from(SAMPLE_RATE),
                format: four(b"lpcm"),
                flags: SIGNED_PACKED,
                bytes_per_packet: 2,
                frames_per_packet: 1,
                bytes_per_frame: 2,
                channels: 1,
                bits_per_channel: 16,
                reserved: 0,
            };
            unsafe {
                let context = Box::into_raw(Box::new(shared.clone()));
                let mut queue = std::ptr::null_mut();
                // No run loop: the queue calls back on its own thread.
                if AudioQueueNewInput(&format, captured, context as *mut c_void, std::ptr::null(), std::ptr::null(), 0, &mut queue) != 0
                    || queue.is_null()
                {
                    drop(Box::from_raw(context));
                    return None;
                }
                let mut ok = true;
                for _ in 0..BUFFERS {
                    let mut buffer = std::ptr::null_mut();
                    ok &= AudioQueueAllocateBuffer(queue, BUFFER_FRAMES * 2, &mut buffer) == 0
                        && AudioQueueEnqueueBuffer(queue, buffer, 0, std::ptr::null()) == 0;
                }
                if !ok || AudioQueueStart(queue, std::ptr::null()) != 0 {
                    AudioQueueDispose(queue, 1);
                    drop(Box::from_raw(context));
                    return None;
                }
                Some(Self { queue, shared, context })
            }
        }
        /// Move the finished datagrams to `out`.
        pub fn take(&self, out: &mut Vec<Vec<u8>>) {
            if let Ok(mut queued) = self.shared.out.lock() {
                out.extend(queued.drain(..));
            }
        }
        pub fn set_level(&self, gain: f32, muted: bool) {
            if let Ok(mut sender) = self.shared.sender.lock() {
                sender.set_level(gain, muted);
            }
        }
        /// (packets encoded, encoder failures, datagrams dropped, peak sample).
        fn counters(&self) -> (u64, u64, u64, u32) {
            use std::sync::atomic::Ordering::Relaxed;
            let (packets, failures) = self.shared.sender.lock().map_or((0, 0), |sender| (sender.packets, sender.failures));
            (packets, failures, self.shared.dropped.load(Relaxed), self.shared.peak.load(Relaxed))
        }
    }
    impl Drop for Microphone {
        fn drop(&mut self) {
            unsafe {
                // Synchronous: no callback runs after these return.
                AudioQueueStop(self.queue, 1);
                AudioQueueDispose(self.queue, 1);
                drop(Box::from_raw(self.context));
            }
        }
    }

    /// The microphone for one session: capture runs while the workstation
    /// has it started (`MicControl::Start` .. `Stop`) and Sound ▸ Use
    /// Microphone is on, at the workstation's volume and mute.
    pub struct MicSession {
        codec: MicCodec,
        /// The stream id while the workstation has the microphone started.
        started: Option<u32>,
        muted: bool,
        volume: Option<i32>,
        capture: Option<Microphone>,
        last_open: Option<std::time::Instant>,
        /// The first controls received, for the session log.
        controls: Vec<String>,
        opened: u32,
        failed: u32,
        sent: u64,
        /// Counters of captures already closed.
        closed: (u64, u64, u64, u32),
    }
    impl MicSession {
        pub fn new(codec: MicCodec) -> Self {
            Self {
                codec,
                started: None,
                muted: false,
                volume: None,
                capture: None,
                last_open: None,
                controls: Vec::new(),
                opened: 0,
                failed: 0,
                sent: 0,
                closed: (0, 0, 0, 0),
            }
        }
        /// The gain and mute to apply: unity until the workstation sends a volume.
        fn level(&self) -> (f32, bool) {
            (self.volume.map_or(1.0, mic_gain), self.muted)
        }
        /// The stream id while the workstation has the mic started (the MCP
        /// bridge return path sends its data on this stream), else None.
        pub fn active_stream(&self) -> Option<u32> {
            self.started
        }
        pub fn control(&mut self, control: MicControl) {
            if self.controls.len() < 24 {
                self.controls.push(match control {
                    MicControl::Start { stream } => format!("start:{stream}"),
                    MicControl::Stop { stream } => format!("stop:{stream}"),
                    MicControl::Mute(on) => format!("mute:{}", if on { "on" } else { "off" }),
                    MicControl::Boost(on) => format!("boost:{}", if on { "on" } else { "off" }),
                    MicControl::Volume(i32::MIN) => "volume:-inf".into(),
                    MicControl::Volume(volume) => format!("volume:{:.1}dB", f64::from(volume) / 65536.0),
                });
            }
            match control {
                MicControl::Start { stream } => {
                    if self.started.is_some_and(|current| current != stream) {
                        self.close();
                    }
                    self.started = Some(stream);
                }
                MicControl::Stop { .. } => {
                    self.started = None;
                    self.close();
                }
                MicControl::Mute(on) => self.muted = on,
                MicControl::Volume(volume) => self.volume = Some(volume),
                MicControl::Boost(_) => (),
            }
            let (gain, muted) = self.level();
            if let Some(capture) = &self.capture {
                capture.set_level(gain, muted);
            }
        }
        fn close(&mut self) {
            if let Some(capture) = self.capture.take() {
                let (packets, failures, dropped, peak) = capture.counters();
                self.closed.0 += packets;
                self.closed.1 += failures;
                self.closed.2 += dropped;
                self.closed.3 = self.closed.3.max(peak);
            }
        }
        /// Open or close capture as the workstation and Sound ▸ Use
        /// Microphone ask, and move finished datagrams to `out`.
        pub fn poll(&mut self, out: &mut Vec<Vec<u8>>) {
            let Some(stream) = self.started.filter(|_| !MIC_OFF.load(std::sync::atomic::Ordering::Relaxed)) else {
                self.close();
                return;
            };
            let now = std::time::Instant::now();
            // A failed open is retried, at most every two seconds.
            if self.capture.is_none() && self.last_open.is_none_or(|at| now.duration_since(at) >= std::time::Duration::from_secs(2)) {
                self.last_open = Some(now);
                let mut sender = MicSender::new(self.codec, stream);
                let (gain, muted) = self.level();
                sender.set_level(gain, muted);
                match Microphone::open(sender) {
                    Some(capture) => {
                        self.opened += 1;
                        self.capture = Some(capture);
                    }
                    None => self.failed += 1,
                }
            }
            if let Some(capture) = &self.capture {
                let before = out.len();
                capture.take(out);
                self.sent += (out.len() - before) as u64;
            }
        }
        pub fn summary(&self) -> String {
            let live = self.capture.as_ref().map_or((0, 0, 0, 0), Microphone::counters);
            let state = match (self.started, &self.capture) {
                (None, _) => "stopped",
                (Some(_), Some(_)) => "capturing",
                (Some(_), None) if MIC_OFF.load(std::sync::atomic::Ordering::Relaxed) => "off",
                (Some(_), None) => "failed",
            };
            format!(
                "mic[codec={:?} state={state} controls=[{}] opened={} failed={} sent={} encoded={} encode_failures={} dropped={} peak={}]",
                self.codec,
                self.controls.join(" "),
                self.opened,
                self.failed,
                self.sent,
                self.closed.0 + live.0,
                self.closed.1 + live.1,
                self.closed.2 + live.2,
                self.closed.3.max(live.3),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_header_round_trips() {
        let datagram = AudioPacket::encode(payload::OPUS, 0x1234, 960 * 7, &[0xfc, 1, 2]);
        let packet = AudioPacket::parse(&datagram).unwrap();
        assert_eq!((packet.payload_type, packet.sequence, packet.timestamp, packet.stream), (0x45, 0x1234, 6720, 0));
        assert_eq!(packet.payload, &[0xfc, 1, 2]);
        assert!(AudioPacket::parse(&datagram[..11]).is_none(), "shorter than the header");
        let mut rtp2 = datagram.clone();
        rtp2[0] = 0x80;
        assert!(AudioPacket::parse(&rtp2).is_none(), "standard RTP version 2 is not this format");
        assert!(AudioPacket::parse(&datagram[..12]).unwrap().payload.is_empty(), "header only: a lost frame");
    }

    /// The workstation's microphone control, as `mgmt_hda_apdu_fcc_receive_and_decode`
    /// reads it: big-endian type 0x52, subtype, value.
    #[test]
    fn mic_control_follows_the_hda_apdu() {
        let apdu = |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_be_bytes()).collect() };
        assert_eq!(MicControl::parse(&apdu(&[0x52, 0, 0])), Some(MicControl::Start { stream: 0 }));
        assert_eq!(MicControl::parse(&apdu(&[0x52, 1, 7])), Some(MicControl::Stop { stream: 7 }));
        assert_eq!(MicControl::parse(&apdu(&[0x52, 2, 0])), Some(MicControl::Mute(true)));
        assert_eq!(MicControl::parse(&apdu(&[0x52, 3, 0])), Some(MicControl::Mute(false)));
        assert_eq!(MicControl::parse(&apdu(&[0x52, 5, 0])), Some(MicControl::Boost(false)));
        assert_eq!(MicControl::parse(&apdu(&[0x52, 6, 0x8000_0000])), Some(MicControl::Volume(i32::MIN)));
        assert_eq!(MicControl::parse(&apdu(&[0x52, 6, (-6i32 * 65536) as u32])), Some(MicControl::Volume(-6 * 65536)));
        assert_eq!(MicControl::parse(&apdu(&[0x52, 0])), Some(MicControl::Start { stream: 0 }), "the native reader ignores the length");
        assert_eq!(MicControl::parse(&apdu(&[0x52, 7, 0])), None, "multi-device change: not handled");
        assert_eq!(MicControl::parse(&apdu(&[0x53, 0, 0])), None, "standby request");
        assert_eq!(MicControl::parse(&[0, 0, 0, 0x52]), None, "too short");
        for control in [MicControl::Start { stream: 3 }, MicControl::Mute(true), MicControl::Boost(true), MicControl::Volume(-65536)] {
            assert_eq!(MicControl::parse(&control.encode()), Some(control));
        }
        assert_eq!(mic_gain(i32::MIN), 0.0);
        assert_eq!(mic_gain(0), 1.0, "0 dB is exactly unity: samples pass unchanged");
        assert!((mic_gain(-6 * 65536) - 0.501).abs() < 0.001);
        assert_eq!(mic_gain(6 * 65536), 1.0, "no boost above unity");
    }

    /// Without Opus the microphone sends 10 ms of 16-bit little-endian PCM
    /// per packet, bit for bit at unity, with the header stepping per frame.
    #[test]
    fn mic_pcm_frames_are_exact_and_follow_the_volume() {
        assert_eq!(MicCodec::negotiated(&[1, 2, 3, 4, 5, 6]), MicCodec::Opus);
        assert_eq!(MicCodec::negotiated(&[1, 2, 3, 4, 5]), MicCodec::L16);
        let samples: Vec<i16> = (0..1000).map(|i| (i * 37 - 16000) as i16).collect();
        let mut sender = MicSender::new(MicCodec::L16, 5);
        let mut out = Vec::new();
        sender.push(&samples[..300], &mut out);
        assert!(out.is_empty(), "less than a frame");
        sender.push(&samples[300..], &mut out);
        assert_eq!(out.len(), 2, "two full frames, 40 samples left over");
        for (index, datagram) in out.iter().enumerate() {
            let packet = AudioPacket::parse(datagram).unwrap();
            assert_eq!(
                (packet.payload_type, packet.sequence, packet.timestamp, packet.stream, packet.payload.len()),
                (payload::L16_MONO, index as u16, 480 * index as u32, 5, 960)
            );
            assert!(datagram.len() <= 1072, "inside the soft-audio MTU");
            let sent: Vec<i16> = packet.payload.chunks_exact(2).map(|b| i16::from_le_bytes([b[0], b[1]])).collect();
            assert_eq!(sent, &samples[480 * index..480 * (index + 1)]);
        }
        let mut quiet = MicSender::new(MicCodec::L16, 0);
        quiet.set_level(mic_gain(-6 * 65536), false);
        let mut out = Vec::new();
        quiet.push(&[20000; 480], &mut out);
        let packet = AudioPacket::parse(&out[0]).unwrap();
        assert_eq!(i16::from_le_bytes([packet.payload[0], packet.payload[1]]), 10024, "-6 dB");
        quiet.set_level(1.0, true);
        out.clear();
        quiet.push(&[20000; 480], &mut out);
        assert!(AudioPacket::parse(&out[0]).unwrap().payload.iter().all(|&b| b == 0), "muted: silence, timing kept");
        assert_eq!(AudioPacket::parse(&out[0]).unwrap().timestamp, 480);
    }

    /// With Opus the microphone sends mono 20 ms packets, the first marked
    /// as a decoder reset; they decode back to the tone that was captured.
    #[cfg(target_os = "macos")]
    #[test]
    fn mic_opus_packets_decode_to_the_captured_tone() {
        let tone: Vec<i16> = (0..SAMPLE_RATE as usize)
            .map(|i| (12000.0 * (2.0 * std::f32::consts::PI * 440.0 * i as f32 / SAMPLE_RATE as f32).sin()) as i16)
            .collect();
        let mut sender = MicSender::new(MicCodec::Opus, 0);
        let mut out = Vec::new();
        for chunk in tone.chunks(480) {
            sender.push(chunk, &mut out);
        }
        assert_eq!((out.len(), sender.failures), (50, 0));
        let mut decoder = OpusDecoder::new().unwrap();
        let mut decoded = Vec::new();
        for (index, datagram) in out.iter().enumerate() {
            let packet = AudioPacket::parse(datagram).unwrap();
            let expected_type = if index == 0 { payload::OPUS_RESET } else { payload::OPUS };
            assert_eq!((packet.payload_type, packet.sequence, packet.timestamp), (expected_type, index as u16, 960 * index as u32));
            assert_eq!(opus_frames(packet.payload), Some(960));
            assert_eq!(packet.payload[0] & 4, 0, "TOC: mono");
            decoder.decode(packet.payload, &mut decoded).unwrap();
        }
        // The stereo decoder plays mono on both sides; compare the left side
        // with the tone over the second half (past the codec's delay),
        // allowing for that delay.
        let left: Vec<f32> = decoded.chunks_exact(CHANNELS).map(|frame| frame[0]).collect();
        let reference: Vec<f32> = tone.iter().map(|&s| f32::from(s) / 32768.0).collect();
        let best = (0..1200)
            .map(|delay| {
                let (mut signal, mut noise) = (0f64, 0f64);
                for i in 24000..44000 {
                    let Some(&got) = left.get(i + delay) else { return 0.0 };
                    signal += f64::from(reference[i]).powi(2);
                    noise += f64::from(got - reference[i]).powi(2);
                }
                10.0 * (signal / noise.max(1e-12)).log10()
            })
            .fold(f64::MIN, f64::max);
        assert!(best > 15.0, "SNR {best:.1} dB");
    }

    /// The pattern's hash is a bijection with a working inverse, and the
    /// values match `scripts/mcp_bridge_pattern.py` (its `CHECK` table).
    #[test]
    fn pipe_pattern_frames_name_their_index() {
        let mut x = 0x1234_5678u32;
        for _ in 0..100_000 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let (left, right) = mcp_bridge::frame(x);
            assert_eq!(mcp_bridge::index(left, right), x);
        }
        assert_eq!(mcp_bridge::frame(0), (17330, 3322));
        assert_eq!(mcp_bridge::frame(1), (-16119, 6715));
        assert_eq!(mcp_bridge::frame(479), (23354, 2645));
        assert_eq!(mcp_bridge::frame(mcp_bridge::PATTERN_FRAMES - 1), (30628, 31366));
        // The script's first second, byte for byte (interleaved, little-endian).
        let mut digest = 0xcbf2_9ce4_8422_2325u64;
        for index in 0..SAMPLE_RATE {
            let (left, right) = mcp_bridge::frame(index);
            for byte in left.to_le_bytes().into_iter().chain(right.to_le_bytes()) {
                digest = (digest ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
            }
        }
        assert_eq!(digest, 0x2757_4dc6_dc15_3112);
    }

    /// Pattern packets as the agent would send them (L16 stereo, 5 ms):
    /// every frame matches; a lost packet is counted as skipped frames, a
    /// flipped bit as one wrong frame at that bit; silence around the
    /// pattern and ordinary sound are not errors.
    #[test]
    fn pipe_probe_counts_exact_lost_and_flipped_frames() {
        let packet = |start: u32| -> Vec<(i16, i16)> { (start..start + 240).map(mcp_bridge::frame).collect() };
        let mut probe = mcp_bridge::Probe::default();
        assert!(!probe.check(&[(0, 0); 240]), "silence before the pattern");
        // Starts mid-packet after silence, as when playback begins.
        let mut first = vec![(0, 0); 100];
        first.extend((0..140).map(mcp_bridge::frame));
        assert!(probe.check(&first));
        for n in 0..50u32 {
            if n == 20 {
                continue; // lost
            }
            let mut frames = packet(140 + 240 * n);
            if n == 30 {
                frames[7].1 ^= 1 << 3;
            }
            if n == 31 {
                frames[0].0 ^= 1;
                frames[0].1 ^= -0x8000;
            }
            assert!(probe.check(&frames));
        }
        // The pattern ends: a few frames, then silence.
        let mut last = packet(140 + 240 * 50);
        for frame in &mut last[60..] {
            *frame = (0, 0);
        }
        assert!(probe.check(&last));
        assert_eq!(probe.matched, 140 + 240 * 49 + 60 - 2);
        assert_eq!((probe.skipped, probe.repeated, probe.resyncs), (240, 0, 1));
        assert_eq!(probe.wrong(), 2);
        assert_eq!(probe.first, Some(0));
        assert_eq!(probe.last, Some(140 + 240 * 50 + 59));
        let summary = probe.summary();
        assert!(summary.contains("bits=[1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]"), "{summary}");
        // Ordinary sound afterwards is not pattern, and not an error.
        let chime: Vec<(i16, i16)> = chime().chunks_exact(2).take(480).map(|f| ((f[0] * 32767.0) as i16, (f[1] * 32767.0) as i16)).collect();
        let mut fresh = mcp_bridge::Probe::default();
        assert!(!fresh.check(&chime[..240]) && !fresh.check(&chime[240..]));
        assert!(fresh.summary().is_empty());
        // After the pattern: 10 ms of sound is taken for corruption, then
        // given up on as the pattern's end, never counted as wrong.
        for _ in 0..3 {
            probe.check(&chime[..240]);
        }
        assert_eq!(probe.wrong(), 2);
        // The pattern played again from the start.
        assert!(probe.check(&packet(0)));
        assert_eq!(probe.resyncs, 2);
    }

    #[test]
    fn noise_is_told_from_sound() {
        let mut x = 1u32;
        let mut random = || {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 8) as f32 / (1u32 << 23) as f32 - 1.0
        };
        let noise: Vec<f32> = (0..960).map(|_| random()).collect();
        assert!(noise_like(&noise), "full-scale white noise");
        let quiet: Vec<f32> = noise.iter().map(|s| s * 0.2).collect();
        assert!(!noise_like(&quiet), "quiet noise (hiss, rain) plays");
        let one_sided: Vec<f32> = noise.chunks_exact(2).flat_map(|f| [f[0], 0.0]).collect();
        assert!(noise_like(&one_sided), "noise on one side only");
        let lower: Vec<f32> = noise.iter().map(|s| s * 0.6).collect();
        assert!(noise_like(&lower), "-4 dB");
        let tone = |hz: f32| -> Vec<f32> {
            (0..480).flat_map(|i| [(2.0 * std::f32::consts::PI * hz * i as f32 / 48_000.0).sin(); 2]).collect()
        };
        for hz in [440.0, 12_000.0, 16_000.0, 23_000.0] {
            assert!(!noise_like(&tone(hz)), "full-scale {hz} Hz tone");
        }
        assert!(!noise_like(&chime()[..960]));
    }

    /// Playback checks pattern packets and plays silence in their place.
    #[cfg(target_os = "macos")]
    #[test]
    fn playback_checks_pattern_packets_without_playing_them() {
        let header = crate::data_header::DataHeader { bytes: [13, 0, 0, 0], words: [0, 0], dwords: [0, 0] };
        let mut playback = Playback::with_ring(false, SampleRing::new(48_000, 1, 48_000));
        for n in 0..10u32 {
            let frames: Vec<(i16, i16)> = (240 * n..240 * (n + 1)).map(mcp_bridge::frame).collect();
            let datagram = AudioPacket::encode(payload::L16_STEREO, n as u16, 240 * n, &mcp_bridge::l16_stereo(&frames));
            playback.push(&header, &datagram);
        }
        assert_eq!((playback.probe.matched, playback.probe.wrong()), (2400, 0));
        let mut out = vec![1.0; 2400 * CHANNELS];
        playback.ring().pull(&mut out);
        assert!(out.iter().all(|&s| s == 0.0), "not played");
        assert!(playback.summary().contains("mcp_bridge[matched=2400 wrong=0"), "{}", playback.summary());
        assert!(playback.summary().contains("level_db=[-inf/-inf -inf/-inf]"), "pattern frames are not measured as sound");
        let altered = |change: fn(i16) -> i16| {
            let mut playback = Playback::with_ring(false, SampleRing::new(48_000, 1, 48_000));
            for n in 0..4u32 {
                let frames: Vec<(i16, i16)> = (240 * n..240 * (n + 1)).map(mcp_bridge::frame).map(|(l, r)| (change(l), change(r))).collect();
                playback.push(&header, &AudioPacket::encode(payload::L16_STEREO, n as u16, 240 * n, &mcp_bridge::l16_stereo(&frames)));
            }
            playback
        };
        // Lowest bit lost (e.g. dither): the frames that survive keep the
        // probe in step and the rest show up as bit-0 errors.
        let dithered = altered(|s| s & !1);
        assert!(dithered.probe.matched > 0 && dithered.probe.wrong() > 500);
        assert!(dithered.summary().contains("bits=[") && dithered.summary().contains(", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] max_error=1"), "{}", dithered.summary());
        // A volume below unity: nothing matches; muted as noise and
        // sampled for the log.
        let quieter = altered(|s| (f32::from(s) * 0.9) as i16);
        assert_eq!((quieter.probe.matched, quieter.probe.noise_frames, quieter.stats.noise_muted), (0, 960, 4));
        assert!(quieter.summary().contains("noise_sample=[(15597, 2989)"), "{}", quieter.summary());
    }

    #[test]
    fn opus_frame_counts_follow_the_toc() {
        assert_eq!(opus_frames(&[0xfc]), Some(960), "CELT fullband 20 ms, one frame");
        assert_eq!(opus_frames(&[0xf4]), Some(480), "CELT fullband 10 ms");
        assert_eq!(opus_frames(&[0xfd, 0]), Some(1920), "two 20 ms frames");
        assert_eq!(opus_frames(&[0xff, 3]), Some(2880), "code 3: three frames");
        assert_eq!(opus_frames(&[0x08]), Some(960), "SILK NB 20 ms");
        assert_eq!(opus_frames(&[0x60]), Some(480), "hybrid (config 12) 10 ms");
        assert_eq!(opus_frames(&[0x78]), Some(960), "hybrid (config 15) 20 ms");
        assert_eq!(opus_frames(&[0xff, 0]), None, "code 3 with no frames");
        assert_eq!(opus_frames(&[]), None);
    }

    #[test]
    fn ring_buffers_before_playing_and_never_falls_behind() {
        let ring = SampleRing::new(1000, 100, 300);
        let mut out = vec![1.0; 2 * 50];
        ring.push(&vec![0.5; 2 * 80]);
        ring.pull(&mut out);
        assert!(out.iter().all(|&s| s == 0.0), "under the 100-frame target: silence");
        ring.push(&vec![0.5; 2 * 40]);
        ring.pull(&mut out);
        assert!(out.iter().all(|&s| s == 0.5), "target reached: plays");
        assert_eq!(ring.buffered_frames(), 70);
        ring.push(&vec![0.25; 2 * 400]);
        ring.pull(&mut out);
        assert_eq!(ring.buffered_frames(), 50, "470 frames behind: skipped to the target, then played 50");
        assert!(ring.skipped.load(std::sync::atomic::Ordering::Relaxed) > 0);
        let mut long = vec![1.0; 2 * 200];
        ring.pull(&mut long);
        assert!(long[..100].iter().all(|&s| s == 0.25) && long[100..].iter().all(|&s| s == 0.0), "ran dry: rest is silence");
        assert_eq!(ring.underruns.load(std::sync::atomic::Ordering::Relaxed), 1);
        ring.set_gain(0.0);
        ring.push(&vec![0.5; 2 * 200]);
        ring.pull(&mut out);
        assert!(out.iter().all(|&s| s == 0.0), "muted");
    }

    /// A tone the way the server sends it (macOS-encoded Opus in PCoIP
    /// headers) comes out of `Playback` as the same tone, at 20 and at 10 ms
    /// per packet; a stream mixing both sizes, as the server sends, decodes
    /// without errors; a header-only datagram is concealed, an old one
    /// dropped. Decode only: no speaker in tests.
    #[cfg(target_os = "macos")]
    #[test]
    fn opus_stream_decodes_to_the_tone_that_was_sent() {
        let tone = |frames: usize| -> Vec<f32> {
            (0..frames)
                .flat_map(|i| {
                    let t = i as f32 / SAMPLE_RATE as f32;
                    [0.5 * (2.0 * std::f32::consts::PI * 440.0 * t).sin(), 0.5 * (2.0 * std::f32::consts::PI * 660.0 * t).sin()]
                })
                .collect()
        };
        let header = crate::data_header::DataHeader { bytes: [13, 0, 0, 0], words: [0, 0], dwords: [0, 0x7fff_7fff] };
        let datagrams = |packets: &[Vec<u8>], frames: u32| -> Vec<Vec<u8>> {
            packets
                .iter()
                .enumerate()
                .map(|(i, packet)| {
                    let kind = if i == 0 { payload::OPUS_RESET } else { payload::OPUS };
                    AudioPacket::encode(kind, i as u16, i as u32 * frames, packet)
                })
                .collect()
        };
        for frames in [960u32, 480] {
            let total = 48_000;
            let packets = encode_opus(&tone(total), frames);
            let mut playback = Playback::with_ring(false, SampleRing::new(total + 4800, 0, total + 4000));
            for datagram in datagrams(&packets, frames) {
                playback.push(&header, &datagram);
            }
            assert_eq!(playback.stats.decode_errors, 0, "{}", playback.summary());
            assert_eq!((playback.stats.resets, playback.stats.gaps), (1, 0));
            let decoded = playback.stats.decoded_frames as usize;
            assert!(total - decoded <= frames as usize, "{frames}: decoded {decoded} of {total} frames");
            let mut out = vec![0.0; decoded * CHANNELS];
            playback.ring().pull(&mut out);
            let reference = tone(total);
            // The codec's delay shifts the output; compare at the best lag.
            let best = (0..1200)
                .map(|lag| {
                    let error: f32 = (4000..12000).map(|i| (out[2 * (i + lag) + 1] - reference[2 * i + 1]).powi(2)).sum();
                    (error / 8000.0, lag)
                })
                .min_by(|a, b| a.0.total_cmp(&b.0))
                .unwrap();
            let snr = 10.0 * (0.125 / best.0.max(1e-12)).log10();
            assert!(snr > 25.0, "{frames}-frame packets: right channel SNR {snr:.1} dB at lag {}", best.1);
        }
        // Mixed sizes in one stream (two encodings interleaved): every packet decodes.
        let long = encode_opus(&tone(19_200), 960);
        let short = encode_opus(&tone(19_200), 480);
        let mut playback = Playback::with_ring(false, SampleRing::new(96_000, 0, 90_000));
        let mut sequence = 0u16;
        for i in 0..20 {
            for packet in [&long[i], &short[2 * i], &short[2 * i + 1]] {
                playback.push(&header, &AudioPacket::encode(payload::OPUS, sequence, 0, packet));
                sequence += 1;
            }
        }
        assert_eq!(playback.stats.decode_errors, 0, "{}", playback.summary());
        assert_eq!(playback.stats.frame_sizes, [480, 960].into_iter().collect());
        // A header-only datagram is a lost frame: silence of the last size.
        let before = playback.ring().buffered_frames();
        playback.push(&header, &AudioPacket::encode(payload::OPUS, sequence, 0, &[]));
        assert_eq!(playback.stats.concealed, 1);
        assert_eq!(playback.ring().buffered_frames() - before, 480);
        // An old packet after it is late, not played.
        playback.push(&header, &AudioPacket::encode(payload::OPUS, 3, 0, &short[0]));
        assert_eq!(playback.stats.late, 1);
    }

    /// The official client's ARM64 ADPCM coder, run in Unicorn
    /// (`scripts/emulate_adpcm.py`): our decoder gives its exact samples and
    /// end state from the same codes and start state.
    #[cfg(feature = "network")]
    #[test]
    fn adpcm_matches_the_official_coder() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/arm64-adpcm.json")).unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let state = |value: &serde_json::Value| AdpcmState {
                predicted: value[0].as_i64().unwrap() as i16,
                previous: value[1].as_i64().unwrap() as i16,
                index: value[2].as_u64().unwrap() as u8,
            };
            let codes: Vec<u8> = (0..case["encoded"].as_str().unwrap().len() / 2)
                .map(|i| u8::from_str_radix(&case["encoded"].as_str().unwrap()[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            let expected: Vec<i16> = case["decoded"].as_array().unwrap().iter().map(|v| v.as_i64().unwrap() as i16).collect();
            let mut decoder = state(&case["start_state"]);
            let mut out = Vec::new();
            decoder.decode(&codes, expected.len(), &mut out);
            assert_eq!(out, expected);
            assert_eq!(decoder, state(&case["state_after_decode"]));
            // The same codes as a stereo packet (right then left state).
            let start = state(&case["start_state"]);
            let header = |s: AdpcmState| [s.predicted.to_le_bytes().as_slice(), &s.previous.to_le_bytes(), &[s.index]].concat();
            let half = codes.len() / 2;
            let packet = [header(start), header(start), codes[..half].to_vec(), codes[..half].to_vec()].concat();
            let mut stereo = Vec::new();
            let frames = decode_pcm_family(payload::ADPCM_48K_STEREO, &packet, &mut Upsampler::default(), &mut stereo).unwrap();
            assert_eq!(frames, half * 2);
            assert!(stereo.chunks_exact(2).zip(&expected).all(|(frame, &sample)| frame[0] == f32::from(sample) / 32768.0 && frame[1] == frame[0]));
        }
    }

    /// Uncompressed payloads: stereo is planar (left block, right block),
    /// little-endian; mono is copied to both sides; 16/8 kHz ADPCM becomes
    /// three/six times as many 48 kHz frames.
    #[test]
    fn pcm_payloads_decode_to_stereo_48k() {
        let mut up = Upsampler::default();
        let mut out = Vec::new();
        let planar = [1i16, 2, 3, -1, -2, -3].iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>();
        assert_eq!(decode_pcm_family(payload::L16_STEREO, &planar, &mut up, &mut out), Some(3));
        let ints: Vec<i32> = out.iter().map(|v| (v * 32768.0).round() as i32).collect();
        assert_eq!(ints, [1, -1, 2, -2, 3, -3]);
        out.clear();
        assert_eq!(decode_pcm_family(payload::L16_MONO, &[0x00, 0x40], &mut up, &mut out), Some(1));
        assert_eq!(out, [0.5, 0.5]);
        out.clear();
        assert_eq!(decode_pcm_family(payload::L16_STEREO, &planar[..5], &mut up, &mut out), None, "odd length");
        let mono = [&[0u8, 0, 0, 0, 0][..], &[0x77; 10]].concat();
        assert_eq!(decode_pcm_family(payload::ADPCM_16K_MONO, &mono, &mut up, &mut out), Some(60));
        out.clear();
        assert_eq!(decode_pcm_family(payload::ADPCM_8K_MONO, &mono, &mut up, &mut out), Some(120));
        assert_eq!(decode_pcm_family(0x33, &mono, &mut up, &mut out), None);
    }

    #[test]
    fn volume_is_whole_decibels_per_side() {
        assert_eq!(volume_gains(0), (1.0, 1.0), "0 dB both sides (the official log's L=0 R=0)");
        assert_eq!(volume_gains(0x7fff_7fff), (1.0, 1.0), "no volume information");
        let (left, right) = volume_gains(u32::from((-20i16) as u16) | (u32::from((-6i16) as u16) << 16));
        assert!((left - 0.1).abs() < 1e-6 && (right - 0.501).abs() < 1e-3, "{left} {right}");
        assert_eq!(volume_gains(0x8000_8000).0, 0.0, "-32768 dB: silent");
    }

    #[test]
    fn late_sequences_wrap_around() {
        assert!(is_late(9, 10));
        assert!(!is_late(10, 10));
        assert!(!is_late(12, 10), "ahead: a gap, not late");
        assert!(is_late(0xffff, 0), "just before the wrap");
        assert!(!is_late(1, 0xffff), "just after the wrap");
    }

    /// MCP bridge framing: the same bytes as `scripts/mcp_bridge_workstation.py`
    /// (its self-test checks `frame(b"hi", 0x1234, START)` against this value).
    #[test]
    fn mcp_bridge_frame_matches_the_generator() {
        use mcp_bridge::adpcm;
        let frame = adpcm::frame(0x1234, true, b"hi").unwrap();
        assert_eq!(frame, [0x1a, 0xcf, 0xfc, 0x1d, 0x02, 0x80, 0x34, 0x12, 0x2a, 0x80, 0x3e, 0x14]);
        assert_eq!(adpcm::parse(&frame), Ok((adpcm::Frame { sequence: 0x1234, start: true, binary: false, payload: b"hi".to_vec() }, frame.len())));
        // Binary START (Python: frame(b"hi", 0x1234, True, binary=True)).
        let frame = adpcm::frame_flags(0x1234, adpcm::START | adpcm::BINARY, b"hi").unwrap();
        assert_eq!(frame, [0x1a, 0xcf, 0xfc, 0x1d, 0x02, 0xc0, 0x34, 0x12, 0x2a, 0x80, 0x56, 0x05]);
        assert_eq!(adpcm::parse(&frame).map(|(f, _)| (f.start, f.binary, f.payload)), Ok((true, true, b"hi".to_vec())));
        assert_eq!(adpcm::parse(&frame[..frame.len() - 1]), Err(false));
        let mut bad = frame.clone();
        bad[9] ^= 1;
        assert_eq!(adpcm::parse(&bad), Err(true));
        assert_eq!(adpcm::scramble(&adpcm::scramble(b"abc")), b"abc");
        assert!(adpcm::frame(0, false, &[0; adpcm::MAX_PAYLOAD]).is_some());
        assert!(adpcm::frame(0, false, &[0; adpcm::MAX_PAYLOAD + 1]).is_none());
    }

    /// Interop: two agent packets' codes as the Python generator's encoder
    /// model produces them (`mcp_bridge_workstation.py --fixture`: carrier
    /// magnitudes, the frame straddling the packets) read back to its message.
    #[test]
    fn mcp_bridge_adpcm_reads_generator_packets() {
        use mcp_bridge::adpcm;
        let codes = [
            concat!(
            "009000000900000900000009000000009000000000090000000000000900009993999993109109929000000000000992",
            "919920000009999939939920091992099199299200919920910992999993939993919920091999999999933399393919",
            "299993911911910019101919929199939209191100999993009000000900000900000009000000009000000000090000",
            "000000000900091091999993199930091000000100000919911999993929191199209091199920091992001910910999",
            "993299930010992099920911919119199219100992099209199939200099299299993299110929919939929920099209",
            ),
            concat!(
            "300109920911001999931920333333333333333333333333333333333333333333333333332bbbbbbbbbbbbbbbbbbbbb",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb223221221221121111120111110110101010100bb3a3a123300000",
            "000000000000000000000000000000000000000000000000119993920992099993921091333333333333333333333333",
            "333333333333333333333333333bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb9222221",
            "2212121112011111111111010101010bb3a3b31213000000000000000000000000000000000000000000000000000000",
            ),
        ];
        let mut reader = adpcm::Reader::default();
        let mut messages = mcp_bridge::Messages::default();
        for hex in codes {
            let mut payload = vec![0u8; 10];
            payload.extend((0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()));
            for frame in reader.push(&payload) {
                messages.push_frame(&frame);
            }
        }
        assert_eq!(messages.pop().as_deref(), Some(&b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}"[..]));
        assert_eq!((reader.frames, reader.crc_failures), (1, 0));
    }

    /// The reader finds frames wherever the packets are cut, several per
    /// packet or one across many, ignores idle codes, rejects a corrupted
    /// frame by its CRC and restarts after a lost packet.
    #[test]
    fn mcp_bridge_adpcm_reader_is_independent_of_packet_boundaries() {
        use mcp_bridge::adpcm;
        let lines: Vec<Vec<u8>> = (0..20).map(|n| format!("{{\"id\":{n},\"pad\":\"{}\"}}\n", "x".repeat(n * 137)).into_bytes()).collect();
        for frames in [2, 8, 240, 1000] {
            let mut packer = adpcm::Packer::default();
            let mut reader = adpcm::Reader::default();
            let mut messages = mcp_bridge::Messages::default();
            for line in &lines {
                packer.push(line);
                for frame in reader.push(&packer.packet(frames)) {
                    messages.push_frame(&frame);
                }
            }
            while packer.pending() {
                for frame in reader.push(&packer.packet(frames)) {
                    messages.push_frame(&frame);
                }
            }
            let got: Vec<Vec<u8>> = std::iter::from_fn(|| messages.pop()).collect();
            let want: Vec<Vec<u8>> = lines.iter().map(|line| line[..line.len() - 1].to_vec()).collect();
            assert_eq!(got, want, "{frames} frames per packet");
            assert_eq!((reader.crc_failures, reader.lost, messages.gaps), (0, 0, 0));
        }

        // A flipped sign bit fails the CRC: that message is lost (a sequence
        // gap), the next one still arrives.
        let mut packer = adpcm::Packer::default();
        packer.push(b"first\n");
        packer.push(b"second\n");
        let mut packet = packer.packet(240);
        // Bit 64 (the payload's first) is frame 32's left code: byte 16, high nibble.
        packet[10 + 16] ^= 0x80;
        let mut reader = adpcm::Reader::default();
        let mut messages = mcp_bridge::Messages::default();
        for frame in reader.push(&packet) {
            messages.push_frame(&frame);
        }
        assert_eq!(messages.pop().as_deref(), Some(&b"second"[..]));
        assert_eq!(reader.crc_failures, 1);

        // A lost packet drops the message across it, not the next one.
        let mut packer = adpcm::Packer::default();
        packer.push(&[b'a'; 100]);
        packer.push(b"after\n");
        let mut reader = adpcm::Reader::default();
        let mut messages = mcp_bridge::Messages::default();
        for frame in reader.push(&packer.packet(240)) {
            messages.push_frame(&frame);
        }
        reader.lost(1);
        let _ = packer.packet(80);
        for frame in reader.push(&packer.packet(240)) {
            messages.push_frame(&frame);
        }
        assert_eq!(messages.pop().as_deref(), Some(&b"after"[..]));
        assert_eq!(reader.lost, 1);
    }

    /// `Playback` in MCP bridge mode hands ADPCM packets to the reader, plays
    /// silence instead of decoding them, and reports sequence gaps as loss.
    #[cfg(target_os = "macos")]
    #[test]
    fn playback_in_bridge_mode_reads_adpcm_not_audio() {
        use mcp_bridge::adpcm;
        let header = crate::data_header::DataHeader { bytes: [13, 0, 0, 0], words: [0, 0], dwords: [0, 0] };
        let mut playback = Playback::with_ring(false, SampleRing::new(SAMPLE_RATE as usize, 0, 48_000));
        playback.set_bridge(true);
        let mut packer = adpcm::Packer::default();
        for seq in 0..10u16 {
            packer.push(format!("frame {seq}\n").as_bytes());
            let payload = packer.packet(240);
            // Sequence 5 lost.
            if seq != 5 {
                playback.push(&header, &AudioPacket::encode(payload::ADPCM_48K_STEREO, seq, 240 * u32::from(seq), &payload));
            }
        }
        assert_eq!((playback.bridge.frames, playback.bridge.crc_failures, playback.bridge.lost), (9, 0, 1));
        assert_eq!(playback.next_mcp_message().as_deref(), Some(&b"frame 0"[..]));
        assert_eq!(playback.mcp.gaps, 1);
        assert!(playback.summary().contains("mcp_bridge_adpcm[packets=9 frames=9"), "{}", playback.summary());
    }

    /// Messages: lines across frames; nothing before the first START; a
    /// sequence gap drops the partial message and frames until the next
    /// START; an unterminated message before a START is dropped; the ready
    /// queue is bounded.
    #[test]
    fn mcp_messages_follow_start_and_sequence() {
        use mcp_bridge::adpcm::Frame;
        let frame = |sequence: u16, start: bool, data: &[u8]| Frame { sequence, start, binary: false, payload: data.to_vec() };
        let mut messages = mcp_bridge::Messages::default();
        // A tail before any START is ignored.
        messages.push_frame(&frame(9, false, b"tail\n"));
        messages.push_frame(&frame(10, true, b"{\"a\":"));
        messages.push_frame(&frame(11, false, b"1}\n"));
        assert_eq!(messages.pop().as_deref(), Some(&b"{\"a\":1}"[..]));
        // A gap inside a message drops it, and frames up to the next START.
        messages.push_frame(&frame(12, true, b"lost "));
        messages.push_frame(&frame(14, false, b"rest\n"));
        messages.push_frame(&frame(15, true, b"kept\n"));
        assert_eq!(messages.pop().as_deref(), Some(&b"kept"[..]));
        assert!(messages.pop().is_none());
        assert_eq!(messages.gaps, 1);
        // An unterminated message cut short by a START.
        messages.push_frame(&frame(16, true, b"never ends"));
        messages.push_frame(&frame(17, true, b"next\n"));
        assert_eq!(messages.pop().as_deref(), Some(&b"next"[..]));
        // Wrapping sequence.
        messages.push_frame(&frame(65535, true, b"wr"));
        let mut messages_wrapped = messages;
        messages_wrapped.push_frame(&frame(0, false, b"ap\n"));
        // 17 -> 65535 is a gap, but that frame was a START, so it was kept.
        assert_eq!(messages_wrapped.pop().as_deref(), Some(&b"wrap"[..]));
        let mut messages = mcp_bridge::Messages::default();
        for n in 0..300u16 {
            messages.push_frame(&frame(n, true, format!("{n}\n").as_bytes()));
        }
        assert_eq!(messages.dropped, 300 - 256);
        assert_eq!(messages.pop().as_deref(), Some(&b"44"[..]));
    }

    /// Dense coding interop: three agent payloads (state header included) that
    /// the Python generator's encoder model makes for the ping message
    /// (`mcp_bridge_workstation.py --dense-fixture`) read back to it, while the
    /// sign-bit reader finds nothing in them; the choices are the generator's.
    #[test]
    fn mcp_bridge_dense_reads_generator_packets() {
        use mcp_bridge::adpcm;
        let packets = [
            concat!(
            "000000000000000000000000010000001000000100000010000010000100000100000100000100001000001000001000",
            "001000000100000100000001000000100000001000000000100000000001000000000000001000000000000000000000",
            "000000000000000000009000000000000000009000000000090000000900000009000000010000001000000100000010",
            "000010000100000100000100000100001000001000001000001000000100000100000001000000100000001000000000",
            "100000000001000000000000001000000000000000000000000000000000000000009000000000000000009000000000",
            "09000000090000000900",
            ),
            concat!(
            "9f0d8f0d009f0d8f0d000000900000900000900009000090000900009000900009000900090009000900090090009000",
            "900900090090009009009000900900900090090090090090090090009009009009009009009009000900900900900900",
            "900090090090009009009000900900090090009000900090009000900090009000090000900000900000900009000090",
            "000900009000900009000900090009000900090090009000900900090090009009009000900900900090090090090090",
            "090090009009009009009009009009000900900900900900900090090090009009009000900900090090009000900090",
            "00900090009000900009",
            ),
            concat!(
            "91ffc2ff0091ffc2ff00212030b10199020a03a93a002091b2a30b3a109903a01910a129a3a201091b1110100a929993",
            "a11a12b1299a309a12a3b1290993333333333333333333333333333333333333333333abbbbbbbbbbbbbbbbbbbbbbbbb",
            "bbbb3b3b1baaa0000000000000000000000000000000000000000000000000000000223100b3b20a02a0021999902090",
            "19a12a21b2a3991a309019109a1010100a3b190390a119009110011b109219a102b19191919333333333333333333333",
            "33333333333333333333331bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb1aaaa00000000000000000000000000000000000000",
            "00000000000000000000",
            ),
        ];
        let mut dense = adpcm::Reader::dense();
        let mut sign = adpcm::Reader::default();
        let mut messages = mcp_bridge::Messages::default();
        for hex in packets {
            let payload: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
            assert!(sign.push(&payload).is_empty());
            for frame in dense.push(&payload) {
                messages.push_frame(&frame);
            }
        }
        assert_eq!(messages.pop().as_deref(), Some(&b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}"[..]));
        assert_eq!((dense.frames, dense.crc_failures), (1, 0));
        // The rule itself: 4 choices near the target slope, 2 far from it.
        use adpcm::dense::choices;
        assert_eq!(choices(0, 40).iter().map(|c| c.1).collect::<Vec<_>>(), [-3, -1, 0, 1]); // tie at 3 goes to the smaller move
        assert_eq!(choices(0, 0).iter().map(|c| c.1).collect::<Vec<_>>(), [3, 4]);
        assert_eq!(choices(9000, 40).iter().map(|c| c.1).collect::<Vec<_>>(), [-4, -3]);
    }

    /// Dense coding on the real agent (live 2026-10-12): the channel-13
    /// datagrams the app captured for one bridge_ping answer
    /// (`tests/fixtures/mcp-bridge-dense-live-2026-10-12.bin`, u16 length +
    /// datagram) read back to the message. The agent's state header is the
    /// right channel's state, then the left's; the first dense reader paired
    /// them the other way round, which identical-channel fixtures could not show.
    #[test]
    fn mcp_bridge_dense_reads_live_agent_packets() {
        use mcp_bridge::adpcm;
        let capture = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mcp-bridge-dense-live-2026-10-12.bin"));
        let mut dense = adpcm::Reader::dense();
        let mut messages = mcp_bridge::Messages::default();
        let mut at = 0;
        while at + 2 <= capture.len() {
            let length = usize::from(u16::from_le_bytes([capture[at], capture[at + 1]]));
            let datagram = &capture[at + 2..at + 2 + length];
            at += 2 + length;
            let Some(packet) = AudioPacket::parse(datagram) else { continue };
            if packet.payload_type == payload::ADPCM_48K_STEREO {
                for frame in dense.push(packet.payload) {
                    messages.push_frame(&frame);
                }
            }
        }
        assert_eq!((dense.frames, dense.crc_failures), (1, 0));
        let message = messages.pop().expect("the live answer");
        assert!(message.starts_with(b"eJ"), "base64 of zlib JSON");
    }

    /// Frame recovery: a hole is asked for at once and filled by replayed
    /// frames (the message survives, no gap); a stalled tail is asked for
    /// open-ended; repeats are ignored; an unanswered hole is asked again
    /// after RETRY and given up after GIVE_UP (a gap), and frames behind it
    /// still make their messages; without recovery a hole drops at once.
    #[test]
    fn mcp_messages_recover_missing_frames() {
        use mcp_bridge::adpcm::Frame;
        use std::time::{Duration, Instant};
        let frame = |sequence: u16, start: bool, data: &[u8]| Frame { sequence, start, binary: false, payload: data.to_vec() };
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        let mut messages = mcp_bridge::Messages::default();
        messages.set_recovery(true);
        messages.push_frame_at(&frame(100, true, b"he"), at(0));
        messages.push_frame_at(&frame(102, false, b"lo\n"), at(10)); // 101 lost
        assert_eq!(messages.take_request(), Some((101, Some(102))));
        assert!(messages.pop().is_none());
        messages.push_frame_at(&frame(101, false, b"l"), at(400)); // replayed
        assert_eq!(messages.pop().as_deref(), Some(&b"hello"[..]));
        messages.push_frame_at(&frame(101, false, b"l"), at(410)); // the replay again
        assert_eq!((messages.gaps, messages.recovered, messages.repeats), (0, 1, 1));
        // A stalled tail: asked for from the next sequence, open-ended.
        messages.push_frame_at(&frame(103, true, b"tai"), at(1000));
        messages.poll(at(1100));
        assert!(messages.take_request().is_none(), "not stalled yet");
        messages.poll(at(1350));
        assert_eq!(messages.take_request(), Some((104, None)));
        messages.push_frame_at(&frame(104, false, b"l\n"), at(1500));
        assert_eq!(messages.pop().as_deref(), Some(&b"tail"[..]));
        // Unanswered: asked again after RETRY, given up after GIVE_UP; the
        // message behind the hole still arrives.
        messages.push_frame_at(&frame(105, true, b"lo"), at(2000));
        messages.push_frame_at(&frame(107, true, b"next\n"), at(2010)); // 106 lost
        assert_eq!(messages.take_request(), Some((106, Some(107))));
        messages.poll(at(2500));
        assert!(messages.take_request().is_none());
        messages.poll(at(3020));
        assert_eq!(messages.take_request(), Some((106, Some(107))));
        messages.poll(at(5600));
        assert_eq!(messages.gaps, 1);
        assert_eq!(messages.pop().as_deref(), Some(&b"next"[..]));
        // A new sender numbering far behind the old one starts over (not repeats).
        messages.push_frame_at(&frame(40000, true, b"new agent\n"), at(6000));
        assert_eq!(messages.pop().as_deref(), Some(&b"new agent"[..]));
        messages.push_frame_at(&frame(39990, true, b"old\n"), at(6010));
        assert!(messages.pop().is_none(), "just behind the new numbering: a repeat");
        // Recovery off: the first version's behaviour.
        let mut plain = mcp_bridge::Messages::default();
        plain.push_frame(&frame(1, true, b"a"));
        plain.push_frame(&frame(3, false, b"b\n"));
        assert_eq!((plain.gaps, plain.pop(), plain.take_request()), (1, None, None));
    }

    /// The return path (Mac → workstation): the Sender puts one frame per L16
    /// mono packet (sequence continuing across messages, START on each
    /// message's first), zero padded to 960 bytes; the frames reassemble the
    /// messages.
    #[test]
    fn l16_return_path_frames_and_recovers_messages() {
        use mcp_bridge::{adpcm, l16};
        assert_eq!(l16::data_capacity(), 960);
        assert_eq!(l16::max_payload(), 950);
        // Return bit-exactness pattern (matches scripts/mcp_bridge_pattern.py
        // mono_sample; inverse stride 30599 mod 2^16).
        assert_eq!([0, 1, 2, 479].map(mcp_bridge::mono_sample), [0, -25033, 15470, 2281]);
        let first = format!("{}\n", "y".repeat(2000));
        let mut sender = l16::Sender::new(0);
        sender.push_message(first.as_bytes());
        sender.push_message(b"second\n");
        let mut messages = mcp_bridge::Messages::default();
        let mut sequences = Vec::new();
        while let Some(datagram) = sender.next_datagram() {
            let packet = AudioPacket::parse(&datagram).unwrap();
            assert_eq!(packet.payload_type, payload::L16_MONO);
            assert_eq!(packet.payload.len(), l16::data_capacity());
            let (frame, _) = adpcm::parse(packet.payload).expect("good CRC");
            sequences.push((frame.sequence, frame.start));
            messages.push_frame(&frame);
        }
        assert_eq!(sequences.len(), 4, "3 frames for the first message, 1 for the second");
        assert!(sequences.windows(2).all(|pair| pair[1].0 == pair[0].0.wrapping_add(1)));
        assert_eq!(sequences.iter().map(|s| s.1).collect::<Vec<_>>(), [true, false, false, true]);
        assert_eq!(messages.pop().map(String::from_utf8), Some(Ok(first.trim_end().to_string())));
        assert_eq!(messages.pop().as_deref(), Some(&b"second"[..]));
        // Binary messages (2026-10-12): the length, then the bytes (newlines
        // and all), handed on as base64; Python's message_frames(b"zz", 7, 8,
        // binary=True) is the single frame below.
        use base64::Engine;
        let base64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes).into_bytes();
        let python = [0x1a, 0xcf, 0xfc, 0x1d, 0x06, 0xc0, 0x07, 0x00, 0x40, 0xe9, 0x3f, 0x60, 0xaf, 0x6c, 0x93, 0x8f];
        let (frame, _) = adpcm::parse(&python).unwrap();
        messages.push_frame(&frame);
        assert_eq!(messages.pop(), Some(base64(b"zz")));
        let binary: Vec<u8> = (0..3000u32).map(|n| (n * 7 % 251) as u8).collect(); // has b'\n's
        let mut sender = l16::Sender::new(0);
        sender.push_binary(&binary);
        sender.push_message(b"line after\n");
        let mut messages = mcp_bridge::Messages::default();
        let mut starts = Vec::new();
        while let Some(datagram) = sender.next_datagram() {
            let (frame, _) = adpcm::parse(AudioPacket::parse(&datagram).unwrap().payload).unwrap();
            starts.push((frame.start, frame.binary));
            messages.push_frame(&frame);
        }
        assert_eq!(starts, [(true, true), (false, false), (false, false), (false, false), (true, false)]);
        assert_eq!(messages.pop(), Some(base64(&binary)));
        assert_eq!(messages.pop().as_deref(), Some(&b"line after"[..]));
        // Local clients' lines: "*<base64>\n" goes binary, a bad one is dropped.
        let mut sender = l16::Sender::new(0);
        let mut line = b"*".to_vec();
        line.extend(base64(b"zz"));
        line.push(b'\n');
        mcp_bridge::queue_local_line(&mut sender, &line);
        mcp_bridge::queue_local_line(&mut sender, b"*not base64!\n");
        let (frame, _) = adpcm::parse(AudioPacket::parse(&sender.next_datagram().unwrap()).unwrap().payload).unwrap();
        assert!(frame.binary && frame.payload == [2, 0, 0, 0, b'z', b'z']);
        assert_eq!((sender.next_datagram(), sender.dropped), (None, 1));
        // A control line goes ahead of queued messages, never inside one.
        let mut sender = l16::Sender::new(0);
        sender.push_message(format!("{}\n", "a".repeat(2000)).as_bytes());
        sender.push_message(b"b\n");
        let first = adpcm::parse(AudioPacket::parse(&sender.next_datagram().unwrap()).unwrap().payload).unwrap().0;
        sender.push_control(b"!resend 5 9\n");
        let rest: Vec<(bool, Vec<u8>)> = std::iter::from_fn(|| sender.next_datagram())
            .map(|d| adpcm::parse(AudioPacket::parse(&d).unwrap().payload).unwrap().0)
            .map(|f| (f.start, f.payload[..2].to_vec()))
            .collect();
        assert!(first.start);
        assert_eq!(rest, [(false, b"aa".to_vec()), (false, b"aa".to_vec()), (true, b"!r".to_vec()), (true, b"b\n".to_vec())]);
        // A full queue drops whole messages.
        let mut sender = l16::Sender::new(0);
        sender.push_message(&vec![b'z'; l16::MAX_QUEUE]);
        sender.push_message(b"over\n");
        assert_eq!(sender.dropped, 1);
    }
}
