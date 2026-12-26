//! Platform-independent authenticated UDP data plane. No window or TLS polling.
use crate::{
    Error, Result, data_header::DataHeader, display_topology, fcc_transport, imaging, input_transport,
    session_negotiation::NegotiatedMedia,
    transport_protocol::{CONTROL_CHANNEL, Control, ReliableChannel, State, UnreliableChannel},
    udp_media::UdpMedia,
    video_transport::{H264Stream, MediaPacket, Slice},
};
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};
/// Datagrams handled per `DataPlane::step`; bounds work between input and
/// retransmission timers. Local policy.
/// Native minimum cadence: ten 251 ms TX-loop checks.
pub const PING_INTERVAL: Duration = Duration::from_millis(2510);
const MAX_DATAGRAMS_PER_STEP: usize = 64;
/// Input records held while the reliable window is full (no acks). Past this,
/// superseded pointer moves are dropped rather than failing the session.
const INPUT_QUEUE: usize = 1024;
/// Drop pointer moves that only move: no wheel, the same buttons as the mouse
/// record before and after, no key until the next one. Keys, presses,
/// releases, scrolls and the last position before each of them stay, in order.
fn thin_pointer_moves(queued: &mut Vec<[u8; 20]>) {
    let mouse = |record: &[u8; 20]| record[..4] == [0, 10, 0, 2];
    let mut previous = vec![None; queued.len()];
    let mut last = None;
    for (index, record) in queued.iter().enumerate() {
        if mouse(record) {
            previous[index] = last;
            last = Some(record[18]);
        }
    }
    let mut keep = vec![true; queued.len()];
    let mut next = None;
    for (index, record) in queued.iter().enumerate().rev() {
        if !mouse(record) {
            next = None;
            continue;
        }
        let buttons = Some(record[18]);
        if record[16..18] == [0, 0] && next == buttons && previous[index] == buttons {
            keep[index] = false;
        }
        next = buttons;
    }
    let mut keep = keep.into_iter();
    queued.retain(|_| keep.next().unwrap_or(true));
}
#[derive(Default)]
pub struct Step {
    pub slices: Vec<Slice>,
    /// The caller should reset local pressed-key state without replaying stale input.
    pub input_reset: bool,
    pub keyboard_rate: Option<input_transport::KeyboardRate>,
    /// The server's keyboard lock lights (`input_transport::LOCK_*` bits).
    pub keyboard_locks: Option<u8>,
    pub cursor: Vec<crate::cursor::Update>,
    /// Soft-audio datagrams (channel 13) with their data headers, in arrival
    /// order (`audio::Playback`).
    pub audio: Vec<(DataHeader, Vec<u8>)>,
    /// Microphone control from the workstation (HDA APDUs), in order.
    pub mic: Vec<crate::audio::MicControl>,
}
struct FccChannel {
    reliable: ReliableChannel,
    session: fcc_transport::Session,
    enabled: bool,
    kmp_control: fcc_transport::Session,
    retry: Instant,
    announced: bool,
}
/// Imaging manager sessions: FCC user 2 shares reliable channel 8, UFCC user 2
/// uses unreliable channel 9. The native client opens both and the server
/// tears the session down on an imaging open timeout. Basic (non-extended)
/// CFG/DMT replies are sent; see work/local-macos/video-feedback/README.md.
struct Imaging {
    fcc: fcc_transport::Session,
    ufcc: fcc_transport::Session,
    ufcc_channel: UnreliableChannel,
    acks: imaging::AckTable,
    retry: Instant,
    /// Native `rx_cfg` sends TOPOLOGY_SET once, before the first CFG_ACK.
    topology_sent: bool,
    /// Requested client displays (window sizes in pixels, laid out by
    /// `Display::layout`). CFG_ACK and TOPOLOGY_SET always carry them.
    displays: Vec<imaging::Display>,
    /// Mid-session TOPOLOGY_SET requests sent after window resizes.
    resizes: u64,
    /// User extended configuration: a nonzero pcoip_video_3 image cache in the
    /// answer (`tera_mgmt_img_open` 0x10a460). Selects the extended acks; the
    /// captured official session had it on.
    extended: bool,
    /// Last advertised decoder rate (native DecoderCapsImpl+0x7c). Unlike
    /// native, it is updated only when UFCC is open and the message is sent.
    rate_sent: u32,
    /// The decoder rate to advertise (bytes/s): the native initial estimate
    /// unless the window limits it (bandwidth limit, hidden windows).
    decoder_rate: u32,
}
/// Stand-ins for media the server enabled and waits to see open, but which this
/// client does not implement (user decision: minimal implementations). The
/// server tears the session down on `EVENT_USB_OPEN_TIMEOUT`,
/// `EVENT_HDA_OPEN_TIMEOUT` and `EVENT_VCHAN_OPEN_TIMEOUT`. Each opens its SCP
/// session as the native client does and discards every APDU, except the HDA
/// session's microphone control (`Step::mic`).
struct StandIns {
    /// FCC user 1 (USB, `mgmt_usb_thread_entry`), user 3 (HDA audio,
    /// `tera_mgmt_hda_thread_entry`) and user 6 (collaboration), sharing
    /// reliable channel 8.
    fcc: Vec<fcc_transport::Session>,
    /// VCHAN management: SCP user 0 on reliable data channel 6, MTU 1000.
    vchan: Option<(ReliableChannel, fcc_transport::Session)>,
    retry: Instant,
}
/// Reliable data channel carrying the VCHAN SCP transport.
const VCHAN_CHANNEL: u8 = 6;
/// Answered media types (PSDP `mtyp`) served by stand-ins.
const USB_MEDIA: u32 = 0;
const AUDIO_MEDIA: u32 = 1;
const VCHAN_MEDIA: u32 = 5;
/// FCC user of the HDA (audio) manager.
const HDA_USER: u8 = 3;
/// Collaboration: the official client opens FCC user 6 at session start
/// (`MgmtCollaboration::connectToFcc`, Core 0xcb97c) and the user's server
/// sends CollaborationInfo on it (official debug log).
const COLLABORATION_MEDIA: u32 = 7;
pub struct DataPlane {
    udp: UdpMedia,
    input_channel: ReliableChannel,
    input_session: input_transport::Session,
    fcc: FccChannel,
    imaging: Imaging,
    stand_ins: StandIns,
    input_requested: bool,
    video: H264Stream,
    queued: Vec<[u8; 20]>,
    /// Pointer moves dropped from `queued` while input could not be sent.
    input_thinned: u64,
    scp_retry: Instant,
    /// Data-manager keepalive. Native TX loop (Core 0x128d68..0x129298) checks
    /// every 251 ms and sends PING (control 2, value = monotonic ms) at least
    /// every tenth check; the peer restarts its ping/dropout timer only when it
    /// receives a PING (control handler 0x11be80 raises event 0x10000), so
    /// without these the server enters ping dropout / session resilience.
    last_ping: Instant,
    clock_origin: Instant,
    closed: bool,
    dropped: u64,
    input_sent: u64,
    /// Authenticated datagrams received per data channel (diagnostics only).
    channel_counts: [u64; 32],
    /// When and why our activation-state notification (control 0x20) was
    /// sent ("open": all media sessions open; "timeout": fallback).
    activation_notified: Option<&'static str>,
    peer_activation_notified: bool,
    /// Microphone datagrams out (soft audio, unreliable channel 13).
    audio: UnreliableChannel,
}
/// Local fallback, not native: notify anyway if a media session has not
/// opened by then, so one unmatched stand-in cannot block the session.
const ACTIVATION_NOTIFY_FALLBACK: Duration = Duration::from_secs(5);
impl DataPlane {
    /// Redaction-safe progress summary for the session diagnostics log:
    /// per-channel packet counts and each management session's SCP state.
    pub fn summary(&self) -> String {
        let channels: Vec<String> = self
            .channel_counts
            .iter()
            .enumerate()
            .filter(|(_, count)| **count > 0)
            .map(|(channel, count)| format!("{channel}:{count}"))
            .collect();
        let stand_ins: Vec<String> = self
            .stand_ins
            .fcc
            .iter()
            .map(|session| format!("u{}={:?}", session.user(), session.state()))
            .collect();
        format!(
            "rx[{}] ddc={:?}(enabled={}) kmp={:?} img={:?} uimg={:?} {} vchan={:?} notified={:?} peer_notified={} displays={} resizes={} topology_sent={} input_requested={} input_active={}",
            channels.join(" "),
            self.fcc.session.state(),
            self.fcc.enabled,
            self.fcc.kmp_control.state(),
            self.imaging.fcc.state(),
            self.imaging.ufcc.state(),
            stand_ins.join(" "),
            self.stand_ins
                .vchan
                .as_ref()
                .map(|(_, session)| session.state()),
            self.activation_notified,
            self.peer_activation_notified,
            self.imaging
                .displays
                .iter()
                .map(|d| format!("{}x{}@{}{}", d.width, d.height, d.x, if d.y != 0 { format!(":{}", d.y) } else { String::new() }))
                .collect::<Vec<_>>()
                .join(","),
            self.imaging.resizes,
            self.imaging.topology_sent,
            self.input_requested,
            self.input_active(),
        )
    }
    /// Ask the server for a new desktop size after a window resize. Native
    /// `mgmt_img_desktop_cback` queues CLIENT_TOPOLOGY_UPDATE and the imaging
    /// ACTIVE state calls `mgmt_img_fcc_client_tx_topology` (Core 0x10350c);
    /// the server then re-runs CFG/CFG_ACK and DMT/DMT_ACK, which carry the
    /// stored display. Before the first CFG the size is only stored.
    pub fn request_display(&mut self, width: u32, height: u32) -> Result<()> {
        self.request_displays(&[(width, height)])
    }
    /// Ask for up to four displays (window sizes in pixels, primary first).
    /// Displays beyond those announced over DDC are plugged in (EDID, then
    /// hotplug) and removed ones unplugged before the new TOPOLOGY_SET, as
    /// when a monitor is attached to a physical client.
    pub fn request_displays(&mut self, sizes: &[(u32, u32)]) -> Result<()> {
        self.request_layout(&imaging::Display::layout(sizes))
    }
    /// Ask for these displays at these places (`imaging::Arrangement`: the
    /// display windows' arrangement on the Mac).
    pub fn request_layout(&mut self, layout: &[imaging::Display]) -> Result<()> {
        let displays: Vec<_> = layout.iter().take(imaging::MAX_DISPLAYS).copied().collect();
        if displays.is_empty() || displays == self.imaging.displays {
            return Ok(());
        }
        let now = Instant::now();
        if self.fcc.enabled && self.fcc.announced {
            let (before, after) = (self.imaging.displays.len() as u8, displays.len() as u8);
            let apdus = if after > before {
                display_topology::connect_ports(before, after)?
            } else {
                display_topology::disconnect_ports(after, before)?
            };
            for apdu in apdus {
                for body in self.fcc.session.send(&apdu)? {
                    let packet = self.fcc.reliable.send(&body, [0, 0], now)?;
                    self.udp.send_plaintext(&packet)?;
                }
            }
        }
        self.imaging.displays = displays;
        if !self.imaging.topology_sent || !self.imaging.fcc.open() {
            return Ok(());
        }
        for body in self.imaging.fcc.send(&imaging::topology(&self.imaging.displays)?)? {
            let packet = self.fcc.reliable.send(&body, [0, 0], now)?;
            self.udp.send_plaintext(&packet)?;
        }
        self.imaging.resizes += 1;
        Ok(())
    }
    pub fn new(negotiated: NegotiatedMedia, peer: IpAddr) -> Result<Self> {
        Self::new_cancellable(negotiated, peer, || false)
    }
    pub fn new_cancellable(
        negotiated: NegotiatedMedia,
        peer: IpAddr,
        cancelled: impl Fn() -> bool,
    ) -> Result<Self> {
        let client_auto_repeat = negotiated.capabilities.client_auto_repeat;
        let codec_id_field = negotiated.capabilities.codec_id_field != 0;
        let display_enabled = negotiated.display_enabled;
        let extended_imaging = negotiated
            .capabilities
            .legacy_video
            .as_ref()
            .is_some_and(|legacy| legacy.image_cache != 0);
        let enabled_media = negotiated.capabilities.enabled_media.clone();
        let selective_ack = negotiated.endpoint.selective_ack.is_some_and(|v| v != 0);
        let mut udp = UdpMedia::new(negotiated, peer)?;
        udp.activate_cancellable(cancelled)?;
        let mut plane = Self {
            udp,
            input_channel: ReliableChannel::new(
                input_transport::CHANNEL,
                0,
                0,
                Duration::from_millis(125),
            )?
            .with_selective_ack(selective_ack),
            input_session: input_transport::Session::default(),
            fcc: FccChannel {
                reliable: ReliableChannel::new(
                    fcc_transport::CHANNEL,
                    0,
                    0,
                    Duration::from_millis(125),
                )?
                .with_selective_ack(selective_ack),
                session: fcc_transport::Session::default(),
                enabled: display_enabled,
                kmp_control: fcc_transport::Session::kmp_control(),
                retry: Instant::now(),
                announced: false,
            },
            imaging: Imaging {
                fcc: fcc_transport::Session::imaging(),
                ufcc: fcc_transport::Session::ufcc_imaging(),
                ufcc_channel: UnreliableChannel::new(CONTROL_CHANNEL)?,
                acks: imaging::AckTable::default(),
                retry: Instant::now(),
                topology_sent: false,
                displays: imaging::Display::SINGLE_1080P.to_vec(),
                resizes: 0,
                extended: extended_imaging,
                rate_sent: 0,
                decoder_rate: imaging::INITIAL_DECODER_RATE,
            },
            stand_ins: StandIns {
                fcc: [
                    (USB_MEDIA, 1u8),
                    (AUDIO_MEDIA, HDA_USER),
                    (COLLABORATION_MEDIA, 6u8),
                ]
                .into_iter()
                .filter(|(media, _)| enabled_media.contains(media))
                .map(|(_, user)| fcc_transport::Session::stand_in(user, fcc_transport::DEFAULT_MTU))
                .collect(),
                vchan: if enabled_media.contains(&VCHAN_MEDIA) {
                    Some((
                        ReliableChannel::new(VCHAN_CHANNEL, 0, 0, Duration::from_millis(125))?
                            .with_selective_ack(selective_ack),
                        fcc_transport::Session::stand_in(0, 1000),
                    ))
                } else {
                    None
                },
                retry: Instant::now(),
            },
            input_requested: false,
            // One stream per display port; the decoder thread keeps a decoder per port.
            video: H264Stream::all_ports(0, codec_id_field)?,
            queued: Vec::new(),
            input_thinned: 0,
            scp_retry: Instant::now(),
            last_ping: Instant::now(),
            clock_origin: Instant::now(),
            channel_counts: [0; 32],
            activation_notified: None,
            peer_activation_notified: false,
            audio: UnreliableChannel::new(crate::audio::CHANNEL)?,
            closed: false,
            dropped: 0,
            input_sent: 0,
        };
        plane
            .input_session
            .configure_auto_repeat(client_auto_repeat);
        let display = &mut plane.fcc;
        if display.enabled {
            for body in display.session.begin()? {
                let packet = display.reliable.send(&body, [0, 0], Instant::now())?;
                plane.udp.send_plaintext(&packet)?;
            }
        }
        // Both peers open FCC user4 before the server requests HDC user0.
        // Starting HDC here skipped the native KMP management prerequisite.
        for body in display.kmp_control.begin()? {
            let packet = display.reliable.send(&body, [0, 0], Instant::now())?;
            plane.udp.send_plaintext(&packet)?;
        }
        // Native imaging INIT connects FCC user 2 and then UFCC user 2. Their
        // order relative to the KMP session is not established; they follow
        // the existing FCC KMP-first startup.
        for body in plane.imaging.fcc.begin()? {
            let packet = display.reliable.send(&body, [0, 0], Instant::now())?;
            plane.udp.send_plaintext(&packet)?;
        }
        for body in plane.imaging.ufcc.begin()? {
            let packet = plane.imaging.ufcc_channel.send(&body)?;
            plane.udp.send_plaintext(&packet)?;
        }
        // Stand-in opens for enabled USB/HDA (FCC) and VCHAN (channel 6). The
        // native managers start these from their own threads; order is not
        // established.
        for session in &mut plane.stand_ins.fcc {
            for body in session.begin()? {
                let packet = plane.fcc.reliable.send(&body, [0, 0], Instant::now())?;
                plane.udp.send_plaintext(&packet)?;
            }
        }
        if let Some((channel, session)) = &mut plane.stand_ins.vchan {
            for body in session.begin()? {
                let packet = channel.send(&body, [0, 0], Instant::now())?;
                plane.udp.send_plaintext(&packet)?;
            }
        }
        Ok(plane)
    }
    /// Send one microphone datagram (`audio::MicSender`) on channel 13 with
    /// `metadata` (the record volume) in the data header, as native
    /// `OutboundMonoAudioHandler::dispatchPacket` 0x1b72a8 does.
    pub fn send_audio(&mut self, datagram: &[u8], metadata: u32) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        let packet = self.audio.send_with_metadata(datagram, metadata)?;
        self.udp.send_plaintext(&packet)
    }
    pub fn input_active(&self) -> bool {
        !self.closed && self.input_requested && self.input_session.active()
    }
    pub fn closed(&self) -> bool {
        self.closed
    }
    /// Time since the server was last heard from (it answers PING every 2.51 s).
    pub fn silent_for(&self, now: Instant) -> Duration {
        self.udp.silent_for(now)
    }
    pub fn dropped_datagrams(&self) -> u64 {
        self.dropped.saturating_add(self.udp.dropped_datagrams())
    }
    /// Video packets not routed to the H.264 decoder (see `H264Stream`).
    pub fn foreign_video_packets(&self) -> u64 {
        self.video.foreign_packets()
    }
    pub fn input_sent(&self) -> u64 {
        self.input_sent
    }
    /// Network round trip from acknowledged reliable packets (keyboard and
    /// mouse first, the control channel while no input is sent).
    pub fn round_trip(&self) -> Option<Duration> {
        self.input_channel.rtt().or(self.fcc.reliable.rtt())
    }
    pub fn enqueue_input(&mut self, records: &[[u8; 20]]) -> Result<()> {
        if self.closed {
            return Err(Error::Invalid("media session closed"));
        }
        if !self.input_active() {
            return Err(Error::Invalid("server has not activated KMP input"));
        }
        for record in records {
            if record[..4] != [0, 10, 0, 1] && record[..4] != [0, 10, 0, 2] {
                return Err(Error::Invalid("unsupported KMP input record"));
            }
        }
        self.queued.extend_from_slice(records);
        // A stall (no acks) must not end the session: the official core drops
        // mouse events on overflow (0x11388c). Superseded moves go first.
        if self.queued.len() > INPUT_QUEUE {
            let before = self.queued.len();
            thin_pointer_moves(&mut self.queued);
            self.input_thinned = self.input_thinned.saturating_add((before - self.queued.len()) as u64);
        }
        Ok(())
    }
    /// Pointer moves dropped while input could not be sent.
    pub fn input_thinned(&self) -> u64 {
        self.input_thinned
    }
    /// Report a completed slice's decode outcome, in slice order. This sends the
    /// slice ack when native would (`process_one_slice_result`) and then the
    /// decoder capability update when due.
    ///
    /// Native decoders report a status per data tag after decoding, so acks are
    /// sent here rather than at reassembly. The exact native trigger point of
    /// `ackDataTag` is not established.
    pub fn slice_result(&mut self, tag: u64, result: imaging::SliceResult) -> Result<()> {
        let rate = self.imaging.decoder_rate;
        if let Some(apdu) = self.imaging.acks.record(tag, result, rate)? {
            self.send_ufcc(&apdu)?;
        }
        if self.imaging.ufcc.open() && imaging::capability_due(rate, self.imaging.rate_sent) {
            self.send_ufcc(&imaging::decoder_capability(rate))?;
            self.imaging.rate_sent = rate;
        }
        Ok(())
    }
    /// Advertise a different decoder rate (bytes/s, clamped to
    /// `MIN_DECODER_RATE`..`INITIAL_DECODER_RATE`); the server holds its
    /// encoding to it. Sent at once rather than after the next slice, which a
    /// low rate may hold back.
    pub fn set_decoder_rate(&mut self, rate: u32) -> Result<()> {
        let rate = rate.clamp(imaging::MIN_DECODER_RATE, imaging::INITIAL_DECODER_RATE);
        self.imaging.decoder_rate = rate;
        if self.imaging.ufcc.open() && imaging::capability_due(rate, self.imaging.rate_sent) {
            self.send_ufcc(&imaging::decoder_capability(rate))?;
            self.imaging.rate_sent = rate;
        }
        Ok(())
    }
    pub fn decoder_rate(&self) -> u32 {
        self.imaging.decoder_rate
    }
    /// Send an imaging APDU on UFCC once the server has opened it. Before
    /// that, native ufcc_send would fail, so the APDU is dropped.
    fn send_ufcc(&mut self, apdu: &[u8]) -> Result<()> {
        if !self.imaging.ufcc.open() {
            return Ok(());
        }
        for body in self.imaging.ufcc.send(apdu)? {
            let packet = self.imaging.ufcc_channel.send(&body)?;
            self.udp.send_plaintext(&packet)?;
        }
        Ok(())
    }
    fn send_bodies(&mut self, bodies: Vec<Vec<u8>>, now: Instant) -> Result<()> {
        for body in bodies {
            let packet = self.input_channel.send(&body, [0, 0], now)?;
            self.udp.send_plaintext(&packet)?;
        }
        Ok(())
    }
    fn flush_input(&mut self, now: Instant) -> Result<()> {
        if !self.input_active() || self.queued.is_empty() {
            return Ok(());
        }
        // One message per run of same-type records: the agent reads a whole
        // message as the type of its first record (processHdcRxEvent
        // 0x890e10), and the official core sends them apart (0x114a48).
        let mut bodies = Vec::new();
        for run in self.queued.chunk_by(|a, b| a[..4] == b[..4]) {
            for part in run.chunks(input_transport::MAX_BATCH_BYTES / 20) {
                bodies.extend(self.input_session.input(part)?);
            }
        }
        if bodies.len() > 256usize.saturating_sub(self.input_channel.outstanding()) {
            return Ok(());
        }
        self.send_bodies(bodies, now)?;
        self.input_sent = self.input_sent.saturating_add(self.queued.len() as u64);
        self.queued.clear();
        Ok(())
    }
    /// Handle one authenticated datagram. Returns true when the data manager
    /// closed the session.
    fn handle_packet(
        &mut self,
        packet: crate::udp_media::Packet,
        now: Instant,
        outcome: &mut Step,
    ) -> Result<bool> {
        let header = packet.header;
        self.channel_counts[usize::from(header.bytes[0] & 31)] += 1;
        if header.bytes[0] == CONTROL_CHANNEL && header.bytes[1] & 8 != 0 {
            if header.dwords[0] == Control::ActivationState as u32 {
                self.peer_activation_notified = true;
            }
            if let Some(reply) = self.udp.activation.receive(header)? {
                self.udp.send_plaintext(&reply)?;
            }
            if self.udp.activation.state() == State::Closed {
                self.closed = true;
                self.queued.clear();
                outcome.input_reset = true;
                return Ok(true);
            }
        } else if header.bytes[0] == CONTROL_CHANNEL {
            // Non-control channel-9 data is UFCC SCP.
            if self.imaging.ufcc_channel.accept(header) {
                let received = self.imaging.ufcc.receive(&packet.body)?;
                for body in received.outgoing {
                    let packet = self.imaging.ufcc_channel.send(&body)?;
                    self.udp.send_plaintext(&packet)?;
                }
            }
        } else if header.bytes[0] & 31 == crate::audio::CHANNEL {
            outcome.audio.push((header, packet.body));
        } else if header.bytes[0] == 2 {
            // Native channel 2 is unreliable. Never gate video on a missing
            // media sequence; assembler indices and expiry handle frame loss.
            let plaintext = MediaPacket::encode(header, &packet.body)?;
            match self.video.push_plaintext(&plaintext) {
                // The caller reports each slice's decode outcome through
                // slice_result, which sends the ack.
                Ok(Some(slice)) => outcome.slices.push(slice),
                Ok(None) => (),
                Err(Error::Invalid(_) | Error::Truncated | Error::Limit) => {
                    self.dropped = self.dropped.saturating_add(1)
                }
                Err(error) => return Err(error),
            }
        } else if header.bytes[0] == fcc_transport::CHANNEL {
            {
                let display = &mut self.fcc;
                let received = display.reliable.receive(header, &packet.body, now)?;
                for reply in received.responses {
                    self.udp.send_plaintext(&reply)?;
                }
                for (_, body) in received.delivered {
                    if let Some(session) = self
                        .stand_ins
                        .fcc
                        .iter_mut()
                        .find(|session| body.first() == Some(&session.user()))
                    {
                        // Complete the SCP open; discard application APDUs
                        // other than HDA microphone control. A malformed
                        // stand-in message must not end the session.
                        let received = session.receive(&body).unwrap_or_default();
                        if session.user() == HDA_USER
                            && let Some(control) =
                                received.apdu.as_deref().and_then(crate::audio::MicControl::parse)
                        {
                            outcome.mic.push(control);
                        }
                        for body in received.outgoing {
                            let packet = display.reliable.send(&body, [0, 0], now)?;
                            self.udp.send_plaintext(&packet)?;
                        }
                        continue;
                    }
                    if body.first() == Some(&fcc_transport::IMAGING_USER) {
                        let received = self.imaging.fcc.receive(&body)?;
                        let mut outgoing = received.outgoing;
                        if let Some(apdu) = received.apdu {
                            let mut replies = Vec::new();
                            match imaging::apdu_type(&apdu)? {
                                imaging::apdu::CFG => {
                                    if !self.imaging.topology_sent {
                                        self.imaging.topology_sent = true;
                                        replies.push(imaging::topology(&self.imaging.displays)?);
                                    }
                                    replies.push(if self.imaging.extended {
                                        imaging::cfg_ack_extended(
                                            imaging::DEFAULT_QUALITY,
                                            &self.imaging.displays,
                                            imaging::CAPTURED_CFG_SETTINGS,
                                        )?
                                    } else {
                                        imaging::cfg_ack(
                                            imaging::DEFAULT_QUALITY,
                                            &self.imaging.displays,
                                        )?
                                    });
                                }
                                // A malformed QUAD_DMT gets no ack rather than
                                // ending the session.
                                imaging::apdu::QUAD_DMT => {
                                    let ack = if self.imaging.extended {
                                        imaging::dmt_ack_extended(
                                            &apdu,
                                            imaging::CAPTURED_DMT_EXTENSION,
                                        )
                                    } else {
                                        imaging::dmt_ack(&apdu)
                                    };
                                    if let Ok(ack) = ack {
                                        replies.push(ack);
                                    }
                                }
                                // CFG_UPDATE, retransmit enable/disable and
                                // standby replies need no answer; retransmit
                                // requests are not implemented.
                                _ => (),
                            }
                            for reply in replies {
                                outgoing.extend(self.imaging.fcc.send(&reply)?);
                            }
                        }
                        for body in outgoing {
                            let packet = display.reliable.send(&body, [0, 0], now)?;
                            self.udp.send_plaintext(&packet)?;
                        }
                        continue;
                    }
                    if body.first() == Some(&fcc_transport::KMP_USER) {
                        let received = display.kmp_control.receive(&body)?;
                        for body in received.outgoing {
                            let packet = display.reliable.send(&body, [0, 0], now)?;
                            self.udp.send_plaintext(&packet)?;
                        }
                        if let Some(apdu) = received.apdu {
                            if let Some(open) = fcc_transport::parse_kmp_comm_control(&apdu)? {
                                self.input_requested = open;
                                if open {
                                    if self.input_session.state() == input_transport::State::Ready {
                                        let bodies = self.input_session.begin()?;
                                        for body in bodies {
                                            let packet =
                                                self.input_channel.send(&body, [0, 0], now)?;
                                            self.udp.send_plaintext(&packet)?;
                                        }
                                        self.scp_retry = now;
                                    }
                                } else {
                                    self.input_session.reset();
                                    self.queued.clear();
                                    outcome.input_reset = true;
                                }
                            }
                        }
                        continue;
                    }
                    if !display.enabled {
                        continue;
                    }
                    let received = display.session.receive(&body)?;
                    let mut outgoing = received.outgoing;
                    if received.opened && !display.announced {
                        let ports = self.imaging.displays.len() as u8;
                        for apdu in display_topology::connect_ports(0, ports)? {
                            outgoing.extend(display.session.send(&apdu)?);
                        }
                        display.announced = true;
                    }
                    for body in outgoing {
                        let packet = display.reliable.send(&body, [0, 0], now)?;
                        self.udp.send_plaintext(&packet)?;
                    }
                }
            }
        } else if header.bytes[0] == VCHAN_CHANNEL {
            if let Some((channel, session)) = &mut self.stand_ins.vchan {
                let received = channel.receive(header, &packet.body, now)?;
                for reply in received.responses {
                    self.udp.send_plaintext(&reply)?;
                }
                for (_, body) in received.delivered {
                    let outgoing = session
                        .receive(&body)
                        .map(|r| r.outgoing)
                        .unwrap_or_default();
                    for body in outgoing {
                        let packet = channel.send(&body, [0, 0], now)?;
                        self.udp.send_plaintext(&packet)?;
                    }
                }
            }
        } else if header.bytes[0] == input_transport::CHANNEL {
            let received = self.input_channel.receive(header, &packet.body, now)?;
            for reply in received.responses {
                self.udp.send_plaintext(&reply)?;
            }
            for (_, body) in received.delivered {
                // A delayed HDC packet cannot reopen input after an FCC close.
                if !self.input_requested {
                    continue;
                }
                let was_active = self.input_session.active();
                let received = self.input_session.receive(&body)?;
                if let Some(rate) = received.keyboard_rate {
                    outcome.keyboard_rate = Some(rate);
                }
                if let Some(locks) = received.keyboard_locks {
                    outcome.keyboard_locks = Some(locks);
                }
                if let Some(cursor) = received.cursor {
                    outcome.cursor.push(cursor);
                }
                self.send_bodies(received.outgoing, now)?;
                if was_active && !self.input_session.active() {
                    self.queued.clear();
                    outcome.input_reset = true;
                }
            }
        }
        Ok(false)
    }
    /// Native MgmtSess reaches OPEN.ACTIVE once every media manager it opened
    /// is active, which for each needs its FCC/UFCC/VCHAN SCP session open.
    fn media_sessions_open(&self) -> bool {
        use fcc_transport::State::Open;
        (!self.fcc.enabled || self.fcc.session.state() == Open)
            && self.fcc.kmp_control.state() == Open
            && self.imaging.fcc.state() == Open
            && self.imaging.ufcc.state() == Open
            && self
                .stand_ins
                .fcc
                .iter()
                .all(|session| session.state() == Open)
            && self
                .stand_ins
                .vchan
                .as_ref()
                .is_none_or(|(_, session)| session.state() == Open)
    }
    pub fn step(&mut self) -> Result<Step> {
        let mut outcome = Step::default();
        if self.closed {
            return Ok(outcome);
        }
        let now = Instant::now();
        if self.activation_notified.is_none() {
            let reason = if self.media_sessions_open() {
                Some("open")
            } else if now.saturating_duration_since(self.clock_origin) >= ACTIVATION_NOTIFY_FALLBACK
            {
                Some("timeout")
            } else {
                None
            };
            if let Some(reason) = reason {
                let packet = self.udp.activation.packet(Control::ActivationState, 0)?;
                self.udp.send_plaintext(&packet)?;
                self.activation_notified = Some(reason);
            }
        }
        // Input queued since the last step goes out first, not after the
        // drain and its idle wait (latency audit 3, item 1).
        self.flush_input(now)?;
        // Drain waiting datagrams so a burst of video does not overflow the
        // socket buffer between steps. The UDP read timeout bounds an idle
        // wait. A completed picture ends the drain so the caller hands it to
        // the decoder at once (it waited for the drain and the idle wait;
        // latency audit 3, item 2).
        for _ in 0..MAX_DATAGRAMS_PER_STEP {
            let Some(packet) = self.udp.receive()? else {
                break;
            };
            if self.handle_packet(packet, now, &mut outcome)? {
                return Ok(outcome);
            }
            if !outcome.slices.is_empty() {
                break;
            }
        }
        {
            let display = &mut self.fcc;
            for packet in display.reliable.retransmit_due(now) {
                self.udp.send_plaintext(&packet)?;
            }
            if now.saturating_duration_since(display.retry) >= Duration::from_secs(1) {
                display.retry = now;
                for session in [&display.session, &display.kmp_control] {
                    if session.state() != fcc_transport::State::Connecting {
                        continue;
                    }
                    if display.reliable.outstanding() < 256 {
                        for body in session.retry_invite()? {
                            let packet = display.reliable.send(&body, [0, 0], now)?;
                            self.udp.send_plaintext(&packet)?;
                        }
                    }
                }
            }
        }
        if now.saturating_duration_since(self.imaging.retry) >= Duration::from_secs(1) {
            self.imaging.retry = now;
            if self.imaging.fcc.state() == fcc_transport::State::Connecting
                && self.fcc.reliable.outstanding() < 256
            {
                for body in self.imaging.fcc.retry_invite()? {
                    let packet = self.fcc.reliable.send(&body, [0, 0], now)?;
                    self.udp.send_plaintext(&packet)?;
                }
            }
            if self.imaging.ufcc.state() == fcc_transport::State::Connecting {
                for body in self.imaging.ufcc.retry_invite()? {
                    let packet = self.imaging.ufcc_channel.send(&body)?;
                    self.udp.send_plaintext(&packet)?;
                }
            }
        }
        if let Some((channel, _)) = &mut self.stand_ins.vchan {
            for packet in channel.retransmit_due(now) {
                self.udp.send_plaintext(&packet)?;
            }
        }
        if now.saturating_duration_since(self.stand_ins.retry) >= Duration::from_secs(1) {
            self.stand_ins.retry = now;
            for session in &self.stand_ins.fcc {
                if session.state() == fcc_transport::State::Connecting
                    && self.fcc.reliable.outstanding() < 256
                {
                    for body in session.retry_invite()? {
                        let packet = self.fcc.reliable.send(&body, [0, 0], now)?;
                        self.udp.send_plaintext(&packet)?;
                    }
                }
            }
            if let Some((channel, session)) = &mut self.stand_ins.vchan
                && session.state() == fcc_transport::State::Connecting
                && channel.outstanding() < 256
            {
                for body in session.retry_invite()? {
                    let packet = channel.send(&body, [0, 0], now)?;
                    self.udp.send_plaintext(&packet)?;
                }
            }
        }
        if now.saturating_duration_since(self.last_ping) >= PING_INTERVAL {
            self.last_ping = now;
            // Native value: CLOCK_MONOTONIC milliseconds (0x1cc034), echoed in PONG.
            let clock = now.saturating_duration_since(self.clock_origin).as_millis() as u32;
            let ping = self.udp.activation.packet(Control::Ping, clock)?;
            self.udp.send_plaintext(&ping)?;
        }
        self.flush_input(now)?;
        for packet in self.input_channel.retransmit_due(now) {
            self.udp.send_plaintext(&packet)?;
        }
        // Local compatibility timer; native negotiated SCP timeout is unrecovered.
        if self.input_session.state() == input_transport::State::Connecting
            && now.saturating_duration_since(self.scp_retry) >= Duration::from_secs(1)
        {
            self.scp_retry = now;
            if self.input_channel.outstanding() < 256 {
                let bodies = self.input_session.retry_invite()?;
                self.send_bodies(bodies, now)?;
            }
        }
        Ok(outcome)
    }
    /// Best-effort orderly shutdown: deliver releases while input remains active,
    /// then tell the data manager to close. The caller closes TLS separately.
    pub fn stop(&mut self, releases: &[[u8; 20]]) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        let now = Instant::now();
        // Do not send queued presses while closing. Releases are harmless if a
        // corresponding press never reached the peer, and take priority here.
        self.queued.clear();
        let releases_result = if self.input_active() {
            self.enqueue_input(releases)
                .and_then(|()| self.flush_input(now))
        } else {
            Ok(())
        };
        // Always attempt BYE even if sending releases failed.
        let bye_result = self
            .udp
            .activation
            .packet(Control::Bye, 0)
            .and_then(|bye| self.udp.send_plaintext(&bye));
        let result = releases_result.and(bye_result);
        self.closed = true;
        self.queued.clear();
        self.video.reset();
        result
    }
}

#[cfg(test)]
mod input_queue_tests {
    use super::thin_pointer_moves;

    fn mouse(x: u8, wheel: u8, buttons: u8) -> [u8; 20] {
        let mut record = [0; 20];
        record[..4].copy_from_slice(&[0, 10, 0, 2]);
        record[9] = x;
        record[17] = wheel;
        record[18] = buttons;
        record
    }
    fn key(code: u8) -> [u8; 20] {
        let mut record = [0; 20];
        record[..4].copy_from_slice(&[0, 10, 0, 1]);
        record[11] = code;
        record
    }

    /// A stall thins out plain moves but keeps keys, clicks, scrolls and the
    /// last position before each of them, in order.
    #[test]
    fn a_full_queue_drops_only_superseded_moves() {
        let mut queued = vec![
            mouse(1, 0, 0), // nothing known before it
            mouse(2, 0, 0),
            mouse(3, 0, 0), // last move before the key
            key(0x1e),
            mouse(4, 0, 0),
            mouse(5, 0, 1), // press
            mouse(6, 0, 1),
            mouse(7, 0, 1), // last move before the release
            mouse(8, 0, 0),
            mouse(9, 1, 0), // scroll
            mouse(10, 0, 0),
        ];
        thin_pointer_moves(&mut queued);
        let kept: Vec<u8> = queued.iter().map(|record| if record[3] == 1 { 0xff } else { record[9] }).collect();
        assert_eq!(kept, [1, 3, 0xff, 4, 5, 7, 8, 9, 10]);
    }
}
