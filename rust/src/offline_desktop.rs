//! Offline test desktop: the real desktop window (resizing, fullscreen,
//! pointer mapping, native cursor shapes, keyboard and wheel) driven by a
//! simulated server on this Mac. No network connection is made.
//!
//! Input goes through the same `InputEncoder` as a live session and the
//! resulting KMP records are decoded the way the Linux agent decodes them
//! (button bits, REL_WHEEL = -wheel, absolute 0..65535 coordinates), so the
//! screen shows what the server would receive. Resize requests use the same
//! `Display::single` policy and are applied after a delay like a server
//! reconfiguration.
use crate::{
    Result,
    cursor::Update,
    cursor_overlay::CursorShape,
    desktop::{self, LocalInput, WindowControl},
    desktop_input::InputEncoder,
    imaging::Display,
    video::Frame,
};
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

/// Simulated server reconfiguration time after a resize request.
const RECONFIGURE_DELAY: Duration = Duration::from_millis(400);
/// Like the real server, no picture before the topology is set: the window's
/// first request sets it at once (it travels with the imaging startup), and
/// without one the default 1920×1080 is used after this long.
const TOPOLOGY_WAIT: Duration = Duration::from_secs(2);

#[derive(Default, Debug, Clone)]
pub struct Statistics {
    pub frames: u64,
    pub resizes: u64,
    pub pointer_records: u64,
    pub keyboard_records: u64,
    /// Window loop stalls and pictures drawn during them (`FrameMailbox::stalls`).
    pub stalls: String,
}

/// Open the offline test desktop and run until the window closes (or for
/// `duration`). Must run on the main thread (AppKit window).
pub fn run(duration: Option<Duration>) -> Result<Statistics> {
    // No network: never ask Houdini for its pane map from here.
    desktop::HOUDINI_PANES.store(false, std::sync::atomic::Ordering::Relaxed);
    // The window drag strip is shown here (Displays ▸ Show Window Drag Strip).
    desktop::SHOW_DRAG_STRIP.store(true, std::sync::atomic::Ordering::Relaxed);
    let frames = desktop::FrameMailbox::default();
    let frame_tx = frames.clone();
    let (input_tx, input_rx) = mpsc::sync_channel::<LocalInput>(256);
    let (control_tx, control_rx) = mpsc::sync_channel::<WindowControl>(64);
    let stop = Arc::new(AtomicBool::new(false));
    let generator_stop = stop.clone();
    let started = Instant::now();
    let generator = thread::spawn(move || {
        let mut server = Simulated::new(control_tx);
        let mut statistics = Statistics::default();
        let mut last_render = Instant::now() - Duration::from_secs(1);
        // PCOIP_OFFLINE_LATENCY_MS: apply input this long after it arrives,
        // like a server one network round trip away.
        let latency = Duration::from_millis(
            std::env::var("PCOIP_OFFLINE_LATENCY_MS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(0),
        );
        server.latency = latency;
        let mut delayed: VecDeque<(Instant, LocalInput)> = VecDeque::new();
        // PCOIP_OFFLINE_INTERRUPT=1: a simulated dropout from 2 s to 4 s,
        // as the session reports when the server goes quiet.
        let mut dropout = std::env::var("PCOIP_OFFLINE_INTERRUPT")
            .is_ok_and(|value| value == "1")
            .then_some(0u8);
        loop {
            if generator_stop.load(Ordering::Acquire) {
                break;
            }
            if let Some(stage) = dropout.as_mut()
                && *stage < 2
                && started.elapsed() >= Duration::from_secs(2 + 2 * u64::from(*stage))
            {
                let _ = server
                    .controls
                    .try_send(WindowControl::Interrupted(*stage == 0));
                *stage += 1;
            }
            let wait = if delayed.is_empty() { 16 } else { 2 };
            match input_rx.recv_timeout(Duration::from_millis(wait)) {
                Ok(event) => {
                    let due = Instant::now() + latency;
                    delayed.push_back((due, event));
                    delayed.extend(input_rx.try_iter().map(|event| (due, event)));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            while delayed
                .front()
                .is_some_and(|(due, _)| *due <= Instant::now())
            {
                let (_, event) = delayed.pop_front().unwrap();
                if server.input(event, &mut statistics) {
                    return statistics;
                }
            }
            server.apply_pending_resize(&mut statistics);
            if !server.topology_set {
                if started.elapsed() < TOPOLOGY_WAIT {
                    continue;
                }
                server.topology_set = true;
            }
            // Redraw on change, and at least every 250 ms for the clock.
            if server.dirty || last_render.elapsed() >= Duration::from_millis(250) {
                server.dirty = false;
                last_render = Instant::now();
                frame_tx.put(0, server.render(started.elapsed()));
                statistics.frames += 1;
                for index in 1..server.layout.len() {
                    if let Some(frame) = server.render_other(index) {
                        frame_tx.put(index, frame);
                    }
                }
            }
        }
        statistics
    });
    // PCOIP_AUDIO_TEST=1: a second in, the simulated server plays a chime
    // the way the real one sends sound — Opus in channel-13 datagrams, one
    // 10 ms packet every 10 ms (L16 in uncompressed mode) — through the same
    // playback as a session. PCOIP_AUDIO_TEST=pattern: five seconds of the
    // MCP bridge pattern as L16 (packet 100 lost, one bit flipped in packet
    // 200), checked by the probe and not played. PCOIP_AUDIO_TEST=adpcm:
    // ADPCM packets carrying framed data, read by the MCP bridge (below).
    let audio_stop = stop.clone();
    let audio_mode = std::env::var("PCOIP_AUDIO_TEST").ok().filter(|value| value == "1" || value == "pattern");
    let audio_test = audio_mode.map(|mode| {
        thread::spawn(move || {
            let mut playback = crate::audio::Playback::new(true);
            thread::sleep(Duration::from_secs(1));
            let header = crate::data_header::DataHeader { bytes: [crate::audio::CHANNEL, 0, 0, 0], words: [0, 0], dwords: [0, 0] };
            // Uncompressed mode: L16 stereo as the agent sends it (planar,
            // little-endian, 5 ms packets to fit the MTU); otherwise Opus.
            let uncompressed = crate::audio::uncompressed_wanted();
            let chime = crate::audio::chime();
            let (frames, packets): (u32, Vec<(u8, Vec<u8>)>) = if mode == "pattern" {
                let packets = (0..1000u32)
                    .filter(|&n| n != 100)
                    .map(|n| {
                        let mut frames: Vec<(i16, i16)> = (240 * n..240 * (n + 1)).map(crate::audio::mcp_bridge::frame).collect();
                        if n == 200 {
                            frames[17].0 ^= 1;
                        }
                        (crate::audio::payload::L16_STEREO, crate::audio::mcp_bridge::l16_stereo(&frames))
                    })
                    .collect();
                (240, packets)
            } else if uncompressed {
                let packets = chime
                    .chunks_exact(240 * 2)
                    .map(|chunk| {
                        let sample = |value: f32| ((value * 32767.0) as i16).to_le_bytes();
                        let left = chunk.iter().step_by(2).flat_map(|&v| sample(v));
                        let right = chunk.iter().skip(1).step_by(2).flat_map(|&v| sample(v));
                        (crate::audio::payload::L16_STEREO, left.chain(right).collect())
                    })
                    .collect();
                (240, packets)
            } else {
                let packets = crate::audio::encode_opus(&chime, 480)
                    .into_iter()
                    .enumerate()
                    .map(|(index, packet)| {
                        let kind = if index == 0 { crate::audio::payload::OPUS_RESET } else { crate::audio::payload::OPUS };
                        (kind, packet)
                    })
                    .collect();
                (480, packets)
            };
            let begin = Instant::now();
            for (index, (kind, packet)) in packets.iter().enumerate() {
                if audio_stop.load(Ordering::Acquire) {
                    break;
                }
                let datagram = crate::audio::AudioPacket::encode(*kind, index as u16, index as u32 * frames, packet);
                playback.push(&header, &datagram);
                let due = begin + Duration::from_micros(u64::from(frames) * 1_000_000 / 48_000 * (index as u64 + 1));
                thread::sleep(due.saturating_duration_since(Instant::now()));
            }
            thread::sleep(Duration::from_millis(300));
            eprintln!("[audio] offline sound test: {}", playback.summary());
        })
    });
    // PCOIP_MIC_TEST=1: the simulated server starts the microphone, as the
    // workstation does when an application records, and decodes what
    // arrives; "echo" also plays it back (headphones: speakers feed back).
    // Sound ▸ Use Microphone and Uncompressed Audio apply as in a session.
    let mic_stop = stop.clone();
    let mic_test = std::env::var("PCOIP_MIC_TEST").ok().filter(|mode| mode == "1" || mode == "echo").map(|mode| {
        thread::spawn(move || {
            let codec = if crate::audio::uncompressed_wanted() {
                crate::audio::MicCodec::L16
            } else {
                crate::audio::MicCodec::Opus
            };
            let mut microphone = crate::audio::MicSession::new(codec);
            microphone.control(crate::audio::MicControl::Start { stream: 0 });
            let mut playback = crate::audio::Playback::new(mode == "echo");
            let header = crate::data_header::DataHeader { bytes: [crate::audio::CHANNEL, 0, 0, 0], words: [0, 0], dwords: [0, 0] };
            let mut datagrams = Vec::new();
            while !mic_stop.load(Ordering::Acquire) {
                microphone.poll(&mut datagrams);
                for datagram in datagrams.drain(..) {
                    playback.push(&header, &datagram);
                }
                thread::sleep(Duration::from_millis(5));
            }
            eprintln!("[mic] offline microphone test: {} {}", microphone.summary(), playback.summary());
        })
    });
    // PCOIP_AUDIO_TEST=adpcm: the simulated server sends ADPCM 48 kHz stereo
    // packets whose codes carry framed data (as the workstation generator
    // would), one datagram dropped, read back by the MCP bridge reader and
    // not played — the Mac (reading) end of the ADPCM MCP bridge.
    let adpcm_stop = stop.clone();
    let adpcm_test = std::env::var("PCOIP_AUDIO_TEST").ok().filter(|mode| mode == "adpcm").map(|_| {
        thread::spawn(move || {
            let mut playback = crate::audio::Playback::new(false);
            playback.set_bridge(true);
            let header = crate::data_header::DataHeader { bytes: [crate::audio::CHANNEL, 0, 0, 0], words: [0, 0], dwords: [0, 0] };
            let mut sequence = 0u16;
            let mut packer = crate::audio::mcp_bridge::adpcm::Packer::default();
            for n in 0..1000u32 {
                if adpcm_stop.load(Ordering::Acquire) {
                    break;
                }
                // Drop one datagram so the reader's loss counter is exercised.
                if n == 300 {
                    sequence = sequence.wrapping_add(1);
                }
                // Newline-delimited JSON-RPC, as MCP's stdio transport frames it.
                let data = format!("{{\"jsonrpc\":\"2.0\",\"id\":{n},\"method\":\"ping\"}}\n").into_bytes();
                packer.push(&data);
                let payload = packer.packet(240);
                let datagram = crate::audio::AudioPacket::encode(crate::audio::payload::ADPCM_48K_STEREO, sequence, u32::from(sequence) * 240, &payload);
                playback.push(&header, &datagram);
                sequence = sequence.wrapping_add(1);
                thread::sleep(Duration::from_micros(240 * 1_000_000 / 48_000));
            }
            let (mut reassembled, mut first) = (0u64, None);
            while let Some(message) = playback.next_mcp_message() {
                if first.is_none() {
                    first = Some(String::from_utf8_lossy(&message).into_owned());
                }
                reassembled += 1;
            }
            eprintln!("[audio] offline MCP bridge self-test: {} reassembled={reassembled} first={first:?}", playback.summary());
        })
    });
    let window_stop = stop.clone();
    let watched = frames.clone();
    let result = desktop::run_waiting_cancellable(
        frames,
        input_tx,
        control_rx,
        Duration::from_secs(10),
        move || {
            window_stop.load(Ordering::Acquire)
                || duration.is_some_and(|limit| started.elapsed() >= limit)
        },
    );
    stop.store(true, Ordering::Release);
    let mut statistics = generator.join().unwrap_or_default();
    if let Some(mic_test) = mic_test {
        let _ = mic_test.join();
    }
    if let Some(adpcm_test) = adpcm_test {
        let _ = adpcm_test.join();
    }
    if let Some(audio_test) = audio_test {
        let _ = audio_test.join();
    }
    statistics.stalls = format!("{} {}", watched.stalls(), watched.layout_changes());
    // PCOIP_WINDOW_DEBUG=1: the display timeline a live session logs.
    if std::env::var_os("PCOIP_WINDOW_DEBUG").is_some() {
        for event in watched.layout_events() {
            eprintln!("[display] {event}");
        }
    }
    result.map(|()| statistics)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Zone {
    Arrow,
    Text,
    Hidden,
}

/// A window on the simulated desktop to drag by its title bar, onto other
/// displays too: tests cross-display drags and the display arrangement.
/// Remote desktop coordinates; drawn on every display it overlaps.
struct TestWindow {
    x: i64,
    y: i64,
    w: i64,
    h: i64,
    /// Pointer offset from the window's corner while it is dragged.
    grab: Option<(i64, i64)>,
}
const TEST_TITLE: i64 = 34;
impl TestWindow {
    fn title_bar(&self) -> Rect {
        Rect { x: self.x, y: self.y, w: self.w, h: TEST_TITLE }
    }
    /// The pointer at a desktop point; `pressed` = the left button went down
    /// now, `held` = it is down. True when the window changed.
    fn pointer(&mut self, x: i64, y: i64, pressed: bool, held: bool) -> bool {
        match self.grab {
            None if pressed && self.title_bar().contains(x, y) => {
                self.grab = Some((x - self.x, y - self.y));
                true
            }
            Some((dx, dy)) if held => {
                let moved = (self.x, self.y) != (x - dx, y - dy);
                (self.x, self.y) = (x - dx, y - dy);
                moved
            }
            Some(_) => {
                self.grab = None;
                true
            }
            None => false,
        }
    }
    /// Keep the title bar on the desktop after its displays change.
    fn keep_within(&mut self, (width, height): (u32, u32)) {
        self.x = self.x.clamp(-self.w + 80, (i64::from(width) - 80).max(0));
        self.y = self.y.clamp(0, (i64::from(height) - TEST_TITLE).max(0));
    }
    /// Draw the part on a display whose top-left is `origin`; `on` names the
    /// display holding the window's centre.
    fn draw(&self, canvas: &mut Canvas, origin: (i64, i64), on: Option<usize>) {
        let (x, y) = (self.x - origin.0, self.y - origin.1);
        canvas.fill(Rect { x, y, w: self.w, h: self.h }, 0x26303c);
        let title = if self.grab.is_some() { 0x6f95d0 } else { 0x4a6fa5 };
        canvas.fill(Rect { x, y, w: self.w, h: TEST_TITLE }, title);
        canvas.rect_outline(Rect { x, y, w: self.w, h: self.h }, 0xc8d4e3);
        canvas.text(x + 12, y + 10, 2, 0xffffff, "DRAG ME BY THIS BAR");
        let lines = [
            format!("Desktop position {},{}", self.x, self.y),
            on.map_or("Centre off every display".into(), |index| format!("Centre on display {}", index + 1)),
            "Drag onto another display's window:".into(),
            "it should follow the pointer across.".into(),
        ];
        for (row, line) in lines.iter().enumerate() {
            canvas.text(x + 12, y + TEST_TITLE + 14 + row as i64 * 22, 2, 0xc8d4e3, line);
        }
    }
}

struct Simulated {
    controls: mpsc::SyncSender<WindowControl>,
    encoder: InputEncoder,
    started: Instant,
    width: usize,
    height: usize,
    /// Window sizes the client asked for, primary first.
    requested: Vec<Display>,
    /// The applied display layout (primary = `width`×`height` at 0,0).
    layout: Vec<Display>,
    /// The pointer on a display other than the primary: (display, x, y).
    other_pointer: Option<(usize, usize, usize)>,
    pending: Option<(Vec<Display>, Instant)>,
    /// The starting topology is set (the first request, or the default
    /// after `TOPOLOGY_WAIT`); pictures flow from then on.
    topology_set: bool,
    last_change: Option<Instant>,
    /// Pointer as the server sees it (desktop pixels from the record).
    pointer: Option<(usize, usize)>,
    buttons: u8,
    wheel_total: i32,
    last_wheel: i32,
    keys: VecDeque<String>,
    /// Scroll position of the document pane (pixels; 40 per wheel notch).
    scroll_offset: i32,
    /// Keyboard lock lights, reported like the agent's SET_KBD_LOCK. Starts
    /// with Caps Lock on and Num Lock off so the client's sync has work to do.
    locks: u8,
    /// Drag trail: (x, y, buttons held).
    trail: VecDeque<(usize, usize, u8)>,
    zone: Option<Zone>,
    arrow: Arc<CursorShape>,
    ibeam: Arc<CursorShape>,
    background: Vec<u32>,
    dirty: bool,
    /// PCOIP_OFFLINE_HOUDINI=1: the simulated Houdini for gesture tests.
    houdini: Option<houdini::Demo>,
    /// Simulated network delay, shown by the Houdini demo.
    latency: Duration,
    /// The draggable test window (not in the Houdini demo).
    window: TestWindow,
}

impl Simulated {
    fn new(controls: mpsc::SyncSender<WindowControl>) -> Self {
        let mut encoder = InputEncoder::default();
        encoder.configure(true, false);
        let _ = controls.try_send(WindowControl::Status("Offline test desktop"));
        let _ = controls.try_send(WindowControl::InputReady(true));
        let locks = crate::input_transport::LOCK_CAPS;
        let _ = controls.try_send(WindowControl::KeyboardLocks(locks));
        let mut server = Self {
            controls,
            encoder,
            started: Instant::now(),
            width: 1920,
            height: 1080,
            requested: Vec::new(),
            layout: Vec::new(),
            other_pointer: None,
            pending: None,
            topology_set: false,
            last_change: None,
            pointer: None,
            buttons: 0,
            wheel_total: 0,
            last_wheel: 0,
            keys: VecDeque::new(),
            scroll_offset: 0,
            locks,
            trail: VecDeque::new(),
            zone: None,
            arrow: Arc::new(arrow_shape()),
            ibeam: Arc::new(ibeam_shape()),
            background: Vec::new(),
            dirty: true,
            window: TestWindow { x: 96, y: 620, w: 560, h: 170, grab: None },
            houdini: std::env::var("PCOIP_OFFLINE_HOUDINI")
                .is_ok_and(|value| value == "1")
                .then(houdini::Demo::new),
            latency: Duration::ZERO,
        };
        server.send_panes();
        server.rebuild_background();
        server
    }

    /// Returns true when the window closed.
    fn input(&mut self, event: LocalInput, statistics: &mut Statistics) -> bool {
        if let LocalInput::Displays { layout } = event {
            let delay = if self.topology_set { RECONFIGURE_DELAY } else { Duration::ZERO };
            self.pending = Some((layout.clone(), Instant::now() + delay));
            self.requested = layout;
            self.dirty = true;
            return false;
        }
        let key_event = match &event {
            LocalInput::Key { code, pressed } => Some((format!("mac 0x{code:02X}"), *pressed)),
            _ => None,
        };
        let timestamp = self.started.elapsed().as_millis() as u32;
        let Ok(encoded) = self.encoder.process(event, timestamp) else {
            return false;
        };
        for record in &encoded.records {
            self.server_receive(record, key_event.as_ref(), statistics);
        }
        if encoded.unsupported_keys > 0 {
            if let Some((name, _)) = &key_event {
                self.push_key(format!("{name}: not sent (unsupported)"));
            }
        }
        encoded.closed
    }

    /// Decode a KMP record as the Linux agent does (extractMouseData,
    /// mouse_cback, sendMouseEvent; processKeyboardUpdateApdu).
    fn server_receive(
        &mut self,
        record: &[u8; 20],
        key: Option<&(String, bool)>,
        statistics: &mut Statistics,
    ) {
        match record[3] {
            1 => {
                statistics.keyboard_records += 1;
                let code = u32::from_be_bytes(record[8..12].try_into().unwrap());
                let down = record[16] & 1 != 0;
                if let Some(demo) = self.houdini.as_mut() {
                    demo.key(code, down);
                }
                let name = key.map_or("?", |(name, _)| name.as_str());
                if trace() {
                    eprintln!("[server] key 0x{code:03X} {}", if down { "down" } else { "up" });
                }
                self.push_key(format!(
                    "{name} code 0x{code:03X} {}",
                    if down { "down" } else { "up" }
                ));
                let lock = match code {
                    0x3a => crate::input_transport::LOCK_CAPS,
                    0x45 => crate::input_transport::LOCK_NUM,
                    _ => 0,
                };
                if down && lock != 0 {
                    self.locks ^= lock;
                    let _ = self
                        .controls
                        .try_send(WindowControl::KeyboardLocks(self.locks));
                    self.push_key(format!(
                        "server locks: caps {} num {}",
                        if self.locks & crate::input_transport::LOCK_CAPS != 0 {
                            "on"
                        } else {
                            "off"
                        },
                        if self.locks & crate::input_transport::LOCK_NUM != 0 {
                            "on"
                        } else {
                            "off"
                        },
                    ));
                }
            }
            2 => {
                statistics.pointer_records += 1;
                let word = |index: usize| {
                    u16::from_be_bytes([record[8 + 2 * index], record[9 + 2 * index]])
                };
                // The agent spreads 0..65535 over the whole X screen, the
                // bounding box of every display.
                let (bound_w, bound_h) = if self.layout.is_empty() {
                    (self.width, self.height)
                } else {
                    let (w, h) = Display::bounds(&self.layout);
                    (w as usize, h as usize)
                };
                let gx = usize::from(word(0)) * bound_w / 65535;
                let gy = usize::from(word(1)) * bound_h / 65535;
                let wheel = word(4) as i16;
                // Displays sit anywhere in that box (they follow the client's
                // window arrangement), the primary included.
                let on = self.layout.iter().position(|d| {
                    (d.x as usize..d.x as usize + usize::from(d.width)).contains(&gx)
                        && (d.y as usize..d.y as usize + usize::from(d.height)).contains(&gy)
                });
                self.other_pointer = None;
                let (pressed, held) = (record[18] & 1 != 0 && self.buttons & 1 == 0, record[18] & 1 != 0);
                if self.houdini.is_none() && self.window.pointer(gx as i64, gy as i64, pressed, held) {
                    self.dirty = true;
                }
                if let Some(index) = on.filter(|&index| index > 0) {
                    let place = self.layout[index];
                    self.other_pointer = Some((index, gx - place.x as usize, gy - place.y as usize));
                    self.pointer = None;
                    self.buttons = record[18];
                    self.dirty = true;
                    return;
                }
                let origin = self.layout.first().map_or((0, 0), |d| (d.x.max(0) as usize, d.y.max(0) as usize));
                let (x, y) = (
                    gx.saturating_sub(origin.0).min(self.width - 1),
                    gy.saturating_sub(origin.1).min(self.height - 1),
                );
                self.pointer = Some((x, y));
                // PCOIP_OFFLINE_TRACE=1: what the server decodes, for self-tests.
                if trace() && (record[18] != self.buttons || wheel != 0 || record[18] != 0) {
                    eprintln!("[server] pointer {gx},{gy} buttons {:03b} wheel {}", record[18], -i32::from(wheel));
                }
                self.buttons = record[18];
                if let Some(demo) = self.houdini.as_mut() {
                    demo.pointer(x as f64, y as f64, self.buttons, -i32::from(wheel), self.width, self.height);
                }
                if wheel != 0 {
                    // Agent: REL_WHEEL = -wheel; positive REL_WHEEL scrolls up.
                    self.last_wheel = -i32::from(wheel);
                    self.wheel_total += self.last_wheel;
                    // Scrolling down moves the document up, 40 px per notch.
                    self.scroll_offset = (self.scroll_offset - 40 * self.last_wheel).max(0);
                }
                if self.buttons & 7 != 0 {
                    self.trail.push_back((x, y, self.buttons));
                    if self.trail.len() > 4000 {
                        self.trail.pop_front();
                    }
                }
                self.update_zone(x, y);
                self.dirty = true;
            }
            _ => {}
        }
    }

    /// The Houdini demo's pane map, as the bridge would report it.
    fn send_panes(&self) {
        if self.houdini.is_some() {
            let _ = self
                .controls
                .try_send(WindowControl::Panes(houdini::pane_map(self.width, self.height)));
        }
    }

    fn push_key(&mut self, text: String) {
        self.keys.push_front(text);
        self.keys.truncate(6);
        self.dirty = true;
    }

    fn zones(&self) -> [(Zone, Rect); 2] {
        let w = self.width as i64;
        let h = self.height as i64;
        [
            (
                Zone::Text,
                Rect {
                    x: w * 6 / 10,
                    y: h / 10,
                    w: w * 3 / 10,
                    h: h / 6,
                },
            ),
            (
                Zone::Hidden,
                Rect {
                    x: w * 6 / 10,
                    y: h * 3 / 10,
                    w: w * 3 / 10,
                    h: h / 6,
                },
            ),
        ]
    }

    fn update_zone(&mut self, x: usize, y: usize) {
        let zone = self
            .zones()
            .iter()
            .find(|(_, rect)| rect.contains(x as i64, y as i64))
            .map_or(Zone::Arrow, |(zone, _)| *zone);
        if self.zone == Some(zone) {
            return;
        }
        let shape = if zone == Zone::Text {
            self.ibeam.clone()
        } else {
            self.arrow.clone()
        };
        let _ = self
            .controls
            .try_send(WindowControl::Cursor(Update::Shape(Some(shape))));
        let _ = self
            .controls
            .try_send(WindowControl::Cursor(Update::Visibility(
                zone != Zone::Hidden,
            )));
        self.zone = Some(zone);
    }

    fn apply_pending_resize(&mut self, statistics: &mut Statistics) {
        let Some((layout, due)) = self.pending.take_if(|(_, due)| Instant::now() >= *due) else {
            return;
        };
        let _ = due;
        let display = layout[0];
        self.layout = layout;
        self.other_pointer = None;
        self.window.keep_within(Display::bounds(&self.layout));
        let size = (usize::from(display.width), usize::from(display.height));
        // The starting topology is no reconfiguration.
        let starting = !std::mem::replace(&mut self.topology_set, true);
        if size != (self.width, self.height) {
            (self.width, self.height) = size;
            if !starting {
                statistics.resizes += 1;
            }
            self.last_change = Some(Instant::now());
            self.trail.clear();
            self.pointer = None;
            self.zone = None;
            self.rebuild_background();
            self.send_panes();
        }
        self.dirty = true;
    }

    fn rebuild_background(&mut self) {
        let (w, h) = (self.width, self.height);
        let mut pixels = vec![0x1b2430; w * h];
        for y in 0..h {
            for x in 0..w {
                let major = x % 500 == 0 || y % 500 == 0;
                let minor = x % 100 == 0 || y % 100 == 0;
                if major {
                    pixels[y * w + x] = 0x55657a;
                } else if minor {
                    pixels[y * w + x] = 0x2c3848;
                }
            }
        }
        let mut canvas = Canvas {
            pixels: &mut pixels,
            width: w,
            height: h,
        };
        // Red border on the exact desktop edges: all four sides should be
        // visible, in a window and in fullscreen.
        for inset in 0..2 {
            canvas.rect_outline(
                Rect {
                    x: inset,
                    y: inset,
                    w: w as i64 - 2 * inset,
                    h: h as i64 - 2 * inset,
                },
                0xff3b3b,
            );
        }
        let scale = text_scale(w);
        let label = |canvas: &mut Canvas, x: i64, y: i64, text: &str| {
            canvas.text(x, y, scale, 0xaab6c8, text)
        };
        for x in (500..w).step_by(500) {
            label(&mut canvas, x as i64 + 4, 4, &x.to_string());
        }
        for y in (500..h).step_by(500) {
            label(&mut canvas, 4, y as i64 + 4, &y.to_string());
        }
        let corner = (7 * scale + 8) as i64;
        label(&mut canvas, 8, 8 + corner, "TOP-LEFT");
        label(
            &mut canvas,
            w as i64 - 8 - text_width("TOP-RIGHT", scale),
            8 + corner,
            "TOP-RIGHT",
        );
        label(&mut canvas, 8, h as i64 - corner - 8, "BOTTOM-LEFT");
        label(
            &mut canvas,
            w as i64 - 8 - text_width("BOTTOM-RIGHT", scale),
            h as i64 - corner - 8,
            "BOTTOM-RIGHT",
        );
        for (zone, rect) in self.zones() {
            let (fill, text) = match zone {
                Zone::Text => (0x24405c, "TEXT ZONE: pointer becomes an I-beam"),
                _ => (0x4a2c3c, "HIDDEN ZONE: server hides the pointer"),
            };
            canvas.fill(rect, fill);
            canvas.rect_outline(rect, 0x8fa3bf);
            canvas.text(rect.x + 12, rect.y + 12, scale, 0xffffff, text);
        }
        self.background = pixels;
    }

    /// Displays 2–4: a labelled test picture with the pointer the server sees.
    /// The display holding the test window's centre.
    fn window_display(&self) -> Option<usize> {
        let (x, y) = (self.window.x + self.window.w / 2, self.window.y + self.window.h / 2);
        if self.layout.is_empty() {
            return Rect { x: 0, y: 0, w: self.width as i64, h: self.height as i64 }.contains(x, y).then_some(0);
        }
        self.layout.iter().position(|d| {
            Rect { x: i64::from(d.x), y: i64::from(d.y), w: i64::from(d.width), h: i64::from(d.height) }.contains(x, y)
        })
    }
    fn render_other(&self, index: usize) -> Option<Frame> {
        let display = *self.layout.get(index)?;
        let (w, h) = (usize::from(display.width), usize::from(display.height));
        let tint = [0x203a2a, 0x3a2a20, 0x2a203a][(index - 1) % 3];
        let mut pixels = vec![tint; w * h];
        let mut canvas = Canvas {
            pixels: &mut pixels,
            width: w,
            height: h,
        };
        canvas.rect_outline(
            Rect {
                x: 0,
                y: 0,
                w: w as i64,
                h: h as i64,
            },
            0xff4040,
        );
        let scale = text_scale(w) + 2;
        canvas.text(
            (w / 20) as i64,
            (h / 10) as i64,
            scale,
            0xffffff,
            &format!("DISPLAY {}", index + 1),
        );
        canvas.text(
            (w / 20) as i64,
            (h / 10) as i64 + (12 * scale) as i64,
            text_scale(w),
            0xffe08a,
            &format!("{w}x{h} at {},{} of the remote desktop", display.x, display.y),
        );
        self.window.draw(&mut canvas, (i64::from(display.x), i64::from(display.y)), self.window_display());
        if let Some((on, x, y)) = self.other_pointer
            && on == index
        {
            let (x, y) = (x as i64, y as i64);
            canvas.fill(Rect { x: x - 20, y, w: 41, h: 1 }, 0x40ff40);
            canvas.fill(Rect { x, y: y - 20, w: 1, h: 41 }, 0x40ff40);
        }
        Some(Frame {
            width: w,
            height: h,
            pixels,
            surface: None,
        })
    }

    fn render(&self, elapsed: Duration) -> Frame {
        let (w, h) = (self.width, self.height);
        if let Some(demo) = &self.houdini {
            let mut pixels = vec![0; w * h];
            let mut canvas = Canvas {
                pixels: &mut pixels,
                width: w,
                height: h,
            };
            demo.render(&mut canvas, (self.pointer, self.buttons), self.latency.as_millis());
            return Frame {
                width: w,
                height: h,
                pixels,
                surface: None,
            };
        }
        let mut pixels = self.background.clone();
        let mut canvas = Canvas {
            pixels: &mut pixels,
            width: w,
            height: h,
        };
        let scale = text_scale(w);
        let line = (9 * scale) as i64;
        let (x0, mut y) = ((w / 20) as i64, (h / 10) as i64);
        let write = |canvas: &mut Canvas, y: &mut i64, color: u32, text: &str| {
            canvas.text(x0, *y, scale, color, text);
            *y += line;
        };
        write(
            &mut canvas,
            &mut y,
            0xffffff,
            "RUST PCOIP OFFLINE TEST DESKTOP",
        );
        write(
            &mut canvas,
            &mut y,
            0x9fb0c6,
            "Simulated server on this Mac - no network",
        );
        y += line / 2;
        let requested = self
            .requested
            .first()
            .map_or("-".into(), |d| format!("{}x{}", d.width, d.height));
        write(
            &mut canvas,
            &mut y,
            0xffe08a,
            &format!("Desktop {w}x{h}   window asked {requested}"),
        );
        // Where each display sits (they follow the windows' arrangement).
        if self.requested.len() > 1 {
            let places: Vec<String> = self
                .requested
                .iter()
                .enumerate()
                .map(|(index, d)| format!("{} {}x{} at {},{}", index + 1, d.width, d.height, d.x, d.y))
                .collect();
            write(&mut canvas, &mut y, 0xffe08a, &format!("Displays: {}", places.join("   ")));
        }
        let change = match (&self.pending, self.last_change) {
            (Some(_), _) => "reconfiguring...".to_string(),
            (None, Some(at)) => format!("last resize {:.1}s ago", at.elapsed().as_secs_f32()),
            (None, None) => "no resize yet".to_string(),
        };
        write(&mut canvas, &mut y, 0xffe08a, &change);
        y += line / 2;
        let pointer = self
            .pointer
            .map_or("outside / not moved".into(), |(px, py)| {
                format!("x={px} y={py}")
            });
        write(
            &mut canvas,
            &mut y,
            0x8dffb0,
            &format!("Server pointer {pointer}"),
        );
        let mut buttons = Vec::new();
        for (bit, name) in [
            (1, "LEFT"),
            (2, "MIDDLE"),
            (4, "RIGHT"),
            (16, "SIDE"),
            (32, "EXTRA"),
        ] {
            if self.buttons & bit != 0 {
                buttons.push(name);
            }
        }
        let buttons = if buttons.is_empty() {
            "none".to_string()
        } else {
            buttons.join(" ")
        };
        write(&mut canvas, &mut y, 0x8dffb0, &format!("Buttons {buttons}"));
        let direction = match self.last_wheel.signum() {
            1 => "up",
            -1 => "down",
            _ => "-",
        };
        write(
            &mut canvas,
            &mut y,
            0x8dffb0,
            &format!(
                "Wheel last {:+} ({direction})  total {:+}",
                self.last_wheel, self.wheel_total
            ),
        );
        y += line / 2;
        write(&mut canvas, &mut y, 0xc7d2ff, "Keys (newest first):");
        for key in &self.keys {
            write(&mut canvas, &mut y, 0xc7d2ff, &format!("  {key}"));
        }
        let seconds = elapsed.as_secs();
        canvas.text(
            x0,
            h as i64 - (h / 10) as i64,
            scale,
            0x9fb0c6,
            &format!("Running {}:{:02}  - crosshair = where the server thinks the pointer is  - close window to exit", seconds / 60, seconds % 60),
        );
        // Scrolling document pane (right side): 40 px per wheel notch, for
        // testing scroll latency hiding (PCOIP_OFFLINE_LATENCY_MS).
        let pane = Rect {
            x: (w * 55 / 100) as i64,
            y: (h * 25 / 100) as i64,
            w: (w * 40 / 100) as i64,
            h: (h * 70 / 100) as i64,
        };
        for row in 0..pane.h {
            let document = row + i64::from(self.scroll_offset);
            let band = document / 40;
            let shade = if band % 2 == 0 { 0x26303c } else { 0x2e3a48 };
            canvas.fill(
                Rect {
                    y: pane.y + row,
                    h: 1,
                    ..pane
                },
                shade,
            );
            // A texture so motion can be measured anywhere in the pane.
            let mark = (document * 37 % 97) as i64;
            canvas.fill(
                Rect {
                    x: pane.x + mark * pane.w / 97,
                    y: pane.y + row,
                    w: 6,
                    h: 1,
                },
                0x6a7f99,
            );
        }
        let first = i64::from(self.scroll_offset) / 40;
        for band in first..first + pane.h / 40 + 1 {
            let top = pane.y + band * 40 - i64::from(self.scroll_offset) + 12;
            if top >= pane.y && top + 14 < pane.y + pane.h {
                canvas.text(pane.x + 12, top, 2, 0xc8d4e3, &format!("LINE {band}"));
            }
        }
        canvas.rect_outline(pane, 0x8aa2c0);
        let origin = self.layout.first().map_or((0, 0), |d| (i64::from(d.x), i64::from(d.y)));
        self.window.draw(&mut canvas, origin, self.window_display());
        // Left drags blue, middle orange, right pink.
        for &(tx, ty, held) in &self.trail {
            let colour = if held & 1 != 0 {
                0x46d0ff
            } else if held & 2 != 0 {
                0xffa040
            } else {
                0xff5fd2
            };
            canvas.fill(
                Rect {
                    x: tx as i64 - 1,
                    y: ty as i64 - 1,
                    w: 3,
                    h: 3,
                },
                colour,
            );
        }
        if let Some((px, py)) = self.pointer {
            let (px, py) = (px as i64, py as i64);
            canvas.fill(
                Rect {
                    x: px - 40,
                    y: py - 1,
                    w: 81,
                    h: 3,
                },
                0x39ff7a,
            );
            canvas.fill(
                Rect {
                    x: px - 1,
                    y: py - 40,
                    w: 3,
                    h: 81,
                },
                0x39ff7a,
            );
            canvas.rect_outline(
                Rect {
                    x: px - 8,
                    y: py - 8,
                    w: 17,
                    h: 17,
                },
                0x39ff7a,
            );
        }
        Frame {
            width: w,
            height: h,
            pixels,
            surface: None,
        }
    }
}

#[derive(Clone, Copy)]
struct Rect {
    x: i64,
    y: i64,
    w: i64,
    h: i64,
}
impl Rect {
    fn contains(&self, x: i64, y: i64) -> bool {
        x >= self.x && y >= self.y && x < self.x + self.w && y < self.y + self.h
    }
}

struct Canvas<'a> {
    pixels: &'a mut [u32],
    width: usize,
    height: usize,
}
impl Canvas<'_> {
    fn put(&mut self, x: i64, y: i64, color: u32) {
        if x >= 0 && y >= 0 && (x as usize) < self.width && (y as usize) < self.height {
            self.pixels[y as usize * self.width + x as usize] = color;
        }
    }
    fn fill(&mut self, rect: Rect, color: u32) {
        let x_start = rect.x.max(0);
        let x_end = (rect.x + rect.w).min(self.width as i64);
        for y in rect.y.max(0)..(rect.y + rect.h).min(self.height as i64) {
            for x in x_start..x_end {
                self.pixels[y as usize * self.width + x as usize] = color;
            }
        }
    }
    fn rect_outline(&mut self, rect: Rect, color: u32) {
        self.fill(Rect { h: 1, ..rect }, color);
        self.fill(
            Rect {
                y: rect.y + rect.h - 1,
                h: 1,
                ..rect
            },
            color,
        );
        self.fill(Rect { w: 1, ..rect }, color);
        self.fill(
            Rect {
                x: rect.x + rect.w - 1,
                w: 1,
                ..rect
            },
            color,
        );
    }
    fn text(&mut self, x: i64, y: i64, scale: usize, color: u32, text: &str) {
        let scale = scale as i64;
        for (index, character) in text.chars().enumerate() {
            let glyph = glyph(character);
            let left = x + index as i64 * 6 * scale;
            for (column, bits) in glyph.iter().enumerate() {
                for row in 0..7 {
                    if bits >> row & 1 != 0 {
                        for dy in 0..scale {
                            for dx in 0..scale {
                                self.put(
                                    left + column as i64 * scale + dx,
                                    y + row * scale + dy,
                                    color,
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

fn trace() -> bool {
    static TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TRACE.get_or_init(|| std::env::var("PCOIP_OFFLINE_TRACE").is_ok_and(|value| value == "1"))
}
fn text_scale(width: usize) -> usize {
    (width / 640).clamp(2, 5)
}
fn text_width(text: &str, scale: usize) -> i64 {
    (text.chars().count() * 6 * scale) as i64
}

/// Classic 5×7 font, columns with bit 0 at the top, ASCII 0x20..=0x7e.
fn glyph(character: char) -> [u8; 5] {
    const FONT: [[u8; 5]; 95] = [
        [0x00, 0x00, 0x00, 0x00, 0x00],
        [0x00, 0x00, 0x5F, 0x00, 0x00],
        [0x00, 0x07, 0x00, 0x07, 0x00],
        [0x14, 0x7F, 0x14, 0x7F, 0x14],
        [0x24, 0x2A, 0x7F, 0x2A, 0x12],
        [0x23, 0x13, 0x08, 0x64, 0x62],
        [0x36, 0x49, 0x56, 0x20, 0x50],
        [0x00, 0x05, 0x03, 0x00, 0x00],
        [0x00, 0x1C, 0x22, 0x41, 0x00],
        [0x00, 0x41, 0x22, 0x1C, 0x00],
        [0x14, 0x08, 0x3E, 0x08, 0x14],
        [0x08, 0x08, 0x3E, 0x08, 0x08],
        [0x00, 0x50, 0x30, 0x00, 0x00],
        [0x08, 0x08, 0x08, 0x08, 0x08],
        [0x00, 0x60, 0x60, 0x00, 0x00],
        [0x20, 0x10, 0x08, 0x04, 0x02],
        [0x3E, 0x51, 0x49, 0x45, 0x3E],
        [0x00, 0x42, 0x7F, 0x40, 0x00],
        [0x42, 0x61, 0x51, 0x49, 0x46],
        [0x21, 0x41, 0x45, 0x4B, 0x31],
        [0x18, 0x14, 0x12, 0x7F, 0x10],
        [0x27, 0x45, 0x45, 0x45, 0x39],
        [0x3C, 0x4A, 0x49, 0x49, 0x30],
        [0x01, 0x71, 0x09, 0x05, 0x03],
        [0x36, 0x49, 0x49, 0x49, 0x36],
        [0x06, 0x49, 0x49, 0x29, 0x1E],
        [0x00, 0x36, 0x36, 0x00, 0x00],
        [0x00, 0x56, 0x36, 0x00, 0x00],
        [0x08, 0x14, 0x22, 0x41, 0x00],
        [0x14, 0x14, 0x14, 0x14, 0x14],
        [0x00, 0x41, 0x22, 0x14, 0x08],
        [0x02, 0x01, 0x51, 0x09, 0x06],
        [0x32, 0x49, 0x79, 0x41, 0x3E],
        [0x7E, 0x11, 0x11, 0x11, 0x7E],
        [0x7F, 0x49, 0x49, 0x49, 0x36],
        [0x3E, 0x41, 0x41, 0x41, 0x22],
        [0x7F, 0x41, 0x41, 0x22, 0x1C],
        [0x7F, 0x49, 0x49, 0x49, 0x41],
        [0x7F, 0x09, 0x09, 0x09, 0x01],
        [0x3E, 0x41, 0x49, 0x49, 0x7A],
        [0x7F, 0x08, 0x08, 0x08, 0x7F],
        [0x00, 0x41, 0x7F, 0x41, 0x00],
        [0x20, 0x40, 0x41, 0x3F, 0x01],
        [0x7F, 0x08, 0x14, 0x22, 0x41],
        [0x7F, 0x40, 0x40, 0x40, 0x40],
        [0x7F, 0x02, 0x0C, 0x02, 0x7F],
        [0x7F, 0x04, 0x08, 0x10, 0x7F],
        [0x3E, 0x41, 0x41, 0x41, 0x3E],
        [0x7F, 0x09, 0x09, 0x09, 0x06],
        [0x3E, 0x41, 0x51, 0x21, 0x5E],
        [0x7F, 0x09, 0x19, 0x29, 0x46],
        [0x46, 0x49, 0x49, 0x49, 0x31],
        [0x01, 0x01, 0x7F, 0x01, 0x01],
        [0x3F, 0x40, 0x40, 0x40, 0x3F],
        [0x1F, 0x20, 0x40, 0x20, 0x1F],
        [0x3F, 0x40, 0x38, 0x40, 0x3F],
        [0x63, 0x14, 0x08, 0x14, 0x63],
        [0x07, 0x08, 0x70, 0x08, 0x07],
        [0x61, 0x51, 0x49, 0x45, 0x43],
        [0x00, 0x7F, 0x41, 0x41, 0x00],
        [0x02, 0x04, 0x08, 0x10, 0x20],
        [0x00, 0x41, 0x41, 0x7F, 0x00],
        [0x04, 0x02, 0x01, 0x02, 0x04],
        [0x40, 0x40, 0x40, 0x40, 0x40],
        [0x00, 0x01, 0x02, 0x04, 0x00],
        [0x20, 0x54, 0x54, 0x54, 0x78],
        [0x7F, 0x48, 0x44, 0x44, 0x38],
        [0x38, 0x44, 0x44, 0x44, 0x20],
        [0x38, 0x44, 0x44, 0x48, 0x7F],
        [0x38, 0x54, 0x54, 0x54, 0x18],
        [0x08, 0x7E, 0x09, 0x01, 0x02],
        [0x0C, 0x52, 0x52, 0x52, 0x3E],
        [0x7F, 0x08, 0x04, 0x04, 0x78],
        [0x00, 0x44, 0x7D, 0x40, 0x00],
        [0x20, 0x40, 0x44, 0x3D, 0x00],
        [0x7F, 0x10, 0x28, 0x44, 0x00],
        [0x00, 0x41, 0x7F, 0x40, 0x00],
        [0x7C, 0x04, 0x18, 0x04, 0x78],
        [0x7C, 0x08, 0x04, 0x04, 0x78],
        [0x38, 0x44, 0x44, 0x44, 0x38],
        [0x7C, 0x14, 0x14, 0x14, 0x08],
        [0x08, 0x14, 0x14, 0x18, 0x7C],
        [0x7C, 0x08, 0x04, 0x04, 0x08],
        [0x48, 0x54, 0x54, 0x54, 0x20],
        [0x04, 0x3F, 0x44, 0x40, 0x20],
        [0x3C, 0x40, 0x40, 0x20, 0x7C],
        [0x1C, 0x20, 0x40, 0x20, 0x1C],
        [0x3C, 0x40, 0x30, 0x40, 0x3C],
        [0x44, 0x28, 0x10, 0x28, 0x44],
        [0x0C, 0x50, 0x50, 0x50, 0x3C],
        [0x44, 0x64, 0x54, 0x4C, 0x44],
        [0x00, 0x08, 0x36, 0x41, 0x00],
        [0x00, 0x00, 0x7F, 0x00, 0x00],
        [0x00, 0x41, 0x36, 0x08, 0x00],
        [0x10, 0x08, 0x08, 0x10, 0x08],
    ];
    let code = character as u32;
    if (0x20..=0x7e).contains(&code) {
        FONT[(code - 0x20) as usize]
    } else {
        FONT[('?' as u32 - 0x20) as usize]
    }
}

/// A magenta-filled arrow, so the server-supplied shape is obvious.
fn arrow_shape() -> CursorShape {
    let (width, height) = (14, 22);
    let polygon = [
        (0.0, 0.0),
        (0.0, 17.0),
        (4.5, 13.0),
        (7.5, 20.0),
        (10.0, 19.0),
        (7.0, 12.0),
        (12.5, 12.0),
    ];
    let inside = |x: f64, y: f64| {
        let mut result = false;
        let mut j = polygon.len() - 1;
        for i in 0..polygon.len() {
            let ((xi, yi), (xj, yj)) = (polygon[i], polygon[j]);
            if (yi > y) != (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi {
                result = !result;
            }
            j = i;
        }
        result
    };
    let mut pixels = vec![0u32; width * height];
    for y in 0..height {
        for x in 0..width {
            let center = inside(x as f64 + 0.5, y as f64 + 0.5);
            let near = [(-1.0, 0.0), (1.0, 0.0), (0.0, -1.0), (0.0, 1.0)]
                .iter()
                .any(|(dx, dy)| inside(x as f64 + 0.5 + dx, y as f64 + 0.5 + dy));
            pixels[y * width + x] = if center {
                0xffff3cc8
            } else if near {
                0xff000000
            } else {
                0
            };
        }
    }
    CursorShape {
        width,
        height,
        hotspot_x: 0,
        hotspot_y: 0,
        pixels,
    }
}

/// A black I-beam with a white outline, hotspot in the middle.
fn ibeam_shape() -> CursorShape {
    let (width, height) = (11, 20);
    let mut pixels = vec![0u32; width * height];
    let core = |x: usize, y: usize| x == 5 || ((y <= 1 || y >= height - 2) && (2..=8).contains(&x));
    for y in 0..height {
        for x in 0..width {
            let near = (x.saturating_sub(1)..=(x + 1).min(width - 1))
                .any(|nx| (y.saturating_sub(1)..=(y + 1).min(height - 1)).any(|ny| core(nx, ny)));
            pixels[y * width + x] = if core(x, y) {
                0xff000000
            } else if near {
                0xffffffff
            } else {
                0
            };
        }
    }
    CursorShape {
        width,
        height,
        hotspot_x: 5,
        hotspot_y: 10,
        pixels,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The simulated server decodes encoder output like the Linux agent and
    /// applies resize requests with the shared display policy.
    #[test]
    fn simulated_server_decodes_input_and_resizes() {
        let (controls, _keep) = mpsc::sync_channel(64);
        let mut server = Simulated::new(controls);
        let mut statistics = Statistics::default();
        server.input(
            LocalInput::Pointer {
                x: 960.0,
                y: 540.0,
                buttons: 0b101,
                width: 1920,
                height: 1080,
            },
            &mut statistics,
        );
        assert_eq!(server.pointer, Some((959, 539)));
        assert_eq!(server.buttons, 0b101);
        server.input(
            LocalInput::Scroll {
                horizontal: 0.0,
                vertical: 2.0,
            },
            &mut statistics,
        );
        assert_eq!(
            server.last_wheel, 2,
            "macOS scroll up arrives as REL_WHEEL +2 (up)"
        );
        server.input(
            LocalInput::Key {
                code: 0x7e, // Up
                pressed: true,
            },
            &mut statistics,
        );
        assert!(server.keys[0].contains("0x148"), "{:?}", server.keys);
        server.input(
            LocalInput::Displays {
                layout: Display::layout(&[(3024, 1890), (1200, 1600)]),
            },
            &mut statistics,
        );
        server.pending = server.pending.take().map(|(layout, _)| (layout, Instant::now()));
        server.apply_pending_resize(&mut statistics);
        assert_eq!((server.width, server.height), (3024, 1888));
        let frame = server.render(Duration::from_secs(1));
        assert_eq!((frame.width, frame.height), (3024, 1888));
        // Display 2 sits right of the primary; a pointer there lands on it.
        let second = server.render_other(1).unwrap();
        assert_eq!((second.width, second.height), (1200, 1600));
        server.input(
            LocalInput::Pointer {
                x: 3024.0 + 100.0,
                y: 50.0,
                buttons: 0,
                width: 3024 + 1200,
                height: 1890,
            },
            &mut statistics,
        );
        assert_eq!(server.other_pointer.map(|(on, _, _)| on), Some(1));
        let (_, x, y) = server.other_pointer.unwrap();
        assert!(x.abs_diff(100) <= 1 && y.abs_diff(50) <= 1, "{x},{y}");
        // The first request is the starting topology, not a reconfiguration
        // (as in a live session, where it travels with the imaging startup).
        assert_eq!(statistics.resizes, 0);
        // Display 2's window below the primary's, then to its left: the
        // pointer lands on whichever display it is over, at the right spot.
        for (layout, on_second, on_primary) in [
            (
                pcoip_rs_layout(&[(1600, 1000), (1200, 800)], crate::imaging::Side::Below),
                (100.0, 1000.0 + 60.0),
                (300.0, 200.0),
            ),
            (
                pcoip_rs_layout(&[(1600, 1000), (1200, 800)], crate::imaging::Side::Right),
                (100.0, 60.0),
                (1200.0 + 300.0, 200.0),
            ),
        ] {
            server.input(LocalInput::Displays { layout: layout.clone() }, &mut statistics);
            server.pending = server.pending.take().map(|(layout, _)| (layout, Instant::now()));
            server.apply_pending_resize(&mut statistics);
            let (width, height) = Display::bounds(&layout);
            let point = |(x, y): (f32, f32)| LocalInput::Pointer { x, y, buttons: 0, width: width as usize, height: height as usize };
            server.input(point(on_second), &mut statistics);
            let (on, x, y) = server.other_pointer.expect("on display 2");
            assert!(on == 1 && x.abs_diff(100) <= 1 && y.abs_diff(60) <= 1, "{layout:?}: {x},{y}");
            server.input(point(on_primary), &mut statistics);
            assert!(server.other_pointer.is_none());
            let (x, y) = server.pointer.expect("on the primary");
            assert!(x.abs_diff(300) <= 1 && y.abs_diff(200) <= 1, "{layout:?}: {x},{y}");
        }
        assert!(frame.validate().is_ok());
        assert!(arrow_shape().validate().is_ok() && ibeam_shape().validate().is_ok());
    }

    /// The test window is dragged by its title bar from the primary onto
    /// display 2 (placed right of it) and drawn there once released.
    #[test]
    fn test_window_drags_onto_another_display() {
        let (controls, _keep) = mpsc::sync_channel(64);
        let mut server = Simulated::new(controls);
        let mut statistics = Statistics::default();
        let layout = Display::layout(&[(1600, 1000), (1200, 800)]);
        server.input(LocalInput::Displays { layout: layout.clone() }, &mut statistics);
        server.pending = server.pending.take().map(|(layout, _)| (layout, Instant::now()));
        server.apply_pending_resize(&mut statistics);
        let (width, height) = Display::bounds(&layout);
        let mut point = |x: f32, y: f32, buttons: u8| {
            let event = LocalInput::Pointer { x, y, buttons, width: width as usize, height: height as usize };
            server.input(event, &mut statistics);
        };
        let start = (96.0 + 50.0, 620.0 + 10.0);
        point(start.0, start.1, 0);
        point(start.0, start.1, 1); // press on the title bar
        for step in 1..=10 {
            let t = step as f32 / 10.0;
            point(start.0 + t * (1900.0 - start.0), start.1 + t * (200.0 - start.1), 1);
        }
        point(1900.0, 200.0, 0); // release over display 2
        let window = &server.window;
        assert!(window.grab.is_none());
        assert!((window.x - 1850).abs() <= 2 && (window.y - 190).abs() <= 2, "{},{}", window.x, window.y);
        assert_eq!(server.window_display(), Some(1));
        let second = server.render_other(1).unwrap();
        let local = ((window.x - 1600 + 5) as usize, (window.y + 5) as usize);
        assert_eq!(second.pixels[local.1 * second.width + local.0], 0x4a6fa5, "title bar drawn on display 2");
        let primary = server.render(Duration::from_secs(1));
        assert_ne!(primary.pixels[635 * primary.width + 150], 0x4a6fa5, "gone from the primary");
        // A press on the window's body does not drag it.
        let body = ((window.x + 100) as f32, (window.y + 100) as f32);
        let before = (window.x, window.y);
        let mut point = |x: f32, y: f32, buttons: u8| {
            let event = LocalInput::Pointer { x, y, buttons, width: width as usize, height: height as usize };
            server.input(event, &mut statistics);
        };
        point(body.0, body.1, 1);
        point(body.0 - 300.0, body.1, 1);
        point(body.0 - 300.0, body.1, 0);
        assert_eq!((server.window.x, server.window.y), before);
    }

    /// Two displays with display 2 below (Below) or left of (Right, reversed)
    /// the primary, as `imaging::Arrangement` places them.
    fn pcoip_rs_layout(sizes: &[(u32, u32)], side: crate::imaging::Side) -> Vec<Display> {
        let pair = match side {
            crate::imaging::Side::Below => (0, 1, side),
            crate::imaging::Side::Right => (1, 0, side),
        };
        crate::imaging::Arrangement(vec![pair]).place(sizes)
    }

    /// PCOIP_DEMO_BMP=path: write the simulated Houdini's frame after a
    /// tumble and a network zoom, for looking at it (`--ignored`).
    #[test]
    #[ignore]
    fn render_simulated_houdini_to_bmp() {
        let Ok(path) = std::env::var("PCOIP_DEMO_BMP") else { return };
        let (controls, _keep) = mpsc::sync_channel(64);
        let mut server = Simulated::new(controls);
        server.houdini = Some(houdini::Demo::new());
        let mut statistics = Statistics::default();
        let pointer = |x: f32, y: f32, buttons| LocalInput::Pointer { x, y, buttons, width: 1920, height: 1080 };
        for event in [
            LocalInput::Key { code: 0x31, pressed: true },
            pointer(500.0, 500.0, 1),
            pointer(560.0, 470.0, 1),
            pointer(560.0, 470.0, 0),
            pointer(1500.0, 300.0, 4),
            pointer(1470.0, 300.0, 4),
            pointer(1470.0, 300.0, 0),
            LocalInput::Key { code: 0x31, pressed: false },
            pointer(700.0, 600.0, 0),
        ] {
            server.input(event, &mut statistics);
        }
        write_bmp(&path, &server.render(Duration::from_secs(1)));
    }

    /// PCOIP_DEMO_DISPLAYS_BMP=prefix: both displays with the test window
    /// dragged half across (prefix-1.bmp, prefix-2.bmp), for looking at it.
    #[test]
    #[ignore]
    fn render_dragged_window_to_bmp() {
        let Ok(prefix) = std::env::var("PCOIP_DEMO_DISPLAYS_BMP") else { return };
        let (controls, _keep) = mpsc::sync_channel(64);
        let mut server = Simulated::new(controls);
        let mut statistics = Statistics::default();
        let layout = Display::layout(&[(1600, 1000), (1200, 800)]);
        server.input(LocalInput::Displays { layout: layout.clone() }, &mut statistics);
        server.pending = server.pending.take().map(|(layout, _)| (layout, Instant::now()));
        server.apply_pending_resize(&mut statistics);
        let (width, height) = Display::bounds(&layout);
        for (x, y, buttons) in [(146.0, 630.0, 1), (1400.0, 330.0, 1), (1700.0, 400.0, 1)] {
            let event = LocalInput::Pointer { x, y, buttons, width: width as usize, height: height as usize };
            server.input(event, &mut statistics);
        }
        write_bmp(&format!("{prefix}-1.bmp"), &server.render(Duration::from_secs(1)));
        write_bmp(&format!("{prefix}-2.bmp"), &server.render_other(1).unwrap());
    }

    fn write_bmp(path: &str, frame: &Frame) {
        let (w, h) = (frame.width as u32, frame.height as u32);
        let mut bmp = Vec::new();
        bmp.extend(b"BM");
        bmp.extend((54 + 4 * w * h).to_le_bytes());
        bmp.extend([0u8; 4]);
        bmp.extend(54u32.to_le_bytes());
        bmp.extend(40u32.to_le_bytes());
        bmp.extend(w.to_le_bytes());
        bmp.extend((-(h as i32)).to_le_bytes());
        bmp.extend(1u16.to_le_bytes());
        bmp.extend(32u16.to_le_bytes());
        bmp.extend([0u8; 24]);
        for pixel in &frame.pixels {
            bmp.extend((pixel | 0xff00_0000).to_le_bytes());
        }
        std::fs::write(path, bmp).unwrap();
    }

    /// The simulated Houdini navigates on the drags the gesture translator
    /// sends, and only with Space held in the viewport.
    #[test]
    fn simulated_houdini_navigates_on_translated_gestures() {
        let (controls, _keep) = mpsc::sync_channel(64);
        let mut server = Simulated::new(controls);
        server.houdini = Some(houdini::Demo::new());
        let mut statistics = Statistics::default();
        let mut send = |server: &mut Simulated, event| {
            server.input(event, &mut statistics);
        };
        let pointer = |x: f32, y: f32, buttons| LocalInput::Pointer { x, y, buttons, width: 1920, height: 1080 };
        let space = |pressed| LocalInput::Key { code: 0x31, pressed };
        let state = |server: &Simulated| server.houdini.as_ref().unwrap().state();
        // Viewport (left): right-drag without Space selects; with Space a
        // drag to the left dollies in (as Houdini 21 does).
        send(&mut server, pointer(500.0, 500.0, 4));
        send(&mut server, pointer(400.0, 500.0, 4));
        send(&mut server, pointer(400.0, 500.0, 0));
        assert_eq!(state(&server).0, 9.0);
        send(&mut server, space(true));
        send(&mut server, pointer(500.0, 500.0, 4));
        send(&mut server, pointer(400.0, 500.0, 4));
        send(&mut server, pointer(400.0, 500.0, 0));
        send(&mut server, space(false));
        assert!(state(&server).0 < 9.0, "{:?}", state(&server));
        // Network (upper right): middle-drag pans with the pointer.
        send(&mut server, pointer(1500.0, 300.0, 2));
        send(&mut server, pointer(1530.0, 290.0, 2));
        send(&mut server, pointer(1530.0, 290.0, 0));
        assert_eq!(state(&server).2, (30.0, -10.0));
        // Space + right-drag to the right zooms in, by 1.2^(50 / 25).
        send(&mut server, space(true));
        send(&mut server, pointer(1500.0, 300.0, 4));
        send(&mut server, pointer(1550.0, 300.0, 4));
        send(&mut server, space(false));
        assert!((state(&server).1 - 1.44).abs() < 1e-9, "{:?}", state(&server));
    }
}

/// PCOIP_OFFLINE_HOUDINI=1: a simulated Houdini that navigates the way
/// Houdini does when the translated trackpad gestures arrive (help:
/// basics/view, network/navigate): in the viewport Space + left, middle and
/// right drags tumble, track and dolly, and the wheel dollies; in the network
/// editor a middle drag (or Space + left) pans, Space + right drag zooms by
/// 1.2^(pixels / 25) around where it started, and the wheel zooms. Without
/// Space the viewport does nothing, as Houdini would select instead.
mod houdini {
    use super::{Canvas, Rect, text_scale};
    use crate::gestures::{PaneKind, PaneMap};

    pub(super) const SPACE: u32 = 0x39;

    pub(super) struct Layout {
        pub bar: Rect,
        pub viewport: Rect,
        pub network: Rect,
        pub parameters: Rect,
    }
    pub(super) fn layout(width: usize, height: usize) -> Layout {
        let (w, h) = (width as i64, height as i64);
        let bar = (h / 24).max(24);
        let split = w * 6 / 10;
        let parameters_top = h * 62 / 100;
        Layout {
            bar: Rect { x: 0, y: 0, w, h: bar },
            viewport: Rect { x: 0, y: bar, w: split, h: h - bar },
            network: Rect { x: split, y: bar, w: w - split, h: parameters_top - bar },
            parameters: Rect { x: split, y: parameters_top, w: w - split, h: h - parameters_top },
        }
    }
    /// The pane map the client would get from Houdini through the bridge.
    pub(super) fn pane_map(width: usize, height: usize) -> PaneMap {
        let l = layout(width, height);
        let rect = |r: Rect| [r.x as i32, r.y as i32, r.w as i32, r.h as i32];
        PaneMap::new(vec![
            (PaneKind::Viewport, rect(l.viewport)),
            (PaneKind::Network, rect(l.network)),
            (PaneKind::Other, rect(l.parameters)),
        ])
    }

    #[derive(Clone, Copy)]
    struct View {
        yaw: f64,
        pitch: f64,
        distance: f64,
        target: [f64; 3],
        pan: (f64, f64),
        zoom: f64,
    }
    struct Drag {
        pane: PaneKind,
        buttons: u8,
        space: bool,
        start: (f64, f64),
        view: View,
    }
    pub(super) struct Demo {
        space: bool,
        view: View,
        drag: Option<Drag>,
        last: String,
    }
    fn sub(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
        [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
    }
    fn dot(a: [f64; 3], b: [f64; 3]) -> f64 {
        a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
    }
    fn cross(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
        [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]
    }
    fn normal(a: [f64; 3]) -> [f64; 3] {
        let length = dot(a, a).sqrt().max(1e-9);
        [a[0] / length, a[1] / length, a[2] / length]
    }
    impl View {
        /// Eye, right and up vectors of the orbit camera.
        fn camera(&self) -> ([f64; 3], [f64; 3], [f64; 3], [f64; 3]) {
            let (yaw, pitch) = (self.yaw.to_radians(), self.pitch.to_radians());
            let eye = [
                self.target[0] + self.distance * pitch.cos() * yaw.sin(),
                self.target[1] + self.distance * pitch.sin(),
                self.target[2] + self.distance * pitch.cos() * yaw.cos(),
            ];
            let forward = normal(sub(self.target, eye));
            let right = normal(cross(forward, [0.0, 1.0, 0.0]));
            let up = cross(right, forward);
            (eye, forward, right, up)
        }
    }
    impl Demo {
        pub(super) fn new() -> Self {
            Self {
                space: false,
                view: View { yaw: 35.0, pitch: 25.0, distance: 9.0, target: [0.0, 0.8, 0.0], pan: (0.0, 0.0), zoom: 1.0 },
                drag: None,
                last: "waiting for a gesture".into(),
            }
        }
        /// (viewport distance, network zoom, network pan) for tests.
        #[cfg(test)]
        pub(super) fn state(&self) -> (f64, f64, (f64, f64)) {
            (self.view.distance, self.view.zoom, self.view.pan)
        }
        pub(super) fn key(&mut self, code: u32, down: bool) {
            if code == SPACE {
                self.space = down;
            }
        }
        /// A pointer record as the agent applies it (desktop pixels).
        pub(super) fn pointer(&mut self, x: f64, y: f64, buttons: u8, wheel: i32, width: usize, height: usize) {
            let l = layout(width, height);
            let pane_at = |x: f64, y: f64| {
                if l.viewport.contains(x as i64, y as i64) {
                    PaneKind::Viewport
                } else if l.network.contains(x as i64, y as i64) {
                    PaneKind::Network
                } else {
                    PaneKind::Other
                }
            };
            let center = (
                (l.network.x + l.network.w / 2) as f64,
                (l.network.y + l.network.h / 2) as f64,
            );
            if wheel != 0 {
                match pane_at(x, y) {
                    PaneKind::Viewport => {
                        self.view.distance = (self.view.distance * 0.85f64.powi(wheel)).clamp(1.5, 300.0);
                        self.last = format!("wheel {wheel:+}: dolly");
                    }
                    PaneKind::Network | PaneKind::Canvas2D => {
                        let zoom = (self.view.zoom * 1.2f64.powi(wheel)).clamp(0.05, 20.0);
                        self.zoom_network(zoom, (x, y), center, self.view);
                        self.last = format!("wheel {wheel:+}: zoom");
                    }
                    PaneKind::Other => self.last = format!("wheel {wheel:+}: scroll"),
                }
            }
            let last = self.last.clone();
            self.drag_to(x, y, buttons, &l, pane_at(x, y), center);
            if super::trace() && self.last != last {
                let v = self.view;
                eprintln!(
                    "[houdini] {} (yaw {:.1} pitch {:.1} distance {:.2} target {:.2},{:.2},{:.2} network pan {:.0},{:.0} zoom {:.3})",
                    self.last, v.yaw, v.pitch, v.distance, v.target[0], v.target[1], v.target[2], v.pan.0, v.pan.1, v.zoom
                );
            }
        }
        fn drag_to(&mut self, x: f64, y: f64, buttons: u8, _: &Layout, pane: PaneKind, center: (f64, f64)) {
            if buttons == 0 {
                self.drag = None;
                return;
            }
            if self.drag.as_ref().is_none_or(|drag| drag.buttons != buttons || drag.space != self.space) {
                self.drag = Some(Drag {
                    pane,
                    buttons,
                    space: self.space,
                    start: (x, y),
                    view: self.view,
                });
            }
            let Some(drag) = &self.drag else { return };
            let (dx, dy) = (x - drag.start.0, y - drag.start.1);
            let before = drag.view;
            match (drag.pane, drag.buttons, drag.space) {
                (PaneKind::Viewport, 1, true) => {
                    // The scene follows the mouse.
                    self.view.yaw = before.yaw - dx * 0.35;
                    self.view.pitch = (before.pitch + dy * 0.35).clamp(-89.0, 89.0);
                    self.last = "Space+LMB: tumble".into();
                }
                (PaneKind::Viewport, 2, true) => {
                    let (_, _, right, up) = before.camera();
                    let k = before.distance * 0.0012;
                    for axis in 0..3 {
                        self.view.target[axis] = before.target[axis] - right[axis] * dx * k + up[axis] * dy * k;
                    }
                    self.last = "Space+MMB: track".into();
                }
                (PaneKind::Viewport, 4, true) => {
                    // As Houdini 21: a drag to the left moves in.
                    self.view.distance = (before.distance * (dx * 0.00175).exp()).clamp(1.5, 300.0);
                    self.last = "Space+RMB: dolly".into();
                }
                (PaneKind::Viewport, _, false) => self.last = "click without Space: select (no view change)".into(),
                (PaneKind::Network, 2, false) | (PaneKind::Network, 1, true) => {
                    self.view.pan = (before.pan.0 + dx, before.pan.1 + dy);
                    self.last = "MMB: pan network".into();
                }
                (PaneKind::Network, 4, true) => {
                    // Houdini: dist = start - current (y up); scale 1.2^((dx+dy)/25).
                    let factor = 1.2f64.powf(((drag.start.0 - x) + (y - drag.start.1)) / 25.0);
                    let zoom = (before.zoom / factor).clamp(0.05, 20.0);
                    let start = drag.start;
                    self.zoom_network(zoom, start, center, before);
                    self.last = "Space+RMB: zoom network".into();
                }
                _ => self.last = format!("buttons {buttons:03b} space {}: nothing", self.space),
            }
        }
        /// Zoom the network about a screen point, keeping what is under it.
        fn zoom_network(&mut self, zoom: f64, at: (f64, f64), center: (f64, f64), before: View) {
            let point = (
                (at.0 - center.0 - before.pan.0) / before.zoom,
                (at.1 - center.1 - before.pan.1) / before.zoom,
            );
            self.view.zoom = zoom;
            self.view.pan = (at.0 - center.0 - point.0 * zoom, at.1 - center.1 - point.1 * zoom);
        }

        pub(super) fn render(&self, canvas: &mut Canvas, server: (Option<(usize, usize)>, u8), latency_ms: u128) {
            let l = layout(canvas.width, canvas.height);
            let scale = text_scale(canvas.width);
            canvas.fill(l.bar, 0x2f2f2f);
            let buttons = ["L", "M", "R"]
                .iter()
                .enumerate()
                .filter(|(bit, _)| server.1 & (1 << bit) != 0)
                .map(|(_, name)| *name)
                .collect::<Vec<_>>()
                .join("+");
            canvas.text(
                12,
                (l.bar.h - 7 * scale as i64) / 2,
                scale,
                0xe8e8e8,
                &format!(
                    "SIMULATED HOUDINI - delay {latency_ms} ms - server sees: Space {}  buttons {}  - {}",
                    if self.space { "down" } else { "up" },
                    if buttons.is_empty() { "none".into() } else { buttons },
                    self.last
                ),
            );
            self.render_viewport(canvas, l.viewport, scale);
            self.render_network(canvas, l.network, scale);
            canvas.fill(l.parameters, 0x383838);
            for (row, text) in [
                "PARAMETERS (not a Houdini view pane)",
                "Two-finger scrolling here stays ordinary",
                "wheel scrolling, as over any other pane.",
            ]
            .iter()
            .enumerate()
            {
                canvas.text(l.parameters.x + 16, l.parameters.y + 16 + row as i64 * 12 * scale as i64, scale, 0xb8b8b8, text);
            }
            for rect in [l.viewport, l.network, l.parameters] {
                canvas.rect_outline(rect, 0x1c1c1c);
            }
            if let Some((px, py)) = server.0 {
                let (px, py) = (px as i64, py as i64);
                canvas.fill(Rect { x: px - 30, y: py, w: 61, h: 2 }, 0x39ff7a);
                canvas.fill(Rect { x: px, y: py - 30, w: 2, h: 61 }, 0x39ff7a);
            }
        }
        fn render_viewport(&self, canvas: &mut Canvas, area: Rect, scale: usize) {
            for row in 0..area.h {
                let t = row as f64 / area.h as f64;
                let mix = |top: u32, bottom: u32, shift: u32| {
                    let (a, b) = ((top >> shift & 255) as f64, (bottom >> shift & 255) as f64);
                    ((a + (b - a) * t) as u32) << shift
                };
                let color = mix(0x6f7d90, 0x2c3139, 16) | mix(0x6f7d90, 0x2c3139, 8) | mix(0x6f7d90, 0x2c3139, 0);
                canvas.fill(Rect { y: area.y + row, h: 1, ..area }, color);
            }
            let (eye, forward, right, up) = self.view.camera();
            let focal = area.h as f64 * 1.1;
            let center = ((area.x + area.w / 2) as f64, (area.y + area.h / 2) as f64);
            let project = |p: [f64; 3]| -> Option<(f64, f64)> {
                let v = sub(p, eye);
                let z = dot(v, forward);
                (z > 0.1).then(|| (center.0 + focal * dot(v, right) / z, center.1 - focal * dot(v, up) / z))
            };
            let mut segment = |a: [f64; 3], b: [f64; 3], color: u32, width: i64| {
                if let (Some(a), Some(b)) = (project(a), project(b)) {
                    canvas.line(a, b, area, color, width);
                }
            };
            for i in -10..=10 {
                let f = f64::from(i);
                let color = if i == 0 { 0x9aa2ad } else { 0x5c6470 };
                segment([f, 0.0, -10.0], [f, 0.0, 10.0], color, 1);
                segment([-10.0, 0.0, f], [10.0, 0.0, f], color, 1);
            }
            segment([0.0, 0.0, 0.0], [2.0, 0.0, 0.0], 0xe05050, 2);
            segment([0.0, 0.0, 0.0], [0.0, 2.0, 0.0], 0x50d060, 2);
            segment([0.0, 0.0, 0.0], [0.0, 0.0, 2.0], 0x5080f0, 2);
            // A box with a roof: its orientation is easy to read while tumbling.
            let corners = |y: f64| [[-1.0, y, -1.0], [1.0, y, -1.0], [1.0, y, 1.0], [-1.0, y, 1.0]];
            let (bottom, top) = (corners(0.0), corners(1.6));
            for i in 0..4 {
                let j = (i + 1) % 4;
                segment(bottom[i], bottom[j], 0xe6e6e6, 2);
                segment(top[i], top[j], 0xe6e6e6, 2);
                segment(bottom[i], top[i], 0xe6e6e6, 2);
                segment(top[i], [0.0, 2.6, 0.0], 0xf0b040, 2);
            }
            let scale_text = scale;
            canvas.text(area.x + 16, area.y + 16, scale_text, 0xffffff, "SCENE VIEW");
            canvas.text(
                area.x + 16,
                area.y + 16 + 12 * scale as i64,
                scale_text,
                0xd0d8e0,
                "swipe: pan   shift+swipe: tumble   option+swipe or pinch: dolly",
            );
            canvas.text(
                area.x + 16,
                area.y + area.h - 16 - 7 * scale as i64,
                scale_text,
                0xd0d8e0,
                &format!(
                    "yaw {:.0}  pitch {:.0}  distance {:.1}",
                    self.view.yaw.rem_euclid(360.0),
                    self.view.pitch,
                    self.view.distance
                ),
            );
        }
        fn render_network(&self, canvas: &mut Canvas, area: Rect, scale: usize) {
            canvas.fill(area, 0x3a3a3a);
            let zoom = self.view.zoom;
            let center = (
                (area.x + area.w / 2) as f64 + self.view.pan.0,
                (area.y + area.h / 2) as f64 + self.view.pan.1,
            );
            let at = |x: f64, y: f64| (center.0 + x * zoom, center.1 + y * zoom);
            let spacing = 40.0 * zoom;
            if spacing >= 8.0 {
                let first = (
                    (area.x as f64 - center.0).div_euclid(spacing) * spacing + center.0,
                    (area.y as f64 - center.1).div_euclid(spacing) * spacing + center.1,
                );
                let mut y = first.1;
                while y < (area.y + area.h) as f64 {
                    let mut x = first.0;
                    while x < (area.x + area.w) as f64 {
                        if area.contains(x as i64, y as i64) {
                            canvas.put(x as i64, y as i64, 0x555555);
                        }
                        x += spacing;
                    }
                    y += spacing;
                }
            }
            let names = [
                "grid1", "mountain1", "scatter1", "copytopoints1", "attribwrangle1", "null_OUT",
                "box1", "polybevel1", "transform1", "merge1", "rop_geometry1", "OUT",
            ];
            let place = |index: usize| ((index % 2) as f64 * 380.0 - 250.0 + (index / 2 % 2) as f64 * 40.0, (index / 2) as f64 * 90.0 - 240.0);
            for index in 1..names.len() {
                let (a, b) = (place(index - 1), place(index));
                canvas.line(at(a.0 + 60.0, a.1 + 28.0), at(b.0 + 60.0, b.1), area, 0x9a9a9a, 1);
            }
            for (index, name) in names.iter().enumerate() {
                let (x, y) = place(index);
                let (left, top) = at(x, y);
                let node = Rect { x: left as i64, y: top as i64, w: (120.0 * zoom) as i64, h: (28.0 * zoom).max(2.0) as i64 };
                let clipped = |r: Rect| {
                    let x0 = r.x.max(area.x);
                    let y0 = r.y.max(area.y);
                    let x1 = (r.x + r.w).min(area.x + area.w);
                    let y1 = (r.y + r.h).min(area.y + area.h);
                    Rect { x: x0, y: y0, w: (x1 - x0).max(0), h: (y1 - y0).max(0) }
                };
                canvas.fill(clipped(node), 0x5e5e5e);
                canvas.fill(clipped(Rect { w: (10.0 * zoom) as i64, ..node }), [0x4a78c8, 0xc8a04a, 0x6aa86a][index % 3]);
                let text_scale = (2.0 * zoom).round().clamp(1.0, scale as f64 + 1.0) as usize;
                if zoom > 0.4 && area.contains(node.x + node.w + 8, node.y) {
                    canvas.text(node.x + node.w + 8, node.y + node.h / 3, text_scale, 0xd8d8d8, name);
                }
            }
            canvas.text(area.x + 16, area.y + 16, scale, 0xffffff, "NETWORK VIEW");
            canvas.text(
                area.x + 16,
                area.y + 16 + 12 * scale as i64,
                scale,
                0xd0d8e0,
                &format!("swipe: pan   pinch: zoom   ({:.0}%)", zoom * 100.0),
            );
        }
    }

    impl Canvas<'_> {
        /// A line clipped to `clip` (Liang-Barsky), `width` pixels thick.
        pub(super) fn line(&mut self, a: (f64, f64), b: (f64, f64), clip: Rect, color: u32, width: i64) {
            let (mut t0, mut t1) = (0.0f64, 1.0f64);
            let (dx, dy) = (b.0 - a.0, b.1 - a.1);
            let edges = [
                (-dx, a.0 - clip.x as f64),
                (dx, (clip.x + clip.w - 1) as f64 - a.0),
                (-dy, a.1 - clip.y as f64),
                (dy, (clip.y + clip.h - 1) as f64 - a.1),
            ];
            for (p, q) in edges {
                if p == 0.0 {
                    if q < 0.0 {
                        return;
                    }
                } else {
                    let r = q / p;
                    if p < 0.0 {
                        t0 = t0.max(r);
                    } else {
                        t1 = t1.min(r);
                    }
                }
            }
            if t0 > t1 {
                return;
            }
            let (start, end) = ((a.0 + dx * t0, a.1 + dy * t0), (a.0 + dx * t1, a.1 + dy * t1));
            let steps = (end.0 - start.0).abs().max((end.1 - start.1).abs()).ceil().max(1.0) as i64;
            for step in 0..=steps {
                let t = step as f64 / steps as f64;
                let (x, y) = (
                    (start.0 + (end.0 - start.0) * t) as i64,
                    (start.1 + (end.1 - start.1) * t) as i64,
                );
                for offset in 0..width {
                    if clip.contains(x + offset, y) {
                        self.put(x + offset, y, color);
                    }
                    if clip.contains(x, y + offset) {
                        self.put(x, y + offset, color);
                    }
                }
            }
        }
    }
}
