//! Experimental macOS video/window/input bridge to the tested network data plane.
mod audio_mcp;
mod video_worker;

use self::{audio_mcp::AudioMcpPump, video_worker::VideoWorker};
use crate::{
    Error, Result,
    desktop::{self, LocalInput, WindowControl},
    desktop_input::InputEncoder,
    imaging::SliceResult,
    input_transport,
    session_negotiation::NegotiatedMedia,
    session_probe::DesktopSignaling,
    session_runtime::DataPlane,
};
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// Local policy, not a recovered native limit: end the session after this many
/// consecutive failed slices so a stream that can never decode (for example an
/// unsupported profile) surfaces as an error instead of a frozen window.
const MAX_CONSECUTIVE_DECODE_ERRORS: u32 = 300;
/// No datagram for this long (the server answers PING every 2.51 s): show the
/// session as interrupted and hold input, but keep it alive.
const INTERRUPTED_AFTER: Duration = Duration::from_secs(5);
/// The data session resiliency timeout the user's server negotiates (official
/// client log: "Negotiated PCoIP data session resiliency timeout = 60
/// seconds"). Past it the server has dropped the session; end it as
/// "connection-lost" so the app can reconnect through the broker.
const RESILIENCY_TIMEOUT: Duration = Duration::from_secs(60);
/// How often the Network menu's figures are measured.
const NETWORK_REFRESH: Duration = Duration::from_millis(500);

/// Counters at the last Network menu update, for rates over the interval.
struct NetworkMeter {
    at: Instant,
    bytes: (u64, u64),
    packets: (u64, u64),
    pictures: u64,
    hardware: u64,
    decode: (u64, Duration),
}
impl NetworkMeter {
    fn counters() -> ((u64, u64), (u64, u64)) {
        use crate::udp_media::counters;
        let load = |counter: &std::sync::atomic::AtomicU64| counter.load(Ordering::Relaxed);
        (
            (load(&counters::RECEIVED_BYTES), load(&counters::SENT_BYTES)),
            (load(&counters::RECEIVED), load(&counters::SENT)),
        )
    }
    fn new(now: Instant) -> Self {
        let (bytes, packets) = Self::counters();
        Self { at: now, bytes, packets, pictures: 0, hardware: 0, decode: (0, Duration::ZERO) }
    }
    /// Publish the figures since the last call. `decoded` is the decoder's
    /// (decode timing, pictures, hardware pictures) so far.
    fn publish(
        &mut self,
        now: Instant,
        plane: &DataPlane,
        decoded: (desktop::Timing, u64, u64),
        interrupted: bool,
    ) {
        let seconds = now.duration_since(self.at).as_secs_f64().max(1e-3);
        let (bytes, packets) = Self::counters();
        let (decode, pictures, hardware) = decoded;
        let new_pictures = pictures.saturating_sub(self.pictures);
        let decoded_count = decode.count.saturating_sub(self.decode.0);
        let info = desktop::NetworkInfo {
            round_trip: plane.round_trip(),
            received_bits: bytes.0.saturating_sub(self.bytes.0) as f64 * 8.0 / seconds,
            sent_bits: bytes.1.saturating_sub(self.bytes.1) as f64 * 8.0 / seconds,
            received_packets: packets.0.saturating_sub(self.packets.0) as f64 / seconds,
            sent_packets: packets.1.saturating_sub(self.packets.1) as f64 / seconds,
            lost: plane.dropped_datagrams()
                + crate::udp_media::counters::REJECTED.load(Ordering::Relaxed),
            frames: new_pictures as f64 / seconds,
            decode: (decoded_count > 0)
                .then(|| decode.total.saturating_sub(self.decode.1) / decoded_count as u32),
            hardware: new_pictures > 0 && hardware.saturating_sub(self.hardware) * 2 >= new_pictures,
            interrupted,
        };
        if let Ok(mut shared) = desktop::NETWORK_INFO.lock() {
            *shared = Some(info);
        }
        *self = Self {
            at: now,
            bytes,
            packets,
            pictures,
            hardware,
            decode: (decode.count, decode.total),
        };
    }
}

#[derive(Default)]
pub struct Statistics {
    pub stage: &'static str,
    pub media_activated: bool,
    pub input_activated: bool,
    pub decoded_frames: u64,
    /// When the first picture was decoded, after media activation started.
    pub first_frame_ms: Option<u64>,
    /// Slices whose decode failed. Each was acked as a bad decode.
    pub decode_errors: u64,
    pub input_records: u64,
    pub unsupported_keys: u64,
    /// Wheel notches and middle-button presses sent.
    pub wheel_notches: u64,
    pub middle_presses: u64,
    /// Pointer moves dropped while input could not be sent (a stall).
    pub input_thinned: u64,
    pub dropped_datagrams: u64,
    /// Video outside the H.264 path, e.g. legacy pcoip_video_3; not decoded.
    pub foreign_video_packets: u64,
    /// When the signaling TLS connection closed after BYE 0x406, relative to
    /// the start of media activation, and why ("bye-ok", "peer-closed",
    /// "timeout").
    pub signaling_closed_ms: Option<u64>,
    pub signaling_close: Option<&'static str>,
    /// UDP datagrams sent, received, and rejected by decryption or framing.
    pub udp_sent: u64,
    pub udp_received: u64,
    pub udp_rejected: u64,
    /// UDP datagrams from the peer IP on another port (accepted) and from
    /// other addresses (ignored).
    pub udp_other_port: u64,
    pub udp_foreign: u64,
    /// Data-plane progress summary (counts and session states only).
    pub plane_summary: Option<String>,
    /// Sends lost because the network was down.
    pub udp_network_down: u64,
    /// Latency audit: per-frame decode and colour conversion, H.264 slices
    /// per picture (decoder parallelism), frame pickup and upload by the
    /// window, the longest worker pass (bounds input wait), and the input
    /// round trip (pointer sent → server reports that position).
    pub latency: Option<String>,
    /// Workstation sound (`audio::Playback::summary`).
    pub audio: Option<String>,
    /// The display timeline (`FrameMailbox::layout_events`).
    pub layout_events: Vec<String>,
    /// Why a session that started media ended without an error:
    /// "window-closed", "server-closed", "connection-lost" or "cancelled".
    pub end_reason: &'static str,
}

/// Run the calling thread at user-interactive QoS: performance cores and
/// tight timers for the session worker (its 1 ms socket wait) and the
/// decoder (latency audit 3, item 4; worker passes peaked at 44–88 ms).
pub(super) fn interactive_thread() {
    #[cfg(target_os = "macos")]
    unsafe {
        unsafe extern "C" {
            fn pthread_set_qos_class_self_np(class: u32, relative_priority: i32) -> i32;
        }
        const QOS_CLASS_USER_INTERACTIVE: u32 = 0x21;
        pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    }
}

/// While a session runs, macOS must not throttle the app (App Nap, timer
/// coalescing): `NSProcessInfo` user-initiated, latency-critical activity,
/// ended on drop (latency audit 3, item 4).
struct LatencyCritical(*mut std::ffi::c_void);
impl LatencyCritical {
    fn begin() -> Self {
        #[cfg(target_os = "macos")]
        unsafe {
            type Object = *mut std::ffi::c_void;
            unsafe extern "C" {
                fn objc_getClass(name: *const std::ffi::c_char) -> Object;
                fn sel_registerName(name: *const std::ffi::c_char) -> Object;
                fn objc_msgSend();
            }
            let send: unsafe extern "C" fn(Object, Object) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let string: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let begin: unsafe extern "C" fn(Object, Object, u64, Object) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            // NSActivityUserInitiated | NSActivityLatencyCritical
            const OPTIONS: u64 = 0x00FF_FFFF | 0xFF_0000_0000;
            let info = send(
                objc_getClass(c"NSProcessInfo".as_ptr()),
                sel_registerName(c"processInfo".as_ptr()),
            );
            let reason = string(
                objc_getClass(c"NSString".as_ptr()),
                sel_registerName(c"stringWithUTF8String:".as_ptr()),
                c"Remote desktop session".as_ptr(),
            );
            let token = begin(
                info,
                sel_registerName(c"beginActivityWithOptions:reason:".as_ptr()),
                OPTIONS,
                reason,
            );
            if !token.is_null() {
                return Self(send(token, sel_registerName(c"retain".as_ptr())));
            }
        }
        Self(std::ptr::null_mut())
    }
}
impl Drop for LatencyCritical {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        if !self.0.is_null() {
            unsafe {
                type Object = *mut std::ffi::c_void;
                unsafe extern "C" {
                    fn objc_getClass(name: *const std::ffi::c_char) -> Object;
                    fn sel_registerName(name: *const std::ffi::c_char) -> Object;
                    fn objc_msgSend();
                }
                let send: unsafe extern "C" fn(Object, Object) -> Object =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let send_void: unsafe extern "C" fn(Object, Object) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let end: unsafe extern "C" fn(Object, Object, Object) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let info = send(
                    objc_getClass(c"NSProcessInfo".as_ptr()),
                    sel_registerName(c"processInfo".as_ptr()),
                );
                end(info, sel_registerName(c"endActivity:".as_ptr()), self.0);
                send_void(self.0, sel_registerName(c"release".as_ptr()));
            }
        }
    }
}

/// Native neg_complete (0x13eb94) waits up to 60 s for BYE_OK after BYE 0x406
/// and then closes the TLS connection. The Linux agent sends BYE_OK at once
/// and its `fsm_connect_server_wait_for_close` (0x617a70) treats a connection
/// still open 60 s later as a failure, so this must complete before UDP media
/// activation rather than after it. Dropping the stream closes the socket.
pub fn finish_signaling(
    mut signaling: DesktopSignaling,
    cancelled: impl Fn() -> bool,
) -> &'static str {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if cancelled() {
            return "cancelled";
        }
        if Instant::now() >= deadline {
            return "timeout";
        }
        match signaling.receive_apdu(Duration::from_millis(250)) {
            Ok(apdu) => {
                if matches!(
                    crate::signaling::decode(&apdu).map(|m| m.kind),
                    Ok(crate::signaling::MessageType::ByeOk)
                ) {
                    return "bye-ok";
                }
            }
            Err(Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(Error::Invalid("signaling receive timed out")) => {}
            Err(_) => return "peer-closed",
        }
    }
}

pub fn run(
    signaling: DesktopSignaling,
    negotiated: NegotiatedMedia,
    peer: IpAddr,
    statistics: &mut Statistics,
) -> Result<()> {
    run_cancellable(
        signaling,
        negotiated,
        peer,
        statistics,
        Arc::new(AtomicBool::new(false)),
    )
}

pub fn run_cancellable(
    signaling: DesktopSignaling,
    negotiated: NegotiatedMedia,
    peer: IpAddr,
    statistics: &mut Statistics,
    cancelled: Arc<AtomicBool>,
) -> Result<()> {
    let frames = desktop::FrameMailbox::default();
    let _latency_critical = LatencyCritical::begin();
    crate::metal_view::reset_presentations();
    // Load the hardware decoder while media is activated (first picture
    // about 80 ms sooner).
    crate::vt_video::prewarm();
    let (input_tx, input_rx) = mpsc::sync_channel(256);
    let (control_tx, control_rx) = mpsc::sync_channel(64);
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = stop.clone();
    let worker_cancelled = cancelled.clone();
    let worker_frames = frames.clone();
    let worker = thread::spawn(move || {
        interactive_thread();
        // The window learns the worker has ended when the mailbox closes.
        let _close = desktop::CloseOnDrop(worker_frames.clone());
        let mut statistics = Statistics {
            stage: "media-activation",
            ..Statistics::default()
        };
        let result = (|| -> Result<()> {
            let client_auto_repeat = negotiated.capabilities.client_auto_repeat;
            let numpad_flag = negotiated.capabilities.numpad_flag;
            let mic_codec =
                crate::audio::MicCodec::negotiated(&negotiated.capabilities.audio_encodings);
            let _ = control_tx.try_send(WindowControl::Status("Activating media"));
            crate::udp_media::counters::reset();
            let activation_start = Instant::now();
            let close = finish_signaling(signaling, || {
                worker_stop.load(Ordering::Acquire) || worker_cancelled.load(Ordering::Acquire)
            });
            statistics.signaling_close = Some(close);
            statistics.signaling_closed_ms = Some(activation_start.elapsed().as_millis() as u64);
            if close == "cancelled" {
                return Ok(());
            }
            let mut plane = match DataPlane::new_cancellable(negotiated, peer, || {
                worker_stop.load(Ordering::Acquire) || worker_cancelled.load(Ordering::Acquire)
            }) {
                Ok(plane) => plane,
                Err(_)
                    if worker_stop.load(Ordering::Acquire)
                        || worker_cancelled.load(Ordering::Acquire) =>
                {
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
            statistics.media_activated = true;
            statistics.stage = "first-video";
            let _ = control_tx.try_send(WindowControl::Status("Waiting for remote video"));
            let video = VideoWorker::spawn(worker_frames.clone())?;
            let mut audio_mcp = AudioMcpPump::new(mic_codec);
            let mut input = InputEncoder::default();
            input.configure(client_auto_repeat, numpad_flag);
            let start = Instant::now();
            let mut input_ready = false;
            let mut inactive_since = Some(start);
            let mut consecutive_errors = 0;
            let mut interrupted = false;
            let mut step_timing = desktop::Timing::default();
            let mut input_rtt = desktop::Timing::default();
            let mut meter = NetworkMeter::new(Instant::now());
            let mut ack_rtt = desktop::Timing::default();
            let mut pointer_reports = 0u64;
            let mut echo_samples: Vec<String> = Vec::new();
            let mut sent_pointers: std::collections::VecDeque<(Instant, (u16, u16))> =
                std::collections::VecDeque::new();

            let result = (|| -> Result<()> {
                while !worker_stop.load(Ordering::Acquire)
                    && !worker_cancelled.load(Ordering::Acquire)
                    && !plane.closed()
                {
                    let silence = plane.silent_for(Instant::now());
                    if silence >= RESILIENCY_TIMEOUT {
                        statistics.end_reason = "connection-lost";
                        break;
                    }
                    if (silence >= INTERRUPTED_AFTER) != interrupted {
                        interrupted = !interrupted;
                        let _ = control_tx.try_send(WindowControl::Interrupted(interrupted));
                    }
                    for event in input_rx.try_iter() {
                        // Never queue presses while the server is inactive. Old
                        // window events may still be in flight after deactivation.
                        if let LocalInput::Displays { layout } = event {
                            plane.request_layout(&layout)?;
                            continue;
                        }
                        if let LocalInput::DecoderRate { bytes_per_second } = event {
                            plane.set_decoder_rate(bytes_per_second)?;
                            continue;
                        }
                        if !plane.input_active() && !matches!(event, LocalInput::Closed) {
                            continue;
                        }
                        if let LocalInput::Pointer { x, y, .. } = &event {
                            sent_pointers.push_back((Instant::now(), (*x as u16, *y as u16)));
                            if sent_pointers.len() > 64 {
                                sent_pointers.pop_front();
                            }
                        }
                        let encoded =
                            input.process(event, input_transport::timestamp(start.elapsed()))?;
                        statistics.unsupported_keys += encoded.unsupported_keys;
                        statistics.wheel_notches += encoded.wheel_notches;
                        statistics.middle_presses += encoded.middle_presses;
                        if plane.input_active() && !encoded.records.is_empty() {
                            plane.enqueue_input(&encoded.records)?;
                        }
                        if encoded.closed {
                            worker_stop.store(true, Ordering::Release);
                            break;
                        }
                    }
                    let step_started = Instant::now();
                    if step_started.duration_since(meter.at) >= NETWORK_REFRESH {
                        let timing = video.snapshot();
                        meter.publish(
                            step_started,
                            &plane,
                            (timing.0, timing.2.0, timing.3),
                            interrupted,
                        );
                        crate::trace::event("plane", format_args!("{}", plane.summary()));
                        if let Some(rtt) = plane.round_trip() {
                            ack_rtt.add(rtt);
                        }
                    }
                    let step = plane.step()?;
                    step_timing.add(step_started.elapsed());
                    // Input round trip: the server reports where its pointer
                    // is; a report matching a position we sent closes the loop.
                    for update in &step.cursor {
                        if let crate::cursor::Update::Position { x, y } = *update {
                            pointer_reports += 1;
                            if echo_samples.len() < 6
                                && let Some((_, (sx, sy))) = sent_pointers.back()
                            {
                                echo_samples.push(format!("{sx},{sy}->{x},{y}"));
                            }
                        }
                        if let crate::cursor::Update::Position { x, y } = *update
                            && let Some(found) = sent_pointers
                                .iter()
                                .rposition(|(_, (sx, sy))| sx.abs_diff(x) <= 1 && sy.abs_diff(y) <= 1)
                        {
                            input_rtt.add(sent_pointers[found].0.elapsed());
                            sent_pointers.drain(..=found);
                        }
                    }
                    if step.input_reset {
                        let _ = input.process(
                            LocalInput::FocusLost,
                            input_transport::timestamp(start.elapsed()),
                        )?;
                    }
                    if plane.input_active() != input_ready {
                        input_ready = plane.input_active();
                        inactive_since = if input_ready { None } else { Some(Instant::now()) };
                        statistics.input_activated |= input_ready;
                        if control_tx
                            .send(WindowControl::InputReady(input_ready))
                            .is_err()
                        {
                            break;
                        }
                    }
                    if inactive_since
                        .is_some_and(|since| since.elapsed() >= Duration::from_secs(60))
                    {
                        statistics.stage = "input-activation";
                        return Err(Error::Invalid(
                            "server did not activate keyboard/mouse input",
                        ));
                    }
                    if let Some(rate) = step.keyboard_rate {
                        input.configure(client_auto_repeat && !rate.disabled(), numpad_flag);
                        let _ = control_tx.try_send(WindowControl::KeyboardRepeat {
                            delay_ms: rate.delay_ms,
                            interval_ms: rate.interval_ms,
                        });
                    }
                    if let Some(locks) = step.keyboard_locks {
                        let _ = control_tx.try_send(WindowControl::KeyboardLocks(locks));
                    }
                    for cursor in step.cursor {
                        match control_tx.try_send(WindowControl::Cursor(cursor)) {
                            Ok(()) | Err(mpsc::TrySendError::Full(_)) => {}
                            Err(mpsc::TrySendError::Disconnected(_)) => {
                                worker_stop.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                    audio_mcp.step(&mut plane, &step.audio, &step.mic)?;
                    for slice in step.slices {
                        statistics.stage = "video-decode";
                        video.send(slice)?;
                    }
                    // A failed slice is acked as a bad decode and the session
                    // continues; the decoder recovers on later units.
                    for (tag, ok, frames) in video.drain_results() {
                        if ok {
                            consecutive_errors = 0;
                            if statistics.decoded_frames == 0 && frames > 0 {
                                statistics.first_frame_ms =
                                    Some(start.elapsed().as_millis() as u64);
                            }
                            statistics.decoded_frames += frames;
                            plane.slice_result(tag, SliceResult::Success)?;
                        } else {
                            statistics.decode_errors += 1;
                            consecutive_errors += 1;
                            plane.slice_result(tag, SliceResult::BadDecode)?;
                            if consecutive_errors >= MAX_CONSECUTIVE_DECODE_ERRORS {
                                return Err(Error::Invalid(
                                    "remote video repeatedly failed to decode",
                                ));
                            }
                        }
                    }
                    statistics.stage = if statistics.decoded_frames == 0 {
                        "first-video"
                    } else if !input_ready {
                        "input-activation"
                    } else {
                        "interactive-desktop"
                    };
                }
                Ok(())
            })();

            let (decode, convert, (pictures, slices, most_slices), hardware) = video.snapshot();
            statistics.audio = Some(audio_mcp.summary());
            statistics.layout_events = worker_frames.layout_events();
            statistics.latency = Some(format!(
                "decoder[hardware={hardware}/{pictures}] decode[{}] convert[{}] slices[n={} avg={:.1} max={}] pickup[{}] upload[{}] {} input_wait[{}] ack_rtt[{}] worker_step[{}] input_rtt[{}] pointer_echo[reports={pointer_reports} sent->reported {}] {} {} {}",
                decode.summary_from(start),
                convert.summary(),
                pictures,
                slices as f64 / pictures.max(1) as f64,
                most_slices,
                worker_frames.pickup().summary_from(start),
                worker_frames.upload().summary_from(start),
                crate::metal_view::presentations(start),
                worker_frames.input_wait().summary_from(start),
                ack_rtt.summary_from(start),
                step_timing.summary_from(start),
                input_rtt.summary(),
                echo_samples.join(" "),
                worker_frames.cursor().summary(),
                worker_frames.stalls(),
                worker_frames.layout_changes(),
            ));
            if plane.closed() && statistics.end_reason.is_empty() {
                statistics.end_reason = "server-closed";
            }
            video.shutdown();
            let released = input.process(
                LocalInput::FocusLost,
                input_transport::timestamp(start.elapsed()),
            )?;
            if let Ok(mut info) = desktop::NETWORK_INFO.lock() {
                *info = None;
            }
            statistics.plane_summary = Some(plane.summary());
            let _ = plane.stop(&released.records);
            statistics.input_records = plane.input_sent();
            statistics.input_thinned = plane.input_thinned();
            statistics.dropped_datagrams = plane.dropped_datagrams();
            statistics.foreign_video_packets = plane.foreign_video_packets();
            result
        })();
        (
            statistics.udp_sent,
            statistics.udp_received,
            statistics.udp_rejected,
        ) = crate::udp_media::counters::snapshot();
        (statistics.udp_other_port, statistics.udp_foreign) = crate::udp_media::counters::sources();
        statistics.udp_network_down =
            crate::udp_media::counters::NETWORK_DOWN.load(Ordering::Relaxed);
        (statistics, result)
    });
    let window_result = desktop::run_waiting_cancellable(
        frames,
        input_tx,
        control_rx,
        Duration::from_secs(90),
        || stop.load(Ordering::Acquire) || cancelled.load(Ordering::Acquire),
    );
    stop.store(true, Ordering::Release);
    let (observed, worker_result) = worker
        .join()
        .map_err(|_| Error::Invalid("remote desktop worker failed"))?;
    *statistics = observed;
    if statistics.end_reason.is_empty() {
        statistics.end_reason = if cancelled.load(Ordering::Acquire) {
            "cancelled"
        } else if desktop::QUIT_REQUESTED.load(Ordering::Relaxed) {
            "quit"
        } else {
            "window-closed"
        };
    }
    worker_result?;
    window_result?;
    Ok(())
}
