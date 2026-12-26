use super::*;

pub enum LocalInput {
    /// A macOS virtual keycode (kVK_*); see `scancode`.
    Key {
        code: u16,
        pressed: bool,
    },
    Pointer {
        x: f32,
        y: f32,
        buttons: u8,
        width: usize,
        height: usize,
    },
    Scroll {
        horizontal: f32,
        vertical: f32,
    },
    /// The remote displays wanted, primary first: each display window's
    /// pixel size, placed as the windows lie on the Mac
    /// (`imaging::Arrangement`). The session asks the server for them.
    Displays {
        layout: Vec<crate::imaging::Display>,
    },
    /// The decoder rate to advertise (bytes/s): Network ▸ Bandwidth Limit,
    /// hidden windows, hotspots (`bandwidth_policy`).
    DecoderRate {
        bytes_per_second: u32,
    },
    FocusLost,
    Closed,
}
pub enum WindowControl {
    KeyboardRepeat {
        delay_ms: u16,
        interval_ms: u16,
    },
    /// The server's keyboard lock lights (`input_transport::LOCK_*`).
    KeyboardLocks(u8),
    /// The server has not been heard from for a while (true) or is back.
    Interrupted(bool),
    Status(&'static str),
    Cursor(crate::cursor::Update),
    InputReady(bool),
    /// Houdini's pane rectangles from the server side (offline Houdini demo).
    Panes(crate::gestures::PaneMap),
}
/// `PCOIP_TRACE`: what the server told the window (shapes as size, hotspot
/// and blankness, never their pixels).
pub(super) fn trace_control(control: &WindowControl) {
    if !crate::trace::enabled() {
        return;
    }
    match control {
        WindowControl::KeyboardRepeat { delay_ms, interval_ms } => {
            crate::trace::event("kbd_repeat", format_args!("delay={delay_ms} interval={interval_ms}"))
        }
        WindowControl::KeyboardLocks(locks) => crate::trace::event("kbd_locks", format_args!("0x{locks:02x}")),
        WindowControl::Interrupted(value) => crate::trace::event("interrupted", format_args!("{value}")),
        WindowControl::Status(value) => crate::trace::event("status", format_args!("{value}")),
        WindowControl::InputReady(value) => crate::trace::event("input_ready", format_args!("{value}")),
        WindowControl::Panes(_) => crate::trace::event("panes", format_args!("")),
        WindowControl::Cursor(crate::cursor::Update::Shape(None)) => crate::trace::event("cursor_shape", format_args!("default")),
        WindowControl::Cursor(crate::cursor::Update::Shape(Some(shape))) => {
            crate::trace::cursor_image(shape);
            crate::trace::event(
            "cursor_shape",
            format_args!(
                "{}x{} hot={},{} blank={} id={:016x}",
                shape.width,
                shape.height,
                shape.hotspot_x,
                shape.hotspot_y,
                shape.is_blank(),
                shape.fingerprint()
            ),
        )
        }
        WindowControl::Cursor(crate::cursor::Update::Visibility(visible)) => {
            crate::trace::event("cursor_visible", format_args!("{visible}"))
        }
        WindowControl::Cursor(crate::cursor::Update::Position { x, y }) => {
            crate::trace::event("cursor_pos", format_args!("{x},{y}"))
        }
    }
}
pub(super) fn emit(sender: &SyncSender<LocalInput>, event: LocalInput) -> Result<()> {
    match sender.try_send(event) {
        Ok(()) => {
            crate::trace::input();
            crate::lock_watch::input_sent();
            // The session worker sends it now, not after its socket wait.
            crate::udp_media::wake_worker();
            Ok(())
        }
        Err(TrySendError::Full(_)) => Err(Error::Invalid("input queue overflow")),
        // The worker has finished; the frame channel closes next and the owner
        // reports the worker's actual result. Not an error of the window.
        Err(TrySendError::Disconnected(_)) => Ok(()),
    }
}
/// Call on the macOS main thread. Overflow closes the session instead of silently
/// dropping key releases. Wire key/mouse mapping is performed by the session worker.
/// The newest decoded frame per display. A frame is the whole picture, so
/// only the latest matters: the producer never blocks and never loses the
/// last frame (a bounded queue that drops on overflow could leave a stale
/// picture on screen until the next change).
#[derive(Clone, Default)]
pub struct FrameMailbox(pub(super) std::sync::Arc<MailboxSlots>);
#[derive(Default)]
pub(super) struct MailboxSlots {
    pub(super) frames: std::sync::Mutex<[Option<(Frame, Instant)>; crate::imaging::MAX_DISPLAYS]>,
    /// Frames already drawn by `tracking_tick` while AppKit held the window
    /// loop; the loop still takes them (sizes, layout, Dock picture).
    pub(super) drawn: std::sync::Mutex<[Option<Frame>; crate::imaging::MAX_DISPLAYS]>,
    pub(super) closed: std::sync::atomic::AtomicBool,
    /// Time from `put` to the window taking the frame (latency audit).
    pub(super) pickup: std::sync::Mutex<Timing>,
    /// Window upload and draw of a new frame (latency audit).
    pub(super) upload: std::sync::Mutex<Timing>,
    /// Input event made → handed to the worker (latency audit 3).
    pub(super) input_wait: std::sync::Mutex<Timing>,
    /// Window loop passes over `STALL_AFTER` (AppKit's own loops, or
    /// slow work on the main thread), and pictures `tracking_tick` drew
    /// meanwhile: tell a frozen window apart from a slow network.
    pub(super) stalls: std::sync::Mutex<Timing>,
    pub(super) tracking_draws: std::sync::atomic::AtomicU64,
    /// Display reconfigurations asked for, by reason (`LayoutChange`, the
    /// initial request excluded).
    pub(super) layout_changes: std::sync::Mutex<[u32; 3]>,
    /// What the displays did, for the session log (`layout_events`): layout
    /// requests with the windows behind them, displays added and closed,
    /// and every change in a display's picture size.
    pub(super) events: std::sync::Mutex<Vec<String>>,
    /// What the pointer did (session log).
    pub(super) cursor: std::sync::Mutex<CursorStats>,
    /// Signalled by `put`, so the window wakes for a frame at once.
    pub(super) arrived: std::sync::Condvar,
    /// The window loop is waiting for events (`wait_for_events`): `put`
    /// posts an event to wake it.
    pub(super) waiting: std::sync::atomic::AtomicBool,
}
#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {
    pub(super) static NSDefaultRunLoopMode: Object;
}
#[link(name = "objc")]
unsafe extern "C" {
    pub(super) fn objc_autoreleasePoolPush() -> *mut std::ffi::c_void;
    pub(super) fn objc_autoreleasePoolPop(pool: *mut std::ffi::c_void);
}
/// An autorelease pool drained when dropped. The window loop never returns
/// to a run loop that would drain one, so everything AppKit autoreleased
/// there was kept: the live Dock icon's redraws alone grew the app to 10 GB
/// in 4 hours (29,404 CG images, 2026-11-05).
pub(super) struct AutoreleasePool(pub(super) *mut std::ffi::c_void);
impl AutoreleasePool {
    pub(super) fn new() -> Self {
        Self(unsafe { objc_autoreleasePoolPush() })
    }
}
impl Drop for AutoreleasePool {
    fn drop(&mut self) {
        unsafe { objc_autoreleasePoolPop(self.0) };
    }
}
/// `PCOIP_INPUT_PROBE=1` (offline self-test): post an F19 press and release
/// from another thread at random moments, stamped with the time they were
pub(super) fn post_wake_event() {
    unsafe {
        let pool = objc_autoreleasePoolPush();
        let make: unsafe extern "C" fn(Object, Object, usize, f64, f64, usize, f64, isize, Object, i16, isize, isize) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        const APPLICATION_DEFINED: usize = 15;
        let event = make(
            objc_getClass(c"NSEvent".as_ptr()),
            sel_registerName(c"otherEventWithType:location:modifierFlags:timestamp:windowNumber:context:subtype:data1:data2:".as_ptr()),
            APPLICATION_DEFINED,
            0.0,
            0.0,
            0,
            0.0,
            0,
            std::ptr::null_mut(),
            0,
            0,
            0,
        );
        if !event.is_null() {
            let post: unsafe extern "C" fn(Object, Object, Object, bool) = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            post(
                send_object(objc_getClass(c"NSApplication".as_ptr()), c"sharedApplication"),
                sel_registerName(c"postEvent:atStart:".as_ptr()),
                event,
                false,
            );
        }
        objc_autoreleasePoolPop(pool);
    }
}
/// Count, total and maximum of a measured delay.
#[derive(Debug, Default, Clone, Copy)]
pub struct Timing {
    pub count: u64,
    pub total: Duration,
    pub max: Duration,
    /// When the maximum happened.
    pub max_at: Option<Instant>,
}
impl Timing {
    pub fn add(&mut self, value: Duration) {
        self.count += 1;
        self.total += value;
        if value > self.max || self.max_at.is_none() {
            self.max = value;
            self.max_at = Some(Instant::now());
        }
    }
    /// `summary` plus when the maximum happened, in seconds after `start`.
    pub fn summary_from(&self, start: Instant) -> String {
        match self.max_at {
            Some(at) => format!("{} at {:.1}s", self.summary(), at.saturating_duration_since(start).as_secs_f64()),
            None => self.summary(),
        }
    }
    /// {"n", "avg_ms", "max_ms"} for the diagnostics log.
    pub fn summary(&self) -> String {
        let average = if self.count == 0 {
            0.0
        } else {
            self.total.as_secs_f64() * 1000.0 / self.count as f64
        };
        format!(
            "n={} avg={:.1}ms max={:.1}ms",
            self.count,
            average,
            self.max.as_secs_f64() * 1000.0
        )
    }
}
impl FrameMailbox {
    /// Replace the display's waiting frame; an unseen older one is superseded.
    /// The wait is timed from the first unseen frame, so the pickup time is
    /// how long the screen lagged behind new pictures (timing only the
    /// newest one hid a frozen window that kept receiving frames).
    pub fn put(&self, display: usize, frame: Frame) {
        if let Ok(mut frames) = self.0.frames.lock()
            && let Some(slot) = frames.get_mut(display)
        {
            let since = slot.as_ref().map_or_else(Instant::now, |(_, since)| *since);
            *slot = Some((frame, since));
        }
        self.0.arrived.notify_all();
        if self.0.waiting.swap(false, std::sync::atomic::Ordering::SeqCst) {
            post_wake_event();
        }
    }
    /// Sleep until a frame is waiting, an input (or any other) event is
    /// queued, or `timeout` passes. Keys, clicks and pointer moves start a
    /// pass at once instead of at the next 4 ms tick (about 2 ms sooner on
    /// average; latency audit 3, item 3). Must run on the main thread; the
    /// run loop runs meanwhile (timers, as during `window.update()`).
    pub(super) fn wait_for_events(&self, timeout: Duration) {
        use std::sync::atomic::Ordering::SeqCst;
        self.0.waiting.store(true, SeqCst);
        let idle = self.0.frames.lock().is_ok_and(|frames| frames.iter().all(Option::is_none));
        if idle {
            unsafe {
                let pool = objc_autoreleasePoolPush();
                let date: unsafe extern "C" fn(Object, Object, f64) -> Object =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let until = date(
                    objc_getClass(c"NSDate".as_ptr()),
                    sel_registerName(c"dateWithTimeIntervalSinceNow:".as_ptr()),
                    timeout.as_secs_f64(),
                );
                let next: unsafe extern "C" fn(Object, Object, u64, Object, Object, bool) -> Object =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                // Peek only: `window.update()` takes and handles the event.
                next(
                    send_object(objc_getClass(c"NSApplication".as_ptr()), c"sharedApplication"),
                    sel_registerName(c"nextEventMatchingMask:untilDate:inMode:dequeue:".as_ptr()),
                    u64::MAX,
                    until,
                    NSDefaultRunLoopMode,
                    false,
                );
                objc_autoreleasePoolPop(pool);
            }
        }
        self.0.waiting.store(false, SeqCst);
    }
    /// Sleep until a frame is waiting or `timeout` passes.
    pub(super) fn wait(&self, timeout: Duration) {
        if let Ok(frames) = self.0.frames.lock()
            && frames.iter().all(Option::is_none)
        {
            let _ = self.0.arrived.wait_timeout(frames, timeout);
        }
    }
    /// How long the oldest frame not yet shown has been waiting.
    pub(super) fn oldest_waiting(&self) -> Option<Duration> {
        let frames = self.0.frames.lock().ok()?;
        frames.iter().flatten().map(|(_, since)| since.elapsed()).max()
    }
    /// How long frames waited to be picked up by the window.
    pub fn pickup(&self) -> Timing {
        self.0.pickup.lock().map(|timing| *timing).unwrap_or_default()
    }
    /// Window loop stalls and pictures drawn during them, for the session
    /// log: "stalls[...] drawn_meanwhile=N".
    pub fn stalls(&self) -> String {
        let stalls = self.0.stalls.lock().map(|timing| *timing).unwrap_or_default();
        format!(
            "stalls[n={} max={:.0}ms] drawn_meanwhile={}",
            stalls.count,
            stalls.max.as_secs_f64() * 1000.0,
            self.0.tracking_draws.load(std::sync::atomic::Ordering::Relaxed)
        )
    }
    /// "layouts[displays=.. size=.. arrangement=..]" for the session log.
    pub fn layout_changes(&self) -> String {
        let [displays, size, arrangement] = self.0.layout_changes.lock().map(|counts| *counts).unwrap_or_default();
        format!("layouts[displays={displays} size={size} arrangement={arrangement}]")
    }
    pub(super) fn record_layout_change(&self, change: LayoutChange) {
        let slot = match change {
            LayoutChange::Initial => return,
            LayoutChange::Displays => 0,
            LayoutChange::Size => 1,
            LayoutChange::Arrangement => 2,
        };
        if let Ok(mut counts) = self.0.layout_changes.lock() {
            counts[slot] += 1;
        }
    }
    /// The display timeline: the first `EVENTS_KEPT_FIRST` entries and the
    /// most recent, `EVENTS_KEPT` in all.
    pub fn layout_events(&self) -> Vec<String> {
        self.0.events.lock().map(|events| events.clone()).unwrap_or_default()
    }
    pub(super) fn record_event(&self, event: String) {
        const EVENTS_KEPT: usize = 80;
        const EVENTS_KEPT_FIRST: usize = 20;
        if let Ok(mut events) = self.0.events.lock() {
            if events.len() >= EVENTS_KEPT {
                events.remove(EVENTS_KEPT_FIRST);
            }
            events.push(event);
        }
    }
    pub(super) fn record_stall(&self, pass: Duration) {
        if let Ok(mut stalls) = self.0.stalls.lock() {
            stalls.add(pass);
        }
    }
    /// How long the windows took to upload and draw new frames.
    pub fn upload(&self) -> Timing {
        self.0.upload.lock().map(|timing| *timing).unwrap_or_default()
    }
    /// What the pointer did, as last recorded by the window.
    pub fn cursor(&self) -> CursorStats {
        self.0.cursor.lock().map(|stats| *stats).unwrap_or_default()
    }
    pub(super) fn record_cursor(&self, stats: CursorStats) {
        if let Ok(mut cursor) = self.0.cursor.lock() {
            *cursor = stats;
        }
    }
    /// Keys, clicks and scrolls: macOS made the event → the window loop
    /// handed it to the session worker (`input_wait[...]`).
    pub fn input_wait(&self) -> Timing {
        self.0.input_wait.lock().map(|timing| *timing).unwrap_or_default()
    }
    pub(super) fn record_input_wait(&self, elapsed: Duration) {
        if let Ok(mut wait) = self.0.input_wait.lock() {
            wait.add(elapsed);
        }
    }
    pub(super) fn record_upload(&self, elapsed: Duration) {
        if let Ok(mut upload) = self.0.upload.lock() {
            upload.add(elapsed);
        }
    }
    /// No more frames will arrive (the producer ended).
    pub fn close(&self) {
        self.0
            .closed
            .store(true, std::sync::atomic::Ordering::Release);
    }
    /// Waiting frames as (display, frame, already drawn by `tracking_tick`).
    pub(super) fn take(&self) -> (Vec<(usize, Frame, bool)>, bool) {
        // Read `closed` first so a frame put just before closing is still seen.
        let closed = self.0.closed.load(std::sync::atomic::Ordering::Acquire);
        let frames = self
            .0
            .frames
            .lock()
            .map(|mut frames| {
                frames
                    .iter_mut()
                    .enumerate()
                    .filter_map(|(display, slot)| slot.take().map(|frame| (display, frame)))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if let Ok(mut pickup) = self.0.pickup.lock() {
            for (_, (_, put)) in &frames {
                pickup.add(put.elapsed());
            }
        }
        let mut frames: Vec<(usize, Frame, bool)> =
            frames.into_iter().map(|(display, (frame, _))| (display, frame, false)).collect();
        // Frames drawn during an AppKit loop, unless a newer one arrived.
        if let Ok(mut drawn) = self.0.drawn.lock() {
            for (display, slot) in drawn.iter_mut().enumerate() {
                if let Some(frame) = slot.take()
                    && !frames.iter().any(|(newer, ..)| *newer == display)
                {
                    frames.push((display, frame, true));
                }
            }
        }
        (frames, closed)
    }
    /// Take `display`'s waiting frame for drawing outside the window loop
    /// (`tracking_tick`); hand it back with `drawn` afterwards.
    pub(super) fn take_for_tracking(&self, display: usize) -> Option<Frame> {
        let (frame, put) = self.0.frames.lock().ok()?.get_mut(display)?.take()?;
        if let Ok(mut pickup) = self.0.pickup.lock() {
            pickup.add(put.elapsed());
        }
        Some(frame)
    }
    /// A frame `tracking_tick` has drawn, for the window loop to take.
    pub(super) fn drawn(&self, display: usize, frame: Frame) {
        if let Ok(mut drawn) = self.0.drawn.lock()
            && let Some(slot) = drawn.get_mut(display)
        {
            *slot = Some(frame);
        }
    }
}
/// Pictures keep moving while AppKit runs a loop of its own: a live resize,
/// a window drag by the title bar, an open menu. The window loop is stuck in
/// `window.update()` until the mouse is released (the 2026-10-11 16:40
/// Closes the mailbox when dropped (the producer's thread ends).
pub struct CloseOnDrop(pub FrameMailbox);
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}
/// Decoded pictures for the windows.
pub enum FrameSource {
    /// One display (offline video tests).
    Channel(Receiver<Frame>),
    /// The newest frame per display (live sessions, offline desktop).
    Mailbox(FrameMailbox),
}
impl From<Receiver<Frame>> for FrameSource {
    fn from(receiver: Receiver<Frame>) -> Self {
        Self::Channel(receiver)
    }
}
impl From<FrameMailbox> for FrameSource {
    fn from(mailbox: FrameMailbox) -> Self {
        Self::Mailbox(mailbox)
    }
}
impl FrameSource {
    /// Frames waiting per display, and whether the producer has ended.
    pub(super) fn poll(&self) -> (Vec<(usize, Frame, bool)>, bool) {
        match self {
            Self::Channel(receiver) => {
                let mut frames = Vec::new();
                loop {
                    match receiver.try_recv() {
                        Ok(frame) => frames.push((0, frame, false)),
                        Err(TryRecvError::Empty) => return (frames, false),
                        Err(TryRecvError::Disconnected) => return (frames, true),
                    }
                }
            }
            Self::Mailbox(mailbox) => mailbox.take(),
        }
    }
}
