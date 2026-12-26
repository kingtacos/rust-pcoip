use super::*;

// Keyboard by macOS virtual keycode. minifb's macOS key table maps backtick,
// the ISO key and the keypad operators to Unknown and folds keypad Enter into
// Return, so an NSEvent local monitor records raw key events instead and
// `scancode` maps them with the official client's table.
pub(super) const KEY_DOWN: usize = 10;
pub(super) const KEY_UP: usize = 11;
pub(super) const FLAGS_CHANGED: usize = 12;
pub(super) const CAPS_LOCK: u16 = 0x39;
/// Block literal layout from clang's Block ABI, so the NSEvent handler can be
/// passed without an Objective-C compiler. A global block (no captures) is
/// never copied or freed.
#[repr(C)]
pub(super) struct BlockDescriptor {
    pub(super) reserved: usize,
    pub(super) size: usize,
}
#[repr(C)]
pub(super) struct HandlerBlock {
    pub(super) isa: *const std::ffi::c_void,
    pub(super) flags: i32,
    pub(super) reserved: i32,
    pub(super) invoke: unsafe extern "C" fn(*const HandlerBlock, Object) -> Object,
    pub(super) descriptor: &'static BlockDescriptor,
}
unsafe impl Sync for HandlerBlock {}
unsafe extern "C" {
    pub(super) static _NSConcreteGlobalBlock: [usize; 32];
}
pub(super) static KEY_HANDLER: HandlerBlock = HandlerBlock {
    isa: (&raw const _NSConcreteGlobalBlock).cast(),
    flags: 1 << 28, // BLOCK_IS_GLOBAL
    reserved: 0,
    invoke: key_event_handler,
    descriptor: &BlockDescriptor {
        reserved: 0,
        size: std::mem::size_of::<HandlerBlock>(),
    },
};
pub(super) const SCROLL_WHEEL: usize = 22;
pub(super) const MAGNIFY: usize = 30;
pub(super) const LEFT_MOUSE_DOWN: usize = 1;
pub(super) const OTHER_MOUSE_DOWN: usize = 25;
pub(super) const OTHER_MOUSE_UP: usize = 26;
#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    pub(super) fn CGEventGetIntegerValueField(event: *const std::ffi::c_void, field: u32) -> i64;
}
/// A scroll in the official client's units: Qt's angle delta, 120 per wheel
/// notch, as its bundled Qt 6.11 (libqcocoa `scrollWheel:`) computes it —
/// precise deltas at 2 per point; a notched wheel event as one notch whatever
/// macOS's acceleration (delta × 10000, clamped to ±120). The client then
/// sends a notch per 120 (PCoIPClient 0x10047e2fc).
pub(super) fn wheel_units(precise: bool, delta: f64, scrolling_delta: f64) -> f32 {
    if precise {
        (scrolling_delta * 2.0).trunc() as f32
    } else {
        (delta * 10000.0).trunc().clamp(-120.0, 120.0) as f32
    }
}
/// A mouse's sideways-only scroll in points (a notched wheel at Qt's 20 per
/// line), which pans sideways over a Houdini pane.
pub(super) fn sideways_points(precise: bool, dx: f64, dy: f64) -> Option<f64> {
    (dy == 0.0 && dx != 0.0).then(|| if precise { dx } else { dx * 20.0 })
}
/// A mouse wheel re-posted by a utility (Logi Options+ for the MX Master):
/// precise deltas but no gesture phase, one event per wheel step (several
/// steps merged, with acceleration, when spun fast). Counted as one notch per
/// event, as a notched wheel is: at the official client's 2 units per point a
/// slow step was a fifth of a notch and felt eaten (user, 2026-10-12); at one
/// notch per macOS line a fast spin ran away.
pub(super) fn posted_wheel_step(precise: bool, posting_process: i64, phase: u64, momentum: u64) -> bool {
    precise && posting_process > 0 && phase == 0 && momentum == 0
}
/// kCGEventSourceUnixProcessID: the process that posted an event, 0 for
/// input straight from the HID system.
pub(super) const EVENT_SOURCE_PROCESS: u32 = 41;
/// Only the trackpad makes gestures: its scrolls have precise deltas and
/// come from the HID system. Logi Options+ posts the MX Master's wheels
/// itself, with precise deltas, and its smooth thumb wheel even with gesture
/// phases (measured 2026-10-12); those stay wheel scrolling.
pub(super) fn trackpad_scroll(precise: bool, posting_process: i64) -> bool {
    precise && posting_process == 0
}
/// A scroll or pinch as the monitor saw it, for the window it went to.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct ScrollEvent {
    /// NSWindow pointer (0: none).
    pub(super) window: usize,
    /// Wheel amount in the official client's units, zero for a pinch.
    pub(super) units: (f32, f32),
    /// Gesture form (a trackpad scroll or pinch, or a mouse's sideways
    /// turn), for gestures per pane.
    pub(super) trackpad: Option<crate::gestures::Trackpad>,
}
thread_local! {
    /// Per desktop window (NSWindow pointer): the height in points of the
    /// strip at its top that moves the window while the title bar is hidden
    /// (0: none). Written by the window loop, read by the event monitor.
    pub(super) static DRAG_STRIPS: std::cell::RefCell<Vec<(usize, f64)>> = const { std::cell::RefCell::new(Vec::new()) };
    /// A left press in a window's drag strip, held back from the desktop until
    /// it is a click, a drag on the desktop, or a hold that moves the window.
    pub(super) static STRIP_PRESS: std::cell::RefCell<Option<StripPress>> = const { std::cell::RefCell::new(None) };
    /// Set while a held-back press is handed to its window, so the monitor
    /// lets it through.
    pub(super) static STRIP_REPLAY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Filled by the monitor during `window.update()` on the main thread.
    pub(super) static KEY_EVENTS: std::cell::RefCell<Vec<(u16, bool)>> = const { std::cell::RefCell::new(Vec::new()) };
    /// Every scroll and pinch in arrival order. minifb keeps only the last
    /// scroll of a pass (Logi Options+ sends wheel events 2–5 ms apart).
    pub(super) static SCROLL_EVENTS: std::cell::RefCell<Vec<ScrollEvent>> = const { std::cell::RefCell::new(Vec::new()) };
    /// The window (NSWindow pointer) the middle button is held in, 0 when
    /// up: minifb's macOS backend has no otherMouse handlers, so the
    /// middle button never reached its state.
    pub(super) static MIDDLE_PRESS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
/// Turned off by the offline desktop, which must not reach the network.
pub static HOUDINI_PANES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
/// The pane map, refreshed in the background (IDEAS.md G1): from
/// `PCOIP_PANE_MAP_FILE` (tests), else from studio Houdini through the bundled
/// `houdini_context.py` and the Session Tools' Python, every 5 s (30 s while
/// the bridge is offline). The thread ends with the window.
pub(super) struct PaneFeed {
    pub(super) maps: std::sync::mpsc::Receiver<crate::gestures::PaneMap>,
    /// Cleared when the window closes; the fetcher thread then stops.
    pub(super) alive: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl Drop for PaneFeed {
    fn drop(&mut self) {
        self.alive.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}
/// `scripts/houdini_context.py` and the Session Tools Python that runs it
/// (its own client talks to Houdini). None offline or when either is missing.
pub(super) struct HoudiniHelper {
    pub(super) python: std::path::PathBuf,
    pub(super) helper: std::path::PathBuf,
    pub(super) tools: std::path::PathBuf,
}
impl HoudiniHelper {
    pub(super) fn find() -> Option<Self> {
        if !HOUDINI_PANES.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        // Beside the binary, or in Rust PCoIP.app's Resources when this is
        // the desktop app nested in it (Contents/Helpers).
        let exe = std::env::current_exe().ok()?;
        let helper = [
            exe.with_file_name("houdini_context.py"),
            // Rust PCoIP.app itself (app mode, 2026-10-29).
            exe.parent()?.join("../Resources/houdini_context.py"),
            exe.parent()?.join("../../../../Resources/houdini_context.py"),
        ]
        .into_iter()
        .find(|path| path.exists())?;
        let tools = std::env::var_os("HOUDINI_SESSION_TOOLS").map(std::path::PathBuf::from).or_else(|| {
            std::env::var_os("HOME").map(|home| std::path::Path::new(&home).join("Documents/Codex/Houdini-Session-Tools"))
        })?;
        let python = tools.join(".venv/bin/python");
        (helper.exists() && python.exists()).then_some(Self { python, helper, tools })
    }
    /// Run one helper command against the studio Houdini; its JSON line.
    pub(super) fn run(&self, command: &str) -> Option<String> {
        let output = std::process::Command::new(&self.python)
            .arg("-I")
            .arg(&self.helper)
            .args([command, "--connection", "studio"])
            .env("HOUDINI_SESSION_TOOLS", &self.tools)
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }
}
/// Displays ▸ Keep Houdini on Screen (IDEAS.md I10): after the remote
/// displays change, Linux leaves windows where they were, and Houdini's main
/// window was seen almost entirely off screen. Once the new layout has had
/// `ONSCREEN_DELAY` to take effect, the helper asks the studio Houdini
/// (read-only) whether any of its windows is mostly off screen and moves only
/// those back. Off unless turned on; kept in `.../keep-houdini-on-screen`.
pub(super) static KEEP_HOUDINI_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static KEEP_HOUDINI_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn keep_houdini_clicked(_: Object, _: Object, _: Object) {
    KEEP_HOUDINI_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
pub(super) const ONSCREEN_DELAY: Duration = Duration::from_secs(3);
/// One check at a time; a display change during a check is caught by the
/// next one.
pub(super) static ONSCREEN_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) fn keep_houdini_on_screen(log: bool) {
    if ONSCREEN_RUNNING.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let Some(helper) = HoudiniHelper::find() else {
        ONSCREEN_RUNNING.store(false, std::sync::atomic::Ordering::Release);
        return;
    };
    std::thread::spawn(move || {
        let reply = helper.run("onscreen").unwrap_or_default();
        if log {
            eprintln!("[window] keep Houdini on screen: {reply}");
        }
        ONSCREEN_RUNNING.store(false, std::sync::atomic::Ordering::Release);
    });
}
pub(super) fn spawn_pane_map_fetcher() -> Option<PaneFeed> {
    let (sender, receiver) = std::sync::mpsc::channel();
    let alive = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    if let Ok(path) = std::env::var("PCOIP_PANE_MAP_FILE") {
        let map = std::fs::read_to_string(path).ok().and_then(|text| crate::gestures::PaneMap::parse(&text))?;
        sender.send(map).ok()?;
        return Some(PaneFeed { maps: receiver, alive });
    }
    let helper = HoudiniHelper::find()?;
    let running = alive.clone();
    std::thread::spawn(move || {
        while running.load(std::sync::atomic::Ordering::Relaxed) {
            let map = helper.run("panes").and_then(|reply| crate::gestures::PaneMap::parse(&reply));
            let wait = match map {
                Some(map) => {
                    if sender.send(map).is_err() {
                        return;
                    }
                    5
                }
                None => 30,
            };
            for _ in 0..wait * 4 {
                std::thread::sleep(Duration::from_millis(250));
                if !running.load(std::sync::atomic::Ordering::Relaxed) {
                    return; // The window is gone: stop polling Houdini.
                }
            }
        }
    });
    Some(PaneFeed {
        maps: receiver,
        alive,
    })
}
/// Device-dependent modifier bits (NX_DEVICE*KEYMASK) for each modifier key.
pub(super) fn modifier_mask(mac_keycode: u16) -> Option<usize> {
    Some(match mac_keycode {
        0x3b => 0x0001, // Control
        0x38 => 0x0002, // Shift
        0x3c => 0x0004, // right Shift
        0x37 => 0x0008, // Command
        0x36 => 0x0010, // right Command
        0x3a => 0x0020, // Option
        0x3d => 0x0040, // right Option
        0x3e => 0x2000, // right Control
        _ => return None,
    })
}
/// Key transitions for one macOS key event. Auto-repeat key-downs are dropped
/// (`AutoRepeat` repeats at the server's timing). Modifier state is read from
/// the device-dependent flags, so a missed event cannot invert a modifier;
/// macOS reports Caps Lock once per toggle, which becomes a full tap.
pub(super) fn key_transitions(kind: usize, mac_keycode: u16, flags: usize, repeat: bool) -> Vec<(u16, bool)> {
    match kind {
        KEY_DOWN if !repeat => vec![(mac_keycode, true)],
        KEY_UP => vec![(mac_keycode, false)],
        FLAGS_CHANGED if mac_keycode == CAPS_LOCK => vec![(CAPS_LOCK, true), (CAPS_LOCK, false)],
        FLAGS_CHANGED => modifier_mask(mac_keycode)
            .map(|mask| vec![(mac_keycode, flags & mask != 0)])
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}
thread_local! {
    /// NSEvent timestamp (seconds of system uptime) of the oldest key, click
    /// or scroll the window loop has not handled yet (`input_wait[...]`).
    static INPUT_SINCE: std::cell::Cell<Option<f64>> = const { std::cell::Cell::new(None) };
}
/// Seconds since the oldest unhandled input event was made, then forget it.
pub(super) fn take_input_age() -> Option<Duration> {
    let since = INPUT_SINCE.try_with(std::cell::Cell::take).ok().flatten()?;
    let now: f64 = unsafe {
        let uptime: unsafe extern "C" fn(Object, Object) -> f64 = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        uptime(
            send_object(objc_getClass(c"NSProcessInfo".as_ptr()), c"processInfo"),
            sel_registerName(c"systemUptime".as_ptr()),
        )
    };
    Some(Duration::from_secs_f64((now - since).max(0.0)))
}
unsafe extern "C" fn key_event_handler(_: *const HandlerBlock, event: Object) -> Object {
    unsafe {
        let integer: unsafe extern "C" fn(Object, Object) -> usize =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        {
            let float: unsafe extern "C" fn(Object, Object) -> f64 = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let made = float(event, sel_registerName(c"timestamp".as_ptr()));
            // Events made in the app without a time (timestamp 0) are not timed.
            let _ = INPUT_SINCE.try_with(|since| {
                if since.get().is_none() && made > 0.0 {
                    since.set(Some(made));
                }
            });
        }
        let short: unsafe extern "C" fn(Object, Object) -> u16 =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let kind = integer(event, sel_registerName(c"type".as_ptr()));
        if matches!(kind, 1 | 2 | 3 | 4 | 5 | 6 | 7) {
            let win = send_object(event, c"window");
            let loc_fn: unsafe extern "C" fn(Object, Object) -> NsPair =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let loc = loc_fn(event, sel_registerName(c"locationInWindow".as_ptr()));
            let flags = integer(event, sel_registerName(c"modifierFlags".as_ptr()));
            if crate::claude_drawer::handle_mouse_event(
                event,
                win,
                kind as isize,
                crate::claude_drawer::NsPair(loc.0, loc.1),
                flags as isize,
            ) {
                return std::ptr::null_mut();
            }
            if kind != LEFT_MOUSE_DOWN {
                return event;
            }
        }
        if kind == LEFT_MOUSE_DOWN {
            if STRIP_REPLAY.try_with(std::cell::Cell::get).unwrap_or(false) {
                return event;
            }
            return strip_mouse_down(event);
        }
        // Mouse events (keyCode would raise on them).
        if kind == OTHER_MOUSE_DOWN || kind == OTHER_MOUSE_UP {
            if integer(event, sel_registerName(c"buttonNumber".as_ptr())) == 2 {
                let window = if kind == OTHER_MOUSE_DOWN { send_object(event, c"window") as usize } else { 0 };
                let _ = MIDDLE_PRESS.try_with(|press| press.set(window));
            }
            return event;
        }
        if kind == SCROLL_WHEEL || kind == MAGNIFY {
            let float: unsafe extern "C" fn(Object, Object) -> f64 =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let window = send_object(event, c"window") as usize;
            let scroll = if kind == MAGNIFY {
                ScrollEvent {
                    window,
                    units: (0.0, 0.0),
                    trackpad: Some(crate::gestures::Trackpad::Magnify {
                        amount: float(event, sel_registerName(c"magnification".as_ptr())),
                        phase: integer(event, sel_registerName(c"phase".as_ptr())) as u64,
                    }),
                }
            } else {
                let cg = send_object(event, c"CGEvent");
                // An event made inside the app has no CGEvent: not the trackpad.
                let posting = if cg.is_null() { -1 } else { CGEventGetIntegerValueField(cg, EVENT_SOURCE_PROCESS) };
                let precise = send_bool(event, c"hasPreciseScrollingDeltas");
                let read = |selector: &std::ffi::CStr| float(event, sel_registerName(selector.as_ptr()));
                let (dx, dy) = (read(c"scrollingDeltaX"), read(c"scrollingDeltaY"));
                let phase = integer(event, sel_registerName(c"phase".as_ptr())) as u64;
                let momentum = integer(event, sel_registerName(c"momentumPhase".as_ptr())) as u64;
                let loc_fn: unsafe extern "C" fn(Object, Object) -> NsPair =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let loc = loc_fn(event, sel_registerName(c"locationInWindow".as_ptr()));
                if crate::claude_drawer::handle_scroll(
                    window as Object,
                    crate::claude_drawer::NsPair(loc.0, loc.1),
                    dx,
                    dy,
                    precise,
                    momentum,
                ) {
                    return std::ptr::null_mut();
                }
                let notched = posted_wheel_step(precise, posting, phase, momentum);
                let trackpad = if trackpad_scroll(precise, posting) {
                    Some(crate::gestures::Trackpad::Scroll { dx, dy, phase, momentum })
                } else {
                    sideways_points(precise, dx, dy).map(|dx| crate::gestures::Trackpad::Side { dx })
                };
                ScrollEvent {
                    window,
                    units: (
                        wheel_units(precise && !notched, read(c"deltaX"), dx),
                        wheel_units(precise && !notched, read(c"deltaY"), dy),
                    ),
                    trackpad,
                }
            };
            let _ = SCROLL_EVENTS.try_with(|events| {
                if let Ok(mut events) = events.try_borrow_mut() {
                    events.push(scroll);
                }
            });
            return event;
        }
        let code = short(event, sel_registerName(c"keyCode".as_ptr()));
        // isARepeat raises on flagsChanged events; ask only key-downs.
        let repeat = kind == KEY_DOWN && send_bool(event, c"isARepeat");
        let flags = integer(event, sel_registerName(c"modifierFlags".as_ptr()));
        if crate::claude_drawer::handle_key_event(event, kind as isize, code, flags as isize, repeat) {
            return std::ptr::null_mut();
        }
        if is_type_clipboard_shortcut(kind, code, flags) {
            TYPE_CLIPBOARD.store(true, std::sync::atomic::Ordering::Relaxed);
            // Swallowed: V never reaches the remote; ⌥ and ⌘ are released
            // before typing starts.
            return std::ptr::null_mut();
        }
        let transitions = key_transitions(kind, code, flags, repeat);
        let _ = KEY_EVENTS.try_with(|events| {
            if let Ok(mut events) = events.try_borrow_mut() {
                events.extend(transitions);
            }
        });
    }
    // Pass the event on; minifb and the menu still see it.
    event
}
/// A click in a window's drag strip moves the window (the remote desktop
/// never sees it); any other click passes on.
pub(super) unsafe fn strip_mouse_down(event: Object) -> Object {
    unsafe {
        let window = send_object(event, c"window");
        let strip = DRAG_STRIPS
            .try_with(|strips| {
                strips.try_borrow().ok().and_then(|strips| {
                    strips.iter().find(|(handle, _)| *handle == window as usize).map(|(_, height)| *height)
                })
            })
            .ok()
            .flatten()
            .unwrap_or(0.0);
        if window.is_null() || strip <= 0.0 {
            return event;
        }
        let point: unsafe extern "C" fn(Object, Object) -> NsPair =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let rect: unsafe extern "C" fn(Object, Object) -> NsRect =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        // Window coordinates run up from the bottom of the frame; the
        // full-size content view covers the whole frame.
        let location = point(event, sel_registerName(c"locationInWindow".as_ptr()));
        let frame = rect(window, sel_registerName(c"frame".as_ptr()));
        // macOS's own resize zones (the top edge, both top corners) stay
        // AppKit's: the strip used to swallow them.
        if !strip_claims(location, NsPair(frame.width, frame.height), strip) || in_resize_zone(window, location) {
            return event;
        }
        // Held back (the desktop never sees it yet); the window loop decides.
        // A click on an inactive window still brings it forward.
        if !send_bool(window, c"isKeyWindow") {
            let set_object: unsafe extern "C" fn(Object, Object, Object) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            set_object(window, sel_registerName(c"makeKeyAndOrderFront:".as_ptr()), std::ptr::null_mut());
        }
        let press = StripPress {
            window: window as usize,
            event: send_object(event, c"retain") as usize,
            mouse: global_mouse(),
            at: Instant::now(),
        };
        let _ = STRIP_PRESS.try_with(|slot| {
            if let Ok(mut slot) = slot.try_borrow_mut() {
                if let Some(old) = slot.replace(press) {
                    old.release();
                }
            }
        });
        std::ptr::null_mut()
    }
}
/// The installed NSEvent local monitor; removed on drop.
pub(super) struct KeyMonitor(pub(super) Object);
impl KeyMonitor {
    pub(super) fn install() -> Option<Self> {
        let mask: u64 = (1 << LEFT_MOUSE_DOWN)
            | (1 << 2) // LEFT_MOUSE_UP
            | (1 << 3) // RIGHT_MOUSE_DOWN
            | (1 << 4) // RIGHT_MOUSE_UP
            | (1 << 5) // MOUSE_MOVED
            | (1 << 6) // LEFT_MOUSE_DRAGGED
            | (1 << 7) // RIGHT_MOUSE_DRAGGED
            | (1 << OTHER_MOUSE_DOWN)
            | (1 << OTHER_MOUSE_UP)
            | (1 << KEY_DOWN)
            | (1 << KEY_UP)
            | (1 << FLAGS_CHANGED)
            | (1 << SCROLL_WHEEL)
            | (1 << MAGNIFY);
        let monitor = unsafe {
            let add: unsafe extern "C" fn(Object, Object, u64, *const HandlerBlock) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            add(
                objc_getClass(c"NSEvent".as_ptr()),
                sel_registerName(c"addLocalMonitorForEventsMatchingMask:handler:".as_ptr()),
                mask,
                &KEY_HANDLER,
            )
        };
        if monitor.is_null() {
            return None;
        }
        Some(Self(unsafe { send_object(monitor, c"retain") }))
    }
    /// Transitions recorded since the last call.
    pub(super) fn take(&self) -> Vec<(u16, bool)> {
        KEY_EVENTS.with(|events| std::mem::take(&mut *events.borrow_mut()))
    }
}
impl Drop for KeyMonitor {
    fn drop(&mut self) {
        unsafe {
            let remove: unsafe extern "C" fn(Object, Object, Object) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            remove(
                objc_getClass(c"NSEvent".as_ptr()),
                sel_registerName(c"removeMonitor:".as_ptr()),
                self.0,
            );
            send_object(self.0, c"release");
        }
        let _ = self.take();
    }
}
unsafe extern "C" {
    pub(super) fn objc_allocateClassPair(
        superclass: Object,
        name: *const std::ffi::c_char,
        extra: usize,
    ) -> Object;
    pub(super) fn objc_registerClassPair(class: Object);
    pub(super) fn class_addMethod(
        class: Object,
        selector: Object,
        implementation: *const std::ffi::c_void,
        types: *const std::ffi::c_char,
    ) -> bool;
    pub(super) fn object_getClass(object: Object) -> Object;
}
/// Set by ⌥⌘V or Keyboard ▸ Type Clipboard Text.
pub(super) static TYPE_CLIPBOARD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) extern "C" fn type_clipboard_clicked(_: Object, _: Object, _: Object) {
    TYPE_CLIPBOARD.store(true, std::sync::atomic::Ordering::Relaxed);
}
/// Keyboard ▸ Unlock Workstation Automatically and ▸ Learn Lock Screen (`lock_watch`).
pub(super) static AUTO_UNLOCK_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) static AUTO_UNLOCK_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) extern "C" fn auto_unlock_clicked(_: Object, _: Object, _: Object) {
    AUTO_UNLOCK_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
pub(super) static LEARN_LOCK_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) extern "C" fn learn_lock_clicked(_: Object, _: Object, _: Object) {
    LEARN_LOCK_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
pub(super) const COMMAND_FLAG: usize = 1 << 20;
pub(super) const OPTION_FLAG: usize = 1 << 19;
pub(super) const CONTROL_FLAG: usize = 1 << 18;
pub(super) const SHIFT_FLAG: usize = 1 << 17;
/// ⌥⌘V (no Control or Shift) key-down.
pub(super) fn is_type_clipboard_shortcut(kind: usize, mac_keycode: u16, flags: usize) -> bool {
    kind == KEY_DOWN
        && mac_keycode == 0x09
        && flags & (COMMAND_FLAG | OPTION_FLAG | CONTROL_FLAG | SHIFT_FLAG)
            == COMMAND_FLAG | OPTION_FLAG
}
pub(super) static MAC_SHORTCUTS_CLICKED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
pub(super) static DRAWER_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn claude_drawer_clicked(_: Object, _: Object, _: Object) {
    crate::claude_drawer::request_toggle();
}
pub(super) extern "C" fn claude_capture_clicked(_: Object, _: Object, _: Object) {
    crate::claude_drawer::request_capture();
}
pub(super) extern "C" fn shotgrid_overlay_clicked(_: Object, _: Object, _: Object) {
    crate::shotgrid_overlay::toggle();
}
pub(super) extern "C" fn mac_shortcuts_clicked(_: Object, _: Object, _: Object) {
    MAC_SHORTCUTS_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
/// Keyboard ▸ Mac Shortcuts: Command acts as Control on the remote desktop
/// (⌘C/⌘V/⌘Z work on Linux and Windows desktops) and Control becomes the
/// Super/Windows key. In this mode ⌘Q and ⌘H also go to the remote instead
/// of quitting or hiding the session window. The choice is remembered in
/// `~/Library/Application Support/Rust PCoIP/keyboard-shortcuts`.
pub(super) struct MacShortcuts {
    pub(super) enabled: bool,
    pub(super) item: Object,
}
impl MacShortcuts {
    pub(super) fn preference() -> Option<std::path::PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(
            std::path::Path::new(&home)
                .join("Library/Application Support/Rust PCoIP/keyboard-shortcuts"),
        )
    }
    pub(super) fn install() -> Self {
        let enabled = Self::preference()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .is_some_and(|value| value.trim() == "mac");
        let item = unsafe { Self::menu() };
        let shortcuts = Self { enabled, item };
        shortcuts.apply();
        shortcuts
    }
    /// A Keyboard menu with one item whose action sets `MAC_SHORTCUTS_CLICKED`
    /// (minifb's own menus would become the Window menu).
    pub(super) unsafe fn menu() -> Object {
        static INSTALLED: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *INSTALLED.get_or_init(|| unsafe {
            static CLASS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            let class = *CLASS.get_or_init(|| {
                let class = objc_allocateClassPair(
                    objc_getClass(c"NSObject".as_ptr()),
                    c"RustPCoIPMenuTarget".as_ptr(),
                    0,
                );
                class_addMethod(
                    class,
                    sel_registerName(c"toggleMacShortcuts:".as_ptr()),
                    mac_shortcuts_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"typeClipboard:".as_ptr()),
                    type_clipboard_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"toggleAutoUnlock:".as_ptr()),
                    auto_unlock_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"learnLockScreen:".as_ptr()),
                    learn_lock_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"toggleClaudeDrawer:".as_ptr()),
                    claude_drawer_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"captureToClaude:".as_ptr()),
                    claude_capture_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"toggleShotGridOverlay:".as_ptr()),
                    shotgrid_overlay_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"addDisplay:".as_ptr()),
                    add_display_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"togglePrediction:".as_ptr()),
                    prediction_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"toggleSwipeTumbles:".as_ptr()),
                    swipe_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"toggleHardwareDecoding:".as_ptr()),
                    hardware_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"toggleLowLatencyWindow:".as_ptr()),
                    low_latency_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"toggleFillFullscreen:".as_ptr()),
                    fill_fullscreen_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"toggleDragStrip:".as_ptr()),
                    strip_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"toggleOnTop:".as_ptr()),
                    on_top_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"toggleLiveDock:".as_ptr()),
                    dock_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"showPointer:".as_ptr()),
                    show_pointer_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"toggleKeepHoudini:".as_ptr()),
                    keep_houdini_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"setDesktopSize:".as_ptr()),
                    size_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                class_addMethod(
                    class,
                    sel_registerName(c"setSharpness:".as_ptr()),
                    sharpness_clicked as *const std::ffi::c_void,
                    c"v@:@".as_ptr(),
                );
                for (name, function) in [
                    (c"refreshNetwork:", refresh_network as extern "C" fn(Object, Object, Object)),
                    (c"networkInfo:", network_info_clicked),
                    (c"copyNetworkDetails:", copy_network),
                    (c"setBandwidth:", bandwidth_clicked),
                    (c"togglePauseHidden:", pause_hidden_clicked),
                    (c"togglePlaySound:", play_sound_clicked),
                    (c"toggleMicrophone:", microphone_clicked),
                    (c"toggleUncompressedAudio:", uncompressed_audio_clicked),
                    (c"toggleMcpBridge:", mcp_bridge_clicked),
                ] {
                    class_addMethod(class, sel_registerName(name.as_ptr()), function as *const std::ffi::c_void, c"v@:@".as_ptr());
                }
                objc_registerClassPair(class);
                class as usize
            }) as Object;
            let target = send_object(send_object(class, c"alloc"), c"init");
            let string: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let text = |value: &std::ffi::CStr| {
                string(
                    objc_getClass(c"NSString".as_ptr()),
                    sel_registerName(c"stringWithUTF8String:".as_ptr()),
                    value.as_ptr(),
                )
            };
            let init_menu: unsafe extern "C" fn(Object, Object, Object) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let init_item: unsafe extern "C" fn(Object, Object, Object, Object, Object) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let set: unsafe extern "C" fn(Object, Object, Object) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let menu = init_menu(
                send_object(objc_getClass(c"NSMenu".as_ptr()), c"alloc"),
                sel_registerName(c"initWithTitle:".as_ptr()),
                text(c"Keyboard"),
            );
            let item = init_item(
                send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                text(c"Mac Shortcuts (\u{2318} acts as Ctrl)"),
                sel_registerName(c"toggleMacShortcuts:".as_ptr()),
                text(c""),
            );
            set(item, sel_registerName(c"setTarget:".as_ptr()), target);
            set(menu, sel_registerName(c"addItem:".as_ptr()), item);
            // Shown as ⌥⌘V; the key monitor handles the keys themselves.
            let typing = init_item(
                send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                text(c"Type Clipboard Text"),
                sel_registerName(c"typeClipboard:".as_ptr()),
                text(c"v"),
            );
            let mask: unsafe extern "C" fn(Object, Object, usize) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            mask(
                typing,
                sel_registerName(c"setKeyEquivalentModifierMask:".as_ptr()),
                COMMAND_FLAG | OPTION_FLAG,
            );
            set(typing, sel_registerName(c"setTarget:".as_ptr()), target);
            set(menu, sel_registerName(c"addItem:".as_ptr()), typing);
            for (title, action, toggle) in [
                (c"Unlock Workstation Automatically", c"toggleAutoUnlock:", true),
                (c"Learn Lock Screen (pointer on the password box)", c"learnLockScreen:", false),
            ] {
                let item = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(title),
                    sel_registerName(action.as_ptr()),
                    text(c""),
                );
                set(item, sel_registerName(c"setTarget:".as_ptr()), target);
                set(menu, sel_registerName(c"addItem:".as_ptr()), item);
                if toggle {
                    let _ = AUTO_UNLOCK_ITEM.set(item as usize);
                }
            }
            let holder = send_object(
                send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                c"init",
            );
            set(holder, sel_registerName(c"setSubmenu:".as_ptr()), menu);
            let application = send_object(
                objc_getClass(c"NSApplication".as_ptr()),
                c"sharedApplication",
            );
            let main_menu = send_object(application, c"mainMenu");
            if !main_menu.is_null() {
                set(main_menu, sel_registerName(c"addItem:".as_ptr()), holder);
                // Displays ▸ Add Display (closing a display's window removes it).
                let displays = init_menu(
                    send_object(objc_getClass(c"NSMenu".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:".as_ptr()),
                    text(c"Displays"),
                );
                let add = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Add Display"),
                    sel_registerName(c"addDisplay:".as_ptr()),
                    text(c""),
                );
                set(add, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), add);
                // Enter/Exit Full Screen (⌃⌘F) for the key display window. No
                // target: the key window answers and AppKit retitles the item.
                let full_screen = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Enter Full Screen"),
                    sel_registerName(c"toggleFullScreen:".as_ptr()),
                    text(c"f"),
                );
                mask(
                    full_screen,
                    sel_registerName(c"setKeyEquivalentModifierMask:".as_ptr()),
                    COMMAND_FLAG | CONTROL_FLAG,
                );
                set(displays, sel_registerName(c"addItem:".as_ptr()), full_screen);
                // Desktop Size ▸ one checked choice.
                let sizes = init_menu(
                    send_object(objc_getClass(c"NSMenu".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:".as_ptr()),
                    text(c"Desktop Size"),
                );
                let set_tag: unsafe extern "C" fn(Object, Object, isize) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let mut size_items = Vec::new();
                for (index, (title, _, _)) in DESKTOP_SIZES.iter().enumerate() {
                    let item = init_item(
                        send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                        sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                        text(title),
                        sel_registerName(c"setDesktopSize:".as_ptr()),
                        text(c""),
                    );
                    set_tag(item, sel_registerName(c"setTag:".as_ptr()), index as isize);
                    set(item, sel_registerName(c"setTarget:".as_ptr()), target);
                    set(sizes, sel_registerName(c"addItem:".as_ptr()), item);
                    size_items.push(item as usize);
                }
                let _ = SIZE_ITEMS.set(size_items);
                let size_holder = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Desktop Size"),
                    std::ptr::null_mut(),
                    text(c""),
                );
                set(size_holder, sel_registerName(c"setSubmenu:".as_ptr()), sizes);
                set(displays, sel_registerName(c"addItem:".as_ptr()), size_holder);
                // Sharpness ▸ Contrast Adaptive Sharpening for upscaled displays.
                let sharpness_menu = init_menu(
                    send_object(objc_getClass(c"NSMenu".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:".as_ptr()),
                    text(c"Sharpness"),
                );
                let mut sharpness_items = Vec::new();
                for (index, (title, _, _)) in SHARPNESS_LEVELS.iter().enumerate() {
                    let item = init_item(
                        send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                        sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                        text(title),
                        sel_registerName(c"setSharpness:".as_ptr()),
                        text(c""),
                    );
                    set_tag(item, sel_registerName(c"setTag:".as_ptr()), index as isize);
                    set(item, sel_registerName(c"setTarget:".as_ptr()), target);
                    set(sharpness_menu, sel_registerName(c"addItem:".as_ptr()), item);
                    sharpness_items.push(item as usize);
                }
                let _ = SHARPNESS_ITEMS.set(sharpness_items);
                let sharpness_holder = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Sharpness"),
                    std::ptr::null_mut(),
                    text(c""),
                );
                set(sharpness_holder, sel_registerName(c"setSubmenu:".as_ptr()), sharpness_menu);
                set(displays, sel_registerName(c"addItem:".as_ptr()), sharpness_holder);
                let drawer_item = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Claude CLI Drawer"),
                    sel_registerName(c"toggleClaudeDrawer:".as_ptr()),
                    text(c"k"),
                );
                let set_mask: unsafe extern "C" fn(Object, Object, usize) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                set_mask(
                    drawer_item,
                    sel_registerName(c"setKeyEquivalentModifierMask:".as_ptr()),
                    (1 << 19) | (1 << 20), // ⌥⌘K
                );
                set(drawer_item, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), drawer_item);
                let _ = DRAWER_ITEM.set(drawer_item as usize);
                let shot_item = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Screenshot to Claude"),
                    sel_registerName(c"captureToClaude:".as_ptr()),
                    text(c"4"),
                );
                set_mask(
                    shot_item,
                    sel_registerName(c"setKeyEquivalentModifierMask:".as_ptr()),
                    (1 << 19) | (1 << 20), // ⌥⌘4
                );
                set(shot_item, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), shot_item);
                let sg_item = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"ShotGrid Dashboard"),
                    sel_registerName(c"toggleShotGridOverlay:".as_ptr()),
                    text(c""),
                );
                set(sg_item, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), sg_item);
                let on_top = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Keep This Display on Top"),
                    sel_registerName(c"toggleOnTop:".as_ptr()),
                    text(c""),
                );
                set(on_top, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), on_top);
                let _ = ON_TOP_ITEM.set(on_top as usize);
                let predict = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Hide Scroll Latency"),
                    sel_registerName(c"togglePrediction:".as_ptr()),
                    text(c""),
                );
                set(predict, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), predict);
                let _ = PREDICT_ITEM.set(predict as usize);
                // Houdini's Two-Finger Swipe preference, for gestures per pane.
                let swipe = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Two-Finger Swipe Tumbles in Houdini"),
                    sel_registerName(c"toggleSwipeTumbles:".as_ptr()),
                    text(c""),
                );
                set(swipe, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), swipe);
                let _ = SWIPE_ITEM.set(swipe as usize);
                // VideoToolbox decoding with zero-copy drawing (latency audit 2).
                let hardware = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Hardware Video Decoding"),
                    sel_registerName(c"toggleHardwareDecoding:".as_ptr()),
                    text(c""),
                );
                set(hardware, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), hardware);
                let _ = HARDWARE_ITEM.set(hardware as usize);
                // Latency audit 3, drawing.md 1–2.
                let low_latency = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Low-Latency Window Drawing"),
                    sel_registerName(c"toggleLowLatencyWindow:".as_ptr()),
                    text(c""),
                );
                set(low_latency, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), low_latency);
                let _ = LOW_LATENCY_ITEM.set(low_latency as usize);
                let fill = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Fill Screen Uses Fullscreen (Lower Latency)"),
                    sel_registerName(c"toggleFillFullscreen:".as_ptr()),
                    text(c""),
                );
                set(fill, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), fill);
                let _ = FILL_FULLSCREEN_ITEM.set(fill as usize);
                let dock = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Live Dock Icon"),
                    sel_registerName(c"toggleLiveDock:".as_ptr()),
                    text(c""),
                );
                set(dock, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), dock);
                let _ = DOCK_ITEM.set(dock as usize);
                let show_pointer = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Show Pointer"),
                    sel_registerName(c"showPointer:".as_ptr()),
                    text(c""),
                );
                set(show_pointer, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), show_pointer);
                let keep = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Keep Houdini on Screen"),
                    sel_registerName(c"toggleKeepHoudini:".as_ptr()),
                    text(c""),
                );
                set(keep, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), keep);
                let _ = KEEP_HOUDINI_ITEM.set(keep as usize);
                let strip = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Show Window Drag Strip"),
                    sel_registerName(c"toggleDragStrip:".as_ptr()),
                    text(c""),
                );
                set(strip, sel_registerName(c"setTarget:".as_ptr()), target);
                set(displays, sel_registerName(c"addItem:".as_ptr()), strip);
                let _ = STRIP_ITEM.set(strip as usize);
                set_menu_state(&STRIP_ITEM, SHOW_DRAG_STRIP.load(std::sync::atomic::Ordering::Relaxed));
                let holder = send_object(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    c"init",
                );
                set(holder, sel_registerName(c"setSubmenu:".as_ptr()), displays);
                set(main_menu, sel_registerName(c"addItem:".as_ptr()), holder);
                // Network: live figures, refreshed by a timer that also runs
                // while the menu is open.
                let network = init_menu(
                    send_object(objc_getClass(c"NSMenu".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:".as_ptr()),
                    text(c"Network"),
                );
                let mut lines = Vec::new();
                for _ in 0..NETWORK_LINES {
                    let line = init_item(
                        send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                        sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                        text(c""),
                        sel_registerName(c"networkInfo:".as_ptr()),
                        text(c""),
                    );
                    set(line, sel_registerName(c"setTarget:".as_ptr()), target);
                    set(network, sel_registerName(c"addItem:".as_ptr()), line);
                    lines.push(line as usize);
                }
                let _ = NETWORK_ITEMS.set(lines);
                set(
                    network,
                    sel_registerName(c"addItem:".as_ptr()),
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"separatorItem"),
                );
                // Bandwidth Limit ▸ one checked choice; Pause Video While Hidden.
                let limits = init_menu(
                    send_object(objc_getClass(c"NSMenu".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:".as_ptr()),
                    text(c"Bandwidth Limit"),
                );
                let set_tag: unsafe extern "C" fn(Object, Object, isize) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let mut limit_items = Vec::new();
                for (index, (title, _, _)) in BANDWIDTH_LIMITS.iter().enumerate() {
                    let item = init_item(
                        send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                        sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                        text(title),
                        sel_registerName(c"setBandwidth:".as_ptr()),
                        text(c""),
                    );
                    set_tag(item, sel_registerName(c"setTag:".as_ptr()), index as isize);
                    set(item, sel_registerName(c"setTarget:".as_ptr()), target);
                    set(limits, sel_registerName(c"addItem:".as_ptr()), item);
                    limit_items.push(item as usize);
                }
                let _ = BANDWIDTH_ITEMS.set(limit_items);
                let limits_holder = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Bandwidth Limit"),
                    std::ptr::null_mut(),
                    text(c""),
                );
                set(limits_holder, sel_registerName(c"setSubmenu:".as_ptr()), limits);
                set(network, sel_registerName(c"addItem:".as_ptr()), limits_holder);
                let pause = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Pause Video While Hidden"),
                    sel_registerName(c"togglePauseHidden:".as_ptr()),
                    text(c""),
                );
                set(pause, sel_registerName(c"setTarget:".as_ptr()), target);
                set(network, sel_registerName(c"addItem:".as_ptr()), pause);
                let _ = PAUSE_HIDDEN_ITEM.set(pause as usize);
                set(
                    network,
                    sel_registerName(c"addItem:".as_ptr()),
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"separatorItem"),
                );
                let copy = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Copy Network Details"),
                    sel_registerName(c"copyNetworkDetails:".as_ptr()),
                    text(c""),
                );
                set(copy, sel_registerName(c"setTarget:".as_ptr()), target);
                set(network, sel_registerName(c"addItem:".as_ptr()), copy);
                let network_holder = send_object(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    c"init",
                );
                set(network_holder, sel_registerName(c"setSubmenu:".as_ptr()), network);
                set(main_menu, sel_registerName(c"addItem:".as_ptr()), network_holder);
                // Sound: the workstation's audio on the Mac's default output.
                let sound = init_menu(
                    send_object(objc_getClass(c"NSMenu".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:".as_ptr()),
                    text(c"Sound"),
                );
                let play = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Play Sound"),
                    sel_registerName(c"togglePlaySound:".as_ptr()),
                    text(c""),
                );
                set(play, sel_registerName(c"setTarget:".as_ptr()), target);
                set(sound, sel_registerName(c"addItem:".as_ptr()), play);
                let _ = PLAY_SOUND_ITEM.set(play as usize);
                let microphone = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Use Microphone"),
                    sel_registerName(c"toggleMicrophone:".as_ptr()),
                    text(c""),
                );
                set(microphone, sel_registerName(c"setTarget:".as_ptr()), target);
                set(sound, sel_registerName(c"addItem:".as_ptr()), microphone);
                let _ = MICROPHONE_ITEM.set(microphone as usize);
                let uncompressed = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"Uncompressed Audio (Next Connection)"),
                    sel_registerName(c"toggleUncompressedAudio:".as_ptr()),
                    text(c""),
                );
                set(uncompressed, sel_registerName(c"setTarget:".as_ptr()), target);
                set(sound, sel_registerName(c"addItem:".as_ptr()), uncompressed);
                let _ = UNCOMPRESSED_AUDIO_ITEM.set(uncompressed as usize);
                let mcp_bridge = init_item(
                    send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                    text(c"MCP Bridge: Audio as Data, Replaces Mic (Next Connection)"),
                    sel_registerName(c"toggleMcpBridge:".as_ptr()),
                    text(c""),
                );
                set(mcp_bridge, sel_registerName(c"setTarget:".as_ptr()), target);
                set(sound, sel_registerName(c"addItem:".as_ptr()), mcp_bridge);
                let _ = MCP_BRIDGE_ITEM.set(mcp_bridge as usize);
                let sound_holder = send_object(send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"), c"init");
                set(sound_holder, sel_registerName(c"setSubmenu:".as_ptr()), sound);
                set(main_menu, sel_registerName(c"addItem:".as_ptr()), sound_holder);
                // A standard Window menu: macOS adds its window tiling there
                // (Fill, Center, Move & Resize and their Globe-Control
                // shortcuts) only when the app has one. No key equivalents,
                // so no Mac shortcut is taken from the remote desktop.
                if send_object(application, c"windowsMenu").is_null() {
                    let window_menu = init_menu(
                        send_object(objc_getClass(c"NSMenu".as_ptr()), c"alloc"),
                        sel_registerName(c"initWithTitle:".as_ptr()),
                        text(c"Window"),
                    );
                    for (title, action) in [
                        (c"Minimize", c"performMiniaturize:"),
                        (c"Zoom", c"performZoom:"),
                        (c"", c""),
                        (c"Bring All to Front", c"arrangeInFront:"),
                    ] {
                        let item = if title.is_empty() {
                            send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"separatorItem")
                        } else {
                            let item = init_item(
                                send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                                sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                                text(title),
                                sel_registerName(action.as_ptr()),
                                text(c""),
                            );
                            send_object(item, c"autorelease")
                        };
                        set(window_menu, sel_registerName(c"addItem:".as_ptr()), item);
                    }
                    let window_holder = send_object(send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"), c"init");
                    set(window_holder, sel_registerName(c"setSubmenu:".as_ptr()), window_menu);
                    set(main_menu, sel_registerName(c"addItem:".as_ptr()), window_holder);
                    set(application, sel_registerName(c"setWindowsMenu:".as_ptr()), window_menu);
                }
                let timer: unsafe extern "C" fn(Object, Object, f64, Object, Object, Object, bool) -> Object =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let timer = timer(
                    objc_getClass(c"NSTimer".as_ptr()),
                    sel_registerName(c"timerWithTimeInterval:target:selector:userInfo:repeats:".as_ptr()),
                    0.5,
                    target,
                    sel_registerName(c"refreshNetwork:".as_ptr()),
                    std::ptr::null_mut(),
                    true,
                );
                let add_timer: unsafe extern "C" fn(Object, Object, Object, Object) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                add_timer(
                    send_object(objc_getClass(c"NSRunLoop".as_ptr()), c"mainRunLoop"),
                    sel_registerName(c"addTimer:forMode:".as_ptr()),
                    timer,
                    NSRunLoopCommonModes,
                );
                refresh_network(target, std::ptr::null_mut(), std::ptr::null_mut());
            }
            item as usize
        }) as Object
    }
    /// Click the menu item through AppKit (key-cycle self-test).
    pub(super) fn click(&self) {
        unsafe {
            let perform: unsafe extern "C" fn(Object, Object, isize) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            perform(
                send_object(self.item, c"menu"),
                sel_registerName(c"performActionForItemAtIndex:".as_ptr()),
                0,
            );
        }
    }
    /// True once per click of the menu item.
    pub(super) fn clicked() -> bool {
        MAC_SHORTCUTS_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed)
    }
    pub(super) fn toggle(&mut self) {
        self.enabled = !self.enabled;
        self.apply();
        if let Some(path) = Self::preference() {
            let _ = path.parent().map(std::fs::create_dir_all);
            let _ = std::fs::write(path, if self.enabled { "mac\n" } else { "pc\n" });
        }
    }
    /// Check mark, and ⌘Q/⌘H/⌥⌘H in the application menu only in PC mode.
    pub(super) fn apply(&self) {
        unsafe {
            let integer_arg: unsafe extern "C" fn(Object, Object, isize) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            integer_arg(
                self.item,
                sel_registerName(c"setState:".as_ptr()),
                isize::from(self.enabled),
            );
            let application = send_object(
                objc_getClass(c"NSApplication".as_ptr()),
                c"sharedApplication",
            );
            let main_menu = send_object(application, c"mainMenu");
            if main_menu.is_null() {
                return;
            }
            let at: unsafe extern "C" fn(Object, Object, isize) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let count: unsafe extern "C" fn(Object, Object) -> isize =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let string: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let set: unsafe extern "C" fn(Object, Object, Object) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let app_menu = send_object(
                at(main_menu, sel_registerName(c"itemAtIndex:".as_ptr()), 0),
                c"submenu",
            );
            if app_menu.is_null() {
                return;
            }
            for index in 0..count(app_menu, sel_registerName(c"numberOfItems".as_ptr())) {
                let item = at(app_menu, sel_registerName(c"itemAtIndex:".as_ptr()), index);
                let action = send_object(item, c"action");
                let key = if action == sel_registerName(c"terminate:".as_ptr()) {
                    c"q"
                } else if action == sel_registerName(c"hide:".as_ptr())
                    || action == sel_registerName(c"hideOtherApplications:".as_ptr())
                {
                    c"h"
                } else {
                    continue;
                };
                let key = if self.enabled { c"" } else { key };
                let key = string(
                    objc_getClass(c"NSString".as_ptr()),
                    sel_registerName(c"stringWithUTF8String:".as_ptr()),
                    key.as_ptr(),
                );
                set(item, sel_registerName(c"setKeyEquivalent:".as_ptr()), key);
            }
        }
    }
    /// The key the remote desktop receives: Command and Control trade places
    /// in Mac mode (left and right separately).
    pub(super) fn remote_key(&self, mac_keycode: u16) -> u16 {
        swap_command_control(mac_keycode, self.enabled)
    }
}
pub(super) fn swap_command_control(mac_keycode: u16, enabled: bool) -> u16 {
    if !enabled {
        return mac_keycode;
    }
    match mac_keycode {
        0x37 => 0x3b, // Command -> Control
        0x36 => 0x3e, // right Command -> right Control
        0x3b => 0x37, // Control -> Command (Super)
        0x3e => 0x36, // right Control -> right Command
        other => other,
    }
}
pub(super) const NUM_LOCK: u16 = 0x47; // Clear, in the Num Lock position (scancode 0x45)
pub(super) const SCROLL_LOCK: u16 = 0x6b; // F14, in the Scroll Lock position (scancode 0x46)
/// Keeps the remote Caps Lock equal to the Mac's and Num Lock on (a Mac keypad
/// always types digits), as the official client does ("remote caps lock state
/// %d does not match client state %d, toggling CapsLock"). The server reports
/// its lock lights in SET_KBD_LOCK; until the first report, Caps Lock key
/// presses are forwarded as taps instead.
#[derive(Default)]
pub(super) struct LockSync {
    pub(super) remote: Option<u8>,
    /// When a correcting tap was sent. The remote state is updated
    /// optimistically; reports already in flight cannot cause a second tap
    /// until `LOCK_SETTLE` has passed.
    pub(super) tapped: Option<Instant>,
}
pub(super) const LOCK_SETTLE: Duration = Duration::from_secs(1);
impl LockSync {
    pub(super) fn report(&mut self, locks: u8) {
        self.remote = Some(locks);
    }
    pub(super) fn active(&self) -> bool {
        self.remote.is_some()
    }
    pub(super) fn remote_caps(&self) -> bool {
        self.remote
            .is_some_and(|locks| locks & crate::input_transport::LOCK_CAPS != 0)
    }
    /// Keys to tap now so the remote matches.
    pub(super) fn corrections(&mut self, local_caps: bool, now: Instant) -> Vec<u16> {
        use crate::input_transport::{LOCK_CAPS, LOCK_NUM};
        let Some(remote) = self.remote.as_mut() else {
            return Vec::new();
        };
        if self
            .tapped
            .is_some_and(|since| now.saturating_duration_since(since) < LOCK_SETTLE)
        {
            return Vec::new();
        }
        let mut taps = Vec::new();
        if (*remote & LOCK_CAPS != 0) != local_caps {
            *remote ^= LOCK_CAPS;
            taps.push(CAPS_LOCK);
        }
        if *remote & LOCK_NUM == 0 {
            *remote |= LOCK_NUM;
            taps.push(NUM_LOCK);
        }
        if !taps.is_empty() {
            self.tapped = Some(now);
        }
        taps
    }
}
/// The Mac's Caps Lock state (NSEventModifierFlagCapsLock).
pub(super) fn local_caps_lock() -> bool {
    let flags: unsafe extern "C" fn(Object, Object) -> usize =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe {
        flags(
            objc_getClass(c"NSEvent".as_ptr()),
            sel_registerName(c"modifierFlags".as_ptr()),
        ) & (1 << 16)
            != 0
    }
}
/// US-layout characters by macOS keycode 0x00..=0x32 (ANSI positions), the
/// layout the remote Linux keyboard is assumed to use. 0 = not a character key.
pub(super) const US_PLAIN: &[u8; 0x33] = b"asdfhgzxcv\0bqweryt123465=97-80]ou[ip\0lj'k;\\,/nm.\0 `";
pub(super) const US_SHIFTED: &[u8; 0x33] = b"ASDFHGZXCV\0BQWERYT!@#$^%+(&_*)}OU{IP\0LJ\"K:|<?NM>\0\0~";
/// The key (macOS keycode, Shift) that types `character` on a US layout.
pub(super) fn us_key(character: char) -> Option<(u16, bool)> {
    match character {
        '\n' => return Some((0x24, false)),
        '\t' => return Some((0x30, false)),
        _ => {}
    }
    let byte = u8::try_from(character).ok().filter(|byte| *byte != 0)?;
    if let Some(index) = US_PLAIN.iter().position(|&b| b == byte) {
        return Some((index as u16, false));
    }
    US_SHIFTED
        .iter()
        .position(|&b| b == byte)
        .map(|index| (index as u16, true))
}
/// Text typed into the remote as key presses (the server's clipboard is off).
/// One character per window-loop pass (about 250/s); any key press cancels.
pub(super) struct TypeOut {
    pub(super) keys: std::collections::VecDeque<(u16, bool)>,
    pub(super) skipped: usize,
}
pub(super) const TYPE_LIMIT: usize = 20_000;
impl TypeOut {
    pub(super) fn new(text: &str) -> Self {
        let mut keys = std::collections::VecDeque::new();
        let mut skipped = 0;
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        for character in text.chars().take(TYPE_LIMIT) {
            match us_key(character) {
                Some(key) => keys.push_back(key),
                None => skipped += 1,
            }
        }
        Self { keys, skipped }
    }
    /// The workstation password (`lock_watch`): Backspace 40 times first, to
    /// clear anything already in the box, then the password and Return.
    pub(super) fn password(password: &str) -> Self {
        let mut typed = Self::new(password);
        for _ in 0..40 {
            typed.keys.push_front((0x33, false)); // kVK_Delete
        }
        typed.keys.push_back((0x24, false)); // kVK_Return
        typed
    }
    /// Key transitions for the next character. With the remote Caps Lock on,
    /// letters take the opposite Shift state.
    pub(super) fn next(&mut self, remote_caps: bool) -> Option<Vec<(u16, bool)>> {
        let (code, shift) = self.keys.pop_front()?;
        let letter = US_PLAIN
            .get(usize::from(code))
            .is_some_and(u8::is_ascii_lowercase);
        let shift = shift ^ (letter && remote_caps);
        let mut events = Vec::with_capacity(4);
        if shift {
            events.push((0x38, true));
        }
        events.extend([(code, true), (code, false)]);
        if shift {
            events.push((0x38, false));
        }
        Some(events)
    }
}
/// Text on the Mac clipboard (or the pasteboard named by
/// PCOIP_TEST_PASTEBOARD=find, for self-tests).
pub(super) fn clipboard_text() -> Option<String> {
    unsafe {
        let class = objc_getClass(c"NSPasteboard".as_ptr());
        // PCOIP_TEST_PASTEBOARD=name: a private named pasteboard instead of
        // the user's clipboard (self-tests), read the same way.
        let board = if let Some(name) = std::env::var("PCOIP_TEST_PASTEBOARD")
            .ok()
            .and_then(|name| std::ffi::CString::new(name).ok())
        {
            let named: unsafe extern "C" fn(Object, Object, Object) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let string: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let name = string(
                objc_getClass(c"NSString".as_ptr()),
                sel_registerName(c"stringWithUTF8String:".as_ptr()),
                name.as_ptr(),
            );
            named(
                class,
                sel_registerName(c"pasteboardWithName:".as_ptr()),
                name,
            )
        } else {
            send_object(class, c"generalPasteboard")
        };
        if board.is_null() {
            return None;
        }
        let string: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let kind = string(
            objc_getClass(c"NSString".as_ptr()),
            sel_registerName(c"stringWithUTF8String:".as_ptr()),
            c"public.utf8-plain-text".as_ptr(),
        );
        let for_type: unsafe extern "C" fn(Object, Object, Object) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let text = for_type(board, sel_registerName(c"stringForType:".as_ptr()), kind);
        if text.is_null() {
            return None;
        }
        let utf8: unsafe extern "C" fn(Object, Object) -> *const std::ffi::c_char =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let pointer = utf8(text, sel_registerName(c"UTF8String".as_ptr()));
        (!pointer.is_null()).then(|| {
            std::ffi::CStr::from_ptr(pointer)
                .to_string_lossy()
                .into_owned()
        })
    }
}
/// The Mac's modifier keys, left and right.
pub(super) const MODIFIER_KEYS: [u16; 8] = [0x38, 0x3c, 0x3b, 0x3e, 0x3a, 0x3d, 0x37, 0x36];
/// NSEvent's current modifier flags (device-dependent bits included).
pub(super) fn modifier_flags() -> usize {
    let flags: unsafe extern "C" fn(Object, Object) -> usize =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe {
        flags(
            objc_getClass(c"NSEvent".as_ptr()),
            sel_registerName(c"modifierFlags".as_ptr()),
        )
    }
}
/// This modifier key (left or right specifically) is held on the Mac.
pub(super) fn modifier_held(mac_keycode: u16) -> bool {
    modifier_mask(mac_keycode).is_some_and(|mask| modifier_flags() & mask != 0)
}
/// Shift, Control, Option or Command currently held on the Mac.
pub(super) fn local_modifiers_held() -> bool {
    let flags: unsafe extern "C" fn(Object, Object) -> usize =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe {
        flags(
            objc_getClass(c"NSEvent".as_ptr()),
            sel_registerName(c"modifierFlags".as_ptr()),
        ) & (COMMAND_FLAG | OPTION_FLAG | CONTROL_FLAG | SHIFT_FLAG)
            != 0
    }
}
/// Client-generated auto-repeat at the Mac's own Key Repeat settings, as the
/// official client repeats (it forwards macOS repeats; its handlers for the
/// server's rate are empty on macOS, 0x1004c0730). The agent sends a rate only
/// after a locale message, which neither client sends. The most recently
/// pressed key repeats while held; modifiers and lock keys never repeat.
pub(super) struct AutoRepeat {
    pub(super) delay: Duration,
    pub(super) interval: Duration,
    pub(super) held: Option<(u16, Instant)>,
    /// The server turned repeat off (no client auto-repeat negotiated).
    pub(super) disabled: bool,
}
impl Default for AutoRepeat {
    fn default() -> Self {
        let mut repeat = Self {
            delay: Duration::from_millis(250),
            interval: Duration::from_millis(50),
            held: None,
            disabled: false,
        };
        repeat.follow_mac();
        repeat
    }
}
/// `NSEvent.keyRepeatDelay` / `keyRepeatInterval` (System Settings ▸
/// Keyboard), clamped to the agent's typematic minimums (200 / 30 ms).
pub(super) fn mac_key_repeat() -> (Duration, Duration) {
    let seconds = |selector: &std::ffi::CStr| unsafe { send_f64(objc_getClass(c"NSEvent".as_ptr()), selector) };
    let clamp = |value: f64, minimum: u64| {
        Duration::from_secs_f64(if value.is_finite() { value.clamp(0.0, 10.0) } else { 0.0 })
            .max(Duration::from_millis(minimum))
    };
    (clamp(seconds(c"keyRepeatDelay"), 200), clamp(seconds(c"keyRepeatInterval"), 30))
}
impl AutoRepeat {
    /// Use the Mac's current Key Repeat settings (unless the server turned
    /// repeat off).
    pub(super) fn follow_mac(&mut self) {
        if !self.disabled {
            (self.delay, self.interval) = mac_key_repeat();
        }
    }
    pub(super) fn key(&mut self, mac_keycode: u16, pressed: bool, now: Instant) {
        // Lock keys never repeat: each repeat would toggle the lock again (the
        // official client drops repeated lock-key downs, 0x1004b0644).
        if pressed && !matches!(mac_keycode, CAPS_LOCK | NUM_LOCK | SCROLL_LOCK) && modifier_mask(mac_keycode).is_none() {
            self.held = Some((mac_keycode, now + self.delay));
        } else if !pressed && self.held.is_some_and(|(held, _)| held == mac_keycode) {
            self.held = None;
        }
    }
    /// The key to repeat now, if one is due. A stalled loop repeats once,
    /// not in a burst.
    pub(super) fn due(&mut self, now: Instant) -> Option<u16> {
        let (code, next) = self.held.as_mut()?;
        if now < *next {
            return None;
        }
        *next = now + self.interval;
        Some(*code)
    }
}

/// PS/2 set 1 scancode for each macOS virtual keycode (kVK_*), copied from
/// the official macOS client's table (PCoIPClient arm64 file offset 0x94cf64,
/// one u32 per keycode). Extended (E0) keys are 0x100 | code, as the Linux
/// agent's `Keymap` (0x645430: 0x11d -> KEY_RIGHTCTRL) expects. 0 = no key.
/// Two official entries are not sent: Fn (0xf03) and F15 (0x100) are
/// client-side markers, not scancodes the agent's keymap handles.
#[rustfmt::skip]
pub(super) const MAC_SCANCODES: [u16; 0x7f] = [
    // 0x00 A S D F H G Z X C V ISO-section B Q W E R
    0x1e, 0x1f, 0x20, 0x21, 0x23, 0x22, 0x2c, 0x2d, 0x2e, 0x2f, 0x56, 0x30, 0x10, 0x11, 0x12, 0x13,
    // 0x10 Y T 1 2 3 4 6 5 = 9 7 - 8 0 ] O
    0x15, 0x14, 0x02, 0x03, 0x04, 0x05, 0x07, 0x06, 0x0d, 0x0a, 0x08, 0x0c, 0x09, 0x0b, 0x1b, 0x18,
    // 0x20 U [ I P Return L J ' K ; \ , / N M .
    0x16, 0x1a, 0x17, 0x19, 0x1c, 0x26, 0x24, 0x28, 0x25, 0x27, 0x2b, 0x33, 0x35, 0x31, 0x32, 0x34,
    // 0x30 Tab Space ` Delete - Escape RCommand Command Shift CapsLock Option Control RShift ROption RControl Fn
    0x0f, 0x39, 0x29, 0x0e, 0, 0x01, 0x15c, 0x15b, 0x2a, 0x3a, 0x38, 0x1d, 0x36, 0x138, 0x11d, 0,
    // 0x40 F17 KP. - KP* - KP+ - Clear(NumLock) - - - KP/ KPEnter - KP- F18
    0, 0x53, 0, 0x37, 0, 0x4e, 0, 0x45, 0, 0, 0, 0x135, 0x11c, 0, 0x4a, 0,
    // 0x50 F19 KP= KP0 KP1 KP2 KP3 KP4 KP5 KP6 KP7 F20 KP8 KP9 - - -
    0, 0x0d, 0x52, 0x4f, 0x50, 0x51, 0x4b, 0x4c, 0x4d, 0x47, 0, 0x48, 0x49, 0, 0, 0,
    // 0x60 F5 F6 F7 F3 F8 F9 - F11 - F13(PrintScreen) F16 F14(ScrollLock) - F10 ContextMenu F12
    0x3f, 0x40, 0x41, 0x3d, 0x42, 0x43, 0, 0x57, 0, 0x137, 0, 0x46, 0, 0x44, 0x15d, 0x58,
    // 0x70 - F15 Help(Insert) Home PageUp ForwardDelete F4 End F2 PageDown F1 Left Right Down Up
    0, 0, 0x152, 0x147, 0x149, 0x153, 0x3e, 0x14f, 0x3c, 0x151, 0x3b, 0x14b, 0x14d, 0x150, 0x148,
];
/// Scancode and numeric-keypad flag for a macOS virtual keycode. The keypad
/// flag covers the keypad digits, operators and Enter (not Clear or `=`).
pub fn scancode(mac_keycode: u16) -> Option<(u32, bool)> {
    let code = *MAC_SCANCODES.get(usize::from(mac_keycode))?;
    let numpad = matches!(
        mac_keycode,
        0x41 | 0x43 | 0x45 | 0x4b | 0x4c | 0x4e | 0x52..=0x59 | 0x5b | 0x5c
    );
    (code != 0).then_some((u32::from(code), numpad))
}

