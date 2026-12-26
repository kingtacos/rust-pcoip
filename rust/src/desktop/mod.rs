//! Native macOS framebuffer window and local input capture.
//! Frames and input use bounded channels to connect to a session worker.
use crate::{Error, Result, video::Frame};
use minifb::{MouseButton, Window, WindowOptions};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError};
use std::time::{Duration, Instant};

mod cursor;
mod debug;
mod display;
mod geometry;
mod input;
mod mailbox;
mod menus;
#[cfg(test)]
mod tests;

pub use cursor::CursorStats;
pub use geometry::LayoutChange;
pub use input::{scancode, HOUDINI_PANES};
pub use mailbox::{CloseOnDrop, FrameMailbox, FrameSource, LocalInput, Timing, WindowControl};
pub use menus::{
    enter_app_mode, app_idle, network_lines, NetworkInfo,
    NETWORK_INFO, QUIT_REQUESTED, SHOW_DRAG_STRIP, SIGN_IN_PID,
};

use cursor::*;
use debug::*;
use display::*;
use geometry::*;
use input::*;
use mailbox::*;
use menus::*;


#[link(name = "objc")]
unsafe extern "C" {
    fn sel_registerName(name: *const std::ffi::c_char) -> *mut std::ffi::c_void;
    /// Declared without a signature; cast to the method's type at each call.
    fn objc_msgSend();
    // Exported by the locked minifb Cocoa backend.
    fn mfb_set_cursor_visibility(window: *mut std::ffi::c_void, visible: bool);
}
type Object = *mut std::ffi::c_void;
#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {
    static NSDeviceRGBColorSpace: Object;
}
unsafe extern "C" {
    fn objc_getClass(name: *const std::ffi::c_char) -> Object;
    fn class_getInstanceMethod(class: Object, selector: Object) -> Object;
    fn method_setImplementation(
        method: Object,
        implementation: *const std::ffi::c_void,
    ) -> *const std::ffi::c_void;
}
extern "C" fn corner_radius_zero(_: Object, _: Object) -> f64 {
    0.0
}
/// macOS sizes its corner resize zones from this radius, which follows the
/// window's corner radius: zeroing the corners shrank it from 22 to 6 and
/// left the corners only 2–8 pt to grab (user report: the bottom corners
/// were "iffy"). 22 pt, the value a titled window has on macOS 27, gives
/// the usual ~16 pt corner zones while the corners stay square.
extern "C" fn interior_resize_radius(_: Object, _: Object) -> f64 {
    22.0
}
extern "C" fn corner_mask_none(_: Object, _: Object) -> Object {
    std::ptr::null_mut()
}
extern "C" fn corner_rounded_no(_: Object, _: Object) -> bool {
    false
}
/// Square window corners for the desktop window. macOS rounds titled
/// windows (16 pt on macOS 27), which clipped the remote desktop's corners;
/// the private setters (`_setCornerRadius:`, `setBottomCornerRounded:`) no
/// longer take effect, so the getters AppKit consults are replaced for this
/// process (the desktop process owns only this window). Methods missing on
/// other macOS versions are skipped.
fn square_window_corners() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        let replace = |class: &std::ffi::CStr,
                       selector: &std::ffi::CStr,
                       implementation: *const std::ffi::c_void| {
            let class = objc_getClass(class.as_ptr());
            if class.is_null() {
                return;
            }
            let method = class_getInstanceMethod(class, sel_registerName(selector.as_ptr()));
            if !method.is_null() {
                method_setImplementation(method, implementation);
            }
        };
        let zero = corner_radius_zero as *const std::ffi::c_void;
        let none = corner_mask_none as *const std::ffi::c_void;
        let no = corner_rounded_no as *const std::ffi::c_void;
        for class in [c"NSWindow", c"NSThemeFrame"] {
            replace(class, c"_cornerRadius", zero);
            replace(class, c"_cornerMask", none);
            replace(class, c"_shouldRoundCornersForSurface", no);
            replace(class, c"bottomCornerRounded", no);
        }
        replace(c"NSThemeFrame", c"topCornerRounded", no);
        replace(c"NSWindow", c"_topCornerRadius", zero);
        replace(c"NSWindow", c"_bottomCornerRadius", zero);
        replace(c"NSWindow", c"_interiorResizeCornerRadius", interior_resize_radius as *const std::ffi::c_void);
    });
}
unsafe fn send_object(receiver: Object, selector: &std::ffi::CStr) -> Object {
    let send: unsafe extern "C" fn(Object, Object) -> Object =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { send(receiver, sel_registerName(selector.as_ptr())) }
}
unsafe fn send_void(receiver: Object, selector: &std::ffi::CStr) {
    let send: unsafe extern "C" fn(Object, Object) =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { send(receiver, sel_registerName(selector.as_ptr())) }
}
unsafe fn send_f64(receiver: Object, selector: &std::ffi::CStr) -> f64 {
    let send: unsafe extern "C" fn(Object, Object) -> f64 =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { send(receiver, sel_registerName(selector.as_ptr())) }
}
fn is_focused(window: &Window) -> bool {
    // minifb 0.28 both inverts the native focus result and sets its stored flag
    // on resign notifications. Query Cocoa directly on the window's main thread.
    unsafe { send_bool(window.get_window_handle(), c"isKeyWindow") }
}

extern "C" fn accepts_first_mouse(_: Object, _: Object, _: Object) -> bool {
    true
}
/// The click that brings a display window to the front also reaches the
/// desktop; macOS otherwise only activates the window, so a remote button
/// took two clicks. Asked of the view under the click: minifb's MTKView, or
/// minifb's own view beside it (only display windows have these classes).
fn pass_first_click(window: &Window) {
    unsafe {
        let content = send_object(window.get_window_handle(), c"contentView");
        if content.is_null() {
            return;
        }
        for view in [content, send_object(send_object(content, c"subviews"), c"firstObject")] {
            if !view.is_null() {
                class_addMethod(
                    object_getClass(view),
                    sel_registerName(c"acceptsFirstMouse:".as_ptr()),
                    accepts_first_mouse as *const std::ffi::c_void,
                    c"B@:@".as_ptr(),
                );
            }
        }
    }
}
pub fn run(frames: Receiver<Frame>, input: SyncSender<LocalInput>, initial: Frame) -> Result<()> {
    run_with_controls(frames, input, initial, None)
}
pub fn run_with_controls(
    frames: Receiver<Frame>,
    input: SyncSender<LocalInput>,
    initial: Frame,
    controls: Option<Receiver<WindowControl>>,
) -> Result<()> {
    run_window(frames.into(), input, Some(initial), controls, None, None)
}
/// Open the window while UDP activates so the user can close a slow connection.
/// Local input is enabled after video and the server's KMP activation arrive.
pub fn run_waiting(
    frames: impl Into<FrameSource>,
    input: SyncSender<LocalInput>,
    controls: Receiver<WindowControl>,
    first_frame_timeout: Duration,
) -> Result<()> {
    run_window(
        frames.into(),
        input,
        None,
        Some(controls),
        Some(first_frame_timeout),
        None,
    )
}
pub fn run_waiting_cancellable(
    frames: impl Into<FrameSource>,
    input: SyncSender<LocalInput>,
    controls: Receiver<WindowControl>,
    first_frame_timeout: Duration,
    cancelled: impl Fn() -> bool,
) -> Result<()> {
    run_window(
        frames.into(),
        input,
        None,
        Some(controls),
        Some(first_frame_timeout),
        Some(&cancelled),
    )
}
fn run_window(
    source: FrameSource,
    input: SyncSender<LocalInput>,
    initial: Option<Frame>,
    controls: Option<Receiver<WindowControl>>,
    first_frame_timeout: Option<Duration>,
    cancelled: Option<&dyn Fn() -> bool>,
) -> Result<()> {
    let mut ready = initial.is_some();
    let mut input_ready = ready;
    square_window_corners();
    // Reopen as many displays as last time, where they were.
    let saved = WindowPlacement::load_all();
    let mut windows = vec![DisplayWindow::open(0, saved.first().copied(), None)?];
    if let Some(frame) = initial {
        frame.validate()?;
        windows[0].frame = frame;
        windows[0].has_frame = true;
    }
    for (index, placement) in saved
        .iter()
        .enumerate()
        .skip(1)
        .take(crate::imaging::MAX_DISPLAYS - 1)
    {
        windows.push(DisplayWindow::open(index, Some(*placement), None)?);
    }
    let _presence = DesktopPresence::enter();
    let started = Instant::now();
    let mut status = "Connecting";
    let mut focused = true;
    let mut last_pointer: Option<(f32, f32, u8)> = None;
    // The window a drag started in (it holds the button state: macOS sends
    // it the release) and the window the drag was last over.
    let mut drag: Option<usize> = None;
    let mut drag_over: Option<usize> = None;
    // A press in a drag strip being decided, or the window it is moving
    // (index, pointer offset from the window's origin).
    let mut strip_pending: Option<StripPress> = None;
    let mut strip_moving: Option<(usize, NsPair)> = None;
    let mut cursor_shape: Option<std::sync::Arc<crate::cursor_overlay::CursorShape>> = None;
    let mut cursor_visible = true;
    // The server's image is fully transparent; the last one that was not.
    let mut cursor_blank = false;
    let mut visible_shape: Option<std::sync::Arc<crate::cursor_overlay::CursorShape>> = None;
    let mut pointer_watch = PointerWatch::default();
    let mut recorded_cursor = CursorStats::default();
    // (shape identity, on-screen points per desktop pixel) of `native_cursor`.
    let mut native_cursor: Option<(NativeCursor, usize, u64)> = None;
    // The displays last asked for and the window arrangement that placed
    // them (pointer mapping).
    let mut layout: Vec<crate::imaging::Display> = Vec::new();
    let mut arrangement = crate::imaging::Arrangement::default();
    // A new arrangement waiting to rest (`ARRANGE_SETTLE`), and since when.
    let mut arranging: Option<(Vec<crate::imaging::Display>, Instant)> = None;
    let mut on_top_shown: Option<bool> = None;
    let mut debug = WindowDebug::new();
    if debug.log {
        eprintln!(
            "[window] video colour space: {}",
            windows[0]
                .tagged
                .map_or("untagged (no MTKView)".into(), layer_colour_space)
        );
    }
    let mut density = Density::default();
    crate::claude_drawer::attach(windows[0].window.get_window_handle());
    struct DrawerGuard;
    impl Drop for DrawerGuard {
        fn drop(&mut self) {
            crate::claude_drawer::detach();
        }
    }
    let _drawer_guard = DrawerGuard;
    let key_monitor = KeyMonitor::install();
    let mut auto_repeat = AutoRepeat::default();
    let mut mac_shortcuts = MacShortcuts::install();
    let mut lock_sync = LockSync::default();
    // Ask for the server's lock lights once input is ready (see below).
    let mut lock_probe = true;
    let mut prediction = MenuToggle::load("predict-scrolling", true, &PREDICT_ITEM);
    let mut swipe_tumbles = MenuToggle::load("swipe-tumbles", false, &SWIPE_ITEM);
    let mut hardware_decoding = MenuToggle::load("hardware-decoding", true, &HARDWARE_ITEM);
    let mut low_latency_window = MenuToggle::load("low-latency-window", true, &LOW_LATENCY_ITEM);
    LOW_LATENCY_WINDOW.store(low_latency_window.enabled, std::sync::atomic::Ordering::Relaxed);
    let mut fill_fullscreen = MenuToggle::load("fill-fullscreen", false, &FILL_FULLSCREEN_ITEM);
    FILL_FULLSCREEN.store(fill_fullscreen.enabled, std::sync::atomic::Ordering::Relaxed);
    if debug.fill_cycle {
        FILL_FULLSCREEN.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    let mut live_dock = MenuToggle::load("live-dock-icon", true, &DOCK_ITEM);
    let mut keep_houdini = MenuToggle::load("keep-houdini-on-screen", false, &KEEP_HOUDINI_ITEM);
    // When to check Houdini's windows after the displays last changed.
    let mut onscreen_due: Option<Instant> = None;
    let mut desktop_size = load_desktop_size();
    show_desktop_size(desktop_size);
    let mut sharpness = load_sharpness();
    SHARPNESS_BITS.store(SHARPNESS_LEVELS[sharpness].2.to_bits(), std::sync::atomic::Ordering::Relaxed);
    show_checked(&SHARPNESS_ITEMS, sharpness);
    let mut bandwidth_limit = load_bandwidth_limit();
    show_checked(&BANDWIDTH_ITEMS, bandwidth_limit);
    let mut pause_hidden = MenuToggle::load("pause-hidden-video", true, &PAUSE_HIDDEN_ITEM);
    let mut play_sound = MenuToggle::load("play-sound", true, &PLAY_SOUND_ITEM);
    let mut uncompressed_audio = MenuToggle::load("uncompressed-audio", false, &UNCOMPRESSED_AUDIO_ITEM);
    let mut mcp_bridge = MenuToggle::load("mcp-bridge", false, &MCP_BRIDGE_ITEM);
    crate::audio::MUTED.store(!play_sound.enabled, std::sync::atomic::Ordering::Relaxed);
    let mut microphone = MenuToggle::load("microphone", true, &MICROPHONE_ITEM);
    crate::audio::MIC_OFF.store(!microphone.enabled, std::sync::atomic::Ordering::Relaxed);
    watch_network_path();
    let mut low_power = (low_power_mode(), Instant::now());
    let mut advertised: Option<u32> = None;
    // Since when every display window has been hidden.
    let mut hidden_since: Option<Instant> = None;
    let mut dock_preview: Option<DockPreview> = None;
    hardware_decoding.enabled = crate::vt_video::hardware_wanted();
    hardware_decoding.show();
    // Trackpad gestures per Houdini pane (IDEAS.md G1/G2).
    let pane_feed = spawn_pane_map_fetcher();
    let mut pane_map = crate::gestures::PaneMap::default();
    let mut gestures = crate::gestures::Gestures::default();
    // (window, remote-desktop point, desktop bounds) where a gesture began.
    let mut gesture_anchor: Option<(usize, (f32, f32), (u32, u32))> = None;
    // Offset at which the drag was last re-centred on the anchor (edges).
    let mut gesture_base = (0.0f32, 0.0f32);
    // Mac modifier keys released at the server for the current gesture.
    let mut suspended: Vec<u16> = Vec::new();
    // Last pointer position a gesture pan sent (feeds the latency hider).
    let mut gesture_last: Option<(f32, f32)> = None;
    let mut typing: Option<TypeOut> = None;
    // Keyboard ▸ Unlock Workstation Automatically (`lock_watch`).
    let mut auto_unlock = MenuToggle::load("auto-unlock", false, &AUTO_UNLOCK_ITEM);
    let mut lock_watch = crate::lock_watch::LockWatch::new(crate::lock_watch::Profile::load());
    let mut lock_grid_at: Option<Instant> = None;
    let mut unlock_note: Option<(&'static str, Instant)> = None;
    let opened = Instant::now();
    let mut interrupted = false;
    let mut release_keys = false;
    let mut ended = false;
    // With a mailbox the loop paces itself: it sleeps until the next 4 ms
    // input sample but wakes the moment a frame arrives (minifb's own
    // limiter would leave a new frame waiting up to a tick).
    if matches!(source, FrameSource::Mailbox(_)) {
        windows[0].window.set_target_fps(0);
    }
    let mut pass_started = Instant::now();
    // Wake for input events as well as frames; `PCOIP_EVENT_WAKE=0` returns
    // to frames and the 4 ms tick only (A/B checks).
    let event_wake = std::env::var("PCOIP_EVENT_WAKE").map_or(true, |value| value != "0");
    if std::env::var_os("PCOIP_INPUT_PROBE").is_some() {
        spawn_input_probe(&windows[0].window);
    }
    // Pictures keep moving during live resizes, title-bar drags and menus.
    let tracking = match &source {
        FrameSource::Mailbox(mailbox) => Some(TrackingGuard::install(mailbox)),
        FrameSource::Channel(_) => None,
    };
    loop {
        // One pool per pass: AppKit's autoreleased objects are freed each time.
        let _pool = AutoreleasePool::new();
        if let FrameSource::Mailbox(mailbox) = &source {
            let next = pass_started + Duration::from_millis(4);
            let now = Instant::now();
            if next > now {
                if event_wake {
                    mailbox.wait_for_events(next - now);
                } else {
                    mailbox.wait(next - now);
                }
            }
        }
        let previous = std::mem::replace(&mut pass_started, Instant::now());
        if let FrameSource::Mailbox(mailbox) = &source
            && pass_started - previous >= STALL_AFTER
        {
            mailbox.record_stall(pass_started - previous);
            // Long ones go into the display timeline with what the app was
            // doing (App Nap throttles a hidden, inactive app).
            if pass_started - previous >= Duration::from_secs(1) {
                let visible = windows.iter().filter(|display| display.visible()).count();
                let active: bool = unsafe { send_bool(send_object(objc_getClass(c"NSApplication".as_ptr()), c"sharedApplication"), c"isActive") };
                note_display(
                    &source,
                    started,
                    format_args!(
                        "window loop stalled {:.1}s ({visible} of {} windows visible, app {})",
                        (pass_started - previous).as_secs_f32(),
                        windows.len(),
                        if active { "active" } else { "in the background" }
                    ),
                );
            }
        }
        if let Some(tracking) = &tracking {
            tracking.pass(&windows, interrupted);
        }
        debug.menu_cycle(&windows, ready, tracking.as_ref(), &source);
        if !windows[0].window.is_open() || QUIT_REQUESTED.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        debug.per_second(started);
        debug.fullscreen_cycle(&windows[0].window, ready);
        if windows[0].renderer.is_some() {
            debug.present_check_drawn(&mut windows[0], interrupted);
        } else {
            debug.present_check(&windows[0], interrupted);
        }
        if debug.key_cycle(&windows[0].window) {
            mac_shortcuts.click();
        }
        match debug.display_cycle(ready) {
            Some(true) => ADD_DISPLAY.store(true, std::sync::atomic::Ordering::Relaxed),
            Some(false) => {
                if windows.len() > 1
                    && let Some(last) = windows.last()
                {
                    last.close();
                }
            }
            None => {}
        }
        if cancelled.is_some_and(|cancelled| cancelled()) {
            break;
        }
        crate::trace::second();
        if let Some(controls) = &controls {
            for control in controls.try_iter() {
                trace_control(&control);
                match control {
                    WindowControl::KeyboardRepeat {
                        delay_ms,
                        interval_ms,
                    } => {
                        // Only "off" is honoured; otherwise the Mac's settings.
                        if delay_ms == u16::MAX && interval_ms == u16::MAX {
                            auto_repeat.disabled = true;
                            auto_repeat.delay = Duration::from_millis(delay_ms.into());
                            auto_repeat.interval = Duration::from_millis(interval_ms.into());
                        }
                    }
                    WindowControl::Interrupted(value) => {
                        if debug.log {
                            eprintln!("[window] connection interrupted: {value}");
                        }
                        interrupted = value;
                        // Dim (or restore) the last pictures; release held keys
                        // so nothing stays pressed across the gap.
                        for display in &mut windows {
                            display.frame_changed = true;
                        }
                        last_pointer = None;
                        release_keys = true;
                        typing = None;
                    }
                    WindowControl::KeyboardLocks(locks) => {
                        if debug.log {
                            eprintln!("[window] server keyboard locks 0x{locks:02x}");
                        }
                        lock_sync.report(locks);
                    }
                    WindowControl::Status(value) => status = value,
                    WindowControl::Panes(map) => pane_map = map,
                    WindowControl::InputReady(value) => {
                        if input_ready != value {
                            last_pointer = None;
                            lock_probe = value;
                        }
                        input_ready = value;
                    }
                    WindowControl::Cursor(update) => match update {
                        crate::cursor::Update::Shape(shape) => {
                            if let Some(shape) = &shape {
                                lock_watch.cursor(shape.fingerprint());
                            }
                            cursor_blank = shape.as_ref().is_some_and(|shape| shape.is_blank());
                            pointer_watch.shape(cursor_blank);
                            if shape.is_some() && !cursor_blank {
                                visible_shape = shape.clone();
                            }
                            cursor_shape = shape;
                            pointer_watch.server(!cursor_visible || cursor_blank);
                        }
                        crate::cursor::Update::Visibility(visible) => {
                            cursor_visible = visible;
                            pointer_watch.visibility(visible);
                            pointer_watch.server(!cursor_visible || cursor_blank);
                        }
                        // The server reports where its pointer is, roughly one
                        // round trip after our own movement. Following it made
                        // the pointer lag and rubber-band; the local cursor is
                        // authoritative, as in the official client.
                        crate::cursor::Update::Position { .. } => {}
                    },
                }
            }
        }
        // Displays ▸ Add Display, and closed extra windows (their display
        // is unplugged; later displays move down one port).
        if ADD_DISPLAY.swap(false, std::sync::atomic::Ordering::Relaxed)
            && windows.len() < crate::imaging::MAX_DISPLAYS
        {
            let near = window_frame(&windows[windows.len() - 1].window);
            windows.push(DisplayWindow::open(windows.len(), None, Some(near))?);
            note_display(&source, started, format_args!("display {} added", windows.len()));
            if debug.log {
                eprintln!("[window] display {} added", windows.len());
            }
        }
        let open = windows.len();
        windows.retain(|display| display.window.is_open());
        if windows.len() != open {
            note_display(&source, started, format_args!("display closed; {} left", windows.len()));
            last_pointer = None;
            drag = None;
            drag_over = None;
            strip_moving = None;
            gesture_anchor = None;
            if debug.log {
                eprintln!("[window] display removed; {} left", windows.len());
            }
        }
        let (frames, closed) = source.poll();
        for (index, frame, already_drawn) in frames {
            frame.validate()?;
            if let Some(display) = windows.get_mut(index) {
                if debug.log && !display.has_frame {
                    eprintln!(
                        "[window] display {} first frame {}x{}",
                        index + 1,
                        frame.width,
                        frame.height
                    );
                }
                if !display.has_frame || (display.frame.width, display.frame.height) != (frame.width, frame.height) {
                    note_display(&source, started, format_args!("display {} picture {}x{}", index + 1, frame.width, frame.height));
                }
                crate::trace::picture(index, &frame);
                // The lock-screen check reads display 1 at most every 50 ms.
                if index == 0 && lock_grid_at.is_none_or(|at| at.elapsed() >= Duration::from_millis(50)) {
                    lock_grid_at = Some(Instant::now());
                    let (width, height, grid) = crate::lock_watch::grey_grid(&frame);
                    lock_watch.picture(width, height, grid);
                }
                let previous = std::mem::replace(&mut display.frame, frame);
                if prediction.enabled && display.has_frame {
                    // Keep the oldest unchecked picture if two arrive first.
                    display.unpredicted.get_or_insert(previous);
                }
                // A real frame replaces any prediction drawn on the old one.
                display.shown = None;
                display.drawn_shift = None;
                display.has_frame = true;
                if already_drawn {
                    // Drawn by `tracking_tick` during an AppKit loop; drawing
                    // it again would only add a present.
                    display.new_picture = false;
                    display.picked = None;
                } else {
                    display.frame_changed = true;
                    display.new_picture = true;
                    display.picked.get_or_insert_with(Instant::now);
                    if let Some(drawing) = display.draw_new_picture(interrupted) {
                        debug.picture(drawing);
                        if let FrameSource::Mailbox(mailbox) = &source {
                            mailbox.record_upload(drawing);
                        }
                    }
                }
            }
            ready |= index == 0;
        }
        if closed {
            let _ = input.try_send(LocalInput::FocusLost);
            // The owner joins the worker and reports its actual result.
            if !ready {
                return Err(Error::Invalid("remote desktop produced no video frame"));
            }
            ended = true;
            break;
        }
        let elapsed = started.elapsed();
        if !ready && first_frame_timeout.is_some_and(|timeout| elapsed >= timeout) {
            return Err(Error::Invalid("remote desktop produced no video frame"));
        }
        // Rebuilt by `refresh`, so closed windows leave no strip behind.
        DRAG_STRIPS.with(|strips| strips.borrow_mut().clear());
        for (index, display) in windows.iter_mut().enumerate() {
            let title = if !ready || !input_ready {
                format!(
                    "Rust PCoIP — {} ({}s) — close to cancel",
                    if ready {
                        "Waiting for keyboard/mouse"
                    } else {
                        status
                    },
                    elapsed.as_secs()
                )
            } else if interrupted {
                "Rust PCoIP — Connection interrupted, reconnecting…".into()
            } else if index == 0 {
                match unlock_note {
                    Some((note, at)) if at.elapsed() < Duration::from_secs(8) => format!("Rust PCoIP — {note}"),
                    _ => "Rust PCoIP".into(),
                }
            } else if !display.has_frame {
                format!("Rust PCoIP — Display {} (starting…)", index + 1)
            } else {
                format!("Rust PCoIP — Display {}", index + 1)
            };
            display.set_title(title);
            if index == 0 {
                crate::claude_drawer::tick(
                    display.window.get_window_handle(),
                    pressed_mouse_buttons() & 1 != 0,
                );
                set_menu_state(&DRAWER_ITEM, crate::claude_drawer::is_open());
                if let Some(&item) = DRAWER_ITEM.get() {
                    let title = if crate::claude_drawer::has_attention() {
                        c"Claude CLI Drawer ●"
                    } else {
                        c"Claude CLI Drawer"
                    };
                    unsafe {
                        let ns_str: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
                            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                        let s = ns_str(
                            objc_getClass(c"NSString".as_ptr()),
                            sel_registerName(c"stringWithUTF8String:".as_ptr()),
                            title.as_ptr(),
                        );
                        let set_title: unsafe extern "C" fn(Object, Object, Object) =
                            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                        set_title(item as Object, sel_registerName(c"setTitle:".as_ptr()), s);
                    }
                }
            }
            display.refresh(&mut density);
        }
        debug.geometry(
            &windows[0].window,
            windows[0].geometry.as_ref(),
            &windows[0].frame,
        );
        let now = Instant::now();
        let over = windows
            .iter()
            .filter(|display| ready && display.active)
            .find_map(|display| display.geometry.as_ref().filter(|g| g.inside()).map(|g| g.mouse));
        let recovered = pointer_watch.update(over, pressed_mouse_buttons() != 0, now);
        // Recorded on change; whole seconds are enough for a running spell
        // (the exact value is recorded when the window closes).
        let stats = pointer_watch.stats(now);
        let counts = |stats: CursorStats| CursorStats { longest_invisible: Duration::ZERO, ..stats };
        if counts(stats) != counts(recorded_cursor)
            || stats.longest_invisible.as_secs() != recorded_cursor.longest_invisible.as_secs()
        {
            if let FrameSource::Mailbox(mailbox) = &source {
                mailbox.record_cursor(stats);
            }
            recorded_cursor = stats;
        }
        // A stuck invisible pointer shows the last visible image (or the arrow).
        let shown_visible = cursor_visible || recovered;
        let shown_shape = if recovered && cursor_blank { &visible_shape } else { &cursor_shape };
        for (index, display) in windows.iter_mut().enumerate() {
            if strip_moving.is_some_and(|(moving, _)| moving == index) {
                display.local_cursor.set(true);
                unsafe {
                    send_object(send_object(objc_getClass(c"NSCursor".as_ptr()), c"closedHandCursor"), c"set");
                }
                continue;
            }
            let inside = display.geometry.as_ref().is_some_and(ViewGeometry::inside);
            // In macOS's resize zones (edges, corners) its resize arrows show:
            // the pointer is neither hidden nor given the remote shape there.
            let resize_zone = display.geometry.as_ref().is_some_and(|geometry| geometry.resize_zone);
            // Leaving the window: give the Mac back its normal arrow so a remote
            // I-beam or resize shape does not linger over other apps.
            if display.was_inside && !inside && !resize_zone {
                NativeCursor::set_arrow();
            }
            display.was_inside = inside && !resize_zone;
            // Hide the pointer only when the server hides its own.
            let active = display.active;
            display
                .local_cursor
                .set(!ready || !active || !inside || resize_zone || shown_visible);
            if resize_zone || !(ready && active && inside && shown_visible) {
                continue;
            }
            match shown_shape {
                Some(shape) => {
                    // Desktop scale, but at least normal Mac pointer size:
                    // a 22-px remote pointer on a high-density panel was
                    // about half size. Large (200 % scaled) remote pointers
                    // stay at desktop scale.
                    let desktop = display.geometry.as_ref().map_or(1.0, |g| g.width)
                        / display.frame.width.max(1) as f64;
                    let points = desktop.max((24.0 / shape.height.max(1) as f64).min(1.0));
                    let identity = std::sync::Arc::as_ptr(shape) as usize;
                    if native_cursor
                        .as_ref()
                        .is_none_or(|(_, id, scale)| *id != identity || *scale != points.to_bits())
                    {
                        native_cursor = NativeCursor::new(shape, points)
                            .map(|cursor| (cursor, identity, points.to_bits()));
                    }
                    match &native_cursor {
                        Some((cursor, _, _)) => {
                            // Re-set only when something else changed it.
                            let current = unsafe {
                                send_object(objc_getClass(c"NSCursor".as_ptr()), c"currentCursor")
                            };
                            if current != cursor.cursor {
                                debug.cursor_resets += 1;
                                cursor.set();
                            }
                        }
                        None => NativeCursor::set_arrow(),
                    }
                }
                None => NativeCursor::set_arrow(),
            }
        }
        let update_started = Instant::now();
        for display in &mut windows {
            let changed = display.new_picture;
            let drawing = display.present(interrupted)?;
            if changed {
                debug.picture(drawing);
                if let FrameSource::Mailbox(mailbox) = &source {
                    mailbox.record_upload(drawing);
                }
            }
        }
        debug.tick(update_started.elapsed());
        // Scroll prediction compares the new picture with the one it replaced,
        // now that it is on its way to the display.
        for display in &mut windows {
            if let Some(previous) = display.unpredicted.take()
                && prediction.enabled
            {
                let pointer = display
                    .geometry
                    .as_ref()
                    .map_or((-1.0, -1.0), |g| g.desktop_position(&display.frame));
                display.predictor.frame(&previous, &display.frame, pointer, Instant::now());
            }
        }
        // Drained every pass: keys typed and scrolls made before input is
        // ready (or while no display window is focused) are dropped, not
        // replayed later.
        let keys = key_monitor
            .as_ref()
            .map(KeyMonitor::take)
            .unwrap_or_default();
        // Event made → handled here (sent to the worker just below).
        if let Some(age) = take_input_age() {
            debug.input_age(age);
            if let FrameSource::Mailbox(mailbox) = &source {
                mailbox.record_input_wait(age);
            }
        }
        let mut scrolls = SCROLL_EVENTS.with(|events| std::mem::take(&mut *events.borrow_mut()));
        if SWIPE_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            swipe_tumbles.toggle();
        }
        // Keep This Display on Top acts on the front display window; its
        // check mark follows whichever display is in front.
        if ON_TOP_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed)
            && let Some(display) = windows.iter_mut().find(|display| display.active)
        {
            display.placement.on_top = !display.placement.on_top;
            display.apply_level();
            let placements: Vec<WindowPlacement> = windows.iter().map(|display| display.placement).collect();
            WindowPlacement::save_all(&placements);
        }
        if let Some(display) = windows.iter().find(|display| display.active)
            && on_top_shown != Some(display.placement.on_top)
        {
            on_top_shown = Some(display.placement.on_top);
            set_menu_state(&ON_TOP_ITEM, display.placement.on_top);
        }
        let chosen = SIZE_CHOSEN.swap(usize::MAX, std::sync::atomic::Ordering::Relaxed);
        if chosen < DESKTOP_SIZES.len() && chosen != desktop_size {
            // Each display is asked for its new size once it settles.
            desktop_size = chosen;
            show_desktop_size(chosen);
            if let Some(path) = desktop_size_path() {
                let _ = path.parent().map(std::fs::create_dir_all);
                let _ = std::fs::write(path, format!("{}\n", DESKTOP_SIZES[chosen].1));
            }
        }
        let chosen = SHARPNESS_CHOSEN.swap(usize::MAX, std::sync::atomic::Ordering::Relaxed);
        if chosen < SHARPNESS_LEVELS.len() && chosen != sharpness {
            sharpness = chosen;
            SHARPNESS_BITS.store(
                SHARPNESS_LEVELS[chosen].2.to_bits(),
                std::sync::atomic::Ordering::Relaxed,
            );
            show_checked(&SHARPNESS_ITEMS, chosen);
            if let Some(path) = sharpness_path() {
                let _ = path.parent().map(std::fs::create_dir_all);
                let _ = std::fs::write(path, format!("{}\n", SHARPNESS_LEVELS[chosen].1));
            }
            for display in &mut windows {
                display.frame_changed = true;
            }
        }
        let chosen = BANDWIDTH_CHOSEN.swap(usize::MAX, std::sync::atomic::Ordering::Relaxed);
        if chosen < BANDWIDTH_LIMITS.len() && chosen != bandwidth_limit {
            bandwidth_limit = chosen;
            show_checked(&BANDWIDTH_ITEMS, chosen);
            if let Some(path) = bandwidth_path() {
                let _ = path.parent().map(std::fs::create_dir_all);
                let _ = std::fs::write(path, format!("{}\n", BANDWIDTH_LIMITS[chosen].1));
            }
        }
        if UNCOMPRESSED_AUDIO_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            uncompressed_audio.toggle();
        }
        if MCP_BRIDGE_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            mcp_bridge.toggle();
        }
        if PLAY_SOUND_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            play_sound.toggle();
            crate::audio::MUTED.store(!play_sound.enabled, std::sync::atomic::Ordering::Relaxed);
        }
        if MICROPHONE_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            microphone.toggle();
            crate::audio::MIC_OFF.store(!microphone.enabled, std::sync::atomic::Ordering::Relaxed);
        }
        if PAUSE_HIDDEN_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            pause_hidden.toggle();
        }
        if low_power.1.elapsed() >= Duration::from_secs(1) {
            low_power = (low_power_mode(), Instant::now());
        }
        if ready {
            // Hidden: no display window visible (minimized, covered, another
            // Space) for a second — not while a new window is still being
            // shown or Spaces are switching. Showing one resumes at once.
            let hidden = windows.iter().all(|display| !display.visible());
            hidden_since = if hidden { hidden_since.or(Some(Instant::now())) } else { None };
            let conditions = Conditions {
                paused: pause_hidden.enabled && hidden_since.is_some_and(|since| since.elapsed() >= HIDDEN_PAUSE_AFTER),
                metered: NETWORK_METERED.load(std::sync::atomic::Ordering::Relaxed),
                low_power: low_power.0,
            };
            let (rate, reason) = bandwidth_policy(BANDWIDTH_LIMITS[bandwidth_limit].2, conditions);
            if advertised != Some(rate) {
                advertised = Some(rate);
                if let Ok(mut summary) = BANDWIDTH_SUMMARY.lock() {
                    *summary = reason;
                }
                if debug.log {
                    eprintln!("[window {:>6.2}s] decoder rate {rate} B/s ({conditions:?})", started.elapsed().as_secs_f32());
                }
                emit(&input, LocalInput::DecoderRate { bytes_per_second: rate })?;
            }
        }
        if KEEP_HOUDINI_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            keep_houdini.toggle();
            // Turned on: check now (windows may already be off screen).
            onscreen_due = keep_houdini.enabled.then(Instant::now);
        }
        if keep_houdini.enabled && onscreen_due.is_some_and(|due| Instant::now() >= due) {
            onscreen_due = None;
            keep_houdini_on_screen(debug.log);
        }
        if SHOW_POINTER_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            if cursor_blank {
                cursor_shape = visible_shape.clone();
                cursor_blank = false;
            }
            cursor_visible = true;
            pointer_watch.stats.forced += 1;
            pointer_watch.server(false);
        }
        if DOCK_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            live_dock.toggle();
            if !live_dock.enabled {
                dock_preview = None; // back to the app icon
            }
        }
        // The newest pane map, for the Dock tile and trackpad gestures.
        if let Some(feed) = &pane_feed {
            for map in feed.maps.try_iter() {
                pane_map = map;
            }
        }
        if live_dock.enabled && ready && windows[0].has_frame {
            if dock_preview.is_none() {
                dock_preview = DockPreview::install();
            }
            if let Some(preview) = &mut dock_preview
                && preview.due()
            {
                // Houdini's viewport on display 1, from the pane map, placed
                // as the pointer is (the displays as shown, not as asked for).
                let frame = &windows[0].frame;
                let pictures: Vec<_> =
                    windows.iter().map(|display| display.has_frame.then_some((display.frame.width as u32, display.frame.height as u32))).collect();
                let place = shown_layout(&pictures, &layout, &arrangement).first().map_or((0, 0), |display| (display.x, display.y));
                let focus = pane_map
                    .viewport_in([place.0, place.1, frame.width as i32, frame.height as i32])
                    .map(|[x, y, width, height]| [x - place.0, y - place.1, width, height]);
                preview.show(frame, focus);
            }
        }
        if AUTO_UNLOCK_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            auto_unlock.toggle();
            if !auto_unlock.enabled {
                if let Ok(mut held) = crate::lock_watch::PASSWORD.lock() {
                    *held = None;
                }
            } else if !crate::lock_watch::have_password() {
                unlock_note = Some(("Automatic unlock starts from your next sign-in.", Instant::now()));
            }
        }
        if LEARN_LOCK_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            let frame = &windows[0].frame;
            let (width, height, grid) = crate::lock_watch::grey_grid(frame);
            lock_watch.picture(width, height, grid);
            let pictures: Vec<_> = windows
                .iter()
                .map(|display| display.has_frame.then_some((display.frame.width as u32, display.frame.height as u32)))
                .collect();
            let place = shown_layout(&pictures, &layout, &arrangement)
                .first()
                .map_or((0, 0), |display| (display.x, display.y));
            let field = last_pointer.map(|(x, y, _)| {
                (
                    ((x - place.0 as f32) / frame.width.max(1) as f32).clamp(0.0, 1.0),
                    ((y - place.1 as f32) / frame.height.max(1) as f32).clamp(0.0, 1.0),
                )
            });
            let note = match field.map(|field| lock_watch.learn(field)) {
                None => "Learn Lock Screen: move the pointer over the password box first.",
                Some(Ok(profile)) if profile.save() => "Lock screen learned.",
                Some(Ok(_)) => "Lock screen learned for this session (could not save it).",
                Some(Err(message)) => message,
            };
            unlock_note = Some((note, Instant::now()));
            crate::trace::event("unlock", format_args!("{note}"));
        }
        if ready && input_ready && !interrupted {
            let unlock_armed = auto_unlock.enabled && crate::lock_watch::have_password();
            match lock_watch.step(Instant::now(), crate::lock_watch::present(opened), unlock_armed) {
                crate::lock_watch::Action::Point(fx, fy) => {
                    crate::lock_watch::AUTOMATING.store(true, std::sync::atomic::Ordering::Relaxed);
                    let pictures: Vec<_> = windows
                        .iter()
                        .map(|display| display.has_frame.then_some((display.frame.width as u32, display.frame.height as u32)))
                        .collect();
                    let shown = shown_layout(&pictures, &layout, &arrangement);
                    let local = (fx * windows[0].frame.width as f32, fy * windows[0].frame.height as f32);
                    if let Some(((x, y), (width, height))) = place_point(&shown, 0, local) {
                        let (width, height) = (width as usize, height as usize);
                        emit(&input, LocalInput::Pointer { x, y, buttons: 0, width, height })?;
                        last_pointer = Some((x, y, 0));
                    }
                }
                crate::lock_watch::Action::Type => {
                    let pictures: Vec<_> = windows
                        .iter()
                        .map(|display| display.has_frame.then_some((display.frame.width as u32, display.frame.height as u32)))
                        .collect();
                    let shown = shown_layout(&pictures, &layout, &arrangement);
                    let desktop_size = crate::imaging::Display::bounds(&shown);
                    let (width, height) = (desktop_size.0 as usize, desktop_size.1 as usize);
                    if let Some((x, y, _)) = last_pointer {
                        for buttons in [1, 0] {
                            emit(&input, LocalInput::Pointer { x, y, buttons, width, height })?;
                        }
                    }
                    if let Ok(held) = crate::lock_watch::PASSWORD.lock()
                        && let Some(password) = held.as_ref()
                    {
                        typing = Some(TypeOut::password(password));
                    }
                }
                crate::lock_watch::Action::Report(note) => {
                    unlock_note = Some((note, Instant::now()));
                    crate::trace::event("unlock", format_args!("{note}"));
                }
                crate::lock_watch::Action::None => {}
            }
        }
        crate::lock_watch::AUTOMATING.store(lock_watch.busy(), std::sync::atomic::Ordering::Relaxed);
        if STRIP_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            let shown = !SHOW_DRAG_STRIP.load(std::sync::atomic::Ordering::Relaxed);
            SHOW_DRAG_STRIP.store(shown, std::sync::atomic::Ordering::Relaxed);
            set_menu_state(&STRIP_ITEM, shown);
        }
        if LOW_LATENCY_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            low_latency_window.toggle();
            LOW_LATENCY_WINDOW.store(low_latency_window.enabled, std::sync::atomic::Ordering::Relaxed);
        }
        if FILL_FULLSCREEN_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            fill_fullscreen.toggle();
            FILL_FULLSCREEN.store(fill_fullscreen.enabled, std::sync::atomic::Ordering::Relaxed);
            // A window already filling its screen goes fullscreen now.
            for display in &mut windows {
                display.fill_armed = fill_fullscreen.enabled;
            }
        }
        if HARDWARE_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            hardware_decoding.toggle();
            crate::vt_video::HARDWARE_DECODING.store(hardware_decoding.enabled, std::sync::atomic::Ordering::Relaxed);
        }
        if PREDICT_CLICKED.swap(false, std::sync::atomic::Ordering::Relaxed) {
            prediction.toggle();
            for display in &mut windows {
                display.predictor = Default::default();
                if display.shown.take().is_some() {
                    display.frame_changed = true;
                }
                display.drawn_shift = None;
            }
        }
        if MacShortcuts::clicked() {
            mac_shortcuts.toggle();
            // Held keys were pressed under the old mapping; release them.
            release_keys = true;
        }
        debug.keys(&keys, &mac_shortcuts);
        // Keep each remote display the size of its window and the displays
        // arranged as the windows are. From the start, not once video flows:
        // a request that reaches the session before imaging opens becomes the
        // first topology, so the first picture already fits the window (it
        // used to arrive at 1920×1080, stretched, then corrected). Not while
        // a button is held (a window being dragged across another must not
        // reconfigure the desktop on the way).
        if pressed_mouse_buttons() == 0 {
            let sizes: Option<Vec<(u32, u32)>> = windows
                .iter_mut()
                .map(|display| display.settled_size(DESKTOP_SIZES[desktop_size].2))
                .collect();
            let frames: Option<Vec<(f64, f64, f64, f64)>> = windows
                .iter_mut()
                .map(|display| display.settled_frame().map(|f| (f.x, f.y, f.width, f.height)))
                .collect();
            if let (Some(sizes), Some(frames)) = (sizes, frames) {
                let placed = crate::imaging::Arrangement::from_frames(&frames);
                let wanted = placed.place(&sizes);
                let change = layout_change(&layout, &wanted);
                // Moving windows changes only where the displays sit: wait for
                // the arrangement to rest, so arranging several windows in a
                // row reconfigures the desktop once.
                let due = match change {
                    Some(LayoutChange::Arrangement) => {
                        if arranging.as_ref().is_none_or(|(pending, _)| *pending != wanted) {
                            arranging = Some((wanted.clone(), Instant::now()));
                        }
                        arranging.as_ref().is_some_and(|(_, since)| since.elapsed() >= ARRANGE_SETTLE)
                    }
                    Some(_) => true,
                    None => false,
                };
                if change.is_none() {
                    arranging = None;
                }
                if let Some(change) = change.filter(|_| due) {
                    arranging = None;
                    if let FrameSource::Mailbox(mailbox) = &source {
                        mailbox.record_layout_change(change);
                    }
                    let asked: Vec<String> = wanted.iter().map(|d| format!("{}x{}@{},{}", d.width, d.height, d.x, d.y)).collect();
                    let windows_now: Vec<String> = windows.iter().map(describe_window).collect();
                    note_display(
                        &source,
                        started,
                        format_args!(
                            "request {change:?} [{}] size={} windows [{}]",
                            asked.join(" "),
                            DESKTOP_SIZES[desktop_size].0.to_string_lossy(),
                            windows_now.join(" ")
                        ),
                    );
                    if debug.log {
                        eprintln!(
                            "[window {:>6.2}s] display request ({change:?}) {:?}",
                            started.elapsed().as_secs_f32(),
                            wanted.iter().map(|d| (d.x, d.y, d.width, d.height)).collect::<Vec<_>>(),
                        );
                    }
                    arrangement = placed;
                    layout = wanted.clone();
                    if let Ok(mut summary) = DISPLAY_SUMMARY.lock() {
                        let sizes: Vec<String> = layout.iter().map(|d| format!("{}×{}", d.width, d.height)).collect();
                        *summary = format!(
                            "{} ({})",
                            sizes.join(", "),
                            DESKTOP_SIZES[desktop_size].0.to_string_lossy()
                        );
                    }
                    emit(&input, LocalInput::Displays { layout: wanted })?;
                    onscreen_due = Some(Instant::now() + ONSCREEN_DELAY);
                }
            }
        }
        // Input is held while the connection is interrupted; late keys must
        // not land somewhere unexpected when it resumes.
        if !ready || !input_ready || interrupted {
            continue;
        }
        // Self-tests drive input without a person, so they must not depend on
        // which app macOS happens to put in front.
        let active = windows.iter().any(|display| display.active) || debug.self_test();
        if focused && !active {
            let _ = gestures.finish();
            MIDDLE_PRESS.set(0);
            gesture_anchor = None;
            suspended.clear();
            emit(&input, LocalInput::FocusLost)?;
            last_pointer = None;
            drag = None;
            drag_over = None;
            auto_repeat.held = None;
            typing = None;
        }
        let gained = active && !focused;
        focused = active;
        // Unfocused, a display window still takes scrolls and middle/right
        // clicks, as Mac windows do; the keyboard and plain hovering stay
        // with the app in front.
        let now = Instant::now();
        if active {
            if std::mem::take(&mut release_keys) {
                emit(&input, LocalInput::FocusLost)?;
                auto_repeat.held = None;
            }
            // Modifiers already held when a display window gains focus reach
            // the server (⌘-Tab back in, keep ⌘, press V), as the official
            // client presses them again (0x1004c16c8, 0x1004b01dc).
            if gained {
                // The Key Repeat settings may have changed meanwhile.
                auto_repeat.follow_mac();
            }
            if gained && !gestures.active() {
                for code in MODIFIER_KEYS {
                    if modifier_held(code) {
                        emit(&input, LocalInput::Key { code: mac_shortcuts.remote_key(code), pressed: true })?;
                    }
                }
            }
            // The agent reports its lock lights only when one changes: until a
            // report, two Num Lock taps (no net change) make it send one, as
            // the official client does ("Forcing host to send Set Kbd Lock
            // Status APDU", 0x1004b01dc).
            if (std::mem::take(&mut lock_probe) || gained) && !lock_sync.active() {
                if debug.log {
                    eprintln!("[window] asking the server for its lock lights (two Num Lock taps)");
                }
                for pressed in [true, false, true, false] {
                    emit(&input, LocalInput::Key { code: NUM_LOCK, pressed })?;
                }
            }
            // A key press (not a modifier) cancels typing in progress.
            if typing.is_some()
                && keys.iter().any(|&(code, pressed)| {
                    pressed && code != CAPS_LOCK && modifier_mask(code).is_none()
                })
            {
                typing = None;
                if debug.log {
                    eprintln!("[window] typing cancelled by a key press");
                }
            }
            if TYPE_CLIPBOARD.swap(false, std::sync::atomic::Ordering::Relaxed) {
                typing = clipboard_text().map(|text| TypeOut::new(&text));
                if debug.log {
                    eprintln!(
                        "[window] typing clipboard: {} keys, {} characters skipped",
                        typing.as_ref().map_or(0, |t| t.keys.len()),
                        typing.as_ref().map_or(0, |t| t.skipped),
                    );
                }
            }
            for (code, pressed) in keys {
                // With lock reports, Caps Lock follows the Mac's state below.
                if code == CAPS_LOCK && lock_sync.active() {
                    continue;
                }
                // During a gesture the server sees no modifiers (Shift would make
                // Houdini's navigation "precise"); they are pressed again after.
                if gestures.active() && modifier_mask(code).is_some() {
                    suspended.retain(|&held| held != code);
                    if pressed {
                        suspended.push(code);
                    }
                    continue;
                }
                let code = mac_shortcuts.remote_key(code);
                auto_repeat.key(code, pressed, now);
                emit(&input, LocalInput::Key { code, pressed })?;
            }
            if let Some(text) = typing.as_mut()
                && !local_modifiers_held()
            {
                match text.next(lock_sync.remote_caps()) {
                    Some(events) => {
                        for (code, pressed) in events {
                            emit(&input, LocalInput::Key { code, pressed })?;
                        }
                    }
                    None => typing = None,
                }
            }
            for code in lock_sync.corrections(local_caps_lock(), now) {
                if debug.log {
                    eprintln!("[window] lock sync: tapping mac 0x{code:02x}");
                }
                for pressed in [true, false] {
                    emit(&input, LocalInput::Key { code, pressed })?;
                }
            }
            if let Some(code) = auto_repeat.due(now) {
                emit(
                    &input,
                    LocalInput::Key {
                        code,
                        pressed: true,
                    },
                )?;
            }
        }
        // Trackpad gestures over Houdini panes (G2): the pane map says what
        // is under the pointer; the translator turns two-finger drags and
        // pinches into the mouse actions Houdini expects there.
        let shown = shown_layout(
            &windows
                .iter()
                .map(|display| display.has_frame.then_some((display.frame.width as u32, display.frame.height as u32)))
                .collect::<Vec<_>>(),
            &layout,
            &arrangement,
        );
        let cycle = debug.gesture_cycle();
        let first = windows.first().map_or(0, |display| display.window.get_window_handle() as usize);
        scrolls.extend(cycle.iter().map(|&trackpad| ScrollEvent { window: first, units: (0.0, 0.0), trackpad: Some(trackpad) }));
        let middle = MIDDLE_PRESS.with(std::cell::Cell::get);
        let real_button = windows.iter().any(|display| {
            display.window.get_mouse_down(MouseButton::Left)
                || display.window.get_mouse_down(MouseButton::Right)
                || middle == display.window.get_window_handle() as usize
        });
        let mut gesture_actions = Vec::new();
        // A real button ends a gesture; this pass's scrolls are wheel ones.
        let gestures_allowed = !(real_button && gestures.active());
        if !gestures_allowed {
            gesture_actions.extend(gestures.finish());
        }
        gestures.swipe_tumbles = swipe_tumbles.enabled;
        // Where a new gesture would anchor: (window, remote point, bounds).
        let mut gesture_here = None;
        // (pane, modifiers, scale) for this pass's trackpad events.
        let mut gesture_context = None;
        if gestures_allowed && scrolls.iter().any(|scroll| scroll.trackpad.is_some()) && !pane_map.is_empty() {
            let target = gesture_anchor.map(|(index, _, _)| index).or_else(|| {
                windows
                    .iter()
                    .position(|display| display.has_frame && display.geometry.as_ref().is_some_and(ViewGeometry::inside))
                    .or((!cycle.is_empty()).then_some(0))
            });
            if let Some(index) = target.filter(|&index| index < windows.len())
                && let Some(geometry) = &windows[index].geometry
            {
                let display = &windows[index];
                let (x, y) = if cycle.is_empty() {
                    geometry.desktop_position(&display.frame)
                } else {
                    // Self-test: the middle of the display.
                    (display.frame.width as f32 / 2.0, display.frame.height as f32 / 2.0)
                };
                let (here, bounds) = place_point(&shown, index, (x, y))
                    .unwrap_or(((x, y), (display.frame.width as u32, display.frame.height as u32)));
                gesture_here = Some((index, here, bounds));
                let scale = display.frame.width as f64 / geometry.width.max(1.0);
                let flags = modifier_flags();
                let modifiers = crate::gestures::Modifiers {
                    shift: flags & SHIFT_FLAG != 0,
                    option: flags & OPTION_FLAG != 0,
                    command: flags & COMMAND_FLAG != 0,
                };
                // The pane where the gesture started, while one is going on.
                let at = gesture_anchor.map_or(here, |(_, start, _)| start);
                gesture_context = Some((pane_map.at(at.0, at.1), modifiers, scale));
            }
        }
        // Each scroll becomes a gesture or wheel units for its window.
        let mut wheel = vec![(0.0f32, 0.0f32); windows.len()];
        for scroll in scrolls {
            if let (Some(event), Some((pane, modifiers, scale))) = (scroll.trackpad, gesture_context)
                && let Some(actions) = gestures.event(event, pane, modifiers, scale, now)
            {
                if debug.log && !actions.is_empty() {
                    eprintln!("[window] gesture over {pane:?}: {actions:?}");
                }
                gesture_actions.extend(actions);
                continue;
            }
            if let Some(index) = windows.iter().position(|display| display.window.get_window_handle() as usize == scroll.window) {
                wheel[index].0 += scroll.units.0;
                wheel[index].1 += scroll.units.1;
            }
        }
        gesture_actions.extend(gestures.tick(now));
        for action in gesture_actions {
            match action {
                crate::gestures::Action::SuspendModifiers => {
                    // Unfocused, the Mac's modifiers belong to the app in
                    // front; the server has none of them down.
                    for code in MODIFIER_KEYS.into_iter().filter(|_| active) {
                        if modifier_held(code) && !suspended.contains(&code) {
                            suspended.push(code);
                            emit(
                                &input,
                                LocalInput::Key {
                                    code: mac_shortcuts.remote_key(code),
                                    pressed: false,
                                },
                            )?;
                        }
                    }
                }
                crate::gestures::Action::Key(code, pressed) => {
                    emit(&input, LocalInput::Key { code, pressed })?
                }
                crate::gestures::Action::Pointer { offset, buttons } => {
                    let Some(anchor) = gesture_anchor.or(gesture_here) else {
                        continue;
                    };
                    let (_, start, (width, height)) = *gesture_anchor.get_or_insert(anchor);
                    let limit = ((width - 1) as f32, (height - 1) as f32);
                    let pointer = |x: f32, y: f32, buttons| LocalInput::Pointer {
                        x: x.clamp(0.0, limit.0),
                        y: y.clamp(0.0, limit.1),
                        buttons,
                        width: width as usize,
                        height: height as usize,
                    };
                    let (mut x, mut y) = (
                        start.0 + offset.0 - gesture_base.0,
                        start.1 + offset.1 - gesture_base.1,
                    );
                    if buttons != 0 && (x < 0.0 || y < 0.0 || x > limit.0 || y > limit.1) {
                        // At the desktop's edge the drag would stop: let go,
                        // return to the anchor and press again to carry on.
                        emit(&input, pointer(x, y, 0))?;
                        emit(&input, pointer(start.0, start.1, 0))?;
                        emit(&input, pointer(start.0, start.1, buttons))?;
                        gesture_base = offset;
                        gesture_last = None;
                        (x, y) = start;
                    }
                    emit(&input, pointer(x, y, buttons))?;
                    // Network editor pans move the content with the pointer:
                    // shift it locally until the server's picture catches up.
                    let (index, x, y) = (anchor.0, x.clamp(0.0, limit.0), y.clamp(0.0, limit.1));
                    if buttons != 0 && prediction.enabled && gestures.plain_pan() && index < windows.len() {
                        if let Some(last) = gesture_last
                            && (x, y) != last
                        {
                            let origin = shown.get(index).map_or((0.0, 0.0), |place| (place.x as f32, place.y as f32));
                            windows[index].predictor.input(
                                crate::reprojection::Gesture::Pan,
                                (x - last.0, y - last.1),
                                (start.0 - origin.0, start.1 - origin.1),
                                now,
                            );
                        }
                        gesture_last = Some((x, y));
                    }
                }
                crate::gestures::Action::Restore => {
                    gesture_anchor = None;
                    gesture_base = (0.0, 0.0);
                    gesture_last = None;
                    last_pointer = None;
                    for code in std::mem::take(&mut suspended) {
                        if modifier_held(code) && active {
                            emit(
                                &input,
                                LocalInput::Key {
                                    code: mac_shortcuts.remote_key(code),
                                    pressed: true,
                                },
                            )?;
                        }
                    }
                }
            }
        }
        // Drag strip: a held-back press becomes a click or a drag for the
        // desktop, or — held still — moves the Mac window (`strip_decision`).
        if let Some(press) = STRIP_PRESS.with(|slot| slot.borrow_mut().take()) {
            if let Some(old) = strip_pending.replace(press) {
                old.release();
            }
        }
        let held = pressed_mouse_buttons() & 1 != 0;
        if let Some((index, offset)) = strip_moving {
            if held && index < windows.len() {
                let mouse = global_mouse();
                unsafe {
                    let origin: unsafe extern "C" fn(Object, Object, NsPair) =
                        std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                    origin(
                        windows[index].window.get_window_handle(),
                        sel_registerName(c"setFrameOrigin:".as_ptr()),
                        NsPair(mouse.0 - offset.0, mouse.1 - offset.1),
                    );
                }
            } else {
                strip_moving = None;
                NativeCursor::set_arrow();
            }
        }
        if let Some(press) = strip_pending.take() {
            let index = windows.iter().position(|display| display.window.get_window_handle() as usize == press.window);
            let mouse = global_mouse();
            let moved = (mouse.0 - press.mouse.0).hypot(mouse.1 - press.mouse.1);
            match (index, strip_decision(held, moved, press.at.elapsed())) {
                (None, _) => press.release(),
                (Some(_), StripOutcome::Wait) => strip_pending = Some(press),
                (Some(index), StripOutcome::Click) => {
                    press.release();
                    let display = &windows[index];
                    if let Some(geometry) = &display.geometry
                        && let Some(((x, y), (width, height))) =
                            place_point(&shown, index, geometry.desktop_position(&display.frame))
                    {
                        for buttons in [1, 0] {
                            let (width, height) = (width as usize, height as usize);
                            emit(&input, LocalInput::Pointer { x, y, buttons, width, height })?;
                        }
                        last_pointer = Some((x, y, 0));
                    }
                }
                (Some(_), StripOutcome::DesktopDrag) => press.replay(),
                (Some(index), StripOutcome::MoveWindow) => {
                    press.release();
                    let frame = window_frame(&windows[index].window);
                    strip_moving = Some((index, NsPair(mouse.0 - frame.x, mouse.1 - frame.y)));
                }
            }
        }
        let strip_busy = strip_pending.is_some() || strip_moving.is_some();
        let under = windows.iter().position(|display| {
            display.has_frame && display.geometry.as_ref().is_some_and(ViewGeometry::inside)
        });
        let origin = drag.filter(|&index| index < windows.len());
        let source = pointer_window(under, origin, drag_over.filter(|&index| index < windows.len()));
        if let Some(index) = source.filter(|_| !gestures.active() && !strip_busy)
            && let Some(geometry) = &windows[index].geometry
        {
            let display = &windows[index];
            let inside = geometry.inside();
            let (x, y) = geometry.desktop_position(&display.frame);
            // Each display's place in the remote desktop as its picture shows
            // it; the absolute pointer spans the bounding box of all of them.
            let placed = place_point(&shown, index, (x, y));
            // PCoIP bit n = button n+1 (left, middle, right), as the Linux
            // agent maps them to BTN_LEFT/BTN_MIDDLE/BTN_RIGHT (0x626b60).
            let held = &windows[origin.unwrap_or(index)].window;
            let buttons = u8::from(held.get_mouse_down(MouseButton::Left))
                | (u8::from(middle == held.get_window_handle() as usize) << 1)
                | (u8::from(held.get_mouse_down(MouseButton::Right)) << 2);
            if let Some(((x, y), (width, height))) = placed {
                let pointer = (x, y, buttons);
                // Outside the window, keep tracking only while a button is held
                // (drags continue to the edge) and always report a button change
                // (a release outside must not leave a button stuck). Otherwise the
                // remote pointer stays where it left instead of sliding along the
                // edge into hot corners or auto-hiding panels.
                let button_change = last_pointer.is_some_and(|(_, _, held)| held != buttons);
                let under_bar = buttons == 0 && display.title_bar.covers(geometry);
                // Unfocused: only to scroll or click with the middle or right
                // button there (a left click makes the window key first).
                let wanted = active || buttons & !1 != 0 || button_change || wheel[index] != (0.0, 0.0);
                if (inside || buttons != 0 || button_change)
                    && wanted
                    && !under_bar
                    && last_pointer != Some(pointer)
                {
                    emit(
                        &input,
                        LocalInput::Pointer {
                            x: pointer.0,
                            y: pointer.1,
                            buttons,
                            width: width as usize,
                            height: height as usize,
                        },
                    )?;
                    last_pointer = Some(pointer);
                }
            }
            if buttons != 0 {
                drag = Some(origin.unwrap_or(index));
                drag_over = Some(index);
            } else {
                drag = None;
                drag_over = None;
            }
            // A pan carried onto another display starts afresh there.
            for (other, display) in windows.iter_mut().enumerate() {
                if other != index {
                    display.pan_from = None;
                }
            }
            // Middle-button drags pan 2D views (Houdini's network editor).
            let display = &mut windows[index];
            if prediction.enabled && buttons & 2 != 0 {
                if let Some(from) = display.pan_from {
                    let delta = (x - from.0, y - from.1);
                    if delta != (0.0, 0.0) {
                        display.predictor.input(
                            crate::reprojection::Gesture::Pan,
                            delta,
                            (x, y),
                            Instant::now(),
                        );
                    }
                }
                display.pan_from = Some((x, y));
            } else {
                display.pan_from = None;
            }
        }
        let synthetic = debug.scroll_cycle();
        for (index, display) in windows.iter_mut().enumerate() {
            // In notches (120 units each); the encoder carries the remainder.
            let scroll = Some(wheel[index])
                .filter(|&units| units != (0.0, 0.0))
                .map(|(x, y)| (x / 120.0, y / 120.0))
                .or(synthetic.filter(|_| index == 0));
            if let Some((horizontal, vertical)) = scroll {
                if debug.log {
                    eprintln!("[window] wheel display {}: {horizontal:+.3},{vertical:+.3} notches", index + 1);
                }
                if prediction.enabled
                    && let Some(geometry) = &display.geometry
                {
                    let pointer = if synthetic.is_some() {
                        // Self-test: the middle of the simulated scrolling pane.
                        (display.frame.width as f32 * 0.75, display.frame.height as f32 * 0.6)
                    } else {
                        geometry.desktop_position(&display.frame)
                    };
                    display.predictor.input(
                        crate::reprojection::Gesture::Scroll,
                        (horizontal, vertical),
                        pointer,
                        Instant::now(),
                    );
                }
                emit(
                    &input,
                    LocalInput::Scroll {
                        horizontal,
                        vertical,
                    },
                )?;
            }
            // Draw the predicted shift (or drop it once the frames caught up).
            if prediction.enabled {
                let shift = display.predictor.shift(Instant::now());
                if shift != display.drawn_shift {
                    if debug.log
                        && let Some((_, dx, dy)) = shift
                    {
                        eprintln!(
                            "[window {:>6.2}s] predicted shift display {} dx={dx} dy={dy}",
                            started.elapsed().as_secs_f32(),
                            index + 1
                        );
                    }
                    // The renderer shifts in its shader; minifb needs a copy.
                    display.shown = shift
                        .filter(|_| display.renderer.is_none() && display.frame.surface.is_none())
                        .map(|(region, dx, dy)| crate::reprojection::shifted(&display.frame, region, dx, dy));
                    display.drawn_shift = shift;
                    display.frame_changed = true;
                }
            }
        }
    }
    if let FrameSource::Mailbox(mailbox) = &source {
        mailbox.record_cursor(pointer_watch.stats(Instant::now()));
    }
    let placements: Vec<WindowPlacement> =
        windows.iter().map(|display| display.placement).collect();
    WindowPlacement::save_all(&placements);
    if debug.log {
        eprintln!(
            "[window] new pictures drawn ({}): {}",
            if windows.first().is_some_and(|display| display.renderer.is_some()) { "Metal renderer" } else { "minifb upload" },
            debug.pictures.summary()
        );
        eprintln!(
            "[window] saved placements {placements:?}; video colour space at close: {}",
            windows[0]
                .tagged
                .map_or("untagged (no MTKView)".into(), layer_colour_space)
        );
    }
    if !ended {
        let _ = input.try_send(LocalInput::Closed);
    }
    Ok(())
}

