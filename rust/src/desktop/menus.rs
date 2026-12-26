use super::*;

/// Displays ▸ Hide Scroll Latency (C4): shift the pane under the pointer
/// locally during scrolls and middle-drag pans. On unless turned off; kept in
/// `~/Library/Application Support/Rust PCoIP/predict-scrolling`.
pub(super) static PREDICT_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static PREDICT_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn prediction_clicked(_: Object, _: Object, _: Object) {
    PREDICT_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
/// Displays ▸ Two-Finger Swipe Tumbles in Houdini: swap swipe pan and ⇧
/// tumble, like Houdini's own preference. Off unless turned on; kept in
/// `.../swipe-tumbles`.
pub(super) static SWIPE_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static SWIPE_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn swipe_clicked(_: Object, _: Object, _: Object) {
    SWIPE_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
/// Displays ▸ Hardware Video Decoding (`vt_video::HARDWARE_DECODING`): the
/// decoder switches at the next keyframe.
pub(super) static HARDWARE_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static HARDWARE_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn hardware_clicked(_: Object, _: Object, _: Object) {
    HARDWARE_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
/// Quit (the app menu, ⌘Q, the Dock, logout) ends the desktop the way
/// closing its window does — the server is told and the session is logged —
/// and the whole app then quits (the session reports "quit"). AppKit's own
/// terminate: ended this process on the spot: no goodbye to the server and
/// no session log, and since the desktop became the one Rust PCoIP in the
/// Dock and menu bar that was the natural way to quit.
pub static QUIT_REQUESTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// A desktop window is open (quit is intercepted only then).
pub(super) static DESKTOP_OPEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// AppKit's own terminate:, for quitting with no desktop open (logout).
pub(super) static ORIGINAL_TERMINATE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub(super) extern "C" fn terminate_requested(app: Object, selector: Object, sender: Object) {
    if DESKTOP_OPEN.load(std::sync::atomic::Ordering::Relaxed) {
        QUIT_REQUESTED.store(true, std::sync::atomic::Ordering::Relaxed);
        return;
    }
    let original = ORIGINAL_TERMINATE.load(std::sync::atomic::Ordering::Relaxed);
    if original != 0 {
        let original: extern "C" fn(Object, Object, Object) = unsafe { std::mem::transmute(original) };
        original(app, selector, sender);
    }
}
pub(super) fn intercept_quit() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        let method = class_getInstanceMethod(
            objc_getClass(c"NSApplication".as_ptr()),
            sel_registerName(c"terminate:".as_ptr()),
        );
        if !method.is_null() {
            let original = method_setImplementation(method, terminate_requested as *const std::ffi::c_void);
            ORIGINAL_TERMINATE.store(original as usize, std::sync::atomic::Ordering::Relaxed);
        }
    });
}
/// While a desktop is open this process is the one Rust PCoIP in the Dock,
/// menu bar and ⌘Tab; it steps out when the desktop closes (the helper stays
/// running between sessions to reconnect, and would leave a second icon).
pub(super) struct DesktopPresence;
impl DesktopPresence {
    pub(super) fn enter() -> Self {
        intercept_quit();
        // Regular, not accessory: tested 2026-10-29, an accessory desktop gets no menu bar.
        set_activation_policy(0); // NSApplicationActivationPolicyRegular
        DESKTOP_OPEN.store(true, std::sync::atomic::Ordering::Relaxed);
        crate::shotgrid_overlay::ensure_running();
        Self
    }
}
impl Drop for DesktopPresence {
    fn drop(&mut self) {
        DESKTOP_OPEN.store(false, std::sync::atomic::Ordering::Relaxed);
        crate::shotgrid_overlay::shutdown();
        // As the app itself (`gui_session::run_app`) it keeps its one Dock tile,
        // and hands the front to the sign-in window that comes back.
        if APP_MODE.load(std::sync::atomic::Ordering::Relaxed) {
            yield_to_sign_in();
        } else {
            set_activation_policy(1); // NSApplicationActivationPolicyAccessory
        }
    }
}
/// This process is Rust PCoIP itself, hosting the sign-in app as a helper with
/// no Dock tile (artist 2026-10-29: one tile; `gui_session::run_app`).
pub static APP_MODE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// The hosted sign-in app's process (app mode).
pub static SIGN_IN_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
/// macOS 14+ only lets an app come forward when the app in front yields to
/// it: the sign-in app has no Dock tile, so this app hands it the front.
pub(super) fn yield_to_sign_in() {
    let pid = SIGN_IN_PID.load(std::sync::atomic::Ordering::Relaxed);
    if pid <= 0 {
        return;
    }
    unsafe {
        let running: unsafe extern "C" fn(Object, Object, i32) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let target = running(
            objc_getClass(c"NSRunningApplication".as_ptr()),
            sel_registerName(c"runningApplicationWithProcessIdentifier:".as_ptr()),
            pid,
        );
        let app = send_object(objc_getClass(c"NSApplication".as_ptr()), c"sharedApplication");
        let responds: unsafe extern "C" fn(Object, Object, Object) -> bool =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let selector = sel_registerName(c"yieldActivationToApplication:".as_ptr());
        if !target.is_null() && responds(app, sel_registerName(c"respondsToSelector:".as_ptr()), selector) {
            let yield_to: unsafe extern "C" fn(Object, Object, Object) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            yield_to(app, selector, target);
        }
    }
}
/// Become the app: a regular app (Dock tile, ⌘Tab) with an app menu to quit,
/// before any desktop window exists.
pub fn enter_app_mode() {
    APP_MODE.store(true, std::sync::atomic::Ordering::Relaxed);
    unsafe {
        let app = send_object(objc_getClass(c"NSApplication".as_ptr()), c"sharedApplication");
        set_activation_policy(0);
        send_object(app, c"finishLaunching");
        // Opened by the artist: come forward (then `app_idle` hands the front
        // to the sign-in window). AppKit does this itself only inside -run.
        let responds: unsafe extern "C" fn(Object, Object, Object) -> bool =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        if responds(app, sel_registerName(c"respondsToSelector:".as_ptr()), sel_registerName(c"activate".as_ptr())) {
            send_object(app, c"activate");
        } else {
            let activate: unsafe extern "C" fn(Object, Object, bool) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            activate(app, sel_registerName(c"activateIgnoringOtherApps:".as_ptr()), true);
        }
        if send_object(app, c"mainMenu").is_null() {
            let string: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let text = |value: &std::ffi::CStr| {
                string(objc_getClass(c"NSString".as_ptr()), sel_registerName(c"stringWithUTF8String:".as_ptr()), value.as_ptr())
            };
            let init_item: unsafe extern "C" fn(Object, Object, Object, Object, Object) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let set: unsafe extern "C" fn(Object, Object, Object) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let bar = send_object(send_object(objc_getClass(c"NSMenu".as_ptr()), c"alloc"), c"init");
            let holder = send_object(send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"), c"init");
            let menu = send_object(send_object(objc_getClass(c"NSMenu".as_ptr()), c"alloc"), c"init");
            let quit = init_item(
                send_object(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                text(c"Quit Rust PCoIP"),
                sel_registerName(c"terminate:".as_ptr()),
                text(c"q"),
            );
            set(menu, sel_registerName(c"addItem:".as_ptr()), quit);
            set(holder, sel_registerName(c"setSubmenu:".as_ptr()), menu);
            set(bar, sel_registerName(c"addItem:".as_ptr()), holder);
            set(app, sel_registerName(c"setMainMenu:".as_ptr()), bar);
        }
    }
}
/// Between sessions, as the app: handle pending AppKit events (menu, Dock,
/// ⌘Tab). Returns true when the app has just become active with no desktop
/// open, so the sign-in window should come forward.
pub fn app_idle() -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    static WAS_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !APP_MODE.load(Relaxed) {
        return false;
    }
    unsafe {
        let pool = objc_autoreleasePoolPush();
        let app = send_object(objc_getClass(c"NSApplication".as_ptr()), c"sharedApplication");
        let past = send_object(objc_getClass(c"NSDate".as_ptr()), c"distantPast");
        let next: unsafe extern "C" fn(Object, Object, u64, Object, Object, bool) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let send_event: unsafe extern "C" fn(Object, Object, Object) =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        for _ in 0..64 {
            let event = next(
                app,
                sel_registerName(c"nextEventMatchingMask:untilDate:inMode:dequeue:".as_ptr()),
                u64::MAX,
                past,
                NSDefaultRunLoopMode,
                true,
            );
            if event.is_null() {
                break;
            }
            send_event(app, sel_registerName(c"sendEvent:".as_ptr()), event);
        }
        send_object(app, c"updateWindows");
        let active: unsafe extern "C" fn(Object, Object) -> bool =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let is_active = active(app, sel_registerName(c"isActive".as_ptr()));
        objc_autoreleasePoolPop(pool);
        let became = is_active && !WAS_ACTIVE.swap(is_active, Relaxed);
        if !is_active {
            WAS_ACTIVE.store(false, Relaxed);
        }
        let show = became && !DESKTOP_OPEN.load(Relaxed);
        if show {
            yield_to_sign_in();
        }
        show
    }
}
pub(super) fn set_activation_policy(policy: isize) {
    unsafe {
        let app = send_object(objc_getClass(c"NSApplication".as_ptr()), c"sharedApplication");
        let set: unsafe extern "C" fn(Object, Object, isize) -> bool =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        set(app, sel_registerName(c"setActivationPolicy:".as_ptr()), policy);
    }
}
/// Network ▸ Bandwidth Limit (title, file value, Mbit/s; None = Automatic).
/// The decoder rate we advertise caps the server's bitrate. Kept in
/// `.../bandwidth-limit`.
pub(super) const BANDWIDTH_LIMITS: [(&std::ffi::CStr, &str, Option<u32>); 5] = [
    (c"Automatic", "auto", None),
    (c"50 Mbit/s", "50", Some(50)),
    (c"20 Mbit/s", "20", Some(20)),
    (c"10 Mbit/s", "10", Some(10)),
    (c"5 Mbit/s", "5", Some(5)),
];
/// Automatic on a hotspot, in Low Data Mode or in Low Power Mode.
pub(super) const AUTOMATIC_LIMITED_MBITS: u32 = 10;
/// Pause Video While Hidden: every display window minimized, covered or on
/// another Space.
pub(super) const HIDDEN_MBITS: u32 = 1;
pub(super) const HIDDEN_PAUSE_AFTER: Duration = Duration::from_secs(1);
pub(super) static BANDWIDTH_CHOSEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);
pub(super) static BANDWIDTH_ITEMS: std::sync::OnceLock<Vec<usize>> = std::sync::OnceLock::new();
pub(super) static PAUSE_HIDDEN_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static PAUSE_HIDDEN_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn bandwidth_clicked(_: Object, _: Object, sender: Object) {
    let tag: unsafe extern "C" fn(Object, Object) -> isize =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    let index = unsafe { tag(sender, sel_registerName(c"tag".as_ptr())) };
    BANDWIDTH_CHOSEN.store(index as usize, std::sync::atomic::Ordering::Relaxed);
}
/// Sound ▸ Play Sound: the workstation's audio (`audio::Playback`) on the
/// Mac's default output. On unless turned off; kept in `.../play-sound`.
pub(super) static PLAY_SOUND_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static PLAY_SOUND_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn play_sound_clicked(_: Object, _: Object, _: Object) {
    PLAY_SOUND_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
/// Sound ▸ Use Microphone: send the Mac's default input while the
/// workstation asks for it (`audio::MicSession`). On unless turned off; kept
/// in `.../microphone`.
pub(super) static MICROPHONE_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static MICROPHONE_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn microphone_clicked(_: Object, _: Object, _: Object) {
    MICROPHONE_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
/// Sound ▸ Uncompressed Audio: offer the audio encodings without Opus at the
/// next connection (`audio::uncompressed_wanted`), so the server sends
/// 16-bit PCM when the connection allows. Off unless turned on; kept in
/// `.../uncompressed-audio`.
pub(super) static UNCOMPRESSED_AUDIO_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static UNCOMPRESSED_AUDIO_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn uncompressed_audio_clicked(_: Object, _: Object, _: Object) {
    UNCOMPRESSED_AUDIO_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
/// Sound ▸ MCP Bridge: at the next connection, read ADPCM 48 kHz stereo
/// packets as a byte stream for the Houdini MCP instead of playing them
/// (`audio::mcp_bridge_wanted`). Off unless turned on; kept in
/// `.../mcp-bridge`. With Uncompressed Audio on (L16 mic), the return path
/// sends on the microphone channel in place of the microphone.
pub(super) static MCP_BRIDGE_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static MCP_BRIDGE_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn mcp_bridge_clicked(_: Object, _: Object, _: Object) {
    MCP_BRIDGE_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
pub(super) extern "C" fn pause_hidden_clicked(_: Object, _: Object, _: Object) {
    PAUSE_HIDDEN_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
pub(super) fn bandwidth_path() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(std::path::Path::new(&home).join("Library/Application Support/Rust PCoIP/bandwidth-limit"))
}
pub(super) fn load_bandwidth_limit() -> usize {
    bandwidth_path()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|value| BANDWIDTH_LIMITS.iter().position(|(_, name, _)| *name == value.trim()))
        .unwrap_or(0)
}
pub(super) fn show_checked(items: &std::sync::OnceLock<Vec<usize>>, chosen: usize) {
    if let Some(items) = items.get() {
        let state: unsafe extern "C" fn(Object, Object, isize) =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        for (index, &item) in items.iter().enumerate() {
            unsafe { state(item as Object, sel_registerName(c"setState:".as_ptr()), isize::from(index == chosen)) };
        }
    }
}
/// What the bandwidth policy looks at.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(super) struct Conditions {
    /// Every display window is hidden, and pausing then is on.
    pub(super) paused: bool,
    /// macOS calls the network expensive (hotspot) or constrained (Low Data Mode).
    pub(super) metered: bool,
    pub(super) low_power: bool,
}
/// The decoder rate to advertise (bytes/s) and why, for the Network menu.
pub(super) fn bandwidth_policy(limit: Option<u32>, conditions: Conditions) -> (u32, String) {
    let bytes = |mbits: u32| mbits * 125_000;
    if conditions.paused {
        return (bytes(HIDDEN_MBITS), format!("{HIDDEN_MBITS} Mbit/s, paused while hidden"));
    }
    if let Some(mbits) = limit {
        return (bytes(mbits), format!("{mbits} Mbit/s, your limit"));
    }
    if conditions.metered {
        return (bytes(AUTOMATIC_LIMITED_MBITS), format!("{AUTOMATIC_LIMITED_MBITS} Mbit/s, hotspot or Low Data Mode"));
    }
    if conditions.low_power {
        return (bytes(AUTOMATIC_LIMITED_MBITS), format!("{AUTOMATIC_LIMITED_MBITS} Mbit/s, Low Power Mode"));
    }
    let full = crate::imaging::INITIAL_DECODER_RATE;
    (full, format!("full ({} Mbit/s)", full / 125_000))
}
/// macOS's view of the current network (Network.framework path monitor),
/// updated on a background queue.
pub(super) static NETWORK_METERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[link(name = "Network", kind = "framework")]
unsafe extern "C" {
    pub(super) fn nw_path_monitor_create() -> Object;
    pub(super) fn nw_path_monitor_set_update_handler(monitor: Object, handler: *const PathBlock);
    pub(super) fn nw_path_monitor_set_queue(monitor: Object, queue: Object);
    pub(super) fn nw_path_monitor_start(monitor: Object);
    pub(super) fn nw_path_is_expensive(path: Object) -> bool;
    pub(super) fn nw_path_is_constrained(path: Object) -> bool;
}
unsafe extern "C" {
    pub(super) fn dispatch_get_global_queue(identifier: isize, flags: usize) -> Object;
}
#[repr(C)]
pub(super) struct PathBlock {
    pub(super) isa: *const std::ffi::c_void,
    pub(super) flags: i32,
    pub(super) reserved: i32,
    pub(super) invoke: unsafe extern "C" fn(*const PathBlock, Object),
    pub(super) descriptor: &'static BlockDescriptor,
}
unsafe impl Sync for PathBlock {}
unsafe extern "C" fn path_changed(_: *const PathBlock, path: Object) {
    let metered = unsafe { nw_path_is_expensive(path) || nw_path_is_constrained(path) };
    NETWORK_METERED.store(metered, std::sync::atomic::Ordering::Relaxed);
}
pub(super) static PATH_HANDLER: PathBlock = PathBlock {
    isa: (&raw const _NSConcreteGlobalBlock).cast(),
    flags: 1 << 28, // BLOCK_IS_GLOBAL
    reserved: 0,
    invoke: path_changed,
    descriptor: &BlockDescriptor { reserved: 0, size: std::mem::size_of::<PathBlock>() },
};
pub(super) fn watch_network_path() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        let monitor = nw_path_monitor_create();
        if monitor.is_null() {
            return;
        }
        nw_path_monitor_set_update_handler(monitor, &PATH_HANDLER);
        nw_path_monitor_set_queue(monitor, dispatch_get_global_queue(0, 0));
        nw_path_monitor_start(monitor); // runs for the life of the process
    });
}
pub(super) fn low_power_mode() -> bool {
    unsafe { send_bool(send_object(objc_getClass(c"NSProcessInfo".as_ptr()), c"processInfo"), c"isLowPowerModeEnabled") }
}
/// Network menu: live connection figures, published by the session about
/// twice a second (None: no network, as in the offline test desktop).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NetworkInfo {
    /// From packets sent to the server until it acknowledged them.
    pub round_trip: Option<Duration>,
    /// Per second over the last half second.
    pub received_bits: f64,
    pub sent_bits: f64,
    pub received_packets: f64,
    pub sent_packets: f64,
    /// Datagrams lost in the network or rejected (bad decryption/framing).
    pub lost: u64,
    pub frames: f64,
    /// Average decode time of the last half second's pictures.
    pub decode: Option<Duration>,
    pub hardware: bool,
    /// No data for a few seconds (the window is dimmed, reconnecting).
    pub interrupted: bool,
}
pub static NETWORK_INFO: std::sync::Mutex<Option<NetworkInfo>> = std::sync::Mutex::new(None);
/// The displays as last asked for, for the Network menu.
pub(super) static DISPLAY_SUMMARY: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
pub(super) static NETWORK_ITEMS: std::sync::OnceLock<Vec<usize>> = std::sync::OnceLock::new();
pub(super) const NETWORK_LINES: usize = 8;
/// The bandwidth limit in force and why, for the Network menu.
pub(super) static BANDWIDTH_SUMMARY: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
/// The Network menu's lines.
pub fn network_lines(info: Option<&NetworkInfo>, displays: &str, bandwidth: &str) -> Vec<String> {
    let rate = |bits: f64| {
        if bits >= 1e6 { format!("{:.1} Mbit/s", bits / 1e6) } else { format!("{:.0} kbit/s", bits / 1e3) }
    };
    let mut lines = match info {
        None => vec!["Not connected (offline test desktop)".to_string()],
        Some(info) => vec![
            if info.interrupted { "Connection interrupted, reconnecting…".into() } else { "Connected".into() },
            info.round_trip.map_or("Round trip: measuring…".into(), |rtt| {
                format!("Round trip: {:.0} ms", rtt.as_secs_f64() * 1000.0)
            }),
            format!("Download: {} ({:.0} packets/s)", rate(info.received_bits), info.received_packets),
            format!("Upload: {} ({:.0} packets/s)", rate(info.sent_bits), info.sent_packets),
            format!(
                "Video: {:.0} frames/s{}",
                info.frames,
                info.decode.map_or(String::new(), |decode| format!(
                    ", decode {:.1} ms ({})",
                    decode.as_secs_f64() * 1000.0,
                    if info.hardware { "hardware" } else { "software" }
                ))
            ),
            format!("Lost or rejected packets: {}", info.lost),
        ],
    };
    if info.is_some() && !bandwidth.is_empty() {
        lines.push(format!("Bandwidth: {bandwidth}"));
    }
    if !displays.is_empty() {
        lines.push(format!("Displays: {displays}"));
    }
    lines
}
pub(super) fn ns_string(text: &str) -> Object {
    let text = std::ffi::CString::new(text.replace('\0', "")).unwrap_or_default();
    unsafe {
        let string: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        string(objc_getClass(c"NSString".as_ptr()), sel_registerName(c"stringWithUTF8String:".as_ptr()), text.as_ptr())
    }
}
pub(super) fn current_network_lines() -> Vec<String> {
    let info = NETWORK_INFO.lock().ok().and_then(|info| info.clone());
    let displays = DISPLAY_SUMMARY.lock().map(|summary| summary.clone()).unwrap_or_default();
    let bandwidth = BANDWIDTH_SUMMARY.lock().map(|summary| summary.clone()).unwrap_or_default();
    network_lines(info.as_ref(), &displays, &bandwidth)
}
/// Timer (also while the menu is open): show the latest figures.
pub(super) extern "C" fn refresh_network(_: Object, _: Object, _: Object) {
    let Some(items) = NETWORK_ITEMS.get() else { return };
    let lines = current_network_lines();
    unsafe {
        let set_object: unsafe extern "C" fn(Object, Object, Object) =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let set_bool: unsafe extern "C" fn(Object, Object, bool) =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        for (index, &item) in items.iter().enumerate() {
            let line = lines.get(index);
            set_bool(item as Object, sel_registerName(c"setHidden:".as_ptr()), line.is_none());
            if let Some(line) = line {
                set_object(item as Object, sel_registerName(c"setTitle:".as_ptr()), ns_string(line));
            }
        }
    }
}
/// The figures are shown at full contrast; choosing one does nothing.
pub(super) extern "C" fn network_info_clicked(_: Object, _: Object, _: Object) {}
/// Network ▸ Copy Network Details: the figures as text on the clipboard.
pub(super) extern "C" fn copy_network(_: Object, _: Object, _: Object) {
    let text = current_network_lines().join("\n");
    unsafe {
        let board = send_object(objc_getClass(c"NSPasteboard".as_ptr()), c"generalPasteboard");
        if board.is_null() {
            return;
        }
        send_object(board, c"clearContents");
        let set: unsafe extern "C" fn(Object, Object, Object, Object) -> bool =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        set(board, sel_registerName(c"setString:forType:".as_ptr()), ns_string(&text), ns_string("public.utf8-plain-text"));
    }
}
#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {
    pub(super) static NSRunLoopCommonModes: Object;
}
/// Displays ▸ Desktop Size: desktop pixels per Mac point. The workstation
/// draws its interface at a fixed pixel size (the Linux desktop is not scaled
/// for Retina), so one desktop pixel per screen pixel ("Actual Pixels", the
/// first choice) made everything about 60 % of normal on a Mac; fewer, larger
/// pixels make it bigger but softer (the picture is scaled up smoothly).
/// Points, not screen pixels, so the size matches across Mac displays. The
/// choice is kept in `.../desktop-size`; "Like the Mac" by default.
pub(super) const DESKTOP_SIZES: [(&std::ffi::CStr, &str, Option<f64>); 4] = [
    (c"Actual Pixels (Sharpest, Smallest)", "actual", None),
    (c"Medium", "medium", Some(1.25)),
    (c"Like the Mac", "mac", Some(1.0)),
    (c"Large", "large", Some(0.8)),
];
pub(super) const DEFAULT_DESKTOP_SIZE: usize = 2;
/// The chosen menu item's index, set by the menu action.
pub(super) static SIZE_CHOSEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);
pub(super) static SIZE_ITEMS: std::sync::OnceLock<Vec<usize>> = std::sync::OnceLock::new();
pub(super) extern "C" fn size_clicked(_: Object, _: Object, sender: Object) {
    let tag: unsafe extern "C" fn(Object, Object) -> isize =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    let index = unsafe { tag(sender, sel_registerName(c"tag".as_ptr())) };
    SIZE_CHOSEN.store(index as usize, std::sync::atomic::Ordering::Relaxed);
}
pub(super) fn desktop_size_path() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(std::path::Path::new(&home).join("Library/Application Support/Rust PCoIP/desktop-size"))
}
pub(super) fn load_desktop_size() -> usize {
    desktop_size_path()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|value| DESKTOP_SIZES.iter().position(|(_, name, _)| *name == value.trim()))
        .unwrap_or(DEFAULT_DESKTOP_SIZE)
}
pub(super) fn show_desktop_size(chosen: usize) {
    if let Some(items) = SIZE_ITEMS.get() {
        let state: unsafe extern "C" fn(Object, Object, isize) =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        for (index, &item) in items.iter().enumerate() {
            unsafe { state(item as Object, sel_registerName(c"setState:".as_ptr()), isize::from(index == chosen)) };
        }
    }
}
/// Displays ▸ Sharpness: Contrast Adaptive Sharpening (CAS) in the Metal shader
/// when the remote desktop is upscaled (e.g. Like the Mac / Medium on Retina).
/// Auto-bypassed at 1:1 (Actual Pixels). Kept in `.../sharpness`.
pub(super) const SHARPNESS_LEVELS: [(&std::ffi::CStr, &str, f32); 4] = [
    (c"Off", "off", 0.0),
    (c"Subtle", "subtle", 0.40),
    (c"Medium", "medium", 0.70),
    (c"Strong", "strong", 1.0),
];
pub(super) const DEFAULT_SHARPNESS: usize = 1;
pub(super) static SHARPNESS_CHOSEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);
pub(super) static SHARPNESS_ITEMS: std::sync::OnceLock<Vec<usize>> = std::sync::OnceLock::new();
pub(super) static SHARPNESS_BITS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
pub(super) extern "C" fn sharpness_clicked(_: Object, _: Object, sender: Object) {
    let tag: unsafe extern "C" fn(Object, Object) -> isize =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    let index = unsafe { tag(sender, sel_registerName(c"tag".as_ptr())) };
    SHARPNESS_CHOSEN.store(index as usize, std::sync::atomic::Ordering::Relaxed);
}
pub(super) fn sharpness_path() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(std::path::Path::new(&home).join("Library/Application Support/Rust PCoIP/sharpness"))
}
pub(super) fn load_sharpness() -> usize {
    sharpness_path()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|value| SHARPNESS_LEVELS.iter().position(|(_, name, _)| *name == value.trim()))
        .unwrap_or(DEFAULT_SHARPNESS)
}
pub(super) fn current_sharpness() -> f32 {
    f32::from_bits(SHARPNESS_BITS.load(std::sync::atomic::Ordering::Relaxed))
}
/// Displays ▸ Live Dock Icon: the Dock icon shows the main display, about
/// once a second, with the app icon as a badge. (The Dock has no hover
/// previews; with Dock magnification the icon grows under the pointer.) On
/// unless turned off; kept in `.../live-dock-icon`.
/// Displays ▸ Show Pointer: the server hid its pointer and never showed it
/// again (it sent SET_PTR_VISIBILITY 0 and, in every session logged to
/// 2026-10-30, never 1), so the artist can bring it back. The server's next
/// visibility message or blank shape still applies as usual.
pub(super) static SHOW_POINTER_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) extern "C" fn show_pointer_clicked(_: Object, _: Object, _: Object) {
    SHOW_POINTER_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
pub(super) static DOCK_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static DOCK_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn dock_clicked(_: Object, _: Object, _: Object) {
    DOCK_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
pub(super) const DOCK_REFRESH: Duration = Duration::from_secs(1);
/// The live Dock tile: the picture (rounded) and the app icon badge.
pub(super) struct DockPreview {
    pub(super) tile: Object,
    pub(super) picture: Object,
    pub(super) size: (f64, f64),
    pub(super) updated: Instant,
    pub(super) first: bool,
}
impl DockPreview {
    pub(super) fn install() -> Option<Self> {
        unsafe {
            let app = send_object(objc_getClass(c"NSApplication".as_ptr()), c"sharedApplication");
            let tile = send_object(app, c"dockTile");
            if tile.is_null() {
                return None;
            }
            let get_size: unsafe extern "C" fn(Object, Object) -> NsPair =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let size = get_size(tile, sel_registerName(c"size".as_ptr()));
            let size = if size.0 >= 16.0 && size.1 >= 16.0 { (size.0, size.1) } else { (128.0, 128.0) };
            let init: unsafe extern "C" fn(Object, Object, NsRect) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let view = |class: &std::ffi::CStr, frame: NsRect| {
                init(send_object(objc_getClass(class.as_ptr()), c"alloc"), sel_registerName(c"initWithFrame:".as_ptr()), frame)
            };
            let set_object: unsafe extern "C" fn(Object, Object, Object) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let set_bool: unsafe extern "C" fn(Object, Object, bool) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let set_float: unsafe extern "C" fn(Object, Object, f64) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let set_integer: unsafe extern "C" fn(Object, Object, isize) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let container = view(c"NSView", NsRect { x: 0.0, y: 0.0, width: size.0, height: size.1 });
            let picture = view(c"NSImageView", NsRect { x: 0.0, y: 0.0, width: size.0, height: size.1 });
            // NSImageScaleAxesIndependently: the view is sized to the picture.
            set_integer(picture, sel_registerName(c"setImageScaling:".as_ptr()), 1);
            set_bool(picture, sel_registerName(c"setWantsLayer:".as_ptr()), true);
            let layer = send_object(picture, c"layer");
            set_float(layer, sel_registerName(c"setCornerRadius:".as_ptr()), size.0 * 0.07);
            set_bool(layer, sel_registerName(c"setMasksToBounds:".as_ptr()), true);
            let badge = view(
                c"NSImageView",
                NsRect { x: size.0 * 0.66, y: 0.0, width: size.0 * 0.34, height: size.1 * 0.34 },
            );
            set_object(badge, sel_registerName(c"setImage:".as_ptr()), send_object(app, c"applicationIconImage"));
            set_object(container, sel_registerName(c"addSubview:".as_ptr()), picture);
            set_object(container, sel_registerName(c"addSubview:".as_ptr()), badge);
            send_object(picture, c"release");
            send_object(badge, c"release");
            set_object(tile, sel_registerName(c"setContentView:".as_ptr()), container);
            send_object(container, c"release");
            Some(Self { tile, picture, size, updated: Instant::now() - DOCK_REFRESH, first: true })
        }
    }
    /// Whether the next picture is due (once per `DOCK_REFRESH`).
    pub(super) fn due(&self) -> bool {
        self.updated.elapsed() >= DOCK_REFRESH
    }
    /// Show this picture: the middle square of Houdini's viewport when one is
    /// on this display (`focus`, display pixels), else of the display
    /// (artist 2026-10-29), fitted into the tile a little above the badge's
    /// baseline.
    pub(super) fn show(&mut self, frame: &Frame, focus: Option<[i32; 4]>) {
        self.updated = Instant::now();
        let (width, height, pixels) = frame.square_thumbnail(256, focus);
        let fit = (self.size.0 * 0.94 / width as f64).min(self.size.1 * 0.8 / height as f64);
        let (w, h) = (width as f64 * fit, height as f64 * fit);
        let Some(image) = bitmap_image(width, height, &pixels, (w, h)) else {
            return;
        };
        unsafe {
            let set_rect: unsafe extern "C" fn(Object, Object, NsRect) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            set_rect(
                self.picture,
                sel_registerName(c"setFrame:".as_ptr()),
                NsRect { x: (self.size.0 - w) / 2.0, y: (self.size.1 - h) / 2.0 + self.size.1 * 0.06, width: w, height: h },
            );
            let set_object: unsafe extern "C" fn(Object, Object, Object) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            set_object(self.picture, sel_registerName(c"setImage:".as_ptr()), image);
            send_object(image, c"release");
            send_object(self.tile, c"display");
        }
        if std::mem::take(&mut self.first) {
            if std::env::var_os("PCOIP_WINDOW_DEBUG").is_some() {
                eprintln!(
                    "[window] live Dock icon: {width}x{height} thumbnail in {:.1}x{:.1} pt of a {:.0} pt tile",
                    w, h, self.size.0
                );
            }
            // PCOIP_DOCK_SNAPSHOT=file.png: the tile as drawn (self-test).
            if let Some(path) = std::env::var_os("PCOIP_DOCK_SNAPSHOT").and_then(|path| std::ffi::CString::new(path.as_encoded_bytes()).ok()) {
                unsafe { snapshot_view(send_object(self.tile, c"contentView"), &path) };
            }
        }
    }
}
/// Draw a view into a PNG file (no screen capture involved).
pub(super) unsafe fn snapshot_view(view: Object, path: &std::ffi::CStr) {
    unsafe {
        if view.is_null() {
            return;
        }
        let rect: unsafe extern "C" fn(Object, Object) -> NsRect =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let bounds = rect(view, sel_registerName(c"bounds".as_ptr()));
        let cache: unsafe extern "C" fn(Object, Object, NsRect) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let rep = cache(view, sel_registerName(c"bitmapImageRepForCachingDisplayInRect:".as_ptr()), bounds);
        if rep.is_null() {
            return;
        }
        let draw: unsafe extern "C" fn(Object, Object, NsRect, Object) =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        draw(view, sel_registerName(c"cacheDisplayInRect:toBitmapImageRep:".as_ptr()), bounds, rep);
        let png: unsafe extern "C" fn(Object, Object, usize, Object) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let data = png(
            rep,
            sel_registerName(c"representationUsingType:properties:".as_ptr()),
            4, // NSBitmapImageFileTypePNG
            send_object(objc_getClass(c"NSDictionary".as_ptr()), c"dictionary"),
        );
        let string: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let file = string(
            objc_getClass(c"NSString".as_ptr()),
            sel_registerName(c"stringWithUTF8String:".as_ptr()),
            path.as_ptr(),
        );
        let write: unsafe extern "C" fn(Object, Object, Object, bool) -> bool =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        if !data.is_null() {
            write(data, sel_registerName(c"writeToFile:atomically:".as_ptr()), file, true);
        }
    }
}
impl Drop for DockPreview {
    /// Back to the app icon.
    fn drop(&mut self) {
        unsafe {
            let set_object: unsafe extern "C" fn(Object, Object, Object) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            set_object(self.tile, sel_registerName(c"setContentView:".as_ptr()), std::ptr::null_mut());
            send_object(self.tile, c"display");
        }
    }
}
/// Displays ▸ Keep This Display on Top: the front display window floats
/// above other apps' windows; remembered per display.
pub(super) static ON_TOP_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static ON_TOP_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn on_top_clicked(_: Object, _: Object, _: Object) {
    ON_TOP_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
/// Displays ▸ Show Window Drag Strip (debug): tint the strip that moves the
/// window and label its height. On by default in the offline test desktop.
pub static SHOW_DRAG_STRIP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Displays ▸ Low-Latency Window Drawing: windows present without waiting
/// for the display's refresh (the window server composites whole frames, so
/// a window does not tear). Measured 4–12 ms sooner for moving pictures, and
/// no 3-drawable queue blocking the main thread when pictures come at the
/// display's rate (latency audit 3, drawing.md 2–3). Native fullscreen keeps
/// vsync (it can tear there). On unless turned off; kept in
/// `…/low-latency-window`.
pub(super) static LOW_LATENCY_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static LOW_LATENCY_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) static LOW_LATENCY_WINDOW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
pub(super) extern "C" fn low_latency_clicked(_: Object, _: Object, _: Object) {
    LOW_LATENCY_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
/// Displays ▸ Fill Screen Uses Fullscreen (Lower Latency): a window that is
/// made to fill its screen (title-bar double-click, Fill) goes native
/// fullscreen instead, where macOS shows the picture without compositing it:
/// 6–10 ms sooner per picture (latency audit 3, drawing.md 1). Off unless
/// turned on; kept in `…/fill-fullscreen`.
pub(super) static FILL_FULLSCREEN_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static FILL_FULLSCREEN_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) static FILL_FULLSCREEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) extern "C" fn fill_fullscreen_clicked(_: Object, _: Object, _: Object) {
    FILL_FULLSCREEN_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
pub(super) static STRIP_CLICKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) static STRIP_ITEM: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
pub(super) extern "C" fn strip_clicked(_: Object, _: Object, _: Object) {
    STRIP_CLICKED.store(true, std::sync::atomic::Ordering::Relaxed);
}
pub(super) fn set_menu_state(item: &std::sync::OnceLock<usize>, on: bool) {
    if let Some(&item) = item.get() {
        let state: unsafe extern "C" fn(Object, Object, isize) =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { state(item as Object, sel_registerName(c"setState:".as_ptr()), isize::from(on)) };
    }
}
/// A checked menu item whose state is kept in a file under Application
/// Support ("on"/"off").
pub(super) struct MenuToggle {
    pub(super) enabled: bool,
    pub(super) file: &'static str,
    pub(super) item: &'static std::sync::OnceLock<usize>,
}
impl MenuToggle {
    pub(super) fn path(&self) -> Option<std::path::PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(std::path::Path::new(&home).join("Library/Application Support/Rust PCoIP").join(self.file))
    }
    pub(super) fn load(file: &'static str, default: bool, item: &'static std::sync::OnceLock<usize>) -> Self {
        let mut toggle = Self { enabled: default, file, item };
        if let Some(value) = toggle.path().and_then(|path| std::fs::read_to_string(path).ok()) {
            toggle.enabled = match value.trim() {
                "on" => true,
                "off" => false,
                _ => default,
            };
        }
        toggle.show();
        toggle
    }
    pub(super) fn toggle(&mut self) {
        self.enabled = !self.enabled;
        self.show();
        if let Some(path) = self.path() {
            let _ = path.parent().map(std::fs::create_dir_all);
            let _ = std::fs::write(path, if self.enabled { "on\n" } else { "off\n" });
        }
    }
    pub(super) fn show(&self) {
        if let Some(&item) = self.item.get() {
            let state: unsafe extern "C" fn(Object, Object, isize) =
                unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
            unsafe {
                state(
                    item as Object,
                    sel_registerName(c"setState:".as_ptr()),
                    isize::from(self.enabled),
                )
            };
        }
    }
}
/// Set by Displays ▸ Add Display.
pub(super) static ADD_DISPLAY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(super) extern "C" fn add_display_clicked(_: Object, _: Object, _: Object) {
    ADD_DISPLAY.store(true, std::sync::atomic::Ordering::Relaxed);
}
