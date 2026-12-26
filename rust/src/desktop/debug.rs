use super::*;

/// `PCOIP_WINDOW_DEBUG=1`: log window geometry changes, resize requests,
/// per-second loop timing and cursor resets to stderr.
/// `PCOIP_FULLSCREEN_CYCLE=1`: enter fullscreen 3 s after the first frame and
/// leave it 5 s later (geometry self-test without a person at the keyboard).
pub(super) struct WindowDebug {
    pub(super) log: bool,
    pub(super) cycle: bool,
    /// `PCOIP_FILL_CYCLE=1`: with Fill Screen Uses Fullscreen on (for this
    /// run only), zoom the window to fill its screen 3 s after the first
    /// frame (it should go fullscreen), leave fullscreen 5 s later (it must
    /// stay windowed).
    pub(super) fill_cycle: bool,
    pub(super) cycle_start: Option<Instant>,
    pub(super) key_cycle: Option<Instant>,
    pub(super) key_stage: u8,
    pub(super) display_cycle: Option<Instant>,
    pub(super) display_stage: u8,
    pub(super) scroll_cycle: Option<Instant>,
    pub(super) scroll_tick: u128,
    pub(super) gesture_cycle: Option<Instant>,
    pub(super) gesture_stage: u8,
    pub(super) present_check: Option<Instant>,
    /// `PCOIP_MENU_CYCLE=1`: Some(None) until the first frame, then when it
    /// came; the test menu opens 3 s later (None afterwards).
    pub(super) menu_cycle: Option<Option<Instant>>,
    pub(super) pictures: Timing,
    /// Input event made → handed to the worker, whole run.
    pub(super) input_ages: Timing,
    /// The renderer was asked to copy its next presented drawable back.
    pub(super) capture_requested: bool,
    pub(super) toggles: u8,
    pub(super) last_geometry: String,
    pub(super) second: Instant,
    pub(super) loops: u32,
    pub(super) update_total: Duration,
    pub(super) update_max: Duration,
    pub(super) cursor_resets: u32,
}
impl WindowDebug {
    pub(super) fn new() -> Self {
        let flag = |name| std::env::var(name).is_ok_and(|value| value == "1");
        Self {
            log: flag("PCOIP_WINDOW_DEBUG"),
            cycle: flag("PCOIP_FULLSCREEN_CYCLE") || flag("PCOIP_FILL_CYCLE"),
            fill_cycle: flag("PCOIP_FILL_CYCLE"),
            cycle_start: None,
            key_cycle: flag("PCOIP_KEY_CYCLE").then(Instant::now),
            key_stage: 0,
            display_cycle: flag("PCOIP_DISPLAY_CYCLE").then(Instant::now),
            display_stage: 0,
            scroll_cycle: flag("PCOIP_SCROLL_CYCLE").then(Instant::now),
            scroll_tick: 0,
            gesture_cycle: flag("PCOIP_GESTURE_CYCLE").then(Instant::now),
            gesture_stage: 0,
            present_check: flag("PCOIP_PRESENT_CHECK").then(Instant::now),
            menu_cycle: flag("PCOIP_MENU_CYCLE").then_some(None),
            pictures: Timing::default(),
            input_ages: Timing::default(),
            capture_requested: false,
            toggles: 0,
            last_geometry: String::new(),
            second: Instant::now(),
            loops: 0,
            update_total: Duration::ZERO,
            update_max: Duration::ZERO,
            cursor_resets: 0,
        }
    }
    pub(super) fn geometry(&mut self, window: &Window, geometry: Option<&ViewGeometry>, frame: &Frame) {
        if !self.log {
            return;
        }
        let handle = window.get_window_handle();
        let rect = |object: Object, selector: &std::ffi::CStr| -> NsRect {
            let send: unsafe extern "C" fn(Object, Object) -> NsRect =
                unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
            unsafe { send(object, sel_registerName(selector.as_ptr())) }
        };
        let content = unsafe { send_object(handle, c"contentView") };
        let drawn = unsafe { send_object(send_object(content, c"subviews"), c"firstObject") };
        let mask: unsafe extern "C" fn(Object, Object) -> usize =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        let fullscreen =
            unsafe { mask(handle, sel_registerName(c"styleMask".as_ptr())) } & (1 << 14) != 0;
        let show = |r: NsRect| format!("{:.0},{:.0} {:.0}x{:.0}", r.x, r.y, r.width, r.height);
        let radius: unsafe extern "C" fn(Object, Object) -> f64 =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        let radius = unsafe { radius(handle, sel_registerName(c"_cornerRadius".as_ptr())) };
        let text = format!(
            "corner_radius={radius} fullscreen={fullscreen} window={} content={} drawn_frame={} measured={:?} frame={}x{}",
            show(rect(handle, c"frame")),
            show(rect(content, c"frame")),
            if drawn.is_null() {
                "-".into()
            } else {
                show(rect(drawn, c"frame"))
            },
            geometry.map(|g| (g.width, g.height, g.scale, g.pixels())),
            frame.width,
            frame.height,
        );
        if text != self.last_geometry {
            eprintln!(
                "[window {:>6.2}s] {text}",
                self.second.elapsed().as_secs_f32()
            );
            self.last_geometry = text;
        }
    }
    /// Time to draw a new picture (upload and present), for the debug log.
    pub(super) fn picture(&mut self, elapsed: Duration) {
        self.pictures.add(elapsed);
    }
    pub(super) fn input_age(&mut self, age: Duration) {
        self.input_ages.add(age);
    }
    pub(super) fn tick(&mut self, update: Duration) {
        self.loops += 1;
        self.update_total += update;
        self.update_max = self.update_max.max(update);
    }
    pub(super) fn per_second(&mut self, started: Instant) {
        if !self.log || self.second.elapsed() < Duration::from_secs(1) {
            return;
        }
        eprintln!(
            "[window {:>6.2}s] loops/s={} update avg={:.1}ms max={:.1}ms cursor_resets={} {} input_wait[{}]",
            started.elapsed().as_secs_f32(),
            self.loops,
            self.update_total.as_secs_f64() * 1000.0 / f64::from(self.loops.max(1)),
            self.update_max.as_secs_f64() * 1000.0,
            self.cursor_resets,
            crate::metal_view::presentations(started),
            self.input_ages.summary(),
        );
        self.second = Instant::now();
        self.loops = 0;
        self.update_total = Duration::ZERO;
        self.update_max = Duration::ZERO;
        self.cursor_resets = 0;
    }
    pub(super) fn keys(&self, keys: &[(u16, bool)], shortcuts: &MacShortcuts) {
        if !self.log {
            return;
        }
        for &(code, pressed) in keys {
            eprintln!(
                "[window {:>6.2}s] key mac 0x{code:02x} {} -> {}",
                self.second.elapsed().as_secs_f32(),
                if pressed { "down" } else { "up" },
                scancode(shortcuts.remote_key(code)).map_or(
                    "none".into(),
                    |(scan, numpad)| format!("0x{scan:03x}{}", if numpad { " keypad" } else { "" })
                ),
            );
        }
    }
    /// PCOIP_KEY_CYCLE=1 posts key events through AppKit's event queue,
    /// exercising the monitor without a person at the keyboard: at 2 s the
    /// keys minifb could not see, then Command+C (AppKit withholds key-ups
    /// from windows while Command is down); at 2.5 s it clicks Keyboard ▸ Mac
    /// Shortcuts (returns true); at 3 s Command+C again.
    pub(super) fn key_cycle(&mut self, window: &Window) -> bool {
        let Some(start) = self.key_cycle else {
            return false;
        };
        let elapsed = start.elapsed();
        let due = [2000, 2500, 3000][usize::from(self.key_stage)];
        if elapsed < Duration::from_millis(due) {
            return false;
        }
        self.key_stage += 1;
        if self.key_stage == 3 {
            self.key_cycle = None;
        }
        let command = (1 << 20) | 0x08;
        let command_c = [
            (FLAGS_CHANGED, 0x37, command),
            (KEY_DOWN, 0x08, command),
            (KEY_UP, 0x08, command),
            (FLAGS_CHANGED, 0x37, 0),
        ];
        let events: Vec<(usize, u16, usize)> = match self.key_stage {
            // ` § KP. KP* KP+ KP/ KPEnter KP- KP=
            // Then ⌥⌘V types the clipboard (PCOIP_TEST_PASTEBOARD=name for a
            // private pasteboard).
            1 => [0x32, 0x0a, 0x41, 0x43, 0x45, 0x4b, 0x4c, 0x4e, 0x51]
                .into_iter()
                .flat_map(|code| [(KEY_DOWN, code, 0), (KEY_UP, code, 0)])
                .chain(command_c)
                .chain([(KEY_DOWN, 0x09, COMMAND_FLAG | OPTION_FLAG | 0x28)])
                .collect(),
            2 => {
                eprintln!("[window] key cycle: clicking Mac Shortcuts");
                return true;
            }
            _ => command_c.to_vec(),
        };
        type KeyEvent = unsafe extern "C" fn(
            Object,
            Object,
            usize,
            NsPair,
            usize,
            f64,
            isize,
            Object,
            Object,
            Object,
            bool,
            u16,
        ) -> Object;
        unsafe {
            let make: KeyEvent = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let number: unsafe extern "C" fn(Object, Object) -> isize =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let post: unsafe extern "C" fn(Object, Object, Object, bool) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let window_number = number(
                window.get_window_handle(),
                sel_registerName(c"windowNumber".as_ptr()),
            );
            let empty = send_object(objc_getClass(c"NSString".as_ptr()), c"string");
            let application = send_object(
                objc_getClass(c"NSApplication".as_ptr()),
                c"sharedApplication",
            );
            // Stamped like real events, for `input_wait[...]`.
            let uptime: unsafe extern "C" fn(Object, Object) -> f64 = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let now = uptime(
                send_object(objc_getClass(c"NSProcessInfo".as_ptr()), c"processInfo"),
                sel_registerName(c"systemUptime".as_ptr()),
            );
            for (kind, code, flags) in events {
                let event = make(
                    objc_getClass(c"NSEvent".as_ptr()),
                    sel_registerName(c"keyEventWithType:location:modifierFlags:timestamp:windowNumber:context:characters:charactersIgnoringModifiers:isARepeat:keyCode:".as_ptr()),
                    kind,
                    NsPair(0.0, 0.0),
                    flags,
                    now,
                    window_number,
                    std::ptr::null_mut(),
                    empty,
                    empty,
                    false,
                    code,
                );
                if !event.is_null() {
                    post(
                        application,
                        sel_registerName(c"postEvent:atStart:".as_ptr()),
                        event,
                        false,
                    );
                }
            }
        }
        eprintln!("[window] key cycle: posted stage {}", self.key_stage);
        false
    }
    /// PCOIP_PRESENT_CHECK=1: at 3 s, read back what the window shows (an
    /// app may capture its own windows without screen-recording permission)
    /// and log its mean brightness — proof that on-demand drawing presents.
    pub(super) fn present_check(&mut self, display: &DisplayWindow, dimmed: bool) {
        if self
            .present_check
            .is_none_or(|start| start.elapsed() < Duration::from_secs(3))
        {
            return;
        }
        self.present_check = None;
        // minifb's path: draw once through its own delegate and copy the
        // presented drawable back (window capture needs screen-recording
        // permission this process may not have).
        let Some((width, height, pixels)) = display.tagged.and_then(crate::metal_view::capture_minifb_draw) else {
            eprintln!("[window] present check: minifb drew nothing to copy back");
            return;
        };
        let frame = display.shown.as_ref().unwrap_or(&display.frame);
        let expected = frame.surface.as_ref().map_or_else(|| frame.pixels.clone(), |surface| surface.to_pixels());
        Self::report_present("minifb upload", (width, height, &pixels), frame, &expected, dimmed);
    }
    /// Compare a presented drawable with its picture: pixel by pixel at the
    /// same size, by mean colour when scaled (half of it while dimmed).
    pub(super) fn report_present(path: &str, drawn: (usize, usize, &[u32]), frame: &Frame, expected: &[u32], dimmed: bool) {
        let (width, height, pixels) = drawn;
        let lit = pixels.iter().filter(|p| *p & 0xff_ffff != 0).count();
        let source = if frame.surface.is_some() { "hardware picture" } else { "pixels" };
        let matching = ((width, height) == (frame.width, frame.height) && !dimmed).then(|| {
            pixels
                .iter()
                .zip(expected)
                .filter(|(a, b)| (0..3).all(|shift| ((*a >> (8 * shift)) & 255).abs_diff((*b >> (8 * shift)) & 255) <= 1))
                .count()
        });
        let mean = |pixels: &[u32]| {
            let mut sums = [0u64; 3];
            for pixel in pixels {
                for (channel, sum) in sums.iter_mut().enumerate() {
                    *sum += u64::from((pixel >> (16 - 8 * channel)) & 255);
                }
            }
            sums.map(|sum| sum / pixels.len().max(1) as u64)
        };
        eprintln!(
            "[window] present check ({path}; drawable {width}x{height}, {source} {}x{}{}): {}% not black, {}; mean RGB drawn {:?} picture {:?}",
            frame.width,
            frame.height,
            if dimmed { ", dimmed" } else { "" },
            lit * 100 / pixels.len().max(1),
            matching.map_or("scaled".into(), |count| format!("{}% match the picture within 1", count * 100 / pixels.len().max(1))),
            mean(pixels),
            mean(expected),
        );
    }
    /// PCOIP_PRESENT_CHECK with our renderer: at 3 s copy the next drawable
    /// the window presents back and compare it with the picture (the CPU
    /// conversion for a hardware picture): at the picture's own size every
    /// pixel should match within rounding, scaled the mean colour should
    /// (half of it while dimmed).
    pub(super) fn present_check_drawn(&mut self, display: &mut DisplayWindow, dimmed: bool) {
        let Some(start) = self.present_check else { return };
        let Some(renderer) = display.renderer.clone() else { return };
        if start.elapsed() < Duration::from_secs(3) {
            return;
        }
        let captured = renderer.borrow_mut().captured.take();
        let Some((width, height, pixels)) = captured else {
            if !self.capture_requested {
                self.capture_requested = true;
                renderer.borrow_mut().capture_next();
                display.frame_changed = true;
            }
            return;
        };
        self.present_check = None;
        let frame = &display.frame;
        let expected = frame.surface.as_ref().map_or_else(|| frame.pixels.clone(), |surface| surface.to_pixels());
        Self::report_present("Metal renderer", (width, height, &pixels), frame, &expected, dimmed);
    }
    /// A scripted input self-test is running (key, scroll or gesture cycle).
    pub(super) fn self_test(&self) -> bool {
        self.key_cycle.is_some() || self.key_stage > 0 || self.scroll_cycle.is_some() || self.gesture_cycle.is_some()
    }
    /// PCOIP_GESTURE_CYCLE=1 (over a pane map, e.g. the offline Houdini
    /// demo): at 2 s a two-finger flick (begin, five moves, lift, momentum,
    /// momentum end), at 3 s a pinch, as AppKit reports them.
    pub(super) fn gesture_cycle(&mut self) -> Vec<crate::gestures::Trackpad> {
        use crate::gestures::Trackpad::{Magnify, Scroll};
        let Some(start) = self.gesture_cycle else {
            return Vec::new();
        };
        let elapsed = start.elapsed();
        match self.gesture_stage {
            0 if elapsed >= Duration::from_secs(2) => {
                self.gesture_stage = 1;
                let mut events = vec![Scroll { dx: 4.0, dy: 2.0, phase: 1, momentum: 0 }];
                events.extend((0..5).map(|_| Scroll { dx: 4.0, dy: 2.0, phase: 4, momentum: 0 }));
                events.push(Scroll { dx: 0.0, dy: 0.0, phase: 8, momentum: 0 });
                events.push(Scroll { dx: 3.0, dy: 1.0, phase: 0, momentum: 1 });
                events.extend((0..3).map(|_| Scroll { dx: 2.0, dy: 1.0, phase: 0, momentum: 4 }));
                events.push(Scroll { dx: 0.0, dy: 0.0, phase: 0, momentum: 8 });
                events
            }
            1 if elapsed >= Duration::from_secs(3) => {
                self.gesture_stage = 2;
                vec![Magnify { amount: 0.1, phase: 1 }, Magnify { amount: 0.1, phase: 4 }, Magnify { amount: 0.0, phase: 8 }]
            }
            _ => Vec::new(),
        }
    }
    /// PCOIP_SCROLL_CYCLE=1: two scroll gestures (2.0–2.5 s and 4.0–4.5 s),
    /// one line every 50 ms, as if over the offline desktop's scrolling pane.
    pub(super) fn scroll_cycle(&mut self) -> Option<(f32, f32)> {
        let start = self.scroll_cycle?;
        let ms = start.elapsed().as_millis();
        let tick = ms / 50;
        let in_gesture = (2000..2500).contains(&ms) || (4000..4500).contains(&ms);
        if !in_gesture || tick == self.scroll_tick {
            return None;
        }
        self.scroll_tick = tick;
        Some((0.0, -1.0))
    }
    /// PCOIP_DISPLAY_CYCLE=1: add a display 3 s after video starts (true)
    /// and close it at 7 s (false).
    pub(super) fn display_cycle(&mut self, ready: bool) -> Option<bool> {
        if !ready || self.display_stage >= 2 {
            return None;
        }
        let start = *self.display_cycle.as_mut()?;
        let due = if self.display_stage == 0 { 3 } else { 7 };
        if start.elapsed() < Duration::from_secs(due) {
            return None;
        }
        self.display_stage += 1;
        eprintln!("[window] display cycle stage {}", self.display_stage);
        Some(self.display_stage == 1)
    }
    /// `PCOIP_MENU_CYCLE=1`: 3 s after the first frame, hold a menu open for
    /// 2 s (AppKit's menu loop, like a live resize, keeps the window loop
    /// waiting) and report whether pictures kept being drawn meanwhile.
    pub(super) fn menu_cycle(&mut self, windows: &[DisplayWindow], ready: bool, tracking: Option<&TrackingGuard>, source: &FrameSource) {
        let Some(cycle) = self.menu_cycle else { return };
        if !ready || windows.is_empty() {
            return;
        }
        let since = match cycle {
            Some(since) => since,
            None => {
                self.menu_cycle = Some(Some(Instant::now()));
                return;
            }
        };
        if since.elapsed() < Duration::from_secs(3) {
            return;
        }
        self.menu_cycle = None;
        let before = tracking.map_or(0, TrackingGuard::drawn);
        let opened = Instant::now();
        unsafe {
            let menu = send_object(send_object(objc_getClass(c"NSMenu".as_ptr()), c"alloc"), c"init");
            let add: unsafe extern "C" fn(Object, Object, Object, Object, Object) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let title = std::ffi::CString::new("PCOIP_MENU_CYCLE: closes by itself").unwrap_or_default();
            let string: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let title = string(
                objc_getClass(c"NSString".as_ptr()),
                sel_registerName(c"stringWithUTF8String:".as_ptr()),
                title.as_ptr(),
            );
            let empty = string(objc_getClass(c"NSString".as_ptr()), sel_registerName(c"stringWithUTF8String:".as_ptr()), c"".as_ptr());
            add(menu, sel_registerName(c"addItemWithTitle:action:keyEquivalent:".as_ptr()), title, std::ptr::null_mut(), empty);
            MENU_TO_CANCEL.with(|slot| slot.set(menu as usize));
            let timer = CFRunLoopTimerCreate(
                std::ptr::null(),
                CFAbsoluteTimeGetCurrent() + 2.0,
                0.0,
                0,
                0,
                cancel_test_menu,
                std::ptr::null_mut(),
            );
            CFRunLoopAddTimer(CFRunLoopGetMain(), timer, kCFRunLoopCommonModes);
            let view = send_object(windows[0].window.get_window_handle(), c"contentView");
            let pop: unsafe extern "C" fn(Object, Object, Object, NsPair, Object) -> bool =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            pop(menu, sel_registerName(c"popUpMenuPositioningItem:atLocation:inView:".as_ptr()), std::ptr::null_mut(), NsPair(40.0, 40.0), view);
            CFRunLoopTimerInvalidate(timer);
            CFRelease(timer);
            MENU_TO_CANCEL.with(|slot| slot.set(0));
            send_object(menu, c"release");
        }
        let behind = match source {
            FrameSource::Mailbox(mailbox) => mailbox.oldest_waiting().unwrap_or_default(),
            FrameSource::Channel(_) => Duration::ZERO,
        };
        eprintln!(
            "[window] menu test: open {:.1} s, {} pictures drawn meanwhile, screen {:.0} ms behind when it closed",
            opened.elapsed().as_secs_f64(),
            tracking.map_or(0, TrackingGuard::drawn) - before,
            behind.as_secs_f64() * 1000.0
        );
    }
    pub(super) fn fullscreen_cycle(&mut self, window: &Window, ready: bool) {
        if !self.cycle || !ready || self.toggles >= 2 {
            return;
        }
        let start = *self.cycle_start.get_or_insert_with(Instant::now);
        let due = if self.toggles == 0 { 3 } else { 8 };
        if start.elapsed() >= Duration::from_secs(due) {
            self.toggles += 1;
            let selector = if self.fill_cycle && self.toggles == 1 { c"zoom:" } else { c"toggleFullScreen:" };
            eprintln!("[window] {} #{}", selector.to_string_lossy(), self.toggles);
            let toggle: unsafe extern "C" fn(Object, Object, Object) =
                unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
            unsafe {
                toggle(
                    window.get_window_handle(),
                    sel_registerName(selector.as_ptr()),
                    std::ptr::null_mut(),
                )
            };
        }
    }
}
/// made, as real input arrives; `input_wait[...]` then shows how long the
/// window loop takes to hand input on (A/B with `PCOIP_EVENT_WAKE=0`).
pub(super) fn spawn_input_probe(window: &Window) {
    let window_number: isize = unsafe {
        let number: unsafe extern "C" fn(Object, Object) -> isize = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        number(window.get_window_handle(), sel_registerName(c"windowNumber".as_ptr()))
    };
    let _ = std::thread::Builder::new().name("input-probe".into()).spawn(move || {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        std::thread::sleep(Duration::from_secs(2));
        for _ in 0..400 {
            std::thread::sleep(Duration::from_micros(rng.gen_range(15_000..45_000)));
            for kind in [KEY_DOWN, KEY_UP] {
                unsafe {
                    let pool = objc_autoreleasePoolPush();
                    let uptime: unsafe extern "C" fn(Object, Object) -> f64 =
                        std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                    let now = uptime(
                        send_object(objc_getClass(c"NSProcessInfo".as_ptr()), c"processInfo"),
                        sel_registerName(c"systemUptime".as_ptr()),
                    );
                    let make: unsafe extern "C" fn(Object, Object, usize, NsPair, usize, f64, isize, Object, Object, Object, bool, u16) -> Object =
                        std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                    let empty = send_object(objc_getClass(c"NSString".as_ptr()), c"string");
                    let event = make(
                        objc_getClass(c"NSEvent".as_ptr()),
                        sel_registerName(c"keyEventWithType:location:modifierFlags:timestamp:windowNumber:context:characters:charactersIgnoringModifiers:isARepeat:keyCode:".as_ptr()),
                        kind,
                        NsPair(0.0, 0.0),
                        0,
                        now,
                        window_number,
                        std::ptr::null_mut(),
                        empty,
                        empty,
                        false,
                        0x50, // F19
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
                std::thread::sleep(Duration::from_millis(3));
            }
        }
    });
}
/// Wake the window loop's `wait_for_events` from another thread: an
/// application-defined event, ignored when the loop handles it.
/// session had a 5-second frame pickup while windows were being arranged).
/// A run-loop timer in all modes draws newly decoded pictures straight from
/// the mailbox once the loop has gone `TRACKING_AFTER` without a pass; the
/// loop takes them afterwards as usual.
/// A pass waits at most 4 ms plus well under 1 ms of work, so 10 ms without
/// one means AppKit has the main thread (was 50 ms; latency audit 3,
/// drawing.md 5).
pub(super) const TRACKING_AFTER: Duration = Duration::from_millis(10);
/// Gaps between passes counted as stalls in the session log (`stalls[...]`),
/// unchanged when `TRACKING_AFTER` went from 50 to 10 ms.
pub(super) const STALL_AFTER: Duration = Duration::from_millis(50);
pub(super) const TRACKING_INTERVAL: f64 = 0.004;
pub(super) struct TrackingDraw {
    pub(super) mailbox: FrameMailbox,
    pub(super) renderers: Vec<std::rc::Weak<std::cell::RefCell<crate::metal_view::Renderer>>>,
    /// When the window loop last started a pass.
    pub(super) pass: Instant,
    pub(super) dim: bool,
    /// Pictures drawn this way (debug log, self-test).
    pub(super) drawn: u64,
    pub(super) timer: *mut std::ffi::c_void,
}
thread_local! {
    static TRACKING: std::cell::RefCell<Option<TrackingDraw>> = const { std::cell::RefCell::new(None) };
}
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFRunLoopCommonModes: *const std::ffi::c_void;
    pub(super) fn CFRunLoopGetMain() -> *mut std::ffi::c_void;
    pub(super) fn CFAbsoluteTimeGetCurrent() -> f64;
    pub(super) fn CFRunLoopTimerCreate(
        allocator: *const std::ffi::c_void,
        fire: f64,
        interval: f64,
        flags: usize,
        order: isize,
        callout: extern "C" fn(*mut std::ffi::c_void, *mut std::ffi::c_void),
        context: *mut std::ffi::c_void,
    ) -> *mut std::ffi::c_void;
    pub(super) fn CFRunLoopAddTimer(run_loop: *mut std::ffi::c_void, timer: *mut std::ffi::c_void, mode: *const std::ffi::c_void);
    pub(super) fn CFRunLoopTimerInvalidate(timer: *mut std::ffi::c_void);
}
pub(super) extern "C" fn tracking_tick(_: *mut std::ffi::c_void, _: *mut std::ffi::c_void) {
    let _ = TRACKING.try_with(|tracking| {
        let Ok(mut tracking) = tracking.try_borrow_mut() else { return };
        let Some(TrackingDraw { mailbox, renderers, pass, dim, drawn, .. }) = tracking.as_mut() else { return };
        if pass.elapsed() < TRACKING_AFTER {
            return; // The window loop is running and draws itself.
        }
        for (display, renderer) in renderers.iter().enumerate() {
            let Some(renderer) = renderer.upgrade() else { continue };
            let Ok(mut renderer) = renderer.try_borrow_mut() else { continue };
            if let Some(frame) = mailbox.take_for_tracking(display) {
                if frame.validate().is_ok() {
                    renderer.draw(
                        Some(&frame),
                        crate::metal_view::Draw {
                            changed: true,
                            dim: *dim,
                            shift: None,
                            picked: Some(Instant::now()),
                            sharpness: current_sharpness(),
                        },
                    );
                    *drawn += 1;
                    mailbox.0.tracking_draws.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                mailbox.drawn(display, frame);
            }
        }
    });
}
/// Draws during AppKit's loops while it lives (see `TrackingDraw`).
pub(super) struct TrackingGuard;
impl TrackingGuard {
    /// `PCOIP_TRACKING_DRAW=0` leaves it off (A/B self-tests).
    pub(super) fn install(mailbox: &FrameMailbox) -> Self {
        if std::env::var("PCOIP_TRACKING_DRAW").is_ok_and(|value| value == "0") {
            return Self;
        }
        unsafe {
            let timer = CFRunLoopTimerCreate(
                std::ptr::null(),
                CFAbsoluteTimeGetCurrent() + TRACKING_INTERVAL,
                TRACKING_INTERVAL,
                0,
                0,
                tracking_tick,
                std::ptr::null_mut(),
            );
            if !timer.is_null() {
                CFRunLoopAddTimer(CFRunLoopGetMain(), timer, kCFRunLoopCommonModes);
                TRACKING.with(|tracking| {
                    *tracking.borrow_mut() = Some(TrackingDraw {
                        mailbox: mailbox.clone(),
                        renderers: Vec::new(),
                        pass: Instant::now(),
                        dim: false,
                        drawn: 0,
                        timer,
                    });
                });
            }
        }
        Self
    }
    /// The window loop starts a pass: the windows it draws, and whether
    /// pictures are dimmed (connection interrupted).
    pub(super) fn pass(&self, windows: &[DisplayWindow], dim: bool) {
        let _ = TRACKING.try_with(|tracking| {
            if let Ok(mut tracking) = tracking.try_borrow_mut()
                && let Some(tracking) = tracking.as_mut()
            {
                tracking.pass = Instant::now();
                tracking.dim = dim;
                tracking.renderers.clear();
                tracking.renderers.extend(
                    windows.iter().map(|display| display.renderer.as_ref().map(std::rc::Rc::downgrade).unwrap_or_default()),
                );
            }
        });
    }
    /// Pictures drawn during AppKit's loops so far.
    pub(super) fn drawn(&self) -> u64 {
        TRACKING.with(|tracking| tracking.borrow().as_ref().map_or(0, |tracking| tracking.drawn))
    }
}
impl Drop for TrackingGuard {
    fn drop(&mut self) {
        let _ = TRACKING.try_with(|tracking| {
            if let Ok(mut tracking) = tracking.try_borrow_mut()
                && let Some(tracking) = tracking.take()
            {
                unsafe {
                    CFRunLoopTimerInvalidate(tracking.timer);
                    CFRelease(tracking.timer);
                }
            }
        });
    }
}
thread_local! {
    /// The `PCOIP_MENU_CYCLE` menu, closed by `cancel_test_menu`.
    static MENU_TO_CANCEL: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
pub(super) extern "C" fn cancel_test_menu(_: *mut std::ffi::c_void, _: *mut std::ffi::c_void) {
    let menu = MENU_TO_CANCEL.with(std::cell::Cell::get);
    if menu != 0 {
        unsafe { send_object(menu as Object, c"cancelTracking") };
    }
}
/// Add an entry to the session log's display timeline (live sessions).
pub(super) fn note_display(source: &FrameSource, started: Instant, event: std::fmt::Arguments) {
    crate::trace::event("display", event);
    if let FrameSource::Mailbox(mailbox) = source {
        mailbox.record_event(format!("{:.1}s {event}", started.elapsed().as_secs_f32()));
    }
}
/// A window for the display timeline: frame in points (x, y up from the
/// bottom of the main screen), size, panel pixels per point, fullscreen.
pub(super) fn describe_window(display: &DisplayWindow) -> String {
    let frame = window_frame(&display.window);
    let scale = display.geometry.as_ref().map_or(0.0, |geometry| geometry.scale);
    format!(
        "{:.0}x{:.0}pt@{:.0},{:.0} x{scale:.2}{}",
        frame.width,
        frame.height,
        frame.x,
        frame.y,
        if display.fullscreen { " fullscreen" } else { "" }
    )
}
