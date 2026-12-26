use super::*;

/// One remote display shown in its own Mac window (C1 in IDEAS.md): the
/// server is told about up to four monitors, each a window that can be
/// resized, moved to another Space or made fullscreen on any Mac screen.
pub(super) struct DisplayWindow {
    // Field order is drop order: the cursor guard restores the Mac pointer
    // before its window goes away.
    pub(super) local_cursor: LocalCursorVisibility,
    pub(super) title_bar: TitleBar,
    /// Our own Metal drawing of the view (latency audit 2); minifb's upload
    /// path is the fallback when it cannot be set up. Dropped before the
    /// window it draws. Shared with `tracking_tick`, which draws during
    /// AppKit's own loops.
    pub(super) renderer: Option<std::rc::Rc<std::cell::RefCell<crate::metal_view::Renderer>>>,
    /// Show Window Drag Strip: the tinted strip and its label (owned by the
    /// window's content view).
    pub(super) strip_overlay: Option<(Object, Object, f64)>,
    pub(super) window: Window,
    pub(super) tagged: Option<Object>,
    pub(super) frame: Frame,
    pub(super) has_frame: bool,
    pub(super) frame_changed: bool,
    /// A new picture arrived since the last draw (not just a redraw for a
    /// shift, dimming or size change).
    pub(super) new_picture: bool,
    /// When the window took the new picture (on-glass timing).
    pub(super) picked: Option<Instant>,
    /// The picture the new one replaced, compared by the scroll predictor
    /// after drawing (it took 5–42 ms before the draw; colour.md 1).
    pub(super) unpredicted: Option<Frame>,
    pub(super) placement: WindowPlacement,
    pub(super) restore_fullscreen: bool,
    /// The remembered placement is on no connected screen (its display was
    /// unplugged and macOS moved the window to another one): it is kept, not
    /// replaced by where macOS put the window.
    pub(super) displaced: bool,
    /// Its display is back: the window is on its way home (leaving a
    /// fullscreen macOS gave it elsewhere first). `true` once the exit was asked.
    pub(super) returning: Option<bool>,
    /// The window has been neither fullscreen nor filling its screen since
    /// it last left fullscreen: filling it now may enter fullscreen.
    pub(super) fill_armed: bool,
    pub(super) settling_frame: Option<(NsRect, Instant)>,
    pub(super) was_inside: bool,
    pub(super) title: String,
    /// The pixel size reported to the session, and a newer one settling.
    pub(super) size: Option<(u32, u32)>,
    pub(super) pending_size: Option<((u32, u32), Instant)>,
    /// The window frame the remote layout follows, and a newer one settling
    /// (moves, like resizes, cause one reconfigure once they stop).
    pub(super) arranged_frame: Option<NsRect>,
    pub(super) pending_frame: Option<(NsRect, Instant)>,
    /// Local scroll/pan prediction (C4) and the shift currently drawn.
    pub(super) predictor: crate::reprojection::Predictor,
    pub(super) drawn_shift: Option<(crate::reprojection::Region, i32, i32)>,
    /// The picture to upload instead of `frame` (a predicted shift).
    pub(super) shown: Option<Frame>,
    /// Last pointer position during a middle-button pan (display pixels).
    pub(super) pan_from: Option<(f32, f32)>,
    /// The half-brightness copy shown while the connection is interrupted.
    /// minifb keeps a pointer to the uploaded pixels and reads them again on
    /// later draws, so this must outlive the `update_with_buffer` call.
    pub(super) dimmed: Vec<u32>,
    /// The drawable size last drawn at; a change (resize, fullscreen) needs
    /// a redraw because the view no longer draws on its own timer.
    pub(super) drawn_size: Option<(u32, u32)>,
    // Read each pass by `refresh`.
    pub(super) geometry: Option<ViewGeometry>,
    pub(super) fullscreen: bool,
    pub(super) active: bool,
}
impl DisplayWindow {
    /// `near`: a new display (nothing restored) opens offset from this frame
    /// instead of exactly on top of the primary window.
    pub(super) fn open(
        index: usize,
        restored: Option<WindowPlacement>,
        near: Option<NsRect>,
    ) -> Result<Self> {
        let frame = Frame {
            width: 960,
            height: 540,
            pixels: vec![0x18212c; 960 * 540],
            surface: None,
        };
        let mut window = Window::new(
            "Rust PCoIP",
            frame.width,
            frame.height,
            WindowOptions {
                resize: true,
                ..WindowOptions::default()
            },
        )
        .map_err(|_| Error::Invalid("cannot create macOS desktop window"))?;
        // The primary window paces the loop: sample input and pick up frames
        // every 4 ms (video is re-uploaded only when a new frame arrives).
        // Extra windows must not add their own sleep to every pass.
        window.set_target_fps(if index == 0 { 250 } else { 0 });
        // Native fullscreen (green button, ⌃⌘F): NSWindowCollectionBehaviorFullScreenPrimary.
        unsafe {
            let handle = window.get_window_handle();
            let behavior: unsafe extern "C" fn(Object, Object) -> usize =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let current = behavior(handle, sel_registerName(c"collectionBehavior".as_ptr()));
            let set: unsafe extern "C" fn(Object, Object, usize) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            set(
                handle,
                sel_registerName(c"setCollectionBehavior:".as_ptr()),
                current | (1 << 7),
            );
        }
        let title_bar = TitleBar::new(&window);
        let tagged = tag_srgb(&window);
        pass_first_click(&window);
        // Draw on demand instead of on the view's 60 Hz timer: a new frame
        // is presented at the next refresh rather than up to a timer tick
        // later, and an unchanged frame is not copied to the GPU 60 times a
        // second (about 1.4 GB/s at 3K).
        if let Some(view) = tagged {
            let set: unsafe extern "C" fn(Object, Object, bool) =
                unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
            unsafe {
                set(view, sel_registerName(c"setEnableSetNeedsDisplay:".as_ptr()), false);
                set(view, sel_registerName(c"setPaused:".as_ptr()), true);
            }
        }
        // Hardware pictures are drawn from the decoder's memory and CPU
        // pictures uploaded once, both converted and shifted in a shader.
        // PCOIP_MINIFB_DRAW=1: minifb's own upload path instead (fallback).
        let renderer = tagged
            .filter(|_| std::env::var_os("PCOIP_MINIFB_DRAW").is_none())
            .and_then(crate::metal_view::Renderer::attach)
            .map(|renderer| std::rc::Rc::new(std::cell::RefCell::new(renderer)));
        // Restore the last placement; macOS keeps the frame on a visible screen.
        // A new display opens beside the last one, right or else left (the
        // remote displays follow the windows' arrangement), or cascaded when
        // there is no room on any screen (a cascade keeps the row).
        let offset = 48.0 * index as f64;
        let target = restored.map(|placement| placement.frame).or(near.map(|frame| {
            let right = NsRect { x: frame.x + frame.width + 12.0, ..frame };
            let left = NsRect { x: frame.x - frame.width - 12.0, ..frame };
            [right, left]
                .into_iter()
                .find(|&beside| centre_on_screen(beside))
                .unwrap_or(NsRect { x: frame.x + offset, y: frame.y - offset, ..frame })
        }));
        if let Some(frame) = target {
            let set: unsafe extern "C" fn(Object, Object, NsRect, bool) =
                unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
            unsafe {
                set(
                    window.get_window_handle(),
                    sel_registerName(c"setFrame:display:".as_ptr()),
                    frame,
                    true,
                )
            };
        }
        let placement = restored.unwrap_or(WindowPlacement {
            frame: window_frame(&window),
            fullscreen: false,
            on_top: false,
        });
        Ok(Self {
            local_cursor: LocalCursorVisibility {
                window: window.get_window_handle(),
                hidden: false,
            },
            title_bar,
            window,
            tagged,
            renderer,
            strip_overlay: None,
            frame,
            has_frame: false,
            frame_changed: true,
            new_picture: false,
            picked: None,
            unpredicted: None,
            placement,
            restore_fullscreen: restored.is_some_and(|placement| placement.fullscreen),
            // A saved placement on a display that isn't connected now: macOS
            // opened the window on another one; it moves when that display is.
            displaced: !centre_on_screen(placement.frame),
            returning: None,
            fill_armed: false,
            settling_frame: None,
            was_inside: false,
            title: String::new(),
            size: None,
            pending_size: None,
            arranged_frame: None,
            pending_frame: None,
            predictor: Default::default(),
            drawn_shift: None,
            shown: None,
            pan_from: None,
            dimmed: Vec::new(),
            drawn_size: None,
            geometry: None,
            fullscreen: false,
            active: false,
        })
    }
    pub(super) fn set_title(&mut self, title: String) {
        if self.title != title {
            self.window.set_title(&title);
            self.title = title;
        }
    }
    /// Show Window Drag Strip: tint the strip (0 hides it) and label its
    /// height. Clicks still reach the desktop through it.
    pub(super) fn paint_drag_strip(&mut self, height: f64) {
        if height <= 0.0 && self.strip_overlay.is_none() {
            return;
        }
        unsafe {
            let set_bool: unsafe extern "C" fn(Object, Object, bool) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let set_object: unsafe extern "C" fn(Object, Object, Object) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let set_rect: unsafe extern "C" fn(Object, Object, NsRect) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let get_rect: unsafe extern "C" fn(Object, Object) -> NsRect =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let content = send_object(self.window.get_window_handle(), c"contentView");
            if content.is_null() {
                return;
            }
            if height <= 0.0 {
                if let Some((view, _, _)) = self.strip_overlay {
                    set_bool(view, sel_registerName(c"setHidden:".as_ptr()), true);
                }
                return;
            }
            if self.strip_overlay.is_none() {
                let init: unsafe extern "C" fn(Object, Object, NsRect) -> Object =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let view = init(
                    send_object(objc_getClass(c"NSView".as_ptr()), c"alloc"),
                    sel_registerName(c"initWithFrame:".as_ptr()),
                    NsRect { x: 0.0, y: 0.0, width: 1.0, height: 1.0 },
                );
                set_bool(view, sel_registerName(c"setWantsLayer:".as_ptr()), true);
                let alpha: unsafe extern "C" fn(Object, Object, f64) -> Object =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let colour = alpha(
                    send_object(objc_getClass(c"NSColor".as_ptr()), c"systemOrangeColor"),
                    sel_registerName(c"colorWithAlphaComponent:".as_ptr()),
                    0.45,
                );
                set_object(
                    send_object(view, c"layer"),
                    sel_registerName(c"setBackgroundColor:".as_ptr()),
                    send_object(colour, c"CGColor"),
                );
                let string: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let label = set_label(string(
                    objc_getClass(c"NSString".as_ptr()),
                    sel_registerName(c"stringWithUTF8String:".as_ptr()),
                    c"".as_ptr(),
                ));
                let font: unsafe extern "C" fn(Object, Object, f64, f64) -> Object =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                set_object(
                    label,
                    sel_registerName(c"setFont:".as_ptr()),
                    font(
                        objc_getClass(c"NSFont".as_ptr()),
                        sel_registerName(c"monospacedDigitSystemFontOfSize:weight:".as_ptr()),
                        10.0,
                        0.3,
                    ),
                );
                set_object(
                    label,
                    sel_registerName(c"setTextColor:".as_ptr()),
                    send_object(objc_getClass(c"NSColor".as_ptr()), c"whiteColor"),
                );
                set_object(view, sel_registerName(c"addSubview:".as_ptr()), label);
                let add: unsafe extern "C" fn(Object, Object, Object, isize, Object) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                // NSWindowAbove: over the video view.
                add(
                    content,
                    sel_registerName(c"addSubview:positioned:relativeTo:".as_ptr()),
                    view,
                    1,
                    std::ptr::null_mut(),
                );
                send_object(view, c"release");
                self.strip_overlay = Some((view, label, 0.0));
            }
            let Some((view, label, shown)) = self.strip_overlay.as_mut() else {
                return;
            };
            let bounds = get_rect(content, sel_registerName(c"bounds".as_ptr()));
            let top = if send_bool(content, c"isFlipped") { 0.0 } else { bounds.height - height };
            set_rect(
                *view,
                sel_registerName(c"setFrame:".as_ptr()),
                NsRect { x: 0.0, y: top, width: bounds.width, height },
            );
            set_bool(*view, sel_registerName(c"setHidden:".as_ptr()), false);
            if *shown != height {
                *shown = height;
                if std::env::var_os("PCOIP_WINDOW_DEBUG").is_some() {
                    eprintln!(
                        "[window] drag strip shown: {height:.1} pt at y={top:.1} in {:.0}x{:.0} (flipped={})",
                        bounds.width,
                        bounds.height,
                        top == 0.0
                    );
                    // What a press at each spot does (window coordinates, y up).
                    let handle = self.window.get_window_handle();
                    let size = NsPair(bounds.width, bounds.height);
                    let (w, h) = (bounds.width, bounds.height);
                    let spots = [
                        ("top-left corner", 4.0, h - 4.0),
                        ("top-right corner", w - 4.0, h - 4.0),
                        ("top edge", w / 2.0, h - 1.0),
                        ("above the top edge", w / 2.0, h + 2.0),
                        ("bottom-left corner", 4.0, 4.0),
                        ("bottom-right corner", w - 4.0, 4.0),
                        ("strip middle", w / 2.0, h - height / 2.0),
                    ];
                    let answers: Vec<String> = spots
                        .iter()
                        .map(|&(name, x, y)| {
                            let location = NsPair(x, y);
                            let action = if in_resize_zone(handle, location) {
                                "resize"
                            } else if strip_claims(location, size, height) {
                                "strip"
                            } else {
                                "desktop"
                            };
                            format!("{name} {action}")
                        })
                        .collect();
                    eprintln!("[window] presses: {}", answers.join(", "));
                    // PCOIP_ZONE_MAP=1: macOS's resize zones at each corner
                    // ('#'), on a 2-pt grid from 8 pt outside to 24 pt inside.
                    if std::env::var_os("PCOIP_ZONE_MAP").is_some() {
                        for (name, cx, cy, sx, sy) in [("top-left", 0.0, h, 1.0, -1.0), ("top-right", w, h, -1.0, -1.0), ("bottom-left", 0.0, 0.0, 1.0, 1.0), ("bottom-right", w, 0.0, -1.0, 1.0)] {
                            eprintln!("[zone] {name} (columns: -8..24 pt into the window, rows: -8..24 pt into the window)");
                            for row in (-4..=12).map(|r| r as f64 * 2.0) {
                                let line: String = (-4..=12).map(|c| c as f64 * 2.0).map(|col| {
                                    if in_resize_zone(handle, NsPair(cx + sx * col, cy + sy * row)) { '#' } else { '.' }
                                }).collect();
                                eprintln!("[zone] {row:>4} {line}");
                            }
                        }
                    }
                }
                let text = std::ffi::CString::new(format!(
                    "Window drag strip: {height:.1} pt — clicks pass through; hold still to move the window"
                ))
                .unwrap_or_default();
                let string: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                set_object(
                    *label,
                    sel_registerName(c"setStringValue:".as_ptr()),
                    string(
                        objc_getClass(c"NSString".as_ptr()),
                        sel_registerName(c"stringWithUTF8String:".as_ptr()),
                        text.as_ptr(),
                    ),
                );
                send_object(*label, c"sizeToFit");
                let size = get_rect(*label, sel_registerName(c"frame".as_ptr()));
                let origin: unsafe extern "C" fn(Object, Object, NsPair) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                origin(
                    *label,
                    sel_registerName(c"setFrameOrigin:".as_ptr()),
                    NsPair(8.0, ((height - size.height) / 2.0).max(0.0)),
                );
            }
        }
    }
    /// Read geometry, focus and fullscreen state; keep the placement current.
    pub(super) fn refresh(&mut self, density: &mut Density) {
        self.active = is_focused(&self.window);
        pin_layout(&self.window);
        self.geometry = ViewGeometry::read(&self.window, density);
        self.fullscreen = unsafe {
            let mask: unsafe extern "C" fn(Object, Object) -> usize =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            mask(
                self.window.get_window_handle(),
                sel_registerName(c"styleMask".as_ptr()),
            ) & (1 << 14)
                != 0
        };
        let drawer_open =
            crate::claude_drawer::left_inset(self.window.get_window_handle()) > 0.0;
        self.title_bar.update(
            &self.window,
            self.geometry.as_ref(),
            self.fullscreen,
            drawer_open,
        );
        self.apply_level();
        let strip = self
            .title_bar
            .drag_strip(self.geometry.as_ref(), if self.has_frame { self.frame.width } else { 0 });
        let handle = self.window.get_window_handle() as usize;
        DRAG_STRIPS.with(|strips| {
            let mut strips = strips.borrow_mut();
            strips.retain(|(window, _)| *window != handle);
            strips.push((handle, strip));
        });
        let shown = SHOW_DRAG_STRIP.load(std::sync::atomic::Ordering::Relaxed);
        self.paint_drag_strip(if shown { strip } else { 0.0 });
        if std::mem::take(&mut self.restore_fullscreen) && !self.fullscreen {
            let toggle: unsafe extern "C" fn(Object, Object, Object) =
                unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
            unsafe {
                toggle(
                    self.window.get_window_handle(),
                    sel_registerName(c"toggleFullScreen:".as_ptr()),
                    std::ptr::null_mut(),
                )
            };
        }
        // A window whose display was unplugged goes back to it when it is
        // plugged in again (artist 2026-10-16): macOS moves it off a removed
        // display but never back. Its placement is kept while the display is
        // missing, and restored, fullscreen included, when it returns.
        match home_step(
            &mut self.displaced,
            &mut self.returning,
            centre_on_screen(self.placement.frame),
            self.fullscreen,
        ) {
            // Out of the fullscreen macOS gave it on another display first.
            HomeAction::LeaveFullscreen => {
                let toggle: unsafe extern "C" fn(Object, Object, Object) =
                    unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
                unsafe {
                    toggle(
                        self.window.get_window_handle(),
                        sel_registerName(c"toggleFullScreen:".as_ptr()),
                        std::ptr::null_mut(),
                    )
                };
            }
            HomeAction::MoveHome => {
                self.settling_frame = None;
                let set: unsafe extern "C" fn(Object, Object, NsRect, bool) =
                    unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
                unsafe {
                    set(
                        self.window.get_window_handle(),
                        sel_registerName(c"setFrame:display:".as_ptr()),
                        self.placement.frame,
                        true,
                    )
                };
                self.restore_fullscreen = self.placement.fullscreen;
            }
            HomeAction::Stay => {}
        }
        // Remember the windowed frame; fullscreen keeps the last one. macOS
        // grows the frame to the whole screen a few passes before it marks
        // the window fullscreen, so a windowed frame counts only once it has
        // been stable for a second. Not while the window is away from home.
        let away = self.displaced || self.returning.is_some();
        if !away {
            self.placement.fullscreen = self.fullscreen;
        }
        let current = window_frame(&self.window);
        match self.settling_frame {
            _ if self.fullscreen => self.settling_frame = None,
            Some((frame, since)) if frame == current => {
                if since.elapsed() >= Duration::from_secs(1) && !away {
                    self.placement.frame = current;
                }
            }
            _ => self.settling_frame = Some((current, Instant::now())),
        }
        let fullscreen = self.fullscreen;
        if let Some(renderer) = &self.renderer {
            let low_latency = LOW_LATENCY_WINDOW.load(std::sync::atomic::Ordering::Relaxed);
            renderer.borrow_mut().set_display_sync(fullscreen || !low_latency);
        }
        // Fill Screen Uses Fullscreen. Leaving fullscreen restores the filled
        // frame, which must not enter fullscreen again.
        if fullscreen {
            self.fill_armed = false;
        } else if !fills_screen(&self.window, current) {
            self.fill_armed = true;
        } else if self.fill_armed
            && FILL_FULLSCREEN.load(std::sync::atomic::Ordering::Relaxed)
            && self
                .settling_frame
                .is_some_and(|(frame, since)| frame == current && since.elapsed() >= RESIZE_SETTLE)
        {
            self.fill_armed = false;
            let toggle: unsafe extern "C" fn(Object, Object, Object) =
                unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
            unsafe {
                toggle(
                    self.window.get_window_handle(),
                    sel_registerName(c"toggleFullScreen:".as_ptr()),
                    std::ptr::null_mut(),
                )
            };
        }
    }
    /// Draw the current picture with the window's renderer, unless the window
    /// is not on screen (another Space, minimised, covered): a present then
    /// blocks in `nextDrawable` for up to a second during a Space switch,
    /// freezing input with it (0.2–0.8 s measured, latency audit 3,
    /// drawing.md 4). The picture is drawn once the window shows again.
    pub(super) fn draw_renderer(
        &mut self,
        renderer: &std::rc::Rc<std::cell::RefCell<crate::metal_view::Renderer>>,
        size: Option<(u32, u32)>,
        interrupted: bool,
    ) {
        if !self.visible() {
            // Not timed: the wait would be the time spent hidden.
            self.picked = None;
            return;
        }
        self.frame_changed = false;
        self.drawn_size = size;
        let upscaled = size.is_none_or(|(w, h)| {
            w as usize > self.frame.width || h as usize > self.frame.height
        });
        renderer.borrow_mut().draw(
            self.has_frame.then_some(&self.frame),
            crate::metal_view::Draw {
                picked: self.picked.take().filter(|_| self.new_picture),
                changed: std::mem::take(&mut self.new_picture),
                dim: interrupted,
                shift: self.drawn_shift,
                sharpness: if upscaled { current_sharpness() } else { 0.0 },
            },
        );
    }
    /// Draw a new picture as soon as the window takes it, before the pass's
    /// bookkeeping (pointer, title bar, window-server queries; latency audit
    /// 3, drawing.md 6). A view whose size changed waits for `present`.
    /// Returns the drawing time when it drew.
    pub(super) fn draw_new_picture(&mut self, interrupted: bool) -> Option<Duration> {
        if !self.new_picture {
            return None;
        }
        let renderer = self.renderer.clone()?;
        let size = self.geometry.as_ref().map(ViewGeometry::pixels);
        if size != self.drawn_size {
            return None;
        }
        let started = Instant::now();
        self.draw_renderer(&renderer, size, interrupted);
        (!self.new_picture).then(|| started.elapsed())
    }
    /// Process events, and draw when the picture, its predicted shift, the
    /// dimming (half brightness while the connection is interrupted) or the
    /// view size changed. The view does not draw on its own.
    /// Returns how long drawing took (event processing excluded).
    pub(super) fn present(&mut self, interrupted: bool) -> Result<Duration> {
        let size = self.geometry.as_ref().map(ViewGeometry::pixels);
        let resized = size != self.drawn_size;
        if let Some(renderer) = self.renderer.clone() {
            // AppKit's loops (resize, menus) run inside `update`; the renderer
            // is free for `tracking_tick` meanwhile.
            self.window.update();
            let started = Instant::now();
            if self.frame_changed || resized {
                self.draw_renderer(&renderer, size, interrupted);
            }
            return Ok(started.elapsed());
        }
        if !self.frame_changed {
            self.window.update();
            if resized {
                self.draw(size);
            }
            return Ok(Duration::ZERO);
        }
        self.frame_changed = false;
        self.new_picture = false;
        let frame = self.shown.as_ref().unwrap_or(&self.frame);
        // minifb keeps reading the uploaded buffer, so a converted hardware
        // picture lives in `dimmed` like the dimmed copy.
        let pixels = if let Some(surface) = &frame.surface {
            self.dimmed = surface.to_pixels();
            if interrupted {
                self.dimmed.iter_mut().for_each(|p| *p = (*p >> 1) & 0x007f_7f7f);
            }
            &self.dimmed
        } else if interrupted {
            self.dimmed.clear();
            self.dimmed
                .extend(frame.pixels.iter().map(|p| (p >> 1) & 0x007f_7f7f));
            &self.dimmed
        } else {
            &frame.pixels
        };
        self.window
            .update_with_buffer(pixels, self.frame.width, self.frame.height)
            .map_err(|_| Error::Invalid("desktop framebuffer update failed"))?;
        // minifb copies the pixels into its texture while drawing.
        let started = Instant::now();
        self.draw(size);
        Ok(started.elapsed())
    }
    /// Present the uploaded pixels now (the view's own timer is paused).
    pub(super) fn draw(&mut self, size: Option<(u32, u32)>) {
        self.drawn_size = size;
        if let Some(view) = self.tagged {
            unsafe { send_object(view, c"draw") };
        }
    }
    /// The pixel size to report: the window's size once it has been stable
    /// for `RESIZE_SETTLE` (a live resize sends one request, not dozens).
    pub(super) fn settled_size(&mut self, per_point: Option<f64>) -> Option<(u32, u32)> {
        let Some(size) = self.geometry.as_ref().map(|geometry| geometry.pixels_at(per_point)) else {
            return self.size;
        };
        if self.size == Some(size) {
            self.pending_size = None;
        } else if self.pending_size.is_none_or(|(pending, _)| pending != size) {
            self.pending_size = Some((size, Instant::now()));
        } else if self
            .pending_size
            .is_some_and(|(_, since)| since.elapsed() >= RESIZE_SETTLE)
        {
            self.pending_size = None;
            self.size = Some(size);
        }
        self.size
    }
    /// The window's frame once it has stopped moving for `RESIZE_SETTLE`.
    pub(super) fn settled_frame(&mut self) -> Option<NsRect> {
        let frame = window_frame(&self.window);
        if self.arranged_frame == Some(frame) {
            self.pending_frame = None;
        } else if self.pending_frame.is_none_or(|(pending, _)| pending != frame) {
            self.pending_frame = Some((frame, Instant::now()));
        } else if self
            .pending_frame
            .is_some_and(|(_, since)| since.elapsed() >= RESIZE_SETTLE)
        {
            self.pending_frame = None;
            self.arranged_frame = Some(frame);
        }
        self.arranged_frame
    }
    /// Some of the window is on screen (NSWindowOcclusionStateVisible).
    pub(super) fn visible(&self) -> bool {
        unsafe {
            let state: unsafe extern "C" fn(Object, Object) -> usize =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            state(self.window.get_window_handle(), sel_registerName(c"occlusionState".as_ptr())) & (1 << 1) != 0
        }
    }
    /// Keep This Display on Top: a floating window (above other apps'
    /// windows); fullscreen windows have their own space.
    pub(super) fn apply_level(&self) {
        let wanted: isize = if self.placement.on_top && !self.fullscreen { 3 } else { 0 }; // NSFloatingWindowLevel
        unsafe {
            let handle = self.window.get_window_handle();
            let get: unsafe extern "C" fn(Object, Object) -> isize =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            if get(handle, sel_registerName(c"level".as_ptr())) != wanted {
                let set: unsafe extern "C" fn(Object, Object, isize) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                set(handle, sel_registerName(c"setLevel:".as_ptr()), wanted);
            }
        }
    }
    /// Close the window as its close button would (display cycle self-test).
    pub(super) fn close(&self) {
        let close: unsafe extern "C" fn(Object, Object, Object) =
            unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe {
            close(
                self.window.get_window_handle(),
                sel_registerName(c"performClose:".as_ptr()),
                std::ptr::null_mut(),
            )
        };
    }
}
