use super::*;

pub(super) struct LocalCursorVisibility {
    pub(super) window: *mut std::ffi::c_void,
    pub(super) hidden: bool,
}
impl LocalCursorVisibility {
    pub(super) fn set(&mut self, visible: bool) {
        if self.hidden == visible {
            unsafe { mfb_set_cursor_visibility(self.window, visible) }
            self.hidden = !visible;
        }
    }
}
impl Drop for LocalCursorVisibility {
    fn drop(&mut self) {
        if self.hidden {
            unsafe { mfb_set_cursor_visibility(self.window, true) }
        }
    }
}
/// The server's pointer image as the real macOS cursor, so the pointer moves
/// at system speed instead of being painted into the (delayed) video. The
/// official client likewise drives the local cursor and only applies the
/// remote shape. `points` is the on-screen size of one desktop pixel.
pub(super) struct NativeCursor {
    pub(super) cursor: Object,
}
/// An NSImage (+1 retained) of `points` size from 0xAARRGGBB pixels
/// (straight alpha).
pub(super) fn bitmap_image(width: usize, height: usize, pixels: &[u32], points: (f64, f64)) -> Option<Object> {
    if width == 0 || height == 0 || pixels.len() != width * height {
        return None;
    }
    let (width, height) = (width as isize, height as isize);
    unsafe {
        type InitRep = unsafe extern "C" fn(
            Object,
            Object,
            *mut *mut u8,
            isize,
            isize,
            isize,
            isize,
            bool,
            bool,
            Object,
            usize,
            isize,
            isize,
        ) -> Object;
        let init_rep: InitRep = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let rep = init_rep(
            send_object(objc_getClass(c"NSBitmapImageRep".as_ptr()), c"alloc"),
            sel_registerName(
                c"initWithBitmapDataPlanes:pixelsWide:pixelsHigh:bitsPerSample:samplesPerPixel:hasAlpha:isPlanar:colorSpaceName:bitmapFormat:bytesPerRow:bitsPerPixel:"
                    .as_ptr(),
            ),
            std::ptr::null_mut(),
            width,
            height,
            8,
            4,
            true,
            false,
            NSDeviceRGBColorSpace,
            1 << 1, // NSBitmapFormatAlphaNonpremultiplied
            width * 4,
            32,
        );
        if rep.is_null() {
            return None;
        }
        let data = send_object(rep, c"bitmapData") as *mut u8;
        if data.is_null() {
            send_object(rep, c"release");
            return None;
        }
        for (index, pixel) in pixels.iter().enumerate() {
            let [alpha, red, green, blue] = pixel.to_be_bytes();
            std::ptr::copy_nonoverlapping(
                [red, green, blue, alpha].as_ptr(),
                data.add(index * 4),
                4,
            );
        }
        let init_image: unsafe extern "C" fn(Object, Object, NsPair) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let image = init_image(
            send_object(objc_getClass(c"NSImage".as_ptr()), c"alloc"),
            sel_registerName(c"initWithSize:".as_ptr()),
            NsPair(points.0, points.1),
        );
        let add: unsafe extern "C" fn(Object, Object, Object) =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        add(image, sel_registerName(c"addRepresentation:".as_ptr()), rep);
        send_object(rep, c"release");
        (!image.is_null()).then_some(image)
    }
}
impl NativeCursor {
    pub(super) fn new(shape: &crate::cursor_overlay::CursorShape, points: f64) -> Option<Self> {
        shape.validate().ok()?;
        let size = (shape.width as f64 * points, shape.height as f64 * points);
        let image = bitmap_image(shape.width, shape.height, &shape.pixels, size)?;
        unsafe {
            let init_cursor: unsafe extern "C" fn(Object, Object, Object, NsPair) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let cursor = init_cursor(
                send_object(objc_getClass(c"NSCursor".as_ptr()), c"alloc"),
                sel_registerName(c"initWithImage:hotSpot:".as_ptr()),
                image,
                NsPair(
                    shape.hotspot_x as f64 * points,
                    shape.hotspot_y as f64 * points,
                ),
            );
            send_object(image, c"release");
            (!cursor.is_null()).then_some(Self { cursor })
        }
    }
    pub(super) fn set(&self) {
        unsafe { send_object(self.cursor, c"set") };
    }
    pub(super) fn set_arrow() {
        unsafe {
            send_object(
                send_object(objc_getClass(c"NSCursor".as_ptr()), c"arrowCursor"),
                c"set",
            )
        };
    }
}
impl Drop for NativeCursor {
    fn drop(&mut self) {
        unsafe { send_object(self.cursor, c"release") };
    }
}
/// `[NSTextField labelWithString:]`.
pub(super) unsafe fn set_label(text: Object) -> Object {
    unsafe {
        let label: unsafe extern "C" fn(Object, Object, Object) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        label(
            objc_getClass(c"NSTextField".as_ptr()),
            sel_registerName(c"labelWithString:".as_ptr()),
            text,
        )
    }
}
pub(super) unsafe fn send_bool(receiver: Object, selector: &std::ffi::CStr) -> bool {
    let send: unsafe extern "C" fn(Object, Object) -> bool =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { send(receiver, sel_registerName(selector.as_ptr())) }
}
/// What the remote pointer did over the desktop, for the session log.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct CursorStats {
    /// Server visibility updates: hidden and shown.
    pub hidden: u32,
    pub shown: u32,
    /// Server pointer images, and those fully transparent (an invisible
    /// pointer drawn as an image rather than hidden).
    pub shapes: u32,
    pub blank: u32,
    /// Times the pointer stayed invisible while the mouse moved with no
    /// button held, and the local pointer was shown instead.
    pub recovered: u32,
    /// Displays ▸ Show Pointer used.
    pub forced: u32,
    /// Longest the pointer was invisible over the desktop.
    pub longest_invisible: Duration,
    /// The server's pointer was invisible when the window closed.
    pub ended_invisible: bool,
}
impl CursorStats {
    pub fn summary(&self) -> String {
        format!(
            "cursor[hidden={} shown={} shapes={} blank={} recovered={} forced={} longest_invisible={:.1}s ended_invisible={}]",
            self.hidden,
            self.shown,
            self.shapes,
            self.blank,
            self.recovered,
            self.forced,
            self.longest_invisible.as_secs_f64(),
            self.ended_invisible
        )
    }
}
/// No remote app hides the pointer while the mouse moves with no button
/// held, so a pointer that stays invisible then is stuck (a lost "show"
/// update, or a remote app left mid-drag). After this long the local pointer
/// is shown until the server shows its own again.
pub(super) const POINTER_RECOVERY: Duration = Duration::from_millis(1500);
/// A pause this long ends the movement (an idle pointer may hide).
pub(super) const POINTER_STILL: Duration = Duration::from_millis(500);
#[derive(Default)]
pub(super) struct PointerWatch {
    pub(super) stats: CursorStats,
    /// The server's pointer is invisible: hidden, or a transparent image.
    pub(super) invisible: bool,
    pub(super) invisible_since: Option<Instant>,
    pub(super) moving_since: Option<Instant>,
    pub(super) last_move: Option<Instant>,
    pub(super) last_mouse: Option<(f64, f64)>,
    pub(super) recovered: bool,
}
impl PointerWatch {
    pub(super) fn visibility(&mut self, visible: bool) {
        if visible {
            self.stats.shown += 1;
        } else {
            self.stats.hidden += 1;
        }
    }
    pub(super) fn shape(&mut self, blank: bool) {
        self.stats.shapes += 1;
        if blank {
            self.stats.blank += 1;
        }
    }
    /// The server's pointer state after an update. Recovery lasts until
    /// the server shows a pointer again.
    pub(super) fn server(&mut self, invisible: bool) {
        if !invisible {
            self.recovered = false;
        }
        self.invisible = invisible;
    }
    /// Once per pass: the mouse position over an active desktop window
    /// (None elsewhere) and whether a button is held. True while the local
    /// pointer stands in for an invisible one.
    pub(super) fn update(&mut self, over: Option<(f64, f64)>, pressed: bool, now: Instant) -> bool {
        let watching = self.invisible && over.is_some();
        if watching {
            self.invisible_since.get_or_insert(now);
        } else {
            self.end_invisible(now);
        }
        if watching && !pressed {
            let paused = self.last_move.is_none_or(|moved| now.duration_since(moved) > POINTER_STILL);
            if self.last_mouse.is_some() && self.last_mouse != over {
                // Movement after a pause starts a new spell.
                if paused {
                    self.moving_since = Some(now);
                }
                self.last_move = Some(now);
            } else if paused {
                self.moving_since = None;
            }
            if !self.recovered
                && self.moving_since.is_some_and(|since| now.duration_since(since) >= POINTER_RECOVERY)
            {
                self.recovered = true;
                self.stats.recovered += 1;
            }
        } else {
            self.moving_since = None;
        }
        self.last_mouse = over;
        self.recovered
    }
    pub(super) fn end_invisible(&mut self, now: Instant) {
        if let Some(since) = self.invisible_since.take() {
            self.stats.longest_invisible = self.stats.longest_invisible.max(now.duration_since(since));
        }
    }
    /// Statistics so far (an invisible spell still running counts).
    pub(super) fn stats(&self, now: Instant) -> CursorStats {
        let mut stats = self.stats;
        if let Some(since) = self.invisible_since {
            stats.longest_invisible = stats.longest_invisible.max(now.duration_since(since));
        }
        stats.ended_invisible = self.invisible;
        stats
    }
}
