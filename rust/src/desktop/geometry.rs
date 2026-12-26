use super::*;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct NsPair(pub(super) f64, pub(super) f64);
/// A press in a window's drag strip (see `strip_decision`).
pub(super) struct StripPress {
    /// The NSWindow, and the retained mouse-down event (for handing on).
    pub(super) window: usize,
    pub(super) event: usize,
    /// Where it happened, in screen points.
    pub(super) mouse: NsPair,
    pub(super) at: Instant,
}
impl StripPress {
    pub(super) fn release(self) {
        drop(self);
    }
    /// Give the held-back press to its window after all (a drag on the
    /// desktop): minifb sees the button go down.
    pub(super) fn replay(self) {
        let _ = STRIP_REPLAY.try_with(|replay| replay.set(true));
        unsafe {
            let send: unsafe extern "C" fn(Object, Object, Object) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            send(self.window as Object, sel_registerName(c"sendEvent:".as_ptr()), self.event as Object);
        }
        let _ = STRIP_REPLAY.try_with(|replay| replay.set(false));
        drop(self);
    }
}
impl Drop for StripPress {
    fn drop(&mut self) {
        if self.event != 0 {
            unsafe { send_void(self.event as Object, c"release") };
            self.event = 0;
        }
    }
}
/// How long a still press in the drag strip must be held before it moves the
/// window, and how far it may wander first: shorter than a deliberate hold,
/// longer than a click on a remote title bar (clicks pass through).
pub(super) const STRIP_HOLD: Duration = Duration::from_millis(300);
pub(super) const STRIP_SLOP: f64 = 4.0;
/// What a press in the drag strip turns out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StripOutcome {
    /// Not decided yet.
    Wait,
    /// Released quickly: a click for the desktop (its title bar, top panel).
    Click,
    /// Moved before the hold time: a drag on the desktop (a remote window's title).
    DesktopDrag,
    /// Held still: move the Mac window.
    MoveWindow,
}
pub(super) fn strip_decision(held: bool, moved: f64, elapsed: Duration) -> StripOutcome {
    if !held {
        StripOutcome::Click
    } else if moved > STRIP_SLOP {
        StripOutcome::DesktopDrag
    } else if elapsed >= STRIP_HOLD {
        StripOutcome::MoveWindow
    } else {
        StripOutcome::Wait
    }
}
/// A press at `location` (window coordinates, origin bottom left) lies in a
/// window of `size` with a drag strip `strip` points tall.
pub(super) fn strip_claims(location: NsPair, size: NsPair, strip: f64) -> bool {
    strip > 0.0 && (0.0..size.0).contains(&location.0) && (size.1 - strip..size.1).contains(&location.1)
}
/// macOS's resize zones as measured on macOS 27 (2026-10-11, AppKit's
/// `_resizeDirectionForMouseLocation:` on our window, square corners with
/// the usual resize radius, `interior_resize_radius`): every edge from 2 pt
/// inside to 2–4 pt outside the frame, each corner up to 14 pt along both
/// edges, cut diagonally.
pub(super) const RESIZE_EDGE_INSIDE: f64 = 2.0;
pub(super) const RESIZE_EDGE_OUTSIDE: f64 = 4.0;
pub(super) const RESIZE_CORNER: f64 = 16.0;
pub(super) const RESIZE_CORNER_DIAGONAL: f64 = 22.0;
/// Only points this close to an edge (either side) can be in a zone.
pub(super) const RESIZE_REACH: f64 = 24.0;
/// Distance from `location` to the frame's nearest edge, in points: positive
/// inside, negative outside.
pub(super) fn edge_distance(location: NsPair, size: NsPair) -> f64 {
    let NsPair(x, y) = location;
    x.min(size.0 - x).min(y).min(size.1 - y)
}
/// The measured zones (`RESIZE_*`), used where AppKit cannot be asked.
pub(super) fn measured_resize_zone(location: NsPair, size: NsPair) -> bool {
    let NsPair(x, y) = location;
    let distance = edge_distance(location, size);
    if distance < -RESIZE_EDGE_OUTSIDE {
        return false;
    }
    let (across, up) = (x.min(size.0 - x), y.min(size.1 - y));
    distance < RESIZE_EDGE_INSIDE || (across < RESIZE_CORNER && up < RESIZE_CORNER && across + up < RESIZE_CORNER_DIAGONAL)
}
/// Is `location` (window coordinates) in one of macOS's resize zones of
/// `window`? The drag strip leaves presses there to AppKit and the pointer
/// loop leaves macOS's resize arrows up, so the window resizes from its
/// edges and corners like any Mac window (the strip used to take the top
/// edge and both top corners). Asks AppKit itself (private
/// `_resizeDirectionForMouseLocation:`, -1 outside every zone; it knows
/// fullscreen and the corner settings), with the measured zones where the
/// method is missing.
pub(super) fn in_resize_zone(window: Object, location: NsPair) -> bool {
    static ASK_APPKIT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if window.is_null() {
        return false;
    }
    unsafe {
        let rect: unsafe extern "C" fn(Object, Object) -> NsRect =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let frame = rect(window, sel_registerName(c"frame".as_ptr()));
        let size = NsPair(frame.width, frame.height);
        if edge_distance(location, size).abs() >= RESIZE_REACH {
            return false;
        }
        let selector = sel_registerName(c"_resizeDirectionForMouseLocation:".as_ptr());
        let ask = *ASK_APPKIT.get_or_init(|| {
            let responds: unsafe extern "C" fn(Object, Object, Object) -> bool =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            responds(window, sel_registerName(c"respondsToSelector:".as_ptr()), selector)
        });
        if ask {
            let direction: unsafe extern "C" fn(Object, Object, NsPair) -> isize =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            return direction(window, selector, location) >= 0;
        }
        let mask: unsafe extern "C" fn(Object, Object) -> usize =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let fullscreen = mask(window, sel_registerName(c"styleMask".as_ptr())) & (1 << 14) != 0;
        !fullscreen && measured_resize_zone(location, size)
    }
}
/// The mouse in screen points (Cocoa, y up).
pub(super) fn global_mouse() -> NsPair {
    unsafe {
        let location: unsafe extern "C" fn(Object, Object) -> NsPair =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        location(objc_getClass(c"NSEvent".as_ptr()), sel_registerName(c"mouseLocation".as_ptr()))
    }
}
pub(super) fn pressed_mouse_buttons() -> usize {
    unsafe {
        let pressed: unsafe extern "C" fn(Object, Object) -> usize =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        pressed(
            objc_getClass(c"NSEvent".as_ptr()),
            sel_registerName(c"pressedMouseButtons".as_ptr()),
        )
    }
}
/// Window content size in pixels: minifb reports points (updated when a live
/// resize ends); multiply by the NSWindow backing scale (2 on Retina). The
/// official client sends the window's pixel size as the client topology.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct NsRect {
    pub(super) x: f64,
    pub(super) y: f64,
    pub(super) width: f64,
    pub(super) height: f64,
}
#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    pub(super) fn CGDisplayCopyAllDisplayModes(
        display: u32,
        options: *const std::ffi::c_void,
    ) -> *const std::ffi::c_void;
    pub(super) fn CGDisplayModeGetIOFlags(mode: *const std::ffi::c_void) -> u32;
    pub(super) fn CGDisplayModeGetPixelWidth(mode: *const std::ffi::c_void) -> usize;
    static kCGDisplayShowDuplicateLowResolutionModes: *const std::ffi::c_void;
}
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    pub(super) fn CFArrayGetCount(array: *const std::ffi::c_void) -> isize;
    pub(super) fn CFArrayGetValueAtIndex(
        array: *const std::ffi::c_void,
        index: isize,
    ) -> *const std::ffi::c_void;
    pub(super) fn CFRelease(object: *mut std::ffi::c_void);
    pub(super) fn CFDictionaryCreate(
        allocator: *const std::ffi::c_void,
        keys: *const *const std::ffi::c_void,
        values: *const *const std::ffi::c_void,
        count: isize,
        key_callbacks: *const std::ffi::c_void,
        value_callbacks: *const std::ffi::c_void,
    ) -> *const std::ffi::c_void;
    static kCFBooleanTrue: *const std::ffi::c_void;
    static kCFTypeDictionaryKeyCallBacks: u8;
    static kCFTypeDictionaryValueCallBacks: u8;
}
/// Native panel width in pixels: the display mode flagged native
/// (kDisplayModeNativeFlag), else the widest mode. None if unavailable.
pub(super) fn native_panel_width(display: u32) -> Option<f64> {
    unsafe {
        let key = kCGDisplayShowDuplicateLowResolutionModes;
        let value = kCFBooleanTrue;
        let options = CFDictionaryCreate(
            std::ptr::null(),
            &key,
            &value,
            1,
            &kCFTypeDictionaryKeyCallBacks as *const u8 as *const std::ffi::c_void,
            &kCFTypeDictionaryValueCallBacks as *const u8 as *const std::ffi::c_void,
        );
        let modes = CGDisplayCopyAllDisplayModes(display, options);
        if !options.is_null() {
            CFRelease(options.cast_mut());
        }
        if modes.is_null() {
            return None;
        }
        let (mut native, mut widest) = (0usize, 0usize);
        for index in 0..CFArrayGetCount(modes) {
            let mode = CFArrayGetValueAtIndex(modes, index);
            let width = CGDisplayModeGetPixelWidth(mode);
            widest = widest.max(width);
            if CGDisplayModeGetIOFlags(mode) & 0x0200_0000 != 0 {
                native = native.max(width);
            }
        }
        CFRelease(modes.cast_mut());
        let width = if native > 0 { native } else { widest };
        (width > 0).then_some(width as f64)
    }
}
/// Physical panel pixels per point for the window's current screen (1.68
/// for a 3024-px MacBook panel at "looks like 1800", 1.5 for a 4K monitor at
/// "looks like 2560"), cached per screen. Falls back to the backing scale.
#[derive(Default)]
pub(super) struct Density {
    pub(super) key: Option<(u32, u64)>,
    pub(super) ratio: f64,
}
impl Density {
    pub(super) fn ratio(&mut self, window: &Window, backing: f64) -> f64 {
        unsafe {
            let handle = window.get_window_handle();
            let screen = send_object(handle, c"screen");
            if screen.is_null() {
                return backing;
            }
            let rect: unsafe extern "C" fn(Object, Object) -> NsRect =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let points = rect(screen, sel_registerName(c"frame".as_ptr())).width;
            let string: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let name = string(
                objc_getClass(c"NSString".as_ptr()),
                sel_registerName(c"stringWithUTF8String:".as_ptr()),
                c"NSScreenNumber".as_ptr(),
            );
            let lookup: unsafe extern "C" fn(Object, Object, Object) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let number = lookup(
                send_object(screen, c"deviceDescription"),
                sel_registerName(c"objectForKey:".as_ptr()),
                name,
            );
            if number.is_null() || !(points >= 1.0) {
                return backing;
            }
            let unsigned: unsafe extern "C" fn(Object, Object) -> u32 =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let display = unsigned(number, sel_registerName(c"unsignedIntValue".as_ptr()));
            let key = (display, points.to_bits());
            if self.key != Some(key) {
                self.key = Some(key);
                self.ratio = native_panel_width(display)
                    .map(|pixels| pixels / points)
                    .filter(|ratio| (0.5..=4.0).contains(ratio))
                    .unwrap_or(backing);
            }
            self.ratio
        }
    }
}
/// Window content geometry read from AppKit each frame. minifb only updates
/// its size when a live resize ends and derives mouse y from a titled frame,
/// so fullscreen, zoom and display changes left the size stale and the mouse
/// offset. Points use a top-left origin.
pub(super) struct ViewGeometry {
    pub(super) width: f64,
    pub(super) height: f64,
    /// Physical panel pixels per point (see `Density`).
    pub(super) scale: f64,
    /// Mouse in points; may lie outside the content area.
    pub(super) mouse: (f64, f64),
    /// Another window (one of ours or another app's) is in front of this
    /// one at the mouse: where windows overlap, only the front one is under
    /// the pointer.
    pub(super) covered: bool,
    /// The mouse is in one of macOS's resize zones of this window
    /// (`in_resize_zone`): its resize arrows show there, not the remote
    /// pointer.
    pub(super) resize_zone: bool,
}
#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    static kCGColorSpaceSRGB: *const std::ffi::c_void;
    pub(super) fn CGColorSpaceCreateWithName(name: *const std::ffi::c_void) -> *const std::ffi::c_void;
    pub(super) fn CGColorSpaceCopyName(space: *const std::ffi::c_void) -> *const std::ffi::c_void;
    pub(super) fn CGColorSpaceRelease(space: *const std::ffi::c_void);
}
/// Tag the video view as sRGB. The decoded pixels are the Linux desktop's
/// framebuffer values (BT.709 YCbCr converted back to RGB), which are sRGB;
/// minifb leaves its MTKView untagged, so macOS showed them unmanaged —
/// oversaturated on wide-gamut (P3) panels. Returns the tagged view.
pub(super) fn tag_srgb(window: &Window) -> Option<Object> {
    unsafe {
        let content = send_object(window.get_window_handle(), c"contentView");
        let view = send_object(send_object(content, c"subviews"), c"firstObject");
        if view.is_null() {
            return None;
        }
        let responds: unsafe extern "C" fn(Object, Object, Object) -> bool =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let selector = sel_registerName(c"setColorspace:".as_ptr());
        if !responds(
            view,
            sel_registerName(c"respondsToSelector:".as_ptr()),
            selector,
        ) {
            return None;
        }
        let space = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
        if space.is_null() {
            return None;
        }
        let set: unsafe extern "C" fn(Object, Object, *const std::ffi::c_void) =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        set(view, selector, space);
        CGColorSpaceRelease(space);
        Some(view)
    }
}
/// The colour space name of the view's layer, for the debug log.
pub(super) fn layer_colour_space(view: Object) -> String {
    unsafe {
        let get: unsafe extern "C" fn(Object, Object) -> *const std::ffi::c_void =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let space = get(
            send_object(view, c"layer"),
            sel_registerName(c"colorspace".as_ptr()),
        );
        if space.is_null() {
            return "untagged".into();
        }
        let name = CGColorSpaceCopyName(space);
        if name.is_null() {
            return "unnamed".into();
        }
        let utf8: unsafe extern "C" fn(Object, Object) -> *const std::ffi::c_char =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let text = std::ffi::CStr::from_ptr(utf8(
            name.cast_mut(),
            sel_registerName(c"UTF8String".as_ptr()),
        ))
        .to_string_lossy()
        .into_owned();
        send_object(name.cast_mut(), c"release");
        text
    }
}
/// Pin minifb's views to the window's visible content area. Its container
/// view is sized from a titled frame and keeps autoresizing margins, so a
/// fullscreen round trip left the drawing view 64 pt short (measured: window
/// 960x540 visible, drawn 960x476 after exit). The target is the window's
/// real content view, which covers the whole window (full-size content).
/// The window's size, position (points, windowed) and fullscreen state, kept
/// in `~/Library/Application Support/Rust PCoIP/window` so a reconnected or
/// reopened session comes back where it was.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct WindowPlacement {
    pub(super) frame: NsRect,
    pub(super) fullscreen: bool,
    /// Displays ▸ Keep This Display on Top, per display window.
    pub(super) on_top: bool,
}
impl WindowPlacement {
    pub(super) fn path() -> Option<std::path::PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(std::path::Path::new(&home).join("Library/Application Support/Rust PCoIP/window"))
    }
    pub(super) fn parse(text: &str) -> Option<Self> {
        let values: Vec<f64> = text
            .split_whitespace()
            .map(str::parse)
            .collect::<std::result::Result<_, _>>()
            .ok()?;
        // Files from before "keep on top" have five values.
        let (x, y, width, height, fullscreen, on_top) = match values[..] {
            [x, y, width, height, fullscreen] => (x, y, width, height, fullscreen, 0.0),
            [x, y, width, height, fullscreen, on_top] if on_top == 0.0 || on_top == 1.0 => {
                (x, y, width, height, fullscreen, on_top)
            }
            _ => return None,
        };
        (values.iter().all(|value| value.is_finite()) && width >= 200.0 && height >= 150.0)
            .then_some(Self {
                frame: NsRect {
                    x,
                    y,
                    width,
                    height,
                },
                fullscreen: fullscreen != 0.0,
                on_top: on_top != 0.0,
            })
    }
    /// One line per display window, primary first.
    pub(super) fn load_all() -> Vec<Self> {
        Self::path()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .map(|text| text.lines().map_while(Self::parse).collect())
            .unwrap_or_default()
    }
    pub(super) fn save_all(placements: &[Self]) {
        let Some(path) = Self::path() else { return };
        let _ = path.parent().map(std::fs::create_dir_all);
        let text: String = placements
            .iter()
            .map(|placement| {
                let NsRect {
                    x,
                    y,
                    width,
                    height,
                } = placement.frame;
                format!(
                    "{x} {y} {width} {height} {} {}\n",
                    u8::from(placement.fullscreen),
                    u8::from(placement.on_top)
                )
            })
            .collect();
        let _ = std::fs::write(path, text);
    }
}
/// What a display window does about its remembered placement this pass.
#[derive(Debug, PartialEq)]
pub(super) enum HomeAction {
    Stay,
    LeaveFullscreen,
    MoveHome,
}
/// A window whose display was unplugged goes back to it when it is plugged
/// in again (artist 2026-10-16): macOS moves a window off a removed display
/// but never back. `displaced`: the remembered placement is on no connected
/// screen; `returning`: its display is back and the window is on its way
/// (`Some(true)` once leaving a fullscreen macOS gave it elsewhere was asked).
pub(super) fn home_step(displaced: &mut bool, returning: &mut Option<bool>, home_on_screen: bool, fullscreen: bool) -> HomeAction {
    if !home_on_screen {
        *displaced = true;
        *returning = None;
        return HomeAction::Stay;
    }
    if std::mem::take(displaced) {
        *returning = Some(false);
    }
    match *returning {
        Some(false) if fullscreen => {
            *returning = Some(true);
            HomeAction::LeaveFullscreen
        }
        Some(_) if !fullscreen => {
            *returning = None;
            HomeAction::MoveHome
        }
        _ => HomeAction::Stay,
    }
}
/// The rectangle's centre is on some screen's usable area.
pub(super) fn centre_on_screen(rect: NsRect) -> bool {
    let (x, y) = (rect.x + rect.width / 2.0, rect.y + rect.height / 2.0);
    unsafe {
        let screens = send_object(objc_getClass(c"NSScreen".as_ptr()), c"screens");
        let count: unsafe extern "C" fn(Object, Object) -> usize =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let at: unsafe extern "C" fn(Object, Object, usize) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let frame: unsafe extern "C" fn(Object, Object) -> NsRect =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        (0..count(screens, sel_registerName(c"count".as_ptr()))).any(|index| {
            let screen = at(screens, sel_registerName(c"objectAtIndex:".as_ptr()), index);
            let area = frame(screen, sel_registerName(c"visibleFrame".as_ptr()));
            (area.x..area.x + area.width).contains(&x) && (area.y..area.y + area.height).contains(&y)
        })
    }
}
/// The window covers its screen's usable area (zoomed, or Fill).
pub(super) fn fills_screen(window: &Window, frame: NsRect) -> bool {
    unsafe {
        let screen = send_object(window.get_window_handle(), c"screen");
        if screen.is_null() {
            return false;
        }
        let rect: unsafe extern "C" fn(Object, Object) -> NsRect =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let area = rect(screen, sel_registerName(c"visibleFrame".as_ptr()));
        [frame.x - area.x, frame.y - area.y, frame.width - area.width, frame.height - area.height]
            .iter()
            .all(|difference| difference.abs() <= 2.0)
    }
}
pub(super) fn window_frame(window: &Window) -> NsRect {
    let rect: unsafe extern "C" fn(Object, Object) -> NsRect =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe {
        rect(
            window.get_window_handle(),
            sel_registerName(c"frame".as_ptr()),
        )
    }
}
pub(super) fn pin_layout(window: &Window) {
    let handle = window.get_window_handle();
    unsafe {
        let rect: unsafe extern "C" fn(Object, Object) -> NsRect =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let convert: unsafe extern "C" fn(Object, Object, NsRect, Object) -> NsRect =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let set_frame: unsafe extern "C" fn(Object, Object, NsRect) =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let same = |a: NsRect, b: NsRect| {
            (a.x - b.x).abs() < 0.5
                && (a.y - b.y).abs() < 0.5
                && (a.width - b.width).abs() < 0.5
                && (a.height - b.height).abs() < 0.5
        };
        let child = send_object(handle, c"contentView");
        let parent = if child.is_null() {
            child
        } else {
            send_object(child, c"superview")
        };
        if parent.is_null() {
            return;
        }
        // The window uses a full-size content view with a hidden title bar,
        // so the desktop fills the whole window (`TitleBar` reveals controls).
        // AppKit does not relayout the content view when the full-size
        // style is set after creation, so pin it to the window frame too.
        let _ = convert;
        let frame = rect(handle, sel_registerName(c"frame".as_ptr()));
        if !(frame.width >= 1.0 && frame.height >= 1.0) {
            return;
        }
        let whole = NsRect {
            x: 0.0,
            y: 0.0,
            width: frame.width,
            height: frame.height,
        };
        if !same(rect(parent, sel_registerName(c"frame".as_ptr())), whole) {
            set_frame(parent, sel_registerName(c"setFrame:".as_ptr()), whole);
        }
        let target = rect(parent, sel_registerName(c"bounds".as_ptr()));
        if !same(rect(child, sel_registerName(c"frame".as_ptr())), target) {
            set_frame(child, sel_registerName(c"setFrame:".as_ptr()), target);
        }
        let drawn = send_object(send_object(child, c"subviews"), c"firstObject");
        if !drawn.is_null() {
            let mut bounds = rect(child, sel_registerName(c"bounds".as_ptr()));
            let inset = crate::claude_drawer::left_inset(handle)
                .clamp(0.0, (bounds.width - 200.0).max(0.0));
            bounds.x += inset;
            bounds.width -= inset;
            if !same(rect(drawn, sel_registerName(c"frame".as_ptr())), bounds) {
                set_frame(drawn, sel_registerName(c"setFrame:".as_ptr()), bounds);
            }
        }
    }
}
impl ViewGeometry {
    pub(super) fn read(window: &Window, density: &mut Density) -> Option<Self> {
        let handle = window.get_window_handle();
        unsafe {
            // minifb draws through an MTKView inside its content view (which
            // is taller by the title-bar inset); measure the view that
            // actually shows the frame.
            let content = send_object(handle, c"contentView");
            if content.is_null() {
                return None;
            }
            let drawn = send_object(send_object(content, c"subviews"), c"firstObject");
            let view = if drawn.is_null() { content } else { drawn };
            let bounds: unsafe extern "C" fn(Object, Object) -> NsRect =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let bounds = bounds(view, sel_registerName(c"bounds".as_ptr()));
            let location: unsafe extern "C" fn(Object, Object) -> NsPair =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let location = location(
                handle,
                sel_registerName(c"mouseLocationOutsideOfEventStream".as_ptr()),
            );
            let convert: unsafe extern "C" fn(Object, Object, NsPair, Object) -> NsPair =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let point = convert(
                view,
                sel_registerName(c"convertPoint:fromView:".as_ptr()),
                location,
                std::ptr::null_mut(),
            );
            let flipped = send_bool(view, c"isFlipped");
            let scale = send_f64(handle, c"backingScaleFactor");
            let backing = if scale.is_finite() && (1.0..=4.0).contains(&scale) {
                scale
            } else {
                1.0
            };
            let scale = density.ratio(window, backing);
            if !(bounds.width >= 1.0 && bounds.height >= 1.0) {
                return None;
            }
            let x = point.0 - bounds.x;
            let y = if flipped {
                point.1 - bounds.y
            } else {
                bounds.y + bounds.height - point.1
            };
            let within = (0.0..bounds.width).contains(&x) && (0.0..bounds.height).contains(&y);
            // Asked only over the window (a window-server query). Cached while
            // the pointer is stationary for 50 ms so the 250 Hz loop does not
            // make hundreds of synchronous WindowServer IPCs per second.
            let covered = within && {
                thread_local! {
                    static COVERED_CACHE: std::cell::RefCell<
                        std::collections::HashMap<usize, (NsPair, bool, Instant)>,
                    > = std::cell::RefCell::new(std::collections::HashMap::new());
                }
                let mouse: unsafe extern "C" fn(Object, Object) -> NsPair =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let at = mouse(
                    objc_getClass(c"NSEvent".as_ptr()),
                    sel_registerName(c"mouseLocation".as_ptr()),
                );
                let now = Instant::now();
                let cached = COVERED_CACHE.with(|cache| {
                    cache.borrow().get(&(handle as usize)).copied().filter(
                        |(prev, _, checked)| {
                            (at.0 - prev.0).abs() < 0.5
                                && (at.1 - prev.1).abs() < 0.5
                                && now.saturating_duration_since(*checked)
                                    < Duration::from_millis(50)
                        },
                    )
                });
                if let Some((_, value, _)) = cached {
                    value
                } else {
                    let front: unsafe extern "C" fn(Object, Object, NsPair, isize) -> isize =
                        std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                    let number: unsafe extern "C" fn(Object, Object) -> isize =
                        std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                    let value = front(
                        objc_getClass(c"NSWindow".as_ptr()),
                        sel_registerName(
                            c"windowNumberAtPoint:belowWindowWithWindowNumber:".as_ptr(),
                        ),
                        at,
                        0,
                    ) != number(handle, sel_registerName(c"windowNumber".as_ptr()));
                    COVERED_CACHE.with(|cache| {
                        let mut map = cache.borrow_mut();
                        if map.len() > 8 {
                            map.clear();
                        }
                        map.insert(handle as usize, (at, value, now));
                    });
                    value
                }
            };
            let resize_zone = !covered && in_resize_zone(handle, location);
            Some(Self {
                width: bounds.width,
                height: bounds.height,
                scale,
                mouse: (x, y),
                covered,
                resize_zone,
            })
        }
    }
    /// The pointer is over this window's desktop and nothing is in front.
    pub(super) fn inside(&self) -> bool {
        !self.covered && (0.0..self.width).contains(&self.mouse.0) && (0.0..self.height).contains(&self.mouse.1)
    }
    /// Content size in physical panel pixels: one desktop pixel per screen
    /// pixel, never more than the panel can show (the official client used
    /// backing pixels, which exceed the panel in scaled display modes).
    pub(super) fn pixels(&self) -> (u32, u32) {
        self.pixels_at(None)
    }
    /// Content size in desktop pixels at `per_point` desktop pixels per point
    /// (Displays ▸ Desktop Size; never more than the panel shows); None is
    /// actual pixels.
    pub(super) fn pixels_at(&self, per_point: Option<f64>) -> (u32, u32) {
        let scale = per_point.map_or(self.scale, |per_point| per_point.min(self.scale));
        ((self.width * scale).round() as u32, (self.height * scale).round() as u32)
    }
    /// Mouse mapped onto the displayed desktop frame, clamped to its edges.
    pub(super) fn desktop_position(&self, frame: &Frame) -> (f32, f32) {
        let x = self.mouse.0 * frame.width as f64 / self.width;
        let y = self.mouse.1 * frame.height as f64 / self.height;
        (
            x.clamp(0.0, (frame.width - 1) as f64) as f32,
            y.clamp(0.0, (frame.height - 1) as f64) as f32,
        )
    }
}
/// The remote desktop as the pictures on screen show it, for pointer
/// mapping: each display at its current picture size (or, before its first
/// picture, its requested size), placed by the same window arrangement as
/// the request (`imaging::Arrangement`). The requested layout runs ahead of the
/// pictures while the server applies a resize; mapping clicks with it put
/// them past the desktop's edge (a real two-display session ended on that).
pub(super) fn shown_layout(
    pictures: &[Option<(u32, u32)>],
    requested: &[crate::imaging::Display],
    arrangement: &crate::imaging::Arrangement,
) -> Vec<crate::imaging::Display> {
    let sizes: Vec<(u32, u32)> = pictures
        .iter()
        .enumerate()
        .map(|(index, picture)| {
            picture.or_else(|| requested.get(index).map(|d| (u32::from(d.width), u32::from(d.height)))).unwrap_or((1, 1))
        })
        .collect();
    arrangement.place(&sizes)
}
/// The display window that drives the remote pointer: the one under the
/// pointer. A drag (started in `origin`) follows the pointer onto another
/// display's window too, so a remote window can be dragged between
/// displays; between windows it waits at the edge of the last one it was
/// over.
pub(super) fn pointer_window(under: Option<usize>, origin: Option<usize>, last: Option<usize>) -> Option<usize> {
    match origin {
        Some(origin) => under.or(last).or(Some(origin)),
        None => under,
    }
}
/// A display's origin and the desktop's size, and the point clamped into it.
pub(super) fn place_point(
    layout: &[crate::imaging::Display],
    index: usize,
    point: (f32, f32),
) -> Option<((f32, f32), (u32, u32))> {
    let place = layout.get(index)?;
    let (width, height) = crate::imaging::Display::bounds(layout);
    let x = (point.0 + place.x as f32).clamp(0.0, width.saturating_sub(1) as f32);
    let y = (point.1 + place.y as f32).clamp(0.0, height.saturating_sub(1) as f32);
    Some(((x, y), (width, height)))
}
/// Hidden title bar with on-demand window controls (like iPhone Mirroring):
/// the desktop fills the whole window; resting the pointer on the window's
/// top edge fades in the native title bar (traffic lights, drag to move,
/// double-click to zoom/Fill) over the top of the desktop, and it fades out
/// when the pointer leaves it. Native fullscreen keeps macOS's own
/// reveal-at-top behaviour.
pub(super) struct TitleBar {
    /// Target state (the bar is shown or being faded in).
    pub(super) revealed: bool,
    pub(super) fullscreen: bool,
    /// When the CLI drawer is open on this window, keep the native traffic
    /// lights visible in the drawer header and disable autohiding.
    pub(super) drawer_open: bool,
    pub(super) edge_since: Option<Instant>,
    pub(super) away_since: Option<Instant>,
    /// Current opacity and the running fade (start opacity, start time).
    pub(super) opacity: f64,
    pub(super) fade: Option<(f64, Instant)>,
}
/// Reveal zone at the top of the window, in points.
pub(super) const TITLE_REVEAL_EDGE: f64 = 8.0;
/// The window's drag strip while the title bar is hidden, in desktop pixels:
/// the top three quarters of GNOME's 32-pixel top bar (half was too thin to
/// grab), 12–22 pt on screen.
pub(super) const DRAG_STRIP_PIXELS: f64 = 24.0;
pub(super) const TITLE_BAR_HEIGHT: f64 = 32.0;
/// Once shown, the bar stays while the pointer is within this margin of it.
pub(super) const TITLE_KEEP_MARGIN: f64 = 16.0;
pub(super) const TITLE_REVEAL_DWELL: Duration = Duration::from_millis(200);
pub(super) const TITLE_HIDE_DELAY: Duration = Duration::from_millis(350);
pub(super) const TITLE_FADE_IN: Duration = Duration::from_millis(180);
pub(super) const TITLE_FADE_OUT: Duration = Duration::from_millis(220);
impl TitleBar {
    pub(super) fn new(window: &Window) -> Self {
        unsafe {
            let handle = window.get_window_handle();
            let get: unsafe extern "C" fn(Object, Object) -> usize =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let set: unsafe extern "C" fn(Object, Object, usize) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let mask = get(handle, sel_registerName(c"styleMask".as_ptr()));
            // NSWindowStyleMaskFullSizeContentView
            set(
                handle,
                sel_registerName(c"setStyleMask:".as_ptr()),
                mask | (1 << 15),
            );
        }
        let bar = Self {
            revealed: false,
            fullscreen: false,
            drawer_open: false,
            edge_since: None,
            away_since: None,
            opacity: 0.0,
            fade: None,
        };
        bar.chrome(window, false);
        bar.paint(window);
        bar
    }
    /// The title bar container (NSTitlebarContainerView), if present.
    pub(super) fn container(window: &Window) -> Object {
        unsafe {
            let button: unsafe extern "C" fn(Object, Object, usize) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let close = button(
                window.get_window_handle(),
                sel_registerName(c"standardWindowButton:".as_ptr()),
                0,
            );
            if close.is_null() {
                return close;
            }
            send_object(send_object(close, c"superview"), c"superview")
        }
    }
    /// Title text, bar material and window dragging: on while the bar is
    /// visible at all. With a full-size content view macOS keeps treating
    /// the hidden title-bar strip as a drag area, which stole clicks and
    /// drags from the remote desktop's top panel, so the window is movable
    /// only while the bar is shown.
    pub(super) fn chrome(&self, window: &Window, visible: bool) {
        unsafe {
            let handle = window.get_window_handle();
            let set_bool: unsafe extern "C" fn(Object, Object, bool) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            set_bool(handle, sel_registerName(c"setMovable:".as_ptr()), visible);
            let set_int: unsafe extern "C" fn(Object, Object, isize) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            set_bool(
                handle,
                sel_registerName(c"setTitlebarAppearsTransparent:".as_ptr()),
                !visible,
            );
            // NSWindowTitleVisible = 0, NSWindowTitleHidden = 1
            set_int(
                handle,
                sel_registerName(c"setTitleVisibility:".as_ptr()),
                if visible { 0 } else { 1 },
            );
        }
    }
    /// Apply the current opacity (eased) to the container.
    pub(super) fn paint(&self, window: &Window) {
        let container = Self::container(window);
        if container.is_null() {
            return;
        }
        unsafe {
            let set_bool: unsafe extern "C" fn(Object, Object, bool) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let set_alpha: unsafe extern "C" fn(Object, Object, f64) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            set_alpha(
                container,
                sel_registerName(c"setAlphaValue:".as_ptr()),
                self.opacity,
            );
            set_bool(
                container,
                sel_registerName(c"setHidden:".as_ptr()),
                self.opacity <= 0.001,
            );
        }
    }
    pub(super) fn show(&mut self, window: &Window, visible: bool) {
        if self.revealed == visible {
            return;
        }
        self.revealed = visible;
        if visible {
            self.chrome(window, true);
        }
        self.fade = Some((self.opacity, Instant::now()));
    }
    /// Opacity `elapsed` into a fade from `from` towards shown/hidden, and
    /// whether it finished: ease-out when appearing, ease-in when
    /// disappearing; a partial fade (reversed midway) takes proportionally less.
    pub(super) fn fade_value(revealed: bool, from: f64, elapsed: Duration) -> (f64, bool) {
        let (to, length) = if revealed {
            (1.0, TITLE_FADE_IN)
        } else {
            (0.0, TITLE_FADE_OUT)
        };
        let total = length.as_secs_f64() * (to - from).abs().max(0.05);
        let t = (elapsed.as_secs_f64() / total).min(1.0);
        let eased = if revealed {
            1.0 - (1.0 - t).powi(3)
        } else {
            t * t * t
        };
        if t >= 1.0 {
            (to, true)
        } else {
            (from + (to - from) * eased, false)
        }
    }
    pub(super) fn animate(&mut self, window: &Window) {
        let Some((from, started)) = self.fade else {
            return;
        };
        let (opacity, done) = Self::fade_value(self.revealed, from, started.elapsed());
        self.opacity = opacity;
        if done {
            self.fade = None;
            if !self.revealed {
                self.chrome(window, false);
            }
        }
        self.paint(window);
    }
    pub(super) fn update(
        &mut self,
        window: &Window,
        geometry: Option<&ViewGeometry>,
        fullscreen: bool,
        drawer_open: bool,
    ) {
        if fullscreen != self.fullscreen {
            // In fullscreen macOS manages the title bar itself.
            self.fullscreen = fullscreen;
            self.drawer_open = false;
            self.edge_since = None;
            self.away_since = None;
            self.fade = None;
            self.revealed = fullscreen;
            self.opacity = if fullscreen { 1.0 } else { 0.0 };
            self.chrome(window, fullscreen);
            self.paint(window);
        }
        if fullscreen {
            return;
        }
        if drawer_open {
            if !self.drawer_open {
                // Keep native traffic lights visible in the drawer header,
                // transparent bar (so it never covers GNOME), and disable
                // autohiding while the CLI drawer is open.
                self.drawer_open = true;
                self.revealed = false;
                self.edge_since = None;
                self.away_since = None;
                self.fade = None;
                self.opacity = 1.0;
                self.chrome(window, false);
                self.paint(window);
            }
            return;
        }
        if self.drawer_open {
            self.drawer_open = false;
            self.revealed = false;
            self.edge_since = None;
            self.away_since = None;
            self.fade = None;
            self.opacity = 0.0;
            self.chrome(window, false);
            self.paint(window);
        }
        self.animate(window);
        let buttons = pressed_mouse_buttons();
        let now = Instant::now();
        let Some(geometry) = geometry else { return };
        let (x, y) = geometry.mouse;
        let across = (0.0..geometry.width).contains(&x);
        if !self.revealed {
            if across && (0.0..TITLE_REVEAL_EDGE).contains(&y) && buttons == 0 {
                let since = *self.edge_since.get_or_insert(now);
                if now.duration_since(since) >= TITLE_REVEAL_DWELL {
                    self.edge_since = None;
                    self.away_since = None;
                    self.show(window, true);
                }
            } else {
                self.edge_since = None;
            }
        } else if (across
            && (-TITLE_KEEP_MARGIN..TITLE_BAR_HEIGHT + TITLE_KEEP_MARGIN).contains(&y))
            || buttons != 0
        {
            // Near the bar, or dragging the window / pressing a control.
            self.away_since = None;
        } else {
            let since = *self.away_since.get_or_insert(now);
            if now.duration_since(since) >= TITLE_HIDE_DELAY {
                self.away_since = None;
                self.show(window, false);
            }
        }
    }
    /// Height in points of the strip that moves the window while the bar is
    /// hidden: most of the remote desktop's top panel, so the panel's lowest
    /// part still takes clicks. None in fullscreen or while the
    /// bar is shown (it moves the window itself).
    pub(super) fn drag_strip(&self, geometry: Option<&ViewGeometry>, frame_width: usize) -> f64 {
        match geometry {
            Some(geometry) if !self.fullscreen && !self.revealed && self.opacity <= 0.001 && frame_width > 0 => {
                (DRAG_STRIP_PIXELS * geometry.width / frame_width as f64).clamp(12.0, 22.0)
            }
            _ => 0.0,
        }
    }
    /// True when the pointer is under the shown bar (not the desktop).
    pub(super) fn covers(&self, geometry: &ViewGeometry) -> bool {
        self.revealed && !self.fullscreen && geometry.mouse.1 < TITLE_BAR_HEIGHT
    }
}
/// Ask for a new remote size only after the window size has been stable for
/// this long, so a drag or the fullscreen animation causes one reconfigure.
pub(super) const RESIZE_SETTLE: Duration = Duration::from_millis(300);
/// Displays that only move (the windows' arrangement changed, sizes did
/// not) wait this long after the last change: the picture is not distorted
/// meanwhile, and each reconfiguration makes Linux rearrange its windows.
pub(super) const ARRANGE_SETTLE: Duration = Duration::from_millis(1200);
/// Why the remote displays are reconfigured (session log, debug log).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutChange {
    /// The first request (it becomes the starting topology).
    Initial,
    /// A display added or removed.
    Displays,
    /// A display's size (window resize, fullscreen, Desktop Size, another screen).
    Size,
    /// Only where the displays sit (windows rearranged).
    Arrangement,
}
pub(super) fn layout_change(current: &[crate::imaging::Display], wanted: &[crate::imaging::Display]) -> Option<LayoutChange> {
    if current == wanted {
        None
    } else if current.is_empty() {
        Some(LayoutChange::Initial)
    } else if current.len() != wanted.len() {
        Some(LayoutChange::Displays)
    } else if current.iter().zip(wanted).any(|(a, b)| (a.width, a.height) != (b.width, b.height)) {
        Some(LayoutChange::Size)
    } else {
        Some(LayoutChange::Arrangement)
    }
}

