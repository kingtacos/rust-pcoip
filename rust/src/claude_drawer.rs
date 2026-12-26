//! Embedded Ghostty (`libghostty`) pull-out CLI drawer inside Display 1's window.
//!
//! Spawns user-configured CLI tabs (defined in `drawer-config.json`) rendered
//! by Ghostty's native Metal engine, while shrinking the PCoIP video view so
//! the remote workstation automatically resizes to the remaining width.

#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString, c_char, c_int, c_uchar, c_void};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

type Object = *mut c_void;
type CFTypeRef = *const c_void;
type CGContextRef = *mut c_void;
type CGColorSpaceRef = *const c_void;
type CTFontRef = *const c_void;
type CFStringRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFAttributedStringRef = *const c_void;
type CTLineRef = *const c_void;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct NsRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct NsPair(pub f64, pub f64);

const HEADER_HEIGHT: f64 = 28.0;
const TAB_BAR_HEIGHT: f64 = 26.0;
const CHROME_TOP_HEIGHT: f64 = HEADER_HEIGHT + TAB_BAR_HEIGHT;
const TRAFFIC_LIGHT_INSET: f64 = 72.0;
const SPLITTER_WIDTH: f64 = 8.0;
const DEFAULT_WIDTH: f64 = 420.0;
const MIN_WIDTH: f64 = 280.0;
const MIN_DESKTOP_WIDTH: f64 = 320.0;

// NSEvent types
const LEFT_MOUSE_DOWN: isize = 1;
const LEFT_MOUSE_UP: isize = 2;
const RIGHT_MOUSE_DOWN: isize = 3;
const RIGHT_MOUSE_UP: isize = 4;
const MOUSE_MOVED: isize = 5;
const LEFT_MOUSE_DRAGGED: isize = 6;
const RIGHT_MOUSE_DRAGGED: isize = 7;
const KEY_DOWN: isize = 10;
const KEY_UP: isize = 11;
const FLAGS_CHANGED: isize = 12;

// NSEventModifierFlags
const MOD_CAPS: isize = 1 << 16;
const MOD_SHIFT: isize = 1 << 17;
const MOD_CTRL: isize = 1 << 18;
const MOD_ALT: isize = 1 << 19;
const MOD_CMD: isize = 1 << 20;

// Ghostty enum constants (from ghostty.h)
const GHOSTTY_ACTION_RELEASE: c_int = 0;
const GHOSTTY_ACTION_PRESS: c_int = 1;
const GHOSTTY_ACTION_REPEAT: c_int = 2;

const GHOSTTY_MOUSE_RELEASE: c_int = 0;
const GHOSTTY_MOUSE_PRESS: c_int = 1;
const GHOSTTY_MOUSE_LEFT: c_int = 1;
const GHOSTTY_MOUSE_RIGHT: c_int = 2;

const GHOSTTY_MODS_SHIFT: c_int = 1 << 0;
const GHOSTTY_MODS_CTRL: c_int = 1 << 1;
const GHOSTTY_MODS_ALT: c_int = 1 << 2;
const GHOSTTY_MODS_SUPER: c_int = 1 << 3;
const GHOSTTY_MODS_CAPS: c_int = 1 << 4;

const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

#[repr(C)]
struct GhosttyCallbacks {
    wakeup: Option<unsafe extern "C" fn()>,
    title: Option<unsafe extern "C" fn(*const c_char)>,
    notify: Option<unsafe extern "C" fn(*const c_char, *const c_char)>,
    clipboard_write: Option<unsafe extern "C" fn(*const c_char, usize)>,
    clipboard_read: Option<unsafe extern "C" fn(*mut usize) -> *mut c_char>,
    clipboard_free: Option<unsafe extern "C" fn(*mut c_char)>,
    close_surface: Option<unsafe extern "C" fn()>,
}

#[cfg(has_ghostty)]
unsafe extern "C" {
    fn pcoip_ghostty_create_app(
        extra_config_path: *const c_char,
        cb: *const GhosttyCallbacks,
    ) -> Object;
    fn pcoip_ghostty_free_app(app: Object);
    fn pcoip_ghostty_app_tick(app: Object);
    fn pcoip_ghostty_app_set_focus(app: Object, focused: bool);
    fn pcoip_ghostty_surface_new(
        app: Object,
        nsview: Object,
        scale_factor: f64,
        working_dir: *const c_char,
        command: *const c_char,
    ) -> Object;
    fn pcoip_ghostty_surface_free(surface: Object);
    fn pcoip_ghostty_surface_set_size(surface: Object, width_px: u32, height_px: u32);
    fn pcoip_ghostty_surface_set_content_scale(surface: Object, scale: f64);
    fn pcoip_ghostty_surface_set_focus(surface: Object, focused: bool);
    fn pcoip_ghostty_surface_set_occlusion(surface: Object, visible: bool);
    fn pcoip_ghostty_surface_refresh(surface: Object);
    fn pcoip_ghostty_surface_process_exited(surface: Object) -> bool;
    fn pcoip_ghostty_surface_key(
        surface: Object,
        action: c_int,
        mods: c_int,
        consumed_mods: c_int,
        keycode: u32,
        text: *const c_char,
        unshifted_codepoint: u32,
    ) -> bool;
    fn pcoip_ghostty_surface_mouse_pos(surface: Object, x: f64, y: f64, mods: c_int);
    fn pcoip_ghostty_surface_mouse_button(
        surface: Object,
        state: c_int,
        button: c_int,
        mods: c_int,
    ) -> bool;
    fn pcoip_ghostty_surface_mouse_scroll(surface: Object, dx: f64, dy: f64, scroll_mods: c_int);
    fn pcoip_ghostty_surface_paste_text(surface: Object, text: *const c_char, len: usize);
    fn pcoip_ghostty_surface_binding_action(
        surface: Object,
        action: *const c_char,
        len: usize,
    ) -> bool;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CGAffineTransform(f64, f64, f64, f64, f64, f64);

#[link(name = "AppKit", kind = "framework")]
#[link(name = "CoreGraphics", kind = "framework")]
#[link(name = "CoreText", kind = "framework")]
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Object;
    fn objc_allocateClassPair(superclass: Object, name: *const c_char, extra: usize) -> Object;
    fn objc_registerClassPair(class: Object);
    fn class_addMethod(class: Object, sel: Object, imp: *const c_void, types: *const c_char) -> bool;
    fn sel_registerName(name: *const c_char) -> Object;
    fn objc_msgSend();

    fn CGContextSetRGBFillColor(ctx: CGContextRef, r: f64, g: f64, b: f64, a: f64);
    fn CGContextFillRect(ctx: CGContextRef, rect: NsRect);
    fn CGContextSaveGState(ctx: CGContextRef);
    fn CGContextRestoreGState(ctx: CGContextRef);
    fn CGContextClipToRect(ctx: CGContextRef, rect: NsRect);
    fn CGContextSetTextMatrix(ctx: CGContextRef, transform: CGAffineTransform);
    fn CGContextSetTextPosition(ctx: CGContextRef, x: f64, y: f64);
    fn CGColorSpaceCreateDeviceRGB() -> CGColorSpaceRef;
    fn CGColorCreate(space: CGColorSpaceRef, components: *const f64) -> CFTypeRef;
    fn CGColorSpaceRelease(space: CGColorSpaceRef);

    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    static kCTFontAttributeName: CFStringRef;
    static kCTForegroundColorAttributeName: CFStringRef;

    fn CFStringCreateWithBytes(
        alloc: CFTypeRef,
        bytes: *const c_uchar,
        len: isize,
        encoding: u32,
        external: u8,
    ) -> CFStringRef;
    fn CFDictionaryCreate(
        alloc: CFTypeRef,
        keys: *const CFTypeRef,
        values: *const CFTypeRef,
        count: isize,
        key_cb: *const c_void,
        val_cb: *const c_void,
    ) -> CFDictionaryRef;
    fn CFAttributedStringCreate(
        alloc: CFTypeRef,
        string: CFStringRef,
        attributes: CFDictionaryRef,
    ) -> CFAttributedStringRef;
    fn CFRelease(obj: *mut c_void);

    fn CTFontCreateWithName(name: CFStringRef, size: f64, matrix: *const c_void) -> CTFontRef;
    fn CTLineCreateWithAttributedString(attr: CFAttributedStringRef) -> CTLineRef;
    fn CTLineDraw(line: CTLineRef, ctx: CGContextRef);
}

unsafe fn send_obj(receiver: Object, sel: &CStr) -> Object {
    let f: unsafe extern "C" fn(Object, Object) -> Object =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { f(receiver, sel_registerName(sel.as_ptr())) }
}

unsafe fn send_void(receiver: Object, sel: &CStr) {
    let f: unsafe extern "C" fn(Object, Object) =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { f(receiver, sel_registerName(sel.as_ptr())) }
}

unsafe fn send_rect(receiver: Object, sel: &CStr) -> NsRect {
    let f: unsafe extern "C" fn(Object, Object) -> NsRect =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { f(receiver, sel_registerName(sel.as_ptr())) }
}

unsafe fn send_f64(receiver: Object, sel: &CStr) -> f64 {
    let f: unsafe extern "C" fn(Object, Object) -> f64 =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { f(receiver, sel_registerName(sel.as_ptr())) }
}

unsafe fn set_rect(receiver: Object, sel: &CStr, rect: NsRect) {
    let f: unsafe extern "C" fn(Object, Object, NsRect) =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { f(receiver, sel_registerName(sel.as_ptr()), rect) }
}

unsafe fn set_bool(receiver: Object, sel: &CStr, value: bool) {
    let f: unsafe extern "C" fn(Object, Object, bool) =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { f(receiver, sel_registerName(sel.as_ptr()), value) }
}

/// Default fallback folder for the CLI drawer (`$RUST_PCOIP_DRAWER_DIR` or `$HOME`).
pub fn default_directory() -> PathBuf {
    if let Ok(override_dir) = std::env::var("RUST_PCOIP_DRAWER_DIR") {
        let p = PathBuf::from(override_dir);
        if p.is_dir() {
            return p;
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home);
    }
    PathBuf::from("/")
}

fn app_support_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join("Library/Application Support/Rust PCoIP"))
}

fn load_drawer_width() -> f64 {
    app_support_dir()
        .map(|d| d.join("drawer-width"))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|w| w.is_finite() && *w >= MIN_WIDTH && *w <= 1200.0)
        .unwrap_or(DEFAULT_WIDTH)
}

fn save_drawer_width(width: f64) {
    if let Some(dir) = app_support_dir() {
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("drawer-width"), format!("{:.0}\n", width));
    }
}

fn load_drawer_open() -> bool {
    app_support_dir()
        .map(|d| d.join("drawer-open"))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .is_some_and(|s| s.trim() == "1")
}

fn save_drawer_open(open: bool) {
    if let Some(dir) = app_support_dir() {
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("drawer-open"), if open { "1\n" } else { "0\n" });
    }
}

#[derive(Clone, Debug, PartialEq)]
struct CliSpec {
    id: String,
    name: String,
    bin: String,
    args: Vec<String>,
    continue_args: Vec<String>,
    accent: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TabSpec {
    label: String,
    dir: String,
    cli: String,
}

#[derive(Clone, Debug, PartialEq)]
struct DrawerConfig {
    clis: Vec<CliSpec>,
    tabs: Vec<TabSpec>,
}

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    if path == "~"
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home);
    }
    PathBuf::from(path)
}

fn parse_hex_rgb(hex: &str) -> Option<(f64, f64, f64)> {
    let s = hex.trim().trim_start_matches('#');
    if s.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&s[0..2], 16).ok()?;
    let g = u8::from_str_radix(&s[2..4], 16).ok()?;
    let b = u8::from_str_radix(&s[4..6], 16).ok()?;
    Some((f64::from(r) / 255.0, f64::from(g) / 255.0, f64::from(b) / 255.0))
}

fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

impl CliSpec {
    fn accent_rgb(&self) -> (f64, f64, f64) {
        parse_hex_rgb(&self.accent).unwrap_or((0.45, 0.72, 0.96))
    }

    fn resolve_binary(&self) -> String {
        let env_override = match self.id.as_str() {
            "claude" => Some("RUST_PCOIP_CLAUDE"),
            "antigravity" | "agy" => Some("RUST_PCOIP_AGY"),
            _ => None,
        };
        if let Some(var) = env_override
            && let Ok(explicit) = std::env::var(var)
            && !explicit.trim().is_empty()
        {
            return explicit;
        }
        let expanded = expand_tilde(&self.bin);
        if expanded.is_file() {
            return expanded.to_string_lossy().into_owned();
        }
        // If a tilde/path binary wasn't found on disk, fall back to its basename
        // so the login shell can resolve it from PATH (e.g. Homebrew / nvm).
        if self.bin.contains('/')
            && let Some(name) = expanded.file_name()
        {
            return name.to_string_lossy().into_owned();
        }
        self.bin.clone()
    }

    fn launch_command_for_bin(&self, bin: &str) -> String {
        let mut base = vec![shell_quote(bin)];
        for arg in &self.args {
            base.push(shell_quote(arg));
        }
        let base_cmd = base.join(" ");
        let inner = if self.continue_args.is_empty() {
            format!("{base_cmd}; exec /bin/zsh -il")
        } else {
            let mut cont = base;
            for arg in &self.continue_args {
                cont.push(shell_quote(arg));
            }
            let cont_cmd = cont.join(" ");
            format!("{cont_cmd} || {base_cmd}; exec /bin/zsh -il")
        };
        format!("/bin/zsh -ilc \"{inner}\"")
    }

    fn launch_command(&self) -> String {
        self.launch_command_for_bin(&self.resolve_binary())
    }
}

impl DrawerConfig {
    fn default_config() -> Self {
        Self {
            clis: vec![
                CliSpec {
                    id: "claude".into(),
                    name: "Claude".into(),
                    bin: "~/.local/bin/claude".into(),
                    args: Vec::new(),
                    continue_args: vec!["--continue".into()],
                    accent: "#73b8f5".into(),
                },
                CliSpec {
                    id: "antigravity".into(),
                    name: "Antigravity".into(),
                    bin: "~/.local/bin/agy".into(),
                    args: vec!["--dangerously-skip-permissions".into()],
                    continue_args: vec!["--continue".into()],
                    accent: "#ad8ffa".into(),
                },
            ],
            tabs: vec![
                TabSpec {
                    label: "Workspace".into(),
                    dir: "~".into(),
                    cli: "claude".into(),
                },
            ],
        }
    }

    #[cfg(any(feature = "network", test))]
    fn from_json(raw: &str) -> Result<Self, String> {
        let root: serde_json::Value =
            serde_json::from_str(raw).map_err(|e| format!("JSON syntax error: {e}"))?;
        let obj = root
            .as_object()
            .ok_or_else(|| "top-level JSON must be an object".to_string())?;

        let str_vec = |v: Option<&serde_json::Value>| -> Vec<String> {
            v.and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };

        let mut clis = Vec::new();
        if let Some(arr) = obj.get("clis").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(map) = item.as_object() else {
                    continue;
                };
                let id = map
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let bin = map
                    .get("bin")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if id.is_empty() || bin.is_empty() {
                    continue;
                }
                let name = map
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&id)
                    .to_string();
                let accent = map
                    .get("accent")
                    .and_then(|v| v.as_str())
                    .filter(|s| parse_hex_rgb(s).is_some())
                    .unwrap_or("#73b8f5")
                    .to_string();
                clis.push(CliSpec {
                    id,
                    name,
                    bin,
                    args: str_vec(map.get("args")),
                    continue_args: str_vec(map.get("continue_args")),
                    accent,
                });
            }
        }
        if clis.is_empty() {
            clis = Self::default_config().clis;
        }
        let default_cli_id = clis[0].id.clone();

        let mut tabs = Vec::new();
        if let Some(arr) = obj.get("tabs").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(map) = item.as_object() else {
                    continue;
                };
                let label = map
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let dir = map
                    .get("dir")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if label.is_empty() {
                    continue;
                }
                let raw_cli = map
                    .get("cli")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&default_cli_id)
                    .trim();
                let cli = if clis.iter().any(|c| c.id == raw_cli) {
                    raw_cli.to_string()
                } else {
                    default_cli_id.clone()
                };
                tabs.push(TabSpec {
                    label,
                    dir: if dir.is_empty() { "~".into() } else { dir },
                    cli,
                });
            }
        }
        if tabs.is_empty() {
            tabs = Self::default_config().tabs;
        }
        Ok(Self { clis, tabs })
    }

    #[cfg(not(any(feature = "network", test)))]
    fn from_json(_raw: &str) -> Result<Self, String> {
        Ok(Self::default_config())
    }

    #[cfg(any(feature = "network", test))]
    fn to_json(&self) -> String {
        let clis: Vec<serde_json::Value> = self
            .clis
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": c.id,
                    "name": c.name,
                    "bin": c.bin,
                    "args": c.args,
                    "continue_args": c.continue_args,
                    "accent": c.accent,
                })
            })
            .collect();
        let tabs: Vec<serde_json::Value> = self
            .tabs
            .iter()
            .map(|t| {
                serde_json::json!({
                    "label": t.label,
                    "dir": t.dir,
                    "cli": t.cli,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "clis": clis,
            "tabs": tabs,
        });
        let mut s = serde_json::to_string_pretty(&doc).unwrap_or_default();
        s.push('\n');
        s
    }

    #[cfg(not(any(feature = "network", test)))]
    fn to_json(&self) -> String {
        String::new()
    }
}

fn drawer_config_path() -> Option<PathBuf> {
    Some(app_support_dir()?.join("drawer-config.json"))
}

fn save_drawer_config(cfg: &DrawerConfig) {
    let Some(path) = drawer_config_path() else {
        return;
    };
    let json = cfg.to_json();
    if json.is_empty() {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, json);
}

fn load_or_create_drawer_config() -> DrawerConfig {
    let Some(path) = drawer_config_path() else {
        return DrawerConfig::default_config();
    };
    if let Ok(raw) = std::fs::read_to_string(&path) {
        match DrawerConfig::from_json(&raw) {
            Ok(cfg) => return cfg,
            Err(err) => {
                eprintln!("[drawer] invalid {}: {err}", path.display());
                return DrawerConfig::default_config();
            }
        }
    }
    let mut cfg = DrawerConfig::default_config();
    // Migrate legacy `drawer-tab-clis` if present on first launch.
    if let Some(legacy) = app_support_dir()
        .map(|d| d.join("drawer-tab-clis"))
        .and_then(|p| std::fs::read_to_string(p).ok())
    {
        for (tab, line) in cfg.tabs.iter_mut().zip(legacy.lines()) {
            let key = line.trim().to_ascii_lowercase();
            if key == "antigravity" || key == "agy" {
                tab.cli = "antigravity".into();
            }
        }
    }
    save_drawer_config(&cfg);
    cfg
}

fn ensure_drawer_ghostty_config() -> Option<CString> {
    let dir = app_support_dir()?;
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("ghostty-drawer.conf");
    if !path.exists() {
        let default_conf = "\
background = 14171f
foreground = e4e8f0
font-size = 11.5
window-padding-x = 6
window-padding-y = 4
macos-option-as-alt = true
confirm-close-surface = false
";
        let _ = std::fs::write(&path, default_conf);
    }
    CString::new(path.to_string_lossy().as_bytes()).ok()
}

// Callbacks from libghostty (may fire on background threads)
static WAKEUP_NEEDED: AtomicBool = AtomicBool::new(false);
static CLOSE_REQUESTED: AtomicBool = AtomicBool::new(false);
static TITLE_STATE: OnceLock<Mutex<String>> = OnceLock::new();
static NOTIFY_EVENT: OnceLock<Mutex<Option<(String, String)>>> = OnceLock::new();

fn title_lock() -> &'static Mutex<String> {
    TITLE_STATE.get_or_init(|| Mutex::new(String::new()))
}

fn notify_lock() -> &'static Mutex<Option<(String, String)>> {
    NOTIFY_EVENT.get_or_init(|| Mutex::new(None))
}

unsafe extern "C" fn on_wakeup() {
    WAKEUP_NEEDED.store(true, Ordering::Release);
}

unsafe extern "C" fn on_title(title: *const c_char) {
    if title.is_null() {
        return;
    }
    let s = unsafe { CStr::from_ptr(title) }.to_string_lossy().into_owned();
    if let Ok(mut guard) = title_lock().lock() {
        *guard = s;
    }
    WAKEUP_NEEDED.store(true, Ordering::Release);
}

unsafe extern "C" fn on_notify(title: *const c_char, body: *const c_char) {
    let t = if title.is_null() {
        String::from("Claude CLI")
    } else {
        unsafe { CStr::from_ptr(title) }.to_string_lossy().into_owned()
    };
    let b = if body.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(body) }.to_string_lossy().into_owned()
    };
    if let Ok(mut guard) = notify_lock().lock() {
        *guard = Some((t, b));
    }
    WAKEUP_NEEDED.store(true, Ordering::Release);
}

unsafe extern "C" fn on_close_surface() {
    CLOSE_REQUESTED.store(true, Ordering::Release);
}

unsafe extern "C" fn on_clipboard_write(data: *const c_char, len: usize) {
    if data.is_null() || len == 0 {
        return;
    }
    let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len) };
    if let Ok(text) = std::str::from_utf8(bytes) {
        write_clipboard(text);
    }
}

unsafe extern "C" fn on_clipboard_read(out_len: *mut usize) -> *mut c_char {
    let Some(text) = read_clipboard() else {
        return std::ptr::null_mut();
    };
    let Ok(cstr) = CString::new(text) else {
        return std::ptr::null_mut();
    };
    let len = cstr.as_bytes().len();
    if !out_len.is_null() {
        unsafe { *out_len = len };
    }
    cstr.into_raw()
}

unsafe extern "C" fn on_clipboard_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe { drop(CString::from_raw(ptr)) };
    }
}

fn header_font() -> CTFontRef {
    static FONT: OnceLock<usize> = OnceLock::new();
    *FONT.get_or_init(|| unsafe {
        let name = "SFProText-Medium";
        let s = CFStringCreateWithBytes(
            std::ptr::null(),
            name.as_ptr(),
            name.len() as isize,
            CF_STRING_ENCODING_UTF8,
            0,
        );
        let f = CTFontCreateWithName(s, 11.5, std::ptr::null());
        CFRelease(s.cast_mut());
        f as usize
    }) as CTFontRef
}

unsafe fn draw_label(
    ctx: CGContextRef,
    space: CGColorSpaceRef,
    text: &str,
    x: f64,
    y: f64,
    rgb: (f64, f64, f64),
) {
    if text.is_empty() {
        return;
    }
    unsafe {
        let cf_str = CFStringCreateWithBytes(
            std::ptr::null(),
            text.as_ptr(),
            text.len() as isize,
            CF_STRING_ENCODING_UTF8,
            0,
        );
        if cf_str.is_null() {
            return;
        }
        let comps = [rgb.0, rgb.1, rgb.2, 1.0];
        let color = CGColorCreate(space, comps.as_ptr());
        let keys = [
            kCTFontAttributeName as CFTypeRef,
            kCTForegroundColorAttributeName as CFTypeRef,
        ];
        let vals = [header_font() as CFTypeRef, color];
        let attrs = CFDictionaryCreate(
            std::ptr::null(),
            keys.as_ptr(),
            vals.as_ptr(),
            2,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        );
        let astr = CFAttributedStringCreate(std::ptr::null(), cf_str, attrs);
        let line = CTLineCreateWithAttributedString(astr);
        CGContextSetTextPosition(ctx, x, y);
        CTLineDraw(line, ctx);
        CFRelease(line.cast_mut());
        CFRelease(astr.cast_mut());
        CFRelease(attrs.cast_mut());
        CFRelease(color.cast_mut());
        CFRelease(cf_str.cast_mut());
    }
}

struct DrawerTab {
    label: String,
    dir_raw: String,
    dir: PathBuf,
    cli_id: String,
    terminal_view: Object,
    surface: Object,
    last_px: (u32, u32),
    last_scale: f64,
}

impl DrawerTab {
    fn from_spec(spec: TabSpec) -> Self {
        let candidate = expand_tilde(&spec.dir);
        let dir = if candidate.is_dir() {
            candidate
        } else {
            default_directory()
        };
        Self {
            label: spec.label,
            dir_raw: spec.dir,
            dir,
            cli_id: spec.cli,
            terminal_view: std::ptr::null_mut(),
            surface: std::ptr::null_mut(),
            last_px: (0, 0),
            last_scale: 0.0,
        }
    }
}

struct DrawerState {
    window: usize,
    chrome_view: Object,
    app: Object,
    clis: Vec<CliSpec>,
    tabs: Vec<DrawerTab>,
    active_tab: usize,
    open: bool,
    focused: bool,
    width: f64,
    resizing: bool,
    resize_cursor: bool,
    header_movable: bool,
    last_title: String,
    attention: Option<std::time::Instant>,
    last_pulse_draw: Option<std::time::Instant>,
}

impl DrawerState {
    fn active_surface(&self) -> Object {
        self.tabs
            .get(self.active_tab)
            .map_or(std::ptr::null_mut(), |t| t.surface)
    }

    fn active_label(&self) -> &str {
        self.tabs
            .get(self.active_tab)
            .map_or("Drawer", |t| t.label.as_str())
    }

    fn cli_for_id(&self, id: &str) -> &CliSpec {
        self.clis
            .iter()
            .find(|c| c.id == id)
            .unwrap_or(&self.clis[0])
    }

    fn active_cli(&self) -> &CliSpec {
        self.tabs
            .get(self.active_tab)
            .map(|t| self.cli_for_id(&t.cli_id))
            .unwrap_or(&self.clis[0])
    }

    fn to_config(&self) -> DrawerConfig {
        DrawerConfig {
            clis: self.clis.clone(),
            tabs: self
                .tabs
                .iter()
                .map(|t| TabSpec {
                    label: t.label.clone(),
                    dir: t.dir_raw.clone(),
                    cli: t.cli_id.clone(),
                })
                .collect(),
        }
    }
}

impl Default for DrawerState {
    fn default() -> Self {
        let cfg = load_or_create_drawer_config();
        Self {
            window: 0,
            chrome_view: std::ptr::null_mut(),
            app: std::ptr::null_mut(),
            clis: cfg.clis,
            tabs: cfg.tabs.into_iter().map(DrawerTab::from_spec).collect(),
            active_tab: 0,
            open: false,
            focused: false,
            width: load_drawer_width(),
            resizing: false,
            resize_cursor: false,
            header_movable: false,
            last_title: String::new(),
            attention: None,
            last_pulse_draw: None,
        }
    }
}

thread_local! {
    static DRAWER: std::cell::RefCell<DrawerState> = std::cell::RefCell::new(DrawerState::default());
}

static MENU_TOGGLE: AtomicBool = AtomicBool::new(false);
static MENU_CAPTURE: AtomicBool = AtomicBool::new(false);
static CAPTURE_RUNNING: AtomicBool = AtomicBool::new(false);
static PENDING_PASTE: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn pending_paste_lock() -> &'static Mutex<Option<String>> {
    PENDING_PASTE.get_or_init(|| Mutex::new(None))
}

pub fn request_toggle() {
    MENU_TOGGLE.store(true, Ordering::Relaxed);
}

pub fn request_capture() {
    MENU_CAPTURE.store(true, Ordering::Relaxed);
}

/// Launch macOS's native interactive region/window capture (`/usr/sbin/screencapture -i`)
/// and paste the resulting PNG path into the Claude CLI drawer once captured.
pub fn capture_to_claude() {
    if CAPTURE_RUNNING.swap(true, Ordering::AcqRel) {
        return;
    }
    std::thread::Builder::new()
        .name("claude-capture".into())
        .spawn(|| {
            // Wait briefly for the mouse button that clicked "Shot" to be
            // released so screencapture -i does not see an immediate mouse-up.
            std::thread::sleep(std::time::Duration::from_millis(200));
            let dir = std::env::temp_dir().join("pcoip-claude-shots");
            let _ = std::fs::create_dir_all(&dir);
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis());
            let path = dir.join(format!("shot-{ts}.png"));
            match std::process::Command::new("/usr/sbin/screencapture")
                .arg("-i")
                .arg(&path)
                .output()
            {
                Ok(out) if out.status.success() && path.is_file() => {
                    if let Ok(mut slot) = pending_paste_lock().lock() {
                        *slot = Some(format!("{} ", path.display()));
                    }
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr);
                    if !err.trim().is_empty() {
                        eprintln!("[drawer] screencapture failed: {}", err.trim());
                    }
                }
                Err(error) => {
                    eprintln!("[drawer] screencapture error: {error}");
                }
            }
            CAPTURE_RUNNING.store(false, Ordering::Release);
        })
        .ok();
}

fn chrome_view_class() -> Object {
    static CLASS: OnceLock<usize> = OnceLock::new();
    *CLASS.get_or_init(|| unsafe {
        let class = objc_allocateClassPair(
            objc_getClass(c"NSView".as_ptr()),
            c"RustPCoIPGhosttyChromeView".as_ptr(),
            0,
        );
        class_addMethod(
            class,
            sel_registerName(c"drawRect:".as_ptr()),
            chrome_draw_rect as *const c_void,
            c"v@:{CGRect={CGPoint=dd}{CGSize=dd}}".as_ptr(),
        );
        objc_registerClassPair(class);
        class as usize
    }) as Object
}

extern "C" fn chrome_draw_rect(view: Object, _: Object, _dirty: NsRect) {
    DRAWER.with(|cell| {
        let Ok(state) = cell.try_borrow() else {
            return;
        };
        unsafe {
            let bounds = send_rect(view, c"bounds");
            let ns_ctx = send_obj(objc_getClass(c"NSGraphicsContext".as_ptr()), c"currentContext");
            if ns_ctx.is_null() {
                return;
            }
            let ctx: CGContextRef = send_obj(ns_ctx, c"CGContext");
            if ctx.is_null() {
                return;
            }
            let space = CGColorSpaceCreateDeviceRGB();
            CGContextSetTextMatrix(ctx, CGAffineTransform(1.0, 0.0, 0.0, 1.0, 0.0, 0.0));

            if !state.open {
                CGColorSpaceRelease(space);
                return;
            }

            // Drawer backdrop
            CGContextSetRGBFillColor(ctx, 0.078, 0.090, 0.122, 1.0);
            CGContextFillRect(ctx, bounds);

            // Header bar (subtle warm amber pulse when Claude needs attention)
            let header_y = (bounds.height - HEADER_HEIGHT).max(0.0);
            let pulse = state
                .attention
                .map(|since| 0.5 + 0.5 * (since.elapsed().as_secs_f64() * 4.5).sin());
            if let Some(p) = pulse {
                CGContextSetRGBFillColor(
                    ctx,
                    0.105 + 0.14 * p,
                    0.120 + 0.08 * p,
                    0.155 - 0.02 * p,
                    1.0,
                );
            } else {
                CGContextSetRGBFillColor(ctx, 0.105, 0.120, 0.155, 1.0);
            }
            CGContextFillRect(
                ctx,
                NsRect {
                    x: 0.0,
                    y: header_y,
                    width: bounds.width,
                    height: HEADER_HEIGHT,
                },
            );
            CGContextSetRGBFillColor(ctx, 0.20, 0.23, 0.30, 1.0);
            CGContextFillRect(
                ctx,
                NsRect {
                    x: 0.0,
                    y: header_y,
                    width: bounds.width,
                    height: 1.0,
                },
            );

            let is_fullscreen = if state.window != 0 {
                let mask_fn: unsafe extern "C" fn(Object, Object) -> usize =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                mask_fn(
                    state.window as Object,
                    sel_registerName(c"styleMask".as_ptr()),
                ) & (1 << 14)
                    != 0
            } else {
                false
            };
            let left_x = if is_fullscreen { 10.0 } else { TRAFFIC_LIGHT_INSET + 4.0 };

            // Focus / attention status dot
            if let Some(p) = pulse {
                CGContextSetRGBFillColor(ctx, 0.96, 0.66 + 0.18 * p, 0.22, 1.0);
            } else if state.focused {
                CGContextSetRGBFillColor(ctx, 0.45, 0.80, 0.55, 1.0);
            } else {
                CGContextSetRGBFillColor(ctx, 0.42, 0.46, 0.54, 0.8);
            }
            CGContextFillRect(
                ctx,
                NsRect {
                    x: left_x,
                    y: header_y + 11.0,
                    width: 6.0,
                    height: 6.0,
                },
            );

            let title = format!(
                "{} — {}",
                state.active_label(),
                state.active_cli().name
            );
            let title_x = left_x + 12.0;
            let title_max_w = (bounds.width - 66.0 - title_x).max(0.0);
            if title_max_w > 8.0 {
                CGContextSaveGState(ctx);
                CGContextClipToRect(
                    ctx,
                    NsRect {
                        x: title_x,
                        y: header_y,
                        width: title_max_w,
                        height: HEADER_HEIGHT,
                    },
                );
                draw_label(
                    ctx,
                    space,
                    &title,
                    title_x,
                    header_y + 9.5,
                    (0.85, 0.89, 0.95),
                );
                CGContextRestoreGState(ctx);
            }
            draw_label(
                ctx,
                space,
                "Shot",
                bounds.width - 58.0,
                header_y + 9.5,
                (0.68, 0.76, 0.88),
            );
            draw_label(
                ctx,
                space,
                "×",
                bounds.width - 20.0,
                header_y + 9.5,
                (0.70, 0.74, 0.82),
            );

            // Tab bar below header: 3 equal-width workspace tabs
            let tab_y = (header_y - TAB_BAR_HEIGHT).max(0.0);
            let usable_w = (bounds.width - 2.0).max(1.0);
            CGContextSetRGBFillColor(ctx, 0.11, 0.13, 0.17, 1.0);
            CGContextFillRect(
                ctx,
                NsRect {
                    x: 0.0,
                    y: tab_y,
                    width: usable_w,
                    height: TAB_BAR_HEIGHT,
                },
            );
            let n_tabs = state.tabs.len().max(1);
            let tab_w = usable_w / (n_tabs as f64);
            for (idx, tab) in state.tabs.iter().enumerate() {
                let tx = (idx as f64) * tab_w;
                let active = idx == state.active_tab;
                let accent = state.cli_for_id(&tab.cli_id).accent_rgb();
                if active {
                    CGContextSetRGBFillColor(ctx, 0.17, 0.20, 0.26, 1.0);
                    CGContextFillRect(
                        ctx,
                        NsRect {
                            x: tx,
                            y: tab_y,
                            width: tab_w,
                            height: TAB_BAR_HEIGHT,
                        },
                    );
                    CGContextSetRGBFillColor(ctx, accent.0, accent.1, accent.2, 1.0);
                    CGContextFillRect(
                        ctx,
                        NsRect {
                            x: tx,
                            y: tab_y,
                            width: tab_w,
                            height: 2.0,
                        },
                    );
                }
                if idx > 0 {
                    CGContextSetRGBFillColor(ctx, 0.20, 0.23, 0.30, 0.8);
                    CGContextFillRect(
                        ctx,
                        NsRect {
                            x: tx,
                            y: tab_y + 4.0,
                            width: 1.0,
                            height: TAB_BAR_HEIGHT - 8.0,
                        },
                    );
                }
                // Small per-tab CLI indicator dot (blue = Claude, violet = Antigravity)
                let dot_alpha = if active { 1.0 } else { 0.55 };
                CGContextSetRGBFillColor(ctx, accent.0, accent.1, accent.2, dot_alpha);
                CGContextFillRect(
                    ctx,
                    NsRect {
                        x: tx + 6.0,
                        y: tab_y + 11.0,
                        width: 4.0,
                        height: 4.0,
                    },
                );
                let rgb = if active {
                    (0.93, 0.96, 1.0)
                } else {
                    (0.58, 0.63, 0.72)
                };
                let label_x = tx + 14.0;
                let label_w = (tab_w - 19.0).max(0.0);
                if label_w > 4.0 {
                    CGContextSaveGState(ctx);
                    CGContextClipToRect(
                        ctx,
                        NsRect {
                            x: label_x,
                            y: tab_y,
                            width: label_w,
                            height: TAB_BAR_HEIGHT,
                        },
                    );
                    draw_label(ctx, space, &tab.label, label_x, tab_y + 8.5, rgb);
                    CGContextRestoreGState(ctx);
                }
            }
            CGContextSetRGBFillColor(ctx, 0.20, 0.23, 0.30, 1.0);
            CGContextFillRect(
                ctx,
                NsRect {
                    x: 0.0,
                    y: tab_y,
                    width: usable_w,
                    height: 1.0,
                },
            );

            // Right splitter border
            CGContextSetRGBFillColor(ctx, 0.24, 0.28, 0.36, 1.0);
            CGContextFillRect(
                ctx,
                NsRect {
                    x: bounds.width - 2.0,
                    y: 0.0,
                    width: 2.0,
                    height: bounds.height,
                },
            );

            CGColorSpaceRelease(space);
        }
    });
}

#[cfg(has_ghostty)]
fn ensure_ghostty_surface(state: &mut DrawerState) {
    unsafe {
        if state.app.is_null() {
            let cb = GhosttyCallbacks {
                wakeup: Some(on_wakeup),
                title: Some(on_title),
                notify: Some(on_notify),
                clipboard_write: Some(on_clipboard_write),
                clipboard_read: Some(on_clipboard_read),
                clipboard_free: Some(on_clipboard_free),
                close_surface: Some(on_close_surface),
            };
            let conf = ensure_drawer_ghostty_config();
            let conf_ptr = conf.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
            state.app = pcoip_ghostty_create_app(conf_ptr, &cb);
            if state.app.is_null() {
                eprintln!("[drawer] ghostty_app_new failed");
                return;
            }
            pcoip_ghostty_app_set_focus(state.app, true);
        }
        let Some(cli_id) = state.tabs.get(state.active_tab).map(|t| t.cli_id.clone()) else {
            return;
        };
        let cmd = state.cli_for_id(&cli_id).launch_command();
        let Some(tab) = state.tabs.get_mut(state.active_tab) else {
            return;
        };
        let need_surface = tab.surface.is_null()
            || pcoip_ghostty_surface_process_exited(tab.surface);
        if need_surface {
            if !tab.surface.is_null() {
                pcoip_ghostty_surface_free(tab.surface);
                tab.surface = std::ptr::null_mut();
            }
            let scale = send_f64(state.window as Object, c"backingScaleFactor").clamp(1.0, 4.0);
            let dir_c = CString::new(tab.dir.to_string_lossy().as_bytes()).ok();
            let cmd_c = CString::new(cmd).ok();
            tab.surface = pcoip_ghostty_surface_new(
                state.app,
                tab.terminal_view,
                scale,
                dir_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
                cmd_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            );
            tab.last_px = (0, 0);
            tab.last_scale = scale;
            if !tab.surface.is_null() {
                pcoip_ghostty_surface_set_content_scale(tab.surface, scale);
                pcoip_ghostty_surface_set_focus(tab.surface, state.focused);
                pcoip_ghostty_surface_set_occlusion(tab.surface, true);
            }
        }
    }
}

#[cfg(not(has_ghostty))]
fn ensure_ghostty_surface(_state: &mut DrawerState) {}

fn select_tab(state: &mut DrawerState, index: usize) {
    if index >= state.tabs.len() {
        return;
    }
    if index != state.active_tab {
        let old = state.active_tab;
        if let Some(prev) = state.tabs.get(old) {
            unsafe {
                if !prev.terminal_view.is_null() {
                    set_bool(prev.terminal_view, c"setHidden:", true);
                }
                #[cfg(has_ghostty)]
                if !prev.surface.is_null() {
                    pcoip_ghostty_surface_set_focus(prev.surface, false);
                    pcoip_ghostty_surface_set_occlusion(prev.surface, false);
                }
            }
        }
        state.active_tab = index;
        state.last_title.clear();
    }
    if state.open {
        if let Some(cur) = state.tabs.get(state.active_tab) {
            unsafe {
                if !cur.terminal_view.is_null() {
                    set_bool(cur.terminal_view, c"setHidden:", false);
                }
            }
        }
        ensure_ghostty_surface(state);
        #[cfg(has_ghostty)]
        let surf = state.active_surface();
        #[cfg(has_ghostty)]
        if !surf.is_null() {
            unsafe {
                pcoip_ghostty_surface_set_occlusion(surf, true);
                pcoip_ghostty_surface_set_focus(surf, state.focused);
                pcoip_ghostty_surface_refresh(surf);
            }
        }
    }
    if !state.chrome_view.is_null() {
        unsafe { set_bool(state.chrome_view, c"setNeedsDisplay:", true) };
    }
}

pub fn switch_tab(index: usize) {
    DRAWER.with(|cell| {
        let mut state = cell.borrow_mut();
        select_tab(&mut state, index);
    });
    layout_now();
}

fn free_tab_surface(tab: &mut DrawerTab) {
    #[cfg(has_ghostty)]
    if !tab.surface.is_null() {
        unsafe { pcoip_ghostty_surface_free(tab.surface) };
        tab.surface = std::ptr::null_mut();
    }
    tab.last_px = (0, 0);
    tab.last_scale = 0.0;
}

fn set_tab_cli_by_index(tab_idx: usize, cli_idx: usize) {
    DRAWER.with(|cell| {
        let mut state = cell.borrow_mut();
        let Some(cli_id) = state.clis.get(cli_idx).map(|c| c.id.clone()) else {
            return;
        };
        let Some(tab) = state.tabs.get_mut(tab_idx) else {
            return;
        };
        let changed = tab.cli_id != cli_id;
        if changed {
            tab.cli_id = cli_id;
            free_tab_surface(tab);
            let cfg = state.to_config();
            save_drawer_config(&cfg);
        }
        state.focused = true;
        state.attention = None;
        select_tab(&mut state, tab_idx);
    });
    layout_now();
}

fn restart_tab(index: usize) {
    DRAWER.with(|cell| {
        let mut state = cell.borrow_mut();
        let Some(tab) = state.tabs.get_mut(index) else {
            return;
        };
        free_tab_surface(tab);
        state.focused = true;
        state.attention = None;
        select_tab(&mut state, index);
    });
    layout_now();
}

fn reload_config() {
    let Some(path) = drawer_config_path() else {
        return;
    };
    let raw = match std::fs::read_to_string(&path) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("[drawer] failed reading {}: {err}", path.display());
            return;
        }
    };
    let cfg = match DrawerConfig::from_json(&raw) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("[drawer] invalid {}: {err}", path.display());
            return;
        }
    };
    DRAWER.with(|cell| {
        let mut state = cell.borrow_mut();
        let old_clis = std::mem::replace(&mut state.clis, cfg.clis);
        let mut old_tabs = std::mem::take(&mut state.tabs);
        let chrome = state.chrome_view;
        let mut new_tabs = Vec::with_capacity(cfg.tabs.len());

        for spec in cfg.tabs {
            let expanded_dir = {
                let c = expand_tilde(&spec.dir);
                if c.is_dir() { c } else { default_directory() }
            };
            let cli_unchanged = |id: &str| {
                old_clis.iter().find(|c| c.id == id) == state.clis.iter().find(|c| c.id == id)
            };
            if let Some(pos) = old_tabs.iter().position(|t| {
                t.label == spec.label
                    && t.dir == expanded_dir
                    && t.cli_id == spec.cli
                    && cli_unchanged(&spec.cli)
            }) {
                let mut reused = old_tabs.remove(pos);
                reused.dir_raw = spec.dir;
                new_tabs.push(reused);
            } else {
                let mut tab = DrawerTab::from_spec(spec);
                if !chrome.is_null() {
                    unsafe {
                        let add: unsafe extern "C" fn(Object, Object, Object) =
                            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                        let term =
                            send_obj(send_obj(objc_getClass(c"NSView".as_ptr()), c"alloc"), c"init");
                        set_bool(term, c"setWantsLayer:", true);
                        set_bool(term, c"setHidden:", true);
                        add(chrome, sel_registerName(c"addSubview:".as_ptr()), term);
                        tab.terminal_view = term;
                    }
                }
                new_tabs.push(tab);
            }
        }

        // Clean up any tabs that were removed or whose CLI/dir changed.
        for mut removed in old_tabs {
            free_tab_surface(&mut removed);
            unsafe {
                if !removed.terminal_view.is_null() {
                    send_void(removed.terminal_view, c"removeFromSuperview");
                    send_void(removed.terminal_view, c"release");
                }
            }
        }

        state.tabs = new_tabs;
        state.active_tab = state.active_tab.min(state.tabs.len().saturating_sub(1));
        for (idx, tab) in state.tabs.iter().enumerate() {
            let hidden = !state.open || idx != state.active_tab;
            unsafe {
                if !tab.terminal_view.is_null() {
                    set_bool(tab.terminal_view, c"setHidden:", hidden);
                }
                #[cfg(has_ghostty)]
                if !tab.surface.is_null() {
                    pcoip_ghostty_surface_set_occlusion(tab.surface, !hidden);
                    pcoip_ghostty_surface_set_focus(tab.surface, !hidden && state.focused);
                }
            }
        }
        let active = state.active_tab;
        select_tab(&mut state, active);
    });
    layout_now();
}

fn open_config_file() {
    let Some(path) = drawer_config_path() else {
        return;
    };
    if !path.exists() {
        let cfg = DRAWER.with(|cell| cell.borrow().to_config());
        save_drawer_config(&cfg);
    }
    let _ = std::process::Command::new("/usr/bin/open").arg(&path).spawn();
}

fn ns_string_from_cstr(cstr: &CStr) -> Object {
    unsafe {
        let f: unsafe extern "C" fn(Object, Object, *const c_char) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        f(
            objc_getClass(c"NSString".as_ptr()),
            sel_registerName(c"stringWithUTF8String:".as_ptr()),
            cstr.as_ptr(),
        )
    }
}

fn ns_string_from_str(s: &str) -> Object {
    let clean = s.replace('\0', "");
    let cstr = CString::new(clean).unwrap_or_default();
    ns_string_from_cstr(&cstr)
}

extern "C" fn tab_menu_select_cli(_: Object, _: Object, sender: Object) {
    let tag = unsafe {
        let f: unsafe extern "C" fn(Object, Object) -> isize =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        f(sender, sel_registerName(c"tag".as_ptr()))
    };
    if tag >= 0 {
        let tab_idx = (tag as usize) >> 16;
        let cli_idx = (tag as usize) & 0xffff;
        set_tab_cli_by_index(tab_idx, cli_idx);
    }
}

extern "C" fn tab_menu_restart_tab(_: Object, _: Object, sender: Object) {
    let idx = unsafe {
        let f: unsafe extern "C" fn(Object, Object) -> isize =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        f(sender, sel_registerName(c"tag".as_ptr()))
    };
    if idx >= 0 {
        restart_tab(idx as usize);
    }
}

extern "C" fn tab_menu_reload_config(_: Object, _: Object, _: Object) {
    reload_config();
}

extern "C" fn tab_menu_open_config(_: Object, _: Object, _: Object) {
    open_config_file();
}

fn tab_menu_target() -> Object {
    static TARGET: OnceLock<usize> = OnceLock::new();
    *TARGET.get_or_init(|| unsafe {
        let class = objc_allocateClassPair(
            objc_getClass(c"NSObject".as_ptr()),
            c"RustPCoIPDrawerTabMenuTarget".as_ptr(),
            0,
        );
        class_addMethod(
            class,
            sel_registerName(c"selectTabCli:".as_ptr()),
            tab_menu_select_cli as *const c_void,
            c"v@:@".as_ptr(),
        );
        class_addMethod(
            class,
            sel_registerName(c"restartTab:".as_ptr()),
            tab_menu_restart_tab as *const c_void,
            c"v@:@".as_ptr(),
        );
        class_addMethod(
            class,
            sel_registerName(c"reloadConfig:".as_ptr()),
            tab_menu_reload_config as *const c_void,
            c"v@:@".as_ptr(),
        );
        class_addMethod(
            class,
            sel_registerName(c"openConfig:".as_ptr()),
            tab_menu_open_config as *const c_void,
            c"v@:@".as_ptr(),
        );
        objc_registerClassPair(class);
        send_obj(send_obj(class, c"alloc"), c"init") as usize
    }) as Object
}

fn show_tab_context_menu(
    tab_idx: usize,
    current_cli_id: &str,
    clis: &[(String, String)],
    chrome_view: Object,
    loc: NsPair,
) {
    if chrome_view.is_null() {
        return;
    }
    unsafe {
        let empty = ns_string_from_cstr(c"");
        let init_menu: unsafe extern "C" fn(Object, Object, Object) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let menu = init_menu(
            send_obj(objc_getClass(c"NSMenu".as_ptr()), c"alloc"),
            sel_registerName(c"initWithTitle:".as_ptr()),
            empty,
        );
        if menu.is_null() {
            return;
        }
        set_bool(menu, c"setAutoenablesItems:", false);

        let target = tab_menu_target();
        let init_item: unsafe extern "C" fn(Object, Object, Object, Object, Object) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let set_obj: unsafe extern "C" fn(Object, Object, Object) =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let set_isize: unsafe extern "C" fn(Object, Object, isize) =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());

        let add_item = |title: &str, sel: &CStr, tag: isize, checked: bool| {
            let item = init_item(
                send_obj(objc_getClass(c"NSMenuItem".as_ptr()), c"alloc"),
                sel_registerName(c"initWithTitle:action:keyEquivalent:".as_ptr()),
                ns_string_from_str(title),
                sel_registerName(sel.as_ptr()),
                empty,
            );
            set_obj(item, sel_registerName(c"setTarget:".as_ptr()), target);
            set_isize(item, sel_registerName(c"setTag:".as_ptr()), tag);
            set_isize(
                item,
                sel_registerName(c"setState:".as_ptr()),
                if checked { 1 } else { 0 },
            );
            set_obj(menu, sel_registerName(c"addItem:".as_ptr()), item);
            send_void(item, c"release");
        };

        for (cli_idx, (id, name)) in clis.iter().enumerate() {
            let tag = (((tab_idx & 0xffff) << 16) | (cli_idx & 0xffff)) as isize;
            add_item(name, c"selectTabCli:", tag, id == current_cli_id);
        }
        let sep1 = send_obj(objc_getClass(c"NSMenuItem".as_ptr()), c"separatorItem");
        set_obj(menu, sel_registerName(c"addItem:".as_ptr()), sep1);
        add_item("Restart Tab", c"restartTab:", tab_idx as isize, false);
        let sep2 = send_obj(objc_getClass(c"NSMenuItem".as_ptr()), c"separatorItem");
        set_obj(menu, sel_registerName(c"addItem:".as_ptr()), sep2);
        add_item("Reload Config", c"reloadConfig:", 0, false);
        add_item("Open drawer-config.json", c"openConfig:", 0, false);

        let popup: unsafe extern "C" fn(Object, Object, Object, NsPair, Object) -> bool =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let _ = popup(
            menu,
            sel_registerName(c"popUpMenuPositioningItem:atLocation:inView:".as_ptr()),
            std::ptr::null_mut(),
            loc,
            chrome_view,
        );
        send_void(menu, c"release");
    }
}

/// Attach the drawer views to Display 1's `NSWindow`.
pub fn attach(window: Object) {
    DRAWER.with(|cell| {
        let mut state = cell.borrow_mut();
        if state.window == window as usize && !state.chrome_view.is_null() {
            return;
        }
        unsafe {
            let content = send_obj(window, c"contentView");
            if content.is_null() {
                return;
            }
            let chrome = send_obj(send_obj(chrome_view_class(), c"alloc"), c"init");
            set_bool(chrome, c"setHidden:", true);

            let add: unsafe extern "C" fn(Object, Object, Object) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            for tab in &mut state.tabs {
                let term = send_obj(send_obj(objc_getClass(c"NSView".as_ptr()), c"alloc"), c"init");
                set_bool(term, c"setWantsLayer:", true);
                set_bool(term, c"setHidden:", true);
                add(chrome, sel_registerName(c"addSubview:".as_ptr()), term);
                tab.terminal_view = term;
            }
            add(content, sel_registerName(c"addSubview:".as_ptr()), chrome);

            state.window = window as usize;
            state.chrome_view = chrome;
            state.width = load_drawer_width();
            if load_drawer_open() {
                state.open = true;
                state.focused = false;
                set_bool(chrome, c"setHidden:", false);
                if let Some(active) = state.tabs.get(state.active_tab) {
                    set_bool(active.terminal_view, c"setHidden:", false);
                }
                ensure_ghostty_surface(&mut state);
            }
        }
    });
    layout_now();
}

/// Detach and free the Ghostty surfaces when the desktop session ends.
pub fn detach() {
    DRAWER.with(|cell| {
        let mut state = cell.borrow_mut();
        #[cfg(has_ghostty)]
        unsafe {
            for tab in &mut state.tabs {
                if !tab.surface.is_null() {
                    pcoip_ghostty_surface_free(tab.surface);
                    tab.surface = std::ptr::null_mut();
                }
            }
            if !state.app.is_null() {
                pcoip_ghostty_free_app(state.app);
                state.app = std::ptr::null_mut();
            }
        }
        unsafe {
            for tab in &mut state.tabs {
                if !tab.terminal_view.is_null() {
                    send_void(tab.terminal_view, c"removeFromSuperview");
                    send_void(tab.terminal_view, c"release");
                    tab.terminal_view = std::ptr::null_mut();
                }
                tab.last_px = (0, 0);
                tab.last_scale = 0.0;
            }
            if !state.chrome_view.is_null() {
                send_void(state.chrome_view, c"removeFromSuperview");
                send_void(state.chrome_view, c"release");
                state.chrome_view = std::ptr::null_mut();
            }
        }
        state.window = 0;
        state.open = false;
        state.focused = false;
        state.resizing = false;
    });
}

/// Current left inset (in points) reserved for the drawer on `window`.
pub fn left_inset(window: Object) -> f64 {
    DRAWER.with(|cell| {
        let state = cell.borrow();
        if !state.open || state.window != window as usize || window.is_null() {
            return 0.0;
        }
        let bounds = unsafe {
            let content = send_obj(window, c"contentView");
            if content.is_null() {
                return 0.0;
            }
            send_rect(content, c"bounds")
        };
        let max_w = (bounds.width - MIN_DESKTOP_WIDTH).max(0.0);
        if max_w < MIN_WIDTH {
            0.0
        } else {
            state.width.clamp(MIN_WIDTH, max_w)
        }
    })
}

pub fn is_open() -> bool {
    DRAWER.with(|cell| cell.borrow().open)
}

pub fn has_attention() -> bool {
    DRAWER.with(|cell| cell.borrow().attention.is_some())
}

pub fn is_focused() -> bool {
    DRAWER.with(|cell| {
        let s = cell.borrow();
        s.open && s.focused
    })
}

pub fn set_focused(focused: bool) {
    DRAWER.with(|cell| {
        let mut s = cell.borrow_mut();
        let next = focused && s.open;
        if next {
            s.attention = None;
        }
        if s.focused != next {
            s.focused = next;
            #[cfg(has_ghostty)]
            let surf = s.active_surface();
            #[cfg(has_ghostty)]
            if !surf.is_null() {
                unsafe { pcoip_ghostty_surface_set_focus(surf, next) };
            }
            if !s.chrome_view.is_null() {
                unsafe { set_bool(s.chrome_view, c"setNeedsDisplay:", true) };
            }
        }
    });
}

pub fn toggle() {
    DRAWER.with(|cell| {
        let mut state = cell.borrow_mut();
        if state.window == 0 || state.chrome_view.is_null() {
            return;
        }
        state.open = !state.open;
        save_drawer_open(state.open);
        state.focused = state.open;
        if state.open {
            state.attention = None;
        }
        state.resizing = false;
        if !state.open {
            if state.header_movable && state.window != 0 {
                state.header_movable = false;
                unsafe { set_bool(state.window as Object, c"setMovable:", false) };
            }
            if state.resize_cursor {
                state.resize_cursor = false;
                unsafe {
                    send_void(
                        send_obj(objc_getClass(c"NSCursor".as_ptr()), c"arrowCursor"),
                        c"set",
                    );
                }
            }
        }
        unsafe {
            set_bool(state.chrome_view, c"setHidden:", !state.open);
            for (idx, tab) in state.tabs.iter().enumerate() {
                if !tab.terminal_view.is_null() {
                    set_bool(tab.terminal_view, c"setHidden:", !state.open || idx != state.active_tab);
                }
            }
        }
        if state.open {
            ensure_ghostty_surface(&mut state);
            #[cfg(has_ghostty)]
            let surf = state.active_surface();
            #[cfg(has_ghostty)]
            if !surf.is_null() {
                unsafe {
                    pcoip_ghostty_surface_set_occlusion(surf, true);
                    pcoip_ghostty_surface_set_focus(surf, true);
                    pcoip_ghostty_surface_refresh(surf);
                }
            }
        } else {
            #[cfg(has_ghostty)]
            for tab in &state.tabs {
                if !tab.surface.is_null() {
                    unsafe {
                        pcoip_ghostty_surface_set_focus(tab.surface, false);
                        pcoip_ghostty_surface_set_occlusion(tab.surface, false);
                    }
                }
            }
        }
        unsafe { set_bool(state.chrome_view, c"setNeedsDisplay:", true) };
    });
    layout_now();
}

/// Update drawer layout, splitter drag, and Ghostty app tick every window pass.
pub fn tick(window: Object, left_button_held: bool) {
    if MENU_TOGGLE.swap(false, Ordering::Relaxed) {
        toggle();
    }
    if MENU_CAPTURE.swap(false, Ordering::Relaxed) {
        capture_to_claude();
    }
    if CLOSE_REQUESTED.swap(false, Ordering::AcqRel) && is_open() {
        toggle();
    }
    if let Ok(mut slot) = pending_paste_lock().try_lock()
        && let Some(text) = slot.take()
    {
        drop(slot);
        if !is_open() {
            toggle();
        } else {
            set_focused(true);
        }
        #[cfg(has_ghostty)]
        if let Ok(c_text) = CString::new(text) {
            DRAWER.with(|cell| {
                let s = cell.borrow();
                let surf = s.active_surface();
                if !surf.is_null() {
                    unsafe {
                        pcoip_ghostty_surface_paste_text(
                            surf,
                            c_text.as_ptr(),
                            c_text.as_bytes().len(),
                        );
                    }
                }
            });
        }
    }
    DRAWER.with(|cell| {
        let mut state = cell.borrow_mut();
        if state.window != window as usize || state.chrome_view.is_null() {
            return;
        }
        #[cfg(has_ghostty)]
        if !state.app.is_null() && WAKEUP_NEEDED.swap(false, Ordering::AcqRel) {
            unsafe { pcoip_ghostty_app_tick(state.app) };
        }
        if let Ok(title) = title_lock().try_lock()
            && *title != state.last_title
        {
            state.last_title = title.clone();
            unsafe { set_bool(state.chrome_view, c"setNeedsDisplay:", true) };
        }
        if let Ok(mut pending) = notify_lock().try_lock()
            && let Some((_title, _body)) = pending.take()
        {
            if !state.focused {
                let now = std::time::Instant::now();
                state.attention = Some(now);
                state.last_pulse_draw = Some(now);
                unsafe {
                    set_bool(state.chrome_view, c"setNeedsDisplay:", true);
                    // Gently bounce the Dock icon if Rust PCoIP is in the background.
                    let app = send_obj(objc_getClass(c"NSApplication".as_ptr()), c"sharedApplication");
                    let req: unsafe extern "C" fn(Object, Object, usize) -> isize =
                        std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                    let _ = req(app, sel_registerName(c"requestUserAttention:".as_ptr()), 10);
                }
            }
        }
        if state.open
            && state.attention.is_some()
            && state
                .last_pulse_draw
                .is_none_or(|t| t.elapsed() >= std::time::Duration::from_millis(66))
        {
            state.last_pulse_draw = Some(std::time::Instant::now());
            unsafe { set_bool(state.chrome_view, c"setNeedsDisplay:", true) };
        }

        let bounds = unsafe {
            let content = send_obj(window, c"contentView");
            if content.is_null() {
                return;
            }
            send_rect(content, c"bounds")
        };

        let loc = unsafe {
            let f: unsafe extern "C" fn(Object, Object) -> NsPair =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            f(window, sel_registerName(c"mouseLocationOutsideOfEventStream".as_ptr()))
        };

        if state.resizing {
            if left_button_held {
                let max_w = (bounds.width - MIN_DESKTOP_WIDTH).max(MIN_WIDTH);
                let new_w = loc.0.clamp(MIN_WIDTH, max_w);
                if (new_w - state.width).abs() >= 1.0 {
                    state.width = new_w;
                }
            } else {
                state.resizing = false;
                save_drawer_width(state.width);
            }
        }

        let target = if state.open {
            let max_w = (bounds.width - MIN_DESKTOP_WIDTH).max(0.0);
            let w = if max_w < MIN_WIDTH {
                0.0
            } else {
                state.width.clamp(MIN_WIDTH, max_w)
            };
            NsRect {
                x: 0.0,
                y: 0.0,
                width: w,
                height: bounds.height,
            }
        } else {
            NsRect::default()
        };

        // Enable native NSWindow dragging/snapping/double-click zoom only while
        // the pointer is in the drawer header (not over GNOME's top bar).
        let is_fullscreen = unsafe {
            let mask_fn: unsafe extern "C" fn(Object, Object) -> usize =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            mask_fn(window, sel_registerName(c"styleMask".as_ptr())) & (1 << 14) != 0
        };
        let header_y = (bounds.height - HEADER_HEIGHT).max(0.0);
        let in_header_drag = state.open
            && !is_fullscreen
            && !state.resizing
            && target.width > 0.0
            && loc.1 >= header_y
            && loc.1 <= bounds.height
            && loc.0 >= 0.0
            && loc.0 < target.width - 64.0;
        if in_header_drag && !state.header_movable {
            state.header_movable = true;
            unsafe { set_bool(window, c"setMovable:", true) };
        } else if !in_header_drag && state.header_movable && !left_button_held {
            state.header_movable = false;
            unsafe { set_bool(window, c"setMovable:", false) };
        }

        // Show horizontal resize cursor when hovering over or dragging the drawer splitter.
        let over_splitter = state.open
            && target.width > 0.0
            && (state.resizing
                || (loc.1 >= 0.0
                    && loc.1 <= bounds.height
                    && loc.0 >= target.width - SPLITTER_WIDTH + 2.0
                    && loc.0 <= target.width + 3.0));
        if over_splitter {
            unsafe {
                send_void(
                    send_obj(objc_getClass(c"NSCursor".as_ptr()), c"resizeLeftRightCursor"),
                    c"set",
                );
            }
            state.resize_cursor = true;
        } else if state.resize_cursor {
            state.resize_cursor = false;
            unsafe {
                send_void(
                    send_obj(objc_getClass(c"NSCursor".as_ptr()), c"arrowCursor"),
                    c"set",
                );
            }
        }

        let current = unsafe { send_rect(state.chrome_view, c"frame") };
        let moved = (current.x - target.x).abs() >= 0.5
            || (current.y - target.y).abs() >= 0.5
            || (current.width - target.width).abs() >= 0.5
            || (current.height - target.height).abs() >= 0.5;
        if moved {
            unsafe {
                set_rect(state.chrome_view, c"setFrame:", target);
                set_bool(state.chrome_view, c"setNeedsDisplay:", true);
            }
        }

        if state.open && target.width > 2.0 {
            let term_rect = NsRect {
                x: 0.0,
                y: 0.0,
                width: (target.width - 2.0).max(1.0),
                height: (target.height - CHROME_TOP_HEIGHT).max(1.0),
            };
            let active = state.active_tab;
            if let Some(tab) = state.tabs.get_mut(active) {
                let cur_term = unsafe { send_rect(tab.terminal_view, c"frame") };
                let term_moved = (cur_term.width - term_rect.width).abs() >= 0.5
                    || (cur_term.height - term_rect.height).abs() >= 0.5;
                if term_moved {
                    unsafe { set_rect(tab.terminal_view, c"setFrame:", term_rect) };
                }

                #[cfg(has_ghostty)]
                if !tab.surface.is_null() {
                    let scale = unsafe { send_f64(window, c"backingScaleFactor") }.clamp(1.0, 4.0);
                    if (scale - tab.last_scale).abs() >= 0.01 {
                        tab.last_scale = scale;
                        unsafe { pcoip_ghostty_surface_set_content_scale(tab.surface, scale) };
                    }
                    let px_w = (term_rect.width * scale).round().max(1.0) as u32;
                    let px_h = (term_rect.height * scale).round().max(1.0) as u32;
                    if (px_w, px_h) != tab.last_px {
                        tab.last_px = (px_w, px_h);
                        unsafe { pcoip_ghostty_surface_set_size(tab.surface, px_w, px_h) };
                    }
                }
            }
        }
    });
}

fn layout_now() {
    let window = DRAWER.with(|cell| cell.borrow().window as Object);
    if !window.is_null() {
        tick(window, false);
    }
}

fn ghostty_mods(flags: isize) -> c_int {
    let mut m: c_int = 0;
    if flags & MOD_SHIFT != 0 {
        m |= GHOSTTY_MODS_SHIFT;
    }
    if flags & MOD_CTRL != 0 {
        m |= GHOSTTY_MODS_CTRL;
    }
    if flags & MOD_ALT != 0 {
        m |= GHOSTTY_MODS_ALT;
    }
    if flags & MOD_CMD != 0 {
        m |= GHOSTTY_MODS_SUPER;
    }
    if flags & MOD_CAPS != 0 {
        m |= GHOSTTY_MODS_CAPS;
    }
    m
}

/// Handle mouse down/up/drag/move events for the drawer. Returns `true` if consumed.
pub fn handle_mouse_event(
    event: Object,
    window: Object,
    kind: isize,
    loc: NsPair,
    flags: isize,
) -> bool {
    let mut should_toggle = false;
    let mut should_capture = false;
    let mut should_layout = false;
    let mut tab_context_menu: Option<(usize, String, Vec<(String, String)>, Object, NsPair)> = None;
    let consumed = DRAWER.with(|cell| {
        let mut state = cell.borrow_mut();
        if state.window != window as usize || state.chrome_view.is_null() {
            if kind == LEFT_MOUSE_DOWN && state.focused {
                state.focused = false;
                #[cfg(has_ghostty)]
                let surf = state.active_surface();
                #[cfg(has_ghostty)]
                if !surf.is_null() {
                    unsafe { pcoip_ghostty_surface_set_focus(surf, false) };
                }
            }
            return false;
        }
        let bounds = unsafe {
            let content = send_obj(window, c"contentView");
            if content.is_null() {
                return false;
            }
            send_rect(content, c"bounds")
        };

        if !state.open {
            return false;
        }

        let w = state
            .width
            .clamp(MIN_WIDTH, (bounds.width - MIN_DESKTOP_WIDTH).max(MIN_WIDTH));
        let in_drawer = loc.0 >= 0.0 && loc.0 <= w + 3.0;

        if !in_drawer {
            if kind == LEFT_MOUSE_DOWN && state.focused {
                state.focused = false;
                #[cfg(has_ghostty)]
                let surf = state.active_surface();
                #[cfg(has_ghostty)]
                if !surf.is_null() {
                    unsafe { pcoip_ghostty_surface_set_focus(surf, false) };
                }
                unsafe { set_bool(state.chrome_view, c"setNeedsDisplay:", true) };
            }
            return false;
        }

        let header_y = (bounds.height - HEADER_HEIGHT).max(0.0);
        let tab_y = (header_y - TAB_BAR_HEIGHT).max(0.0);
        let is_fullscreen = unsafe {
            let mask_fn: unsafe extern "C" fn(Object, Object) -> usize =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            mask_fn(window, sel_registerName(c"styleMask".as_ptr())) & (1 << 14) != 0
        };
        // Leave the drawer header (traffic lights + drag/snap/double-click zoom
        // region, outside Shot and ×) to AppKit's native title bar handling.
        if !is_fullscreen && loc.1 >= header_y && loc.0 < w - 64.0 {
            if !state.header_movable {
                state.header_movable = true;
                unsafe { set_bool(window, c"setMovable:", true) };
            }
            return false;
        }
        let _ = event;
        if kind == RIGHT_MOUSE_DOWN
            && loc.1 >= tab_y
            && loc.1 < header_y
            && !state.tabs.is_empty()
        {
            let usable_w = (w - 2.0).max(1.0);
            let idx = ((loc.0 / usable_w) * (state.tabs.len() as f64)).floor() as usize;
            let idx = idx.min(state.tabs.len() - 1);
            let cli_id = state.tabs[idx].cli_id.clone();
            let clis: Vec<(String, String)> = state
                .clis
                .iter()
                .map(|c| (c.id.clone(), c.name.clone()))
                .collect();
            tab_context_menu = Some((idx, cli_id, clis, state.chrome_view, loc));
            return true;
        }
        if kind == LEFT_MOUSE_DOWN {
            if loc.1 >= header_y && loc.0 >= w - 28.0 {
                should_toggle = true;
                return true;
            }
            if loc.1 >= header_y && loc.0 >= w - 64.0 {
                should_capture = true;
                return true;
            }
            if loc.0 >= w - SPLITTER_WIDTH {
                state.resizing = true;
                return true;
            }
            // Tab bar click
            if loc.1 >= tab_y && loc.1 < header_y && !state.tabs.is_empty() {
                let usable_w = (w - 2.0).max(1.0);
                let idx = ((loc.0 / usable_w) * (state.tabs.len() as f64)).floor() as usize;
                let idx = idx.min(state.tabs.len() - 1);
                state.focused = true;
                state.attention = None;
                select_tab(&mut state, idx);
                should_layout = true;
                return true;
            }
            if !state.focused {
                state.focused = true;
                state.attention = None;
                #[cfg(has_ghostty)]
                let surf = state.active_surface();
                #[cfg(has_ghostty)]
                if !surf.is_null() {
                    unsafe { pcoip_ghostty_surface_set_focus(surf, true) };
                }
                unsafe { set_bool(state.chrome_view, c"setNeedsDisplay:", true) };
            }
        }

        #[cfg(has_ghostty)]
        let surf = state.active_surface();
        #[cfg(has_ghostty)]
        if !surf.is_null() && loc.1 < tab_y {
            let mods = ghostty_mods(flags);
            let term_h = tab_y.max(1.0);
            let x = loc.0.clamp(0.0, (w - 2.0).max(0.0));
            let y = (term_h - loc.1).clamp(0.0, term_h);
            unsafe {
                pcoip_ghostty_surface_mouse_pos(surf, x, y, mods);
                match kind {
                    LEFT_MOUSE_DOWN => {
                        pcoip_ghostty_surface_mouse_button(
                            surf,
                            GHOSTTY_MOUSE_PRESS,
                            GHOSTTY_MOUSE_LEFT,
                            mods,
                        );
                    }
                    LEFT_MOUSE_UP => {
                        pcoip_ghostty_surface_mouse_button(
                            surf,
                            GHOSTTY_MOUSE_RELEASE,
                            GHOSTTY_MOUSE_LEFT,
                            mods,
                        );
                    }
                    RIGHT_MOUSE_DOWN => {
                        pcoip_ghostty_surface_mouse_button(
                            surf,
                            GHOSTTY_MOUSE_PRESS,
                            GHOSTTY_MOUSE_RIGHT,
                            mods,
                        );
                    }
                    RIGHT_MOUSE_UP => {
                        pcoip_ghostty_surface_mouse_button(
                            surf,
                            GHOSTTY_MOUSE_RELEASE,
                            GHOSTTY_MOUSE_RIGHT,
                            mods,
                        );
                    }
                    MOUSE_MOVED | LEFT_MOUSE_DRAGGED | RIGHT_MOUSE_DRAGGED => {}
                    _ => {}
                }
            }
        }
        true
    });
    if let Some((idx, cli_id, clis, chrome_view, menu_loc)) = tab_context_menu {
        show_tab_context_menu(idx, &cli_id, &clis, chrome_view, menu_loc);
    } else if should_toggle {
        toggle();
    } else if should_capture {
        capture_to_claude();
    } else if should_layout {
        layout_now();
    }
    consumed
}

/// Handle a scroll wheel event over the drawer. Returns `true` if consumed.
pub fn handle_scroll(
    window: Object,
    loc: NsPair,
    dx: f64,
    dy: f64,
    precise: bool,
    momentum_phase: u64,
) -> bool {
    DRAWER.with(|cell| {
        let state = cell.borrow();
        if !state.open || state.window != window as usize {
            return false;
        }
        let bounds = unsafe {
            let content = send_obj(window, c"contentView");
            if content.is_null() {
                return false;
            }
            send_rect(content, c"bounds")
        };
        let w = state
            .width
            .clamp(MIN_WIDTH, (bounds.width - MIN_DESKTOP_WIDTH).max(MIN_WIDTH));
        if loc.0 < 0.0 || loc.0 > w {
            return false;
        }
        #[cfg(has_ghostty)]
        let surf = state.active_surface();
        #[cfg(has_ghostty)]
        if !surf.is_null() {
            let momentum: c_int = match momentum_phase {
                1 => 1,  // began
                2 => 2,  // stationary
                4 => 3,  // changed
                8 => 4,  // ended
                16 => 5, // cancelled
                32 => 6, // may_begin
                _ => 0,
            };
            let scroll_mods = (if precise { 1 } else { 0 }) | (momentum << 1);
            let (sx, sy) = if precise { (dx * 2.0, dy * 2.0) } else { (dx, dy) };
            unsafe { pcoip_ghostty_surface_mouse_scroll(surf, sx, sy, scroll_mods) };
        }
        true
    })
}

fn ns_string_to_rust(ns: Object) -> Option<String> {
    if ns.is_null() {
        return None;
    }
    unsafe {
        let utf8: unsafe extern "C" fn(Object, Object) -> *const c_char =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let ptr = utf8(ns, sel_registerName(c"UTF8String".as_ptr()));
        (!ptr.is_null()).then(|| CStr::from_ptr(ptr).to_string_lossy().into_owned())
    }
}

fn event_chars_with_mods(event: Object, mods: usize) -> Option<String> {
    unsafe {
        let f: unsafe extern "C" fn(Object, Object, usize) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        // Mask to NSEventModifierFlagDeviceIndependentFlagsMask (0xffff0000)
        // so low device-dependent bits (e.g. left-Control) don't interfere.
        let ns = f(
            event,
            sel_registerName(c"charactersByApplyingModifiers:".as_ptr()),
            mods & 0xffff_0000,
        );
        ns_string_to_rust(ns)
    }
}

fn ghostty_text_for_event(event: Object, flags: isize) -> Option<String> {
    let chars = unsafe { ns_string_to_rust(send_obj(event, c"characters")) }?;
    let candidate = {
        let mut scalars = chars.chars();
        if let (Some(first), None) = (scalars.next(), scalars.next()) {
            let v = first as u32;
            if v < 0x20 {
                let without_ctrl = (flags & !MOD_CTRL) as usize;
                event_chars_with_mods(event, without_ctrl)?
            } else if (0xF700..=0xF8FF).contains(&v) {
                return None;
            } else {
                chars
            }
        } else {
            chars
        }
    };
    // Match Ghostty's String.keyEventText: never pass raw ASCII control chars
    // (C0 or DEL) as text, so Ghostty's KeyEncoder encodes Ctrl/Enter/Esc/BS.
    let first = candidate.chars().next()? as u32;
    if first < 0x20 || first == 0x7F {
        return None;
    }
    Some(candidate)
}

/// Handle a keyboard `NSEvent` (`KEY_DOWN`, `KEY_UP`, `FLAGS_CHANGED`).
/// Returns `true` if the drawer consumed the event.
pub fn handle_key_event(event: Object, kind: isize, code: u16, flags: isize, repeat: bool) -> bool {
    // ⌥⌘K toggles the drawer from anywhere in the desktop window.
    if kind == KEY_DOWN
        && code == 0x28 // kVK_ANSI_K
        && (flags & (MOD_CMD | MOD_ALT)) == (MOD_CMD | MOD_ALT)
        && (flags & MOD_CTRL) == 0
    {
        toggle();
        return true;
    }
    // ⌥⌘4 captures a screen region and pastes it into the Claude CLI drawer.
    if kind == KEY_DOWN
        && code == 0x15 // kVK_ANSI_4
        && (flags & (MOD_CMD | MOD_ALT)) == (MOD_CMD | MOD_ALT)
        && (flags & MOD_CTRL) == 0
    {
        capture_to_claude();
        return true;
    }

    if !is_focused() {
        return false;
    }

    let cmd = flags & MOD_CMD != 0;
    let ctrl = flags & MOD_CTRL != 0;
    let alt = flags & MOD_ALT != 0;

    if kind == KEY_DOWN && cmd && !ctrl && !alt {
        match code {
            0x12 => { switch_tab(0); return true; } // ⌘1
            0x13 => { switch_tab(1); return true; } // ⌘2
            0x14 => { switch_tab(2); return true; } // ⌘3
            0x15 => { switch_tab(3); return true; } // ⌘4
            0x17 => { switch_tab(4); return true; } // ⌘5
            0x16 => { switch_tab(5); return true; } // ⌘6
            0x1a => { switch_tab(6); return true; } // ⌘7
            0x1c => { switch_tab(7); return true; } // ⌘8
            0x19 => { switch_tab(8); return true; } // ⌘9
            0x08 => {
                // ⌘C copy
                #[cfg(has_ghostty)]
                DRAWER.with(|cell| {
                    let s = cell.borrow();
                    let surf = s.active_surface();
                    if !surf.is_null() {
                        let act = b"copy_to_clipboard";
                        unsafe {
                            pcoip_ghostty_surface_binding_action(
                                surf,
                                act.as_ptr().cast(),
                                act.len(),
                            );
                        }
                    }
                });
                return true;
            }
            0x09 => {
                // ⌘V paste through Ghostty's own paste_from_clipboard action.
                #[cfg(has_ghostty)]
                DRAWER.with(|cell| {
                    let s = cell.borrow();
                    let surf = s.active_surface();
                    if !surf.is_null() {
                        let act = b"paste_from_clipboard";
                        unsafe {
                            pcoip_ghostty_surface_binding_action(
                                surf,
                                act.as_ptr().cast(),
                                act.len(),
                            );
                        }
                    }
                });
                return true;
            }
            0x0d => {
                // ⌘W hides drawer instead of closing desktop window
                toggle();
                return true;
            }
            _ => return false, // Let ⌘Q, ⌘H, etc. reach macOS
        }
    }

    let action = match kind {
        KEY_DOWN if repeat => GHOSTTY_ACTION_REPEAT,
        KEY_DOWN => GHOSTTY_ACTION_PRESS,
        KEY_UP => GHOSTTY_ACTION_RELEASE,
        FLAGS_CHANGED => {
            let pressed = match code {
                0x38 | 0x3c => flags & MOD_SHIFT != 0,
                0x3b | 0x3e => flags & MOD_CTRL != 0,
                0x3a | 0x3d => flags & MOD_ALT != 0,
                0x37 | 0x36 => flags & MOD_CMD != 0,
                0x39 => flags & MOD_CAPS != 0,
                _ => false,
            };
            if pressed {
                GHOSTTY_ACTION_PRESS
            } else {
                GHOSTTY_ACTION_RELEASE
            }
        }
        _ => return true,
    };

    let mods = ghostty_mods(flags);
    let consumed_mods = mods & !(GHOSTTY_MODS_CTRL | GHOSTTY_MODS_SUPER);
    let unshifted = if kind == KEY_DOWN || kind == KEY_UP {
        event_chars_with_mods(event, 0)
            .and_then(|s| s.chars().next())
            .map_or(0, |c| c as u32)
    } else {
        0
    };
    let text_c = if kind == KEY_DOWN {
        ghostty_text_for_event(event, flags).and_then(|s| CString::new(s).ok())
    } else {
        None
    };

    #[cfg(has_ghostty)]
    DRAWER.with(|cell| {
        let s = cell.borrow();
        let surf = s.active_surface();
        if !surf.is_null() {
            unsafe {
                pcoip_ghostty_surface_key(
                    surf,
                    action,
                    mods,
                    consumed_mods,
                    u32::from(code),
                    text_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
                    unshifted,
                );
            }
        }
    });
    true
}

fn read_clipboard() -> Option<String> {
    unsafe {
        let pb = send_obj(objc_getClass(c"NSPasteboard".as_ptr()), c"generalPasteboard");
        if pb.is_null() {
            return None;
        }
        let ns_str: unsafe extern "C" fn(Object, Object, *const c_char) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let ty = ns_str(
            objc_getClass(c"NSString".as_ptr()),
            sel_registerName(c"stringWithUTF8String:".as_ptr()),
            c"public.utf8-plain-text".as_ptr(),
        );
        let get: unsafe extern "C" fn(Object, Object, Object) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let text = get(pb, sel_registerName(c"stringForType:".as_ptr()), ty);
        ns_string_to_rust(text)
    }
}

fn write_clipboard(text: &str) {
    let Ok(c_text) = CString::new(text) else {
        return;
    };
    unsafe {
        let pb = send_obj(objc_getClass(c"NSPasteboard".as_ptr()), c"generalPasteboard");
        if pb.is_null() {
            return;
        }
        send_void(pb, c"clearContents");
        let ns_str: unsafe extern "C" fn(Object, Object, *const c_char) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let value = ns_str(
            objc_getClass(c"NSString".as_ptr()),
            sel_registerName(c"stringWithUTF8String:".as_ptr()),
            c_text.as_ptr(),
        );
        let ty = ns_str(
            objc_getClass(c"NSString".as_ptr()),
            sel_registerName(c"stringWithUTF8String:".as_ptr()),
            c"public.utf8-plain-text".as_ptr(),
        );
        let set: unsafe extern "C" fn(Object, Object, Object, Object) -> bool =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        set(pb, sel_registerName(c"setString:forType:".as_ptr()), value, ty);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_command_handles_args_continue_and_quoting() {
        let cfg = DrawerConfig::default_config();
        let claude = &cfg.clis[0];
        let agy = &cfg.clis[1];
        assert_eq!(
            claude.launch_command_for_bin("/Users/a b/bin/claude"),
            "/bin/zsh -ilc \"'/Users/a b/bin/claude' '--continue' || '/Users/a b/bin/claude'; exec /bin/zsh -il\""
        );
        assert_eq!(
            agy.launch_command_for_bin("agy"),
            "/bin/zsh -ilc \"'agy' '--dangerously-skip-permissions' '--continue' || 'agy' '--dangerously-skip-permissions'; exec /bin/zsh -il\""
        );
        assert_eq!(
            agy.launch_command_for_bin("it's/agy"),
            "/bin/zsh -ilc \"'it'\\''s/agy' '--dangerously-skip-permissions' '--continue' || 'it'\\''s/agy' '--dangerously-skip-permissions'; exec /bin/zsh -il\""
        );

        let plain_shell = CliSpec {
            id: "zsh".into(),
            name: "Shell".into(),
            bin: "/bin/zsh".into(),
            args: vec!["-l".into()],
            continue_args: Vec::new(),
            accent: "#88cc88".into(),
        };
        assert_eq!(
            plain_shell.launch_command_for_bin("/bin/zsh"),
            "/bin/zsh -ilc \"'/bin/zsh' '-l'; exec /bin/zsh -il\""
        );
    }

    #[test]
    fn drawer_config_json_round_trips_custom_clis_and_tabs() {
        let custom = r##"{
            "clis": [
                {
                    "id": "codex",
                    "name": "Codex",
                    "bin": "codex",
                    "args": ["--full-auto"],
                    "continue_args": ["resume", "--last"],
                    "accent": "#4dd2b8"
                },
                {
                    "id": "zsh",
                    "name": "Zsh",
                    "bin": "/bin/zsh",
                    "args": [],
                    "continue_args": [],
                    "accent": "not-a-color"
                }
            ],
            "tabs": [
                { "label": "FX", "dir": "~/fx", "cli": "codex" },
                { "label": "Shell", "dir": "~/tmp", "cli": "missing-cli" }
            ]
        }"##;
        let parsed = DrawerConfig::from_json(custom).expect("valid custom json");
        assert_eq!(parsed.clis.len(), 2);
        assert_eq!(parsed.clis[0].id, "codex");
        assert_eq!(parsed.clis[0].args, vec!["--full-auto"]);
        assert_eq!(parsed.clis[0].continue_args, vec!["resume", "--last"]);
        assert_eq!(parsed.clis[1].accent, "#73b8f5"); // invalid hex falls back cleanly
        assert_eq!(parsed.tabs.len(), 2);
        assert_eq!(parsed.tabs[0].cli, "codex");
        assert_eq!(parsed.tabs[1].cli, "codex"); // unknown cli falls back to first cli

        let reserialized = parsed.to_json();
        let reparsed = DrawerConfig::from_json(&reserialized).expect("round-trip");
        assert_eq!(parsed, reparsed);
    }
}
