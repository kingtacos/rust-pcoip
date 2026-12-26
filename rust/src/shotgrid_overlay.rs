//! Loose integration with standalone `ShotGrid Dashboard.app` in `--overlay` mode.
//! Zero build or code coupling: locates the app bundle at runtime, spawns it
//! silently as a background accessory process when a desktop session opens,
//! toggles it via `NSDistributedNotificationCenter`, and shuts down only the
//! instance this process spawned when the session ends.

use std::ffi::{CStr, c_void};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

type Object = *mut c_void;

const BUNDLE_ID: &CStr = c"com.kingtacos.shotgrid-dashboard";
const NOTIFY_TOGGLE: &CStr = c"com.shotgriddashboard.toggleOverlay";
const NOTIFY_SHOW: &CStr = c"com.shotgriddashboard.showOverlay";
const NOTIFY_QUIT: &CStr = c"com.shotgriddashboard.quitOverlay";

static SPAWNED_PID: AtomicI32 = AtomicI32::new(0);

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const std::ffi::c_char) -> Object;
    fn sel_registerName(name: *const std::ffi::c_char) -> Object;
    fn objc_msgSend();
}

unsafe fn ns_string(text: &CStr) -> Object {
    let cls = unsafe { objc_getClass(c"NSString".as_ptr()) };
    let send: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { send(cls, sel_registerName(c"stringWithUTF8String:".as_ptr()), text.as_ptr()) }
}

fn is_running() -> bool {
    unsafe {
        let cls = objc_getClass(c"NSRunningApplication".as_ptr());
        if cls.is_null() {
            return false;
        }
        let find: unsafe extern "C" fn(Object, Object, Object) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let apps = find(
            cls,
            sel_registerName(c"runningApplicationsWithBundleIdentifier:".as_ptr()),
            ns_string(BUNDLE_ID),
        );
        if apps.is_null() {
            return false;
        }
        let count_fn: unsafe extern "C" fn(Object, Object) -> usize =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        count_fn(apps, sel_registerName(c"count".as_ptr())) > 0
    }
}

fn post_notification(name: &CStr) {
    unsafe {
        let cls = objc_getClass(c"NSDistributedNotificationCenter".as_ptr());
        if cls.is_null() {
            return;
        }
        let get_default: unsafe extern "C" fn(Object, Object) -> Object =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let center = get_default(cls, sel_registerName(c"defaultCenter".as_ptr()));
        if center.is_null() {
            return;
        }
        let post: unsafe extern "C" fn(Object, Object, Object, Object, Object, bool) =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        post(
            center,
            sel_registerName(c"postNotificationName:object:userInfo:deliverImmediately:".as_ptr()),
            ns_string(name),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            true,
        );
    }
}

fn resolve_executable(path: PathBuf) -> Option<PathBuf> {
    if path.is_file() {
        return Some(path);
    }
    let bin = path.join("Contents/MacOS/ShotGridDashboard");
    bin.is_file().then_some(bin)
}

fn find_executable() -> Option<PathBuf> {
    if let Some(custom) = std::env::var_os("RUST_PCOIP_SHOTGRID_APP")
        && let Some(exe) = resolve_executable(PathBuf::from(custom))
    {
        return Some(exe);
    }
    if let Some(exe) = resolve_executable(PathBuf::from("/Applications/ShotGrid Dashboard.app")) {
        return Some(exe);
    }
    if let Some(home) = std::env::var_os("HOME") {
        let dev_build = PathBuf::from(home)
            .join("Documents/Codex/ShotGrid-Dashboard/build/ShotGrid Dashboard.app");
        if let Some(exe) = resolve_executable(dev_build) {
            return Some(exe);
        }
    }
    None
}

/// Start `ShotGrid Dashboard.app --overlay` silently in the background if it is
/// installed and not already running. Returns `true` if a new process was spawned.
pub fn ensure_running() -> bool {
    if std::env::var("RUST_PCOIP_SHOTGRID_OVERLAY").is_ok_and(|v| v == "0") {
        return false;
    }
    if is_running() {
        return false;
    }
    let Some(exe) = find_executable() else {
        return false;
    };
    match Command::new(exe)
        .arg("--overlay")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => {
            SPAWNED_PID.store(child.id() as i32, Ordering::Release);
            true
        }
        Err(_) => false,
    }
}

/// Toggle the ShotGrid Dashboard overlay (launching it silently first if needed).
pub fn toggle() {
    if ensure_running() {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(600));
            post_notification(NOTIFY_SHOW);
        });
    } else {
        post_notification(NOTIFY_TOGGLE);
    }
}

/// Shut down the background `--overlay` instance if this process spawned it.
/// Standalone instances launched manually by the user are never touched.
pub fn shutdown() {
    if SPAWNED_PID.swap(0, Ordering::AcqRel) > 0 {
        post_notification(NOTIFY_QUIT);
    }
}
