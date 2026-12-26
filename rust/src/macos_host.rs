//! Native host facts used by the recovered broker/endpoint serializers.
//! No original client library is linked; identifiers are never logged here.
use crate::{Error, Result};
use std::{
    ffi::{CStr, CString, c_char, c_int, c_long, c_void},
    net::IpAddr,
};

unsafe extern "C" {
    fn sysctlbyname(
        name: *const c_char,
        old: *mut c_void,
        len: *mut usize,
        new: *mut c_void,
        newlen: usize,
    ) -> c_int;
    fn sysconf(name: c_int) -> c_long;
    fn gethostname(name: *mut c_char, length: usize) -> c_int;
    fn getifaddrs(addresses: *mut *mut IfAddr) -> c_int;
    fn freeifaddrs(addresses: *mut IfAddr);
    fn mach_host_self() -> u32;
    fn host_statistics(host: u32, flavor: c_int, info: *mut c_int, count: *mut u32) -> c_int;
    fn mach_port_deallocate(task: u32, name: u32) -> c_int;
    static mach_task_self_: u32;
}
#[repr(C)]
struct IfAddr {
    next: *mut IfAddr,
    name: *const c_char,
    flags: u32,
    address: *const u8,
    netmask: *const u8,
    destination: *const u8,
    data: *mut c_void,
}
fn system_string(name: &str) -> Result<String> {
    let key = CString::new(name).map_err(|_| Error::Invalid("invalid host property"))?;
    let mut buffer = [0u8; 512];
    let mut length = buffer.len();
    if unsafe {
        sysctlbyname(
            key.as_ptr(),
            buffer.as_mut_ptr().cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || length == 0
        || length > buffer.len()
    {
        return Err(Error::Invalid("cannot read native host information"));
    }
    let end = buffer[..length]
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(length);
    String::from_utf8(buffer[..end].to_vec())
        .map_err(|_| Error::Invalid("invalid native host information"))
}
pub fn hostname() -> String {
    let mut bytes = [0u8; 256];
    if unsafe { gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return "localhost".into();
    }
    let length = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..length]).into_owned()
}
fn product_version() -> Result<(String, u32)> {
    let raw = system_string("kern.osproductversion")?;
    let numbers = raw
        .split('.')
        .map(str::parse::<u32>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::Invalid("invalid macOS version"))?;
    if numbers.is_empty() || numbers.len() > 3 {
        return Err(Error::Invalid("invalid macOS version"));
    }
    let major = numbers[0];
    let minor = *numbers.get(1).unwrap_or(&0);
    let patch = *numbers.get(2).unwrap_or(&0);
    Ok((
        if patch == 0 {
            format!("{major}.{minor}")
        } else {
            format!("{major}.{minor}.{patch}")
        },
        major,
    ))
}
pub fn broker_platform() -> Result<String> {
    let (version, major) = product_version()?;
    let marketing = match major {
        11 => "Big Sur",
        12 => "Monterey",
        13 => "Ventura",
        14 => "Sonoma",
        15 => "Sequoia",
        26 => "Tahoe",
        _ => "",
    };
    let pretty = if marketing.is_empty() {
        format!("macOS {version}")
    } else {
        format!("macOS {version} ({marketing})")
    };
    Ok(format!(
        "{pretty} ({}) {} {} arm64",
        system_string("kern.osversion")?,
        system_string("kern.ostype")?.to_ascii_lowercase(),
        system_string("kern.osrelease")?
    ))
}
pub fn endpoint_os_description() -> Result<String> {
    // Core 0x513b4 uses mac_utils::osVersion + osBuild, not QSysInfo pretty name.
    Ok(format!(
        "{} {} (macOS)",
        system_string("kern.osproductversion")?,
        system_string("kern.osversion")?
    ))
}
pub fn processor_count() -> Result<u32> {
    let count = unsafe { sysconf(0x39) };
    u32::try_from(count)
        .ok()
        .filter(|n| *n > 0 && *n <= 4096)
        .ok_or(Error::Invalid("cannot read processor count"))
}
pub fn endpoint_free_memory_mib() -> u32 {
    // Despite its name, native tera_util_get_physical_memory (0x5153c)
    // serializes rounded free_count * page_size MiB, not total physical RAM.
    let mut pagesize = 0u32;
    let mut length = std::mem::size_of::<u32>();
    let key = c"hw.pagesize";
    if unsafe {
        sysctlbyname(
            key.as_ptr(),
            (&mut pagesize as *mut u32).cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return 0;
    }
    let mut info = [0i32; 15];
    let mut count = 15;
    let host = unsafe { mach_host_self() };
    let status = unsafe { host_statistics(host, 2, info.as_mut_ptr(), &mut count) };
    unsafe {
        mach_port_deallocate(mach_task_self_, host);
    }
    if status != 0 || count == 0 {
        return 0;
    }
    let mib = f64::from(info[0] as u32) * f64::from(pagesize) / 1048576.0;
    (mib + 0.5) as u32
}
pub fn local_mac(ip: IpAddr) -> [u8; 6] {
    if ip.is_loopback() {
        return [0; 6];
    }
    let mut head = std::ptr::null_mut();
    if unsafe { getifaddrs(&mut head) } != 0 {
        return [0; 6];
    }
    let result = unsafe {
        let mut cursor = head;
        let mut name = None;
        for _ in 0..1024 {
            let Some(entry) = cursor.as_ref() else {
                break;
            };
            if !entry.address.is_null() && !entry.name.is_null() {
                let length = *entry.address as usize;
                let family = *entry.address.add(1);
                let matches = match ip {
                    IpAddr::V4(ip) if family == 2 && length >= 8 => {
                        std::slice::from_raw_parts(entry.address.add(4), 4) == ip.octets()
                    }
                    IpAddr::V6(ip) if family == 30 && length >= 24 => {
                        std::slice::from_raw_parts(entry.address.add(8), 16) == ip.octets()
                    }
                    _ => false,
                };
                if matches {
                    name = Some(CStr::from_ptr(entry.name).to_bytes().to_vec());
                    break;
                }
            }
            cursor = entry.next;
        }
        let mut mac = [0u8; 6];
        cursor = head;
        if let Some(name) = name {
            for _ in 0..1024 {
                let Some(entry) = cursor.as_ref() else {
                    break;
                };
                if !entry.address.is_null()
                    && !entry.name.is_null()
                    && CStr::from_ptr(entry.name).to_bytes() == name
                {
                    let length = *entry.address as usize;
                    if length >= 8 && *entry.address.add(1) == 18 {
                        let name_length = *entry.address.add(5) as usize;
                        if *entry.address.add(6) == 6 && length >= 8 + name_length + 6 {
                            mac.copy_from_slice(std::slice::from_raw_parts(
                                entry.address.add(8 + name_length),
                                6,
                            ));
                            break;
                        }
                    }
                }
                cursor = entry.next;
            }
        }
        mac
    };
    unsafe { freeifaddrs(head) };
    result
}
pub fn mac_text(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}
// BrokerClient get_timezone_windows (0x6c208) reads the system IANA name and
// maps through its embedded CLDR table (lookup 0x6c7d4). This is the framework
// default; a nonempty application override takes precedence in the original.
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFTimeZoneCopySystem() -> *const c_void;
    fn CFTimeZoneGetName(zone: *const c_void) -> *const c_void;
    fn CFStringGetCString(
        string: *const c_void,
        buffer: *mut c_char,
        size: isize,
        encoding: u32,
    ) -> u8;
    fn CFRelease(object: *mut c_void);
    fn CFStringCreateWithCString(
        allocator: *const c_void,
        text: *const c_char,
        encoding: u32,
    ) -> *mut c_void;
    fn CFGetTypeID(object: *const c_void) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFArrayGetTypeID() -> usize;
    fn CFPreferencesCopyAppValue(key: *const c_void, application: *const c_void) -> *mut c_void;
    fn CFLocaleCopyPreferredLanguages() -> *mut c_void;
    fn CFArrayGetCount(array: *const c_void) -> isize;
    fn CFArrayGetValueAtIndex(array: *const c_void, index: isize) -> *const c_void;
    fn CFLocaleCopyCurrent() -> *mut c_void;
    fn CFLocaleGetIdentifier(locale: *const c_void) -> *const c_void;
}
struct CfOwned(*mut c_void);
impl Drop for CfOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) };
        }
    }
}
fn cf_text(value: *const c_void) -> Option<String> {
    if value.is_null() || unsafe { CFGetTypeID(value) != CFStringGetTypeID() } {
        return None;
    }
    let mut bytes = [0u8; 512];
    if unsafe {
        CFStringGetCString(
            value,
            bytes.as_mut_ptr().cast(),
            bytes.len() as isize,
            0x08000100,
        )
    } == 0
    {
        return None;
    }
    CStr::from_bytes_until_nul(&bytes)
        .ok()?
        .to_str()
        .ok()
        .map(str::to_owned)
}
pub fn broker_locale() -> String {
    // Native user/system QSettings: Teradici / Teradici PCoIP Client,
    // language_ui. Read the effective preference without changing either store.
    let key = CfOwned(unsafe {
        CFStringCreateWithCString(std::ptr::null(), c"language_ui".as_ptr(), 0x08000100)
    });
    let domain = CfOwned(unsafe {
        CFStringCreateWithCString(
            std::ptr::null(),
            c"com.teradici.Teradici PCoIP Client".as_ptr(),
            0x08000100,
        )
    });
    let setting = if key.0.is_null() || domain.0.is_null() {
        None
    } else {
        let value = CfOwned(unsafe { CFPreferencesCopyAppValue(key.0, domain.0) });
        cf_text(value.0)
    };
    if let Some(setting) = setting.filter(|value| !value.is_empty()) {
        if let Some(locale) = crate::broker_locale::configured(&setting) {
            return locale.into();
        }
        let current = CfOwned(unsafe { CFLocaleCopyCurrent() });
        return if current.0.is_null() {
            "en_US".into()
        } else {
            crate::broker_locale::system(
                &cf_text(unsafe { CFLocaleGetIdentifier(current.0) }).unwrap_or_default(),
            )
        };
    }
    let languages = CfOwned(unsafe { CFLocaleCopyPreferredLanguages() });
    let first = if !languages.0.is_null()
        && unsafe {
            CFGetTypeID(languages.0) == CFArrayGetTypeID() && CFArrayGetCount(languages.0) > 0
        } {
        cf_text(unsafe { CFArrayGetValueAtIndex(languages.0, 0) }).unwrap_or_default()
    } else {
        String::new()
    };
    crate::broker_locale::preferred(&first).into()
}
#[repr(C)]
struct NativeTime {
    seconds: c_int,
    minutes: c_int,
    hours: c_int,
    day: c_int,
    month: c_int,
    year: c_int,
    weekday: c_int,
    yearday: c_int,
    daylight: c_int,
    offset: c_long,
    zone: *const c_char,
}
unsafe extern "C" {
    fn time(now: *mut i64) -> i64;
    fn localtime_r(now: *const i64, value: *mut NativeTime) -> *mut NativeTime;
    fn gmtime_r(now: *const i64, value: *mut NativeTime) -> *mut NativeTime;
    fn mktime(value: *mut NativeTime) -> i64;
}
fn mapped_windows_timezone(iana: &str) -> Option<&'static str> {
    include_str!("../../native/windows-timezones.tsv")
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find_map(|(name, windows)| (name == iana).then_some(windows))
}
pub fn windows_timezone() -> String {
    let zone = unsafe { CFTimeZoneCopySystem() };
    if zone.is_null() {
        return String::new();
    }
    let name = unsafe { CFTimeZoneGetName(zone) };
    let mut bytes = [0u8; 1024];
    let converted = !name.is_null()
        && unsafe {
            CFStringGetCString(
                name,
                bytes.as_mut_ptr().cast(),
                bytes.len() as isize,
                0x08000100,
            )
        } != 0;
    unsafe { CFRelease(zone.cast_mut()) };
    let length = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    let iana = if converted {
        std::str::from_utf8(&bytes[..length]).unwrap_or("")
    } else {
        ""
    };
    if iana.is_empty() {
        return String::new();
    }
    if let Some(windows) = mapped_windows_timezone(iana) {
        return windows.into();
    }
    // Match the original general-zone fallback, including its reversed Etc/GMT
    // sign and unpadded minute field. mktime(gmtime(now)) intentionally follows
    // the original behavior instead of inventing a DST-adjusted offset.
    let mut now = 0;
    unsafe { time(&mut now) };
    let mut local_storage = std::mem::MaybeUninit::<NativeTime>::uninit();
    let local = unsafe { localtime_r(&now, local_storage.as_mut_ptr()) };
    if local.is_null() {
        return String::new();
    }
    let local_epoch = unsafe { mktime(local) };
    let mut utc_storage = std::mem::MaybeUninit::<NativeTime>::uninit();
    let utc = unsafe { gmtime_r(&now, utc_storage.as_mut_ptr()) };
    if utc.is_null() {
        return String::new();
    }
    let utc_epoch = unsafe { mktime(utc) };
    let difference = utc_epoch.saturating_sub(local_epoch);
    let mut general = String::from("Etc/GMT");
    if difference != 0 {
        if difference > 0 {
            general.push('+');
        }
        general.push_str(&(difference / 3600).to_string());
        let minutes = difference.unsigned_abs() % 3600 / 60;
        if minutes > 0 {
            general.push(':');
            general.push_str(&minutes.to_string());
        }
    }
    mapped_windows_timezone(&general).unwrap_or("").into()
}
