//! `PCOIP_TRACE=1`: a timestamped record of what the client observes from the
//! server, for finding signals the protocol never states (2026-10-16: whether
//! the workstation's desktop is locked; WORKSTATION.md). One file per desktop
//! process, `~/Library/Logs/Rust PCoIP/trace-<unix seconds>.log` (or
//! `PCOIP_LOG_DIR`), owner-only. Nothing is written without the variable.
//! Pictures are reduced to a 32-wide grey grid; input is counted, never
//! recorded (no keys, no text). Each distinct remote cursor image is saved once
//! as `cursors/<fingerprint>.png` beside the trace (artist 2026-10-16), to tell
//! which theme or app a cursor comes from.
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

static FILE: OnceLock<Option<Mutex<std::fs::File>>> = OnceLock::new();
static INPUTS: AtomicU64 = AtomicU64::new(0);
static LAST_INPUT_MS: AtomicU64 = AtomicU64::new(0);
/// Per display: the previous picture's grey grid.
static GRIDS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
const GRID_WIDTH: usize = 32;

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_millis() as u64)
}

fn directory() -> Option<std::path::PathBuf> {
    match (std::env::var_os("PCOIP_LOG_DIR"), std::env::var_os("HOME")) {
        (Some(directory), _) => Some(std::path::PathBuf::from(directory)),
        (None, Some(home)) => Some(std::path::Path::new(&home).join("Library/Logs/Rust PCoIP")),
        (None, None) => None,
    }
}

fn file() -> Option<&'static Mutex<std::fs::File>> {
    FILE.get_or_init(|| {
        if std::env::var("PCOIP_TRACE").ok().as_deref() != Some("1") {
            return None;
        }
        let directory = directory()?;
        std::fs::create_dir_all(&directory).ok()?;
        use std::os::unix::fs::OpenOptionsExt;
        let path = directory.join(format!("trace-{}.log", now_ms() / 1000));
        let file = std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(path).ok()?;
        Some(Mutex::new(file))
    })
    .as_ref()
}

pub fn enabled() -> bool {
    file().is_some()
}

/// One line: `<unix ms> <kind> <detail>`.
pub fn event(kind: &str, detail: std::fmt::Arguments) {
    if let Some(file) = file()
        && let Ok(mut file) = file.lock()
    {
        let _ = writeln!(file, "{} {kind} {detail}", now_ms());
    }
}

/// Input handed to the session (counted; see `seconds`).
pub fn input() {
    if enabled() {
        INPUTS.fetch_add(1, Ordering::Relaxed);
        LAST_INPUT_MS.store(now_ms(), Ordering::Relaxed);
    }
}

/// Once a second from the window loop: input sent in the last second and
/// seconds since the last input.
pub fn second() {
    if !enabled() {
        return;
    }
    static NEXT_MS: AtomicU64 = AtomicU64::new(0);
    let now = now_ms();
    if now < NEXT_MS.load(Ordering::Relaxed) {
        return;
    }
    NEXT_MS.store(now + 1000, Ordering::Relaxed);
    let last = LAST_INPUT_MS.load(Ordering::Relaxed);
    let idle = if last == 0 { -1.0 } else { (now - last) as f64 / 1000.0 };
    event("second", format_args!("inputs={} idle_s={idle:.1}", INPUTS.swap(0, Ordering::Relaxed)));
}

/// A new picture on `display`: how much of a 32-wide grey grid changed since
/// its last picture, and its mean brightness.
pub fn picture(display: usize, frame: &crate::video::Frame) {
    if !enabled() {
        return;
    }
    let (width, height, pixels) = frame.thumbnail(GRID_WIDTH);
    let grey: Vec<u8> = pixels
        .iter()
        .map(|&pixel| {
            let (r, g, b) = ((pixel >> 16) & 0xff, (pixel >> 8) & 0xff, pixel & 0xff);
            ((r * 77 + g * 150 + b * 29) >> 8) as u8
        })
        .collect();
    let mean = grey.iter().map(|&value| u32::from(value)).sum::<u32>() / grey.len().max(1) as u32;
    let Ok(mut grids) = GRIDS.lock() else { return };
    if grids.len() <= display {
        grids.resize(display + 1, Vec::new());
    }
    let previous = std::mem::replace(&mut grids[display], grey);
    let current = &grids[display];
    let changed = if previous.len() == current.len() {
        previous.iter().zip(current).filter(|(a, b)| a.abs_diff(**b) > 8).count().to_string()
    } else {
        "all".into()
    };
    event(
        "picture",
        format_args!("d={display} {}x{} grid={width}x{height} changed={changed}/{} mean={mean}", frame.width, frame.height, current.len()),
    );
}

/// Save a remote cursor image once, as `cursors/<fingerprint>.png`.
pub fn cursor_image(shape: &crate::cursor_overlay::CursorShape) {
    if !enabled() || shape.width == 0 || shape.height == 0 || shape.pixels.len() != shape.width * shape.height {
        return;
    }
    let Some(folder) = directory().map(|directory| directory.join("cursors")) else { return };
    let path = folder.join(format!("{:016x}.png", shape.fingerprint()));
    if path.exists() || std::fs::create_dir_all(&folder).is_err() {
        return;
    }
    let rgba: Vec<u8> = shape
        .pixels
        .iter()
        .flat_map(|&pixel| [(pixel >> 16) as u8, (pixel >> 8) as u8, pixel as u8, (pixel >> 24) as u8])
        .collect();
    let _ = std::fs::write(path, png(shape.width as u32, shape.height as u32, &rgba));
}

/// An uncompressed RGBA PNG (stored deflate blocks); for small images only.
pub fn png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    fn crc(bytes: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
            }
        }
        !crc
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend((data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend(kind);
        out.extend(data);
        let check = crc(&out[start..]);
        out.extend(check.to_be_bytes());
    }
    let row = width as usize * 4;
    let mut raw = Vec::with_capacity((row + 1) * height as usize);
    for line in rgba.chunks(row).take(height as usize) {
        raw.push(0);
        raw.extend(line);
    }
    let mut zlib = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = raw.chunks(65_535).collect();
    for (index, block) in blocks.iter().enumerate() {
        zlib.push(u8::from(index + 1 == blocks.len()));
        let length = block.len() as u16;
        zlib.extend(length.to_le_bytes());
        zlib.extend((!length).to_le_bytes());
        zlib.extend(*block);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in &raw {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    zlib.extend(((b << 16) | a).to_be_bytes());
    let mut header = Vec::with_capacity(13);
    header.extend(width.to_be_bytes());
    header.extend(height.to_be_bytes());
    header.extend([8, 6, 0, 0, 0]);
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    chunk(&mut out, b"IHDR", &header);
    chunk(&mut out, b"IDAT", &zlib);
    chunk(&mut out, b"IEND", &[]);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn png_has_a_valid_signature_header_and_end() {
        let image = super::png(2, 1, &[255, 0, 0, 255, 0, 0, 255, 128]);
        assert_eq!(&image[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&image[12..16], b"IHDR");
        assert_eq!(&image[image.len() - 8..image.len() - 4], b"IEND");
        assert_eq!(&image[image.len() - 4..], &0xae42_6082u32.to_be_bytes());   // IEND's fixed CRC
        if let Some(path) = std::env::var_os("PNG_CHECK_OUT") {
            std::fs::write(path, super::png(2, 1, &[255, 0, 0, 255, 0, 0, 255, 128])).unwrap();
        }
    }
}
