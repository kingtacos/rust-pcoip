//! Keyboard ▸ Unlock Workstation Automatically (artist 2026-10-16).
//!
//! The protocol never says the workstation's desktop is locked (WORKSTATION.md), so
//! the client recognises the lock screen from what it receives, using a profile
//! learned once (Keyboard ▸ Learn Lock Screen, with the lock screen showing and the
//! pointer over the password box):
//! - the picture: a 32-wide grey grid of display 1 matching the learned lock screen;
//! - the cursors: since that picture arrived, only cursor images seen on the lock
//!   screen (an application's own cursor means the desktop is in front);
//! - the password box: pointing at it brings the learned text cursor.
//! It only acts when the artist is there (input in the window, or just connected),
//! once per lock, and stops for good on any surprise (no retries: a wrong password
//! repeated could lock the account). The password is the one used to sign in,
//! held in memory for the session only while the option is on.
use std::time::{Duration, Instant};

/// The sign-in password, kept for the session only while the option is on
/// (`gui_session` sets it after the broker accepted it); wiped on drop.
pub static PASSWORD: std::sync::Mutex<Option<zeroize::Zeroizing<String>>> = std::sync::Mutex::new(None);

/// The menu option's file (`MenuToggle` "auto-unlock"): read at sign-in, before the desktop opens.
pub fn option_on() -> bool {
    std::env::var_os("HOME")
        .map(|home| std::path::Path::new(&home).join("Library/Application Support/Rust PCoIP/auto-unlock"))
        .and_then(|path| std::fs::read_to_string(path).ok())
        .is_some_and(|value| value.trim() == "on")
}

pub fn have_password() -> bool {
    PASSWORD.lock().is_ok_and(|password| password.is_some())
}

/// Set while the client itself drives the pointer and keys (not the artist).
pub static AUTOMATING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
/// Milliseconds after BASE of the artist's last input (0: none yet).
static LAST_INPUT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Input handed to the session (`desktop::emit`).
pub fn input_sent() {
    if !AUTOMATING.load(std::sync::atomic::Ordering::Relaxed) {
        let base = *BASE.get_or_init(Instant::now);
        LAST_INPUT.store(base.elapsed().as_millis() as u64 + 1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The artist used the window within `PRESENT`, or the session opened within it.
pub fn present(opened: Instant) -> bool {
    let base = *BASE.get_or_init(Instant::now);
    let last = LAST_INPUT.load(std::sync::atomic::Ordering::Relaxed);
    let recent_input = last != 0 && base.elapsed().as_millis() as u64 + 1 - last <= PRESENT.as_millis() as u64;
    recent_input || opened.elapsed() <= PRESENT
}

pub const GRID_WIDTH: usize = 32;
/// How recently the artist must have used the window (or connected) to count as there.
pub const PRESENT: Duration = Duration::from_secs(10);
const POINT_TIMEOUT: Duration = Duration::from_secs(3);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(8);

/// Grey 32-wide grid of a picture: (width, height, values).
pub fn grey_grid(frame: &crate::video::Frame) -> (usize, usize, Vec<u8>) {
    let (width, height, pixels) = frame.thumbnail(GRID_WIDTH);
    let grey = pixels
        .iter()
        .map(|&pixel| {
            let (r, g, b) = ((pixel >> 16) & 0xff, (pixel >> 8) & 0xff, pixel & 0xff);
            ((r * 77 + g * 150 + b * 29) >> 8) as u8
        })
        .collect();
    (width, height, grey)
}

/// Two grids of the same size match when at least 85 % of their cells are within
/// 16 grey levels (the clock, the date and the prompt change).
pub fn similar(a: &[u8], b: &[u8]) -> bool {
    !a.is_empty() && a.len() == b.len() && a.iter().zip(b).filter(|(x, y)| x.abs_diff(**y) <= 16).count() * 100 >= a.len() * 85
}

/// The learned lock screen.
#[derive(Clone, Debug, PartialEq)]
pub struct Profile {
    pub width: usize,
    pub height: usize,
    pub grid: Vec<u8>,
    /// Cursor images (`CursorShape::fingerprint`) the lock screen shows.
    pub lock_cursors: Vec<u64>,
    /// The cursor over the password box.
    pub field_cursor: u64,
    /// Where the password box is, as a fraction of display 1.
    pub field: (f32, f32),
}
impl Profile {
    fn path() -> Option<std::path::PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(std::path::Path::new(&home).join("Library/Application Support/Rust PCoIP/lock-screen"))
    }
    pub fn encode(&self) -> String {
        let hex = |values: &[u64]| values.iter().map(|value| format!("{value:016x}")).collect::<Vec<_>>().join(" ");
        format!(
            "grid {} {} {}\nlock_cursors {}\nfield_cursor {:016x}\nfield {} {}\n",
            self.width,
            self.height,
            self.grid.iter().map(|value| format!("{value:02x}")).collect::<String>(),
            hex(&self.lock_cursors),
            self.field_cursor,
            self.field.0,
            self.field.1
        )
    }
    pub fn decode(text: &str) -> Option<Self> {
        let mut lines = text.lines().map(|line| line.split_whitespace().collect::<Vec<_>>());
        let grid = lines.next()?;
        let (width, height): (usize, usize) = (grid.get(1)?.parse().ok()?, grid.get(2)?.parse().ok()?);
        let cells = grid.get(3)?;
        let grid: Vec<u8> = (0..cells.len() / 2)
            .map(|index| u8::from_str_radix(&cells[index * 2..index * 2 + 2], 16).ok())
            .collect::<Option<_>>()?;
        let cursors = lines.next()?;
        let lock_cursors = cursors.iter().skip(1).map(|value| u64::from_str_radix(value, 16).ok()).collect::<Option<_>>()?;
        let field_cursor = u64::from_str_radix(lines.next()?.get(1)?, 16).ok()?;
        let field = lines.next()?;
        let field: (f32, f32) = (field.get(1)?.parse().ok()?, field.get(2)?.parse().ok()?);
        (grid.len() == width * height && width > 0 && (0.0..=1.0).contains(&field.0) && (0.0..=1.0).contains(&field.1))
            .then_some(Self { width, height, grid, lock_cursors, field_cursor, field })
    }
    pub fn load() -> Option<Self> {
        Self::decode(&std::fs::read_to_string(Self::path()?).ok()?)
    }
    pub fn save(&self) -> bool {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let Some(path) = Self::path() else { return false };
        let _ = path.parent().map(std::fs::create_dir_all);
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .and_then(|mut file| file.write_all(self.encode().as_bytes()))
            .is_ok()
    }
    fn matches(&self, width: usize, height: usize, grid: &[u8]) -> bool {
        (width, height) == (self.width, self.height) && similar(grid, &self.grid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase {
    Watching,
    /// The lock screen is showing.
    Locked,
    /// The pointer was sent to the password box; waiting for its cursor.
    Pointing(Instant),
    /// The password was typed; waiting for the desktop.
    Verifying(Instant),
    /// An attempt went wrong: nothing more until the desktop is back.
    Stopped,
}

#[derive(Debug, PartialEq)]
pub enum Action {
    None,
    /// Move the pointer to this fraction of display 1.
    Point(f32, f32),
    /// Click where the pointer is, clear the box and type the password and Return.
    Type,
    /// Tell the artist.
    Report(&'static str),
}

pub struct LockWatch {
    pub profile: Option<Profile>,
    phase: Phase,
    /// Display 1's latest grid.
    grid: Option<(usize, usize, Vec<u8>)>,
    /// Cursor images since the last whole-screen change, and the current one.
    cursors_since_change: Vec<u64>,
    cursor: Option<u64>,
    /// An application's cursor arrived after the lock screen did.
    app_cursor: bool,
}
impl LockWatch {
    pub fn new(profile: Option<Profile>) -> Self {
        Self { profile, phase: Phase::Watching, grid: None, cursors_since_change: Vec::new(), cursor: None, app_cursor: false }
    }
    pub fn busy(&self) -> bool {
        matches!(self.phase, Phase::Pointing(_) | Phase::Verifying(_))
    }
    /// A new picture on display 1.
    pub fn picture(&mut self, width: usize, height: usize, grid: Vec<u8>) {
        let whole = match &self.grid {
            Some((w, h, previous)) if (*w, *h) == (width, height) => {
                previous.iter().zip(&grid).filter(|(a, b)| a.abs_diff(**b) > 8).count() * 10 >= grid.len() * 9
            }
            _ => true,
        };
        // Cursors from before the change belong to what was showing then.
        if whole {
            self.cursors_since_change.clear();
        }
        let lock = self.profile.as_ref().is_some_and(|profile| profile.matches(width, height, &grid));
        match self.phase {
            Phase::Watching if lock && whole => {
                self.phase = Phase::Locked;
                self.app_cursor = false;
            }
            // The desktop is back (unlocked here or by hand).
            Phase::Locked | Phase::Stopped if !lock && whole => self.phase = Phase::Watching,
            _ => {}
        }
        self.grid = Some((width, height, grid));
    }
    /// A new cursor image (its fingerprint).
    pub fn cursor(&mut self, id: u64) {
        self.cursor = Some(id);
        if !self.cursors_since_change.contains(&id) {
            self.cursors_since_change.push(id);
        }
        if self.profile.as_ref().is_some_and(|profile| !profile.lock_cursors.contains(&id)) {
            self.app_cursor = true;
        }
    }
    /// Learn the lock screen showing now, the pointer being over the password box at `field`.
    pub fn learn(&mut self, field: (f32, f32)) -> Result<Profile, &'static str> {
        let (width, height, grid) = self.grid.clone().ok_or("No picture yet.")?;
        let field_cursor = self.cursor.ok_or("No cursor yet: move the pointer over the password box.")?;
        let mut lock_cursors = self.cursors_since_change.clone();
        if !lock_cursors.contains(&field_cursor) {
            lock_cursors.push(field_cursor);
        }
        let profile = Profile { width, height, grid, lock_cursors, field_cursor, field };
        self.profile = Some(profile.clone());
        self.phase = Phase::Locked;
        self.app_cursor = false;
        Ok(profile)
    }
    /// Once a window pass. `present`: the artist used the window or connected
    /// within `PRESENT`; `armed`: the option is on and a password is held.
    pub fn step(&mut self, now: Instant, present: bool, armed: bool) -> Action {
        let Some(profile) = &self.profile else { return Action::None };
        match self.phase {
            Phase::Locked if armed && present => {
                let confirmed = self
                    .grid
                    .as_ref()
                    .is_some_and(|(w, h, grid)| profile.matches(*w, *h, grid))
                    && !self.app_cursor;
                if !confirmed {
                    return Action::None;
                }
                self.phase = Phase::Pointing(now);
                Action::Point(profile.field.0, profile.field.1)
            }
            Phase::Pointing(since) => {
                if self.app_cursor {
                    self.phase = Phase::Stopped;
                    Action::Report("Automatic unlock stopped: the desktop doesn't look locked.")
                } else if self.cursor == Some(profile.field_cursor) {
                    self.phase = Phase::Verifying(now);
                    Action::Type
                } else if now.duration_since(since) > POINT_TIMEOUT {
                    self.phase = Phase::Stopped;
                    Action::Report("Automatic unlock stopped: the password box didn't respond. Unlock by hand.")
                } else {
                    Action::None
                }
            }
            Phase::Verifying(since) => {
                let lock = self.grid.as_ref().is_some_and(|(w, h, grid)| profile.matches(*w, *h, grid));
                if self.app_cursor || !lock {
                    self.phase = Phase::Watching;
                    Action::Report("Workstation unlocked.")
                } else if now.duration_since(since) > VERIFY_TIMEOUT {
                    self.phase = Phase::Stopped;
                    Action::Report("Automatic unlock failed: unlock by hand (it won't try again until then).")
                } else {
                    Action::None
                }
            }
            _ => Action::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK_ARROW: u64 = 0xd2eb_50cf_1ff9_5608;
    const LOCK_IBEAM: u64 = 0xd472_ec66_5f6a_7a34;
    const APP_ARROW: u64 = 0xea14_e467_d861_9fec;

    fn lock_grid() -> Vec<u8> {
        (0..32 * 17).map(|index| 40 + (index % 7) as u8).collect()
    }
    fn desktop_grid() -> Vec<u8> {
        (0..32 * 17).map(|index| 60 + (index % 90) as u8).collect()
    }
    fn learned() -> LockWatch {
        let mut watch = LockWatch::new(None);
        watch.picture(32, 17, desktop_grid());
        watch.cursor(APP_ARROW);
        watch.picture(32, 17, vec![0; 32 * 17]); // blackout
        watch.picture(32, 17, lock_grid()); // woken
        watch.cursor(LOCK_ARROW);
        watch.cursor(LOCK_IBEAM);
        watch.learn((0.5, 0.55)).unwrap();
        watch.picture(32, 17, desktop_grid()); // unlocked by hand
        watch.cursor(APP_ARROW);
        watch
    }

    #[test]
    fn learning_keeps_the_lock_screen_its_cursors_and_the_password_box() {
        let profile = learned().profile.unwrap();
        assert!(similar(&profile.grid, &lock_grid()));
        assert!(profile.lock_cursors.contains(&LOCK_ARROW) && profile.lock_cursors.contains(&LOCK_IBEAM));
        assert!(!profile.lock_cursors.contains(&APP_ARROW));
        assert_eq!(profile.field_cursor, LOCK_IBEAM);
        assert_eq!(Profile::decode(&profile.encode()), Some(profile));
    }

    #[test]
    fn unlocks_only_when_present_then_types_once_the_box_answers() {
        let mut watch = learned();
        let now = Instant::now();
        watch.picture(32, 17, lock_grid());
        watch.cursor(LOCK_ARROW);
        // Locked but nobody there, or the option off: nothing.
        assert_eq!(watch.step(now, false, true), Action::None);
        assert_eq!(watch.step(now, true, false), Action::None);
        // There: point at the box; type only once its cursor shows.
        assert_eq!(watch.step(now, true, true), Action::Point(0.5, 0.55));
        assert_eq!(watch.step(now, true, true), Action::None);
        watch.cursor(LOCK_IBEAM);
        assert_eq!(watch.step(now, true, true), Action::Type);
        // The desktop comes back.
        watch.cursor(APP_ARROW);
        assert_eq!(watch.step(now, true, true), Action::Report("Workstation unlocked."));
    }

    #[test]
    fn an_application_cursor_means_not_locked() {
        let mut watch = learned();
        let now = Instant::now();
        // A dark desktop that happens to look like the lock screen, with an app in front.
        watch.picture(32, 17, lock_grid());
        watch.cursor(APP_ARROW);
        assert_eq!(watch.step(now, true, true), Action::None);
    }

    #[test]
    fn a_silent_password_box_or_a_failed_password_stops_until_unlocked_by_hand() {
        let mut watch = learned();
        let start = Instant::now();
        watch.picture(32, 17, lock_grid());
        assert_eq!(watch.step(start, true, true), Action::Point(0.5, 0.55));
        assert!(matches!(watch.step(start + Duration::from_secs(4), true, true), Action::Report(_)));
        assert_eq!(watch.step(start + Duration::from_secs(5), true, true), Action::None);
        // Unlocked by hand, then locked again: it may try once more.
        watch.picture(32, 17, desktop_grid());
        watch.cursor(APP_ARROW);
        watch.picture(32, 17, lock_grid());
        watch.cursor(LOCK_ARROW);
        assert_eq!(watch.step(start, true, true), Action::Point(0.5, 0.55));
        watch.cursor(LOCK_IBEAM);
        assert_eq!(watch.step(start, true, true), Action::Type);
        // Still the lock screen 8 s later: a wrong password; stop, no retry.
        assert!(matches!(watch.step(start + Duration::from_secs(9), true, true), Action::Report(_)));
        assert_eq!(watch.step(start + Duration::from_secs(10), true, true), Action::None);
    }
}
