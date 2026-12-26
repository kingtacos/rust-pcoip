//! Hide scroll and pan latency by moving the last picture locally (C4 in
//! IDEAS.md). While a scroll or middle-button drag is in progress, the pane
//! under the pointer is shifted by the motion the server has not shown yet;
//! each real frame replaces the prediction, so errors last one round trip.
//!
//! How far content moves per unit of input is learned from the real frames
//! (row/column brightness profiles of the pane that changed), so no per-app
//! knowledge is needed. Prediction only starts once a gesture of the same
//! kind has been measured, and only inside the measured pane.
use crate::video::{Frame, Luma};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub x: usize,
    pub y: usize,
    pub width: usize,
    pub height: usize,
}
impl Region {
    pub fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.x as f32
            && y >= self.y as f32
            && x < (self.x + self.width) as f32
            && y < (self.y + self.height) as f32
    }
}


/// The connected area of change around the pointer: 32-pixel tiles that
/// differ between the frames, flood-filled from the tile under the pointer.
/// Separates the pane being scrolled from unrelated changes elsewhere (a
/// clock, a blinking caret) that a plain bounding box would swallow.
pub fn changed_region_at(previous: &Frame, next: &Frame, pointer: (f32, f32)) -> Option<Region> {
    const TILE: usize = 32;
    if previous.width != next.width || previous.height != next.height {
        return None;
    }
    let (columns, rows) = (next.width.div_ceil(TILE), next.height.div_ceil(TILE));
    // Brightness views (pixels or a hardware surface's luma plane).
    let (before, after) = (previous.luma(), next.luma());
    let mut changed = vec![false; columns * rows];
    for ty in 0..rows {
        for tx in 0..columns {
            'tile: for y in (ty * TILE..((ty + 1) * TILE).min(next.height)).step_by(4) {
                for x in (tx * TILE..((tx + 1) * TILE).min(next.width)).step_by(4) {
                    if before.at(x, y) != after.at(x, y) {
                        changed[ty * columns + tx] = true;
                        break 'tile;
                    }
                }
            }
        }
    }
    if rows == 0 || columns == 0 {
        return None;
    }
    let (px, py) = (pointer.0.max(0.0) as usize / TILE, pointer.1.max(0.0) as usize / TILE);
    // Start from the pointer's tile, or a changed tile right next to it.
    let start = (py.saturating_sub(1)..=(py + 1).min(rows - 1))
        .flat_map(|y| (px.saturating_sub(1)..=(px + 1).min(columns - 1)).map(move |x| (x, y)))
        .filter(|&(x, y)| changed[y * columns + x])
        .min_by_key(|&(x, y)| x.abs_diff(px) + y.abs_diff(py))?;
    let mut seen = vec![false; columns * rows];
    let mut stack = vec![start];
    seen[start.1 * columns + start.0] = true;
    let (mut left, mut top, mut right, mut bottom) = (start.0, start.1, start.0, start.1);
    while let Some((x, y)) = stack.pop() {
        left = left.min(x);
        right = right.max(x);
        top = top.min(y);
        bottom = bottom.max(y);
        for (nx, ny) in [(x.wrapping_sub(1), y), (x + 1, y), (x, y.wrapping_sub(1)), (x, y + 1)] {
            if nx < columns && ny < rows && changed[ny * columns + nx] && !seen[ny * columns + nx] {
                seen[ny * columns + nx] = true;
                stack.push((nx, ny));
            }
        }
    }
    let x = left * TILE;
    let y = top * TILE;
    Some(Region {
        x,
        y,
        width: ((right + 1) * TILE).min(next.width) - x,
        height: ((bottom + 1) * TILE).min(next.height) - y,
    })
}

/// Mean absolute brightness difference between `next` and `previous`
/// shifted by (dx, dy), over sampled points of the region's overlap.
fn mismatch(previous: &Luma, next: &Luma, region: Region, dx: i32, dy: i32) -> Option<f64> {
    let (step_x, step_y) = ((region.width / 96).max(2), (region.height / 160).max(2));
    let (mut sum, mut count) = (0i64, 0i64);
    for y in (region.y..region.y + region.height).step_by(step_y) {
        let source_y = y as i32 - dy;
        if source_y < region.y as i32 || source_y >= (region.y + region.height) as i32 {
            continue;
        }
        for x in (region.x..region.x + region.width).step_by(step_x) {
            let source_x = x as i32 - dx;
            if source_x < region.x as i32 || source_x >= (region.x + region.width) as i32 {
                continue;
            }
            let a = next.at(x, y);
            let b = previous.at(source_x as usize, source_y as usize);
            sum += i64::from((a - b).abs());
            count += 1;
        }
    }
    // Too little overlap to judge.
    (count >= 64).then(|| sum as f64 / count as f64)
}

/// The best shift along one axis within `range` (the other axis fixed),
/// if it fits clearly better than no shift and than any shift a full line
/// away (repeating rows of text otherwise alias).
fn search_axis(
    previous: &Luma,
    next: &Luma,
    region: Region,
    vertical: bool,
    other: i32,
    range: std::ops::RangeInclusive<i32>,
) -> Option<i32> {
    let at = |shift: i32| {
        let (dx, dy) = if vertical { (other, shift) } else { (shift, other) };
        mismatch(previous, next, region, dx, dy)
    };
    let scores: Vec<(i32, f64)> = range.filter_map(|shift| at(shift).map(|e| (shift, e))).collect();
    let &(best, error) = scores.iter().min_by(|a, b| a.1.total_cmp(&b.1))?;
    let still = at(0).unwrap_or(f64::MAX);
    let runner_up = scores
        .iter()
        .filter(|(shift, _)| shift.abs_diff(best) > 3)
        .map(|&(_, e)| e)
        .fold(f64::MAX, f64::min);
    (best != 0 && error * 2.0 < still && error * 1.3 < runner_up).then_some(best)
}

/// How the content of `region` moved between two frames, (dx, dy) in pixels,
/// on the axes the input moved. `expected` (from the learned rate) narrows
/// the search to ±48 px around the predicted motion.
pub fn estimate_motion(
    previous: &Frame,
    next: &Frame,
    region: Region,
    max: usize,
    expected: Option<(f32, f32)>,
    axes: (bool, bool),
) -> Option<(i32, i32)> {
    if previous.width != next.width
        || previous.height != next.height
        || region.x + region.width > next.width
        || region.y + region.height > next.height
        || region.width < 16
        || region.height < 16
    {
        return None;
    }
    let max = max as i32;
    let (previous, next) = (&previous.luma(), &next.luma());
    let range = |center: Option<f32>| match center {
        Some(center) => {
            let center = center.round() as i32;
            (center - 48).max(-max)..=(center + 48).min(max)
        }
        None => -max..=max,
    };
    let dy = if axes.1 {
        search_axis(previous, next, region, true, 0, range(expected.map(|e| e.1)))
    } else {
        None
    };
    let dx = if axes.0 {
        search_axis(previous, next, region, false, dy.unwrap_or(0), range(expected.map(|e| e.0)))
    } else {
        None
    };
    match (dx, dy) {
        (None, None) => None,
        (dx, dy) => Some((dx.unwrap_or(0), dy.unwrap_or(0))),
    }
}

/// `frame` with `region` moved by (dx, dy). Uncovered pixels repeat the
/// region's nearest edge, which reads as "more of the same" during a scroll.
pub fn shifted(frame: &Frame, region: Region, dx: i32, dy: i32) -> Frame {
    let mut pixels = frame.pixels.clone();
    let (rx, ry) = (region.x as i32, region.y as i32);
    let (rw, rh) = (region.width as i32, region.height as i32);
    for y in 0..rh {
        let sy = (y - dy).clamp(0, rh - 1);
        for x in 0..rw {
            let sx = (x - dx).clamp(0, rw - 1);
            pixels[((ry + y) * frame.width as i32 + rx + x) as usize] =
                frame.pixels[((ry + sy) * frame.width as i32 + rx + sx) as usize];
        }
    }
    Frame {
        width: frame.width,
        height: frame.height,
        pixels,
        surface: None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gesture {
    /// Wheel/trackpad scrolling; units are the raw scroll deltas sent.
    Scroll,
    /// Middle-button drag (pan); units are pointer pixels.
    Pan,
}

/// A gesture ends after this long without input.
const GESTURE_IDLE: Duration = Duration::from_millis(400);
/// Largest per-frame motion searched for, in desktop pixels.
const MAX_MOTION: usize = 400;

#[derive(Debug, Default)]
struct Learned {
    /// Content pixels per input unit, per axis.
    rate: Option<(f32, f32)>,
    /// Input-to-picture delay: from sending input to the first frame showing it.
    delay: Option<Duration>,
    /// The pane that moved last time.
    region: Option<Region>,
}

/// Per-display predictor. Feed it the input sent and the real frames;
/// `shift` says how to draw the last real frame right now.
///
/// The newest real frame shows the input sent up to one delay before it
/// arrived; the drawn shift is the learned rate times the input sent since.
/// Measurements only teach the rate and delay — a missed or wrong one never
/// accumulates into what is drawn, and the shift always follows the input's
/// direction.
#[derive(Debug, Default)]
pub struct Predictor {
    scroll: Learned,
    pan: Learned,
    active: Option<Active>,
}
#[derive(Debug)]
struct Active {
    gesture: Gesture,
    started: Instant,
    last_input: Instant,
    /// Cumulative input sent, by time.
    inputs: Vec<(Instant, (f32, f32))>,
    /// When the newest real frame of this gesture arrived.
    last_frame: Option<Instant>,
    /// Input already reflected by the previous measured frame.
    reflected: (f32, f32),
    region: Option<Region>,
}
impl Active {
    fn sent(&self) -> (f32, f32) {
        self.inputs.last().map_or((0.0, 0.0), |&(_, total)| total)
    }
    /// Cumulative input sent at or before `time`.
    fn sent_at(&self, time: Instant) -> (f32, f32) {
        self.inputs
            .iter()
            .rev()
            .find(|(at, _)| *at <= time)
            .map_or((0.0, 0.0), |&(_, total)| total)
    }
}
impl Predictor {
    fn learned(&mut self, gesture: Gesture) -> &mut Learned {
        match gesture {
            Gesture::Scroll => &mut self.scroll,
            Gesture::Pan => &mut self.pan,
        }
    }
    /// Input sent to the server at pointer (x, y) in this display's pixels.
    pub fn input(&mut self, gesture: Gesture, amount: (f32, f32), pointer: (f32, f32), now: Instant) {
        self.finish_if_idle(now);
        if self
            .active
            .as_ref()
            .is_some_and(|active| active.gesture != gesture)
        {
            self.finish();
        }
        let region = self
            .learned(gesture)
            .region
            .filter(|region| region.contains(pointer.0, pointer.1));
        let active = self.active.get_or_insert(Active {
            gesture,
            started: now,
            last_input: now,
            inputs: Vec::new(),
            last_frame: None,
            reflected: (0.0, 0.0),
            region,
        });
        let (x, y) = active.sent();
        active.inputs.push((now, (x + amount.0, y + amount.1)));
        active.last_input = now;
    }
    /// A real frame replaced `previous`; learn the delay and rate from it.
    pub fn frame(&mut self, previous: &Frame, next: &Frame, pointer: (f32, f32), now: Instant) {
        self.finish_if_idle(now);
        let Some(active) = self.active.as_ref() else {
            return;
        };
        let gesture = active.gesture;
        let learned = match gesture {
            Gesture::Scroll => &self.scroll,
            Gesture::Pan => &self.pan,
        };
        let (rate, delay) = (learned.rate, learned.delay);
        let region = match active.region {
            Some(region) => Some(region),
            None => changed_region_at(previous, next, pointer),
        };
        let sent = active.sent();
        let axes = (sent.0 != 0.0, sent.1 != 0.0);
        // With a known rate and delay, search near the motion this frame
        // should show: the input that became visible since the last one.
        let expected = rate.zip(delay).map(|((rx, ry), delay)| {
            let now_reflected = active.sent_at(now.checked_sub(delay).unwrap_or(now));
            (
                (now_reflected.0 - active.reflected.0) * rx,
                (now_reflected.1 - active.reflected.1) * ry,
            )
        });
        let motion = region.and_then(|region| {
            estimate_motion(previous, next, region, MAX_MOTION, expected, axes).map(|m| (region, m))
        });
        let active = self.active.as_mut().unwrap();
        active.last_frame = Some(now);
        let Some((region, (dx, dy))) = motion else {
            return;
        };
        active.region = Some(region);
        // The first visible motion of a gesture measures the delay.
        let delay = delay.unwrap_or_else(|| {
            now.saturating_duration_since(active.started)
                .clamp(Duration::from_millis(5), Duration::from_secs(1))
        });
        let reflected = active.sent_at(now.checked_sub(delay).unwrap_or(now));
        let units = (reflected.0 - active.reflected.0, reflected.1 - active.reflected.1);
        active.reflected = reflected;
        let sample = |motion: i32, units: f32| (units.abs() >= 0.5).then(|| motion as f32 / units);
        let (sx, sy) = (sample(dx, units.0), sample(dy, units.1));
        let learned = self.learned(gesture);
        learned.delay = Some(delay);
        learned.region = Some(region);
        if sx.is_some() || sy.is_some() {
            // Average with what was known, so one odd frame cannot flip it.
            let blend = |old: Option<f32>, new: Option<f32>| match (old, new) {
                (Some(old), Some(new)) => (old + new) / 2.0,
                (old, new) => new.or(old).unwrap_or(0.0),
            };
            let old = learned.rate;
            learned.rate = Some((
                blend(old.map(|r| r.0), sx),
                blend(old.map(|r| r.1), sy),
            ));
        }
    }
    /// The pane and the (dx, dy) to draw it shifted by now, if predicting.
    pub fn shift(&mut self, now: Instant) -> Option<(Region, i32, i32)> {
        self.finish_if_idle(now);
        let active = self.active.as_ref()?;
        let learned = match active.gesture {
            Gesture::Scroll => &self.scroll,
            Gesture::Pan => &self.pan,
        };
        let (rate, delay, region) = (learned.rate?, learned.delay?, active.region?);
        // The newest real frame shows input up to one delay before it arrived.
        let shown = match active.last_frame {
            Some(at) => active.sent_at(at.checked_sub(delay).unwrap_or(at)),
            None => (0.0, 0.0),
        };
        let sent = active.sent();
        let owed = ((sent.0 - shown.0) * rate.0, (sent.1 - shown.1) * rate.1);
        // Never more than half the pane, so a wrong guess stays small.
        let limit = |value: f32, size: usize| {
            let half = (size / 2) as f32;
            value.clamp(-half, half).round() as i32
        };
        let (dx, dy) = (limit(owed.0, region.width), limit(owed.1, region.height));
        (dx != 0 || dy != 0).then_some((region, dx, dy))
    }
    fn finish_if_idle(&mut self, now: Instant) {
        if self
            .active
            .as_ref()
            .is_some_and(|active| now.saturating_duration_since(active.last_input) >= GESTURE_IDLE)
        {
            self.finish();
        }
    }
    fn finish(&mut self) {
        self.active = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A textured frame whose pane (x 100..500, y 50..450) shows a strip of a
    /// tall document starting at `offset`; the rest is static UI.
    fn frame(offset: i32) -> Frame {
        let (width, height) = (640, 480);
        let mut pixels = vec![0x202020; width * height];
        for y in 0..height {
            for x in 0..width {
                pixels[y * width + x] = if (100..500).contains(&x) && (50..450).contains(&y) {
                    // A random-looking texture (splitmix64 of row and 7-px column):
                    // unlike real text it has no near-repeats, so the exact shift wins.
                    let doc = (y as i32 + offset) as u64;
                    let mut v = doc * 1_000_003 + x as u64 / 7;
                    v = (v ^ (v >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    v = (v ^ (v >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                    ((v ^ (v >> 31)) as u32 & 255) * 0x010101
                } else {
                    0x303840 + (x as u32 % 3)
                };
            }
        }
        Frame {
            width,
            height,
            pixels,
            surface: None,
        }
    }

    #[test]
    fn motion_inside_the_changed_pane_is_measured() {
        let (a, b) = (frame(0), frame(37));
        let region = changed_region_at(&a, &b, (300.0, 200.0)).unwrap();
        assert!(region.contains(300.0, 200.0) && !region.contains(50.0, 20.0));
        // Content scrolled up by 37 px (document moved forward).
        assert_eq!(estimate_motion(&a, &b, region, 200, None, (false, true)), Some((0, -37)));
        // A prior near the truth gives the same answer; a far one finds nothing.
        assert_eq!(estimate_motion(&a, &b, region, 200, Some((0.0, -30.0)), (false, true)), Some((0, -37)));
        assert_eq!(estimate_motion(&a, &b, region, 200, Some((0.0, 120.0)), (false, true)), None);
        // No motion, no estimate.
        assert_eq!(estimate_motion(&a, &a, region, 200, None, (true, true)), None);
    }

    #[test]
    fn shifted_moves_only_the_pane() {
        let a = frame(0);
        let region = Region {
            x: 100,
            y: 50,
            width: 400,
            height: 400,
        };
        let moved = shifted(&a, region, 0, -10);
        assert_eq!(moved.pixels[200 * 640 + 300], a.pixels[210 * 640 + 300]);
        assert_eq!(moved.pixels[10 * 640 + 10], a.pixels[10 * 640 + 10]);
    }

    #[test]
    fn learned_rate_predicts_the_next_gesture_and_converges() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let pointer = (300.0, 200.0);
        let mut predictor = Predictor::default();
        // First gesture: 4 scroll units at t=0; 80 ms later the server shows
        // them as 160 px (40 per unit). That teaches delay 80 ms, rate −40.
        predictor.input(Gesture::Scroll, (0.0, 4.0), pointer, at(0));
        assert!(predictor.shift(at(1)).is_none(), "nothing learned yet");
        predictor.frame(&frame(0), &frame(160), pointer, at(80));
        assert!(predictor.shift(at(1000)).is_none(), "gesture over");
        // Second gesture: one unit at 1000 ms and one at 1030 ms. Before any
        // frame shows them, the pane is drawn 80 px ahead at once.
        predictor.input(Gesture::Scroll, (0.0, 1.0), pointer, at(1000));
        predictor.input(Gesture::Scroll, (0.0, 1.0), pointer, at(1030));
        let (region, dx, dy) = predictor.shift(at(1031)).unwrap();
        assert!(region.contains(pointer.0, pointer.1));
        assert_eq!((dx, dy), (0, -80));
        // The frame at 1080 ms shows the first unit: 40 px still owed.
        predictor.frame(&frame(160), &frame(200), pointer, at(1080));
        assert_eq!(predictor.shift(at(1081)).map(|s| (s.1, s.2)), Some((0, -40)));
        // At 1110 ms the second unit is visible: caught up.
        predictor.frame(&frame(200), &frame(240), pointer, at(1110));
        assert!(predictor.shift(at(1111)).is_none(), "caught up");
        // A frame the estimator cannot read (no change) changes nothing drawn.
        predictor.input(Gesture::Scroll, (0.0, 1.0), pointer, at(1120));
        predictor.frame(&frame(240), &frame(240), pointer, at(1150));
        assert_eq!(predictor.shift(at(1151)).map(|s| (s.1, s.2)), Some((0, -40)));
    }
}
