//! Trackpad gestures per Houdini pane (IDEAS.md G1/G2).
//!
//! The server only takes a notched wheel and mouse buttons, so trackpad
//! gestures are translated into the mouse actions Houdini expects in the pane
//! under the pointer. Which pane that is comes from the pane map: Houdini's own
//! pane rectangles, read through the Session Tools bridge
//! (`scripts/houdini_context.py panes`), so nothing is guessed from pixels.
//!
//! The mapping follows Houdini's own trackpad gestures on a Mac (see
//! `Gestures`). When the fingers lift (and any flick has coasted out),
//! buttons and Space are released and the remote pointer returns under the
//! Mac cursor.

use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneKind {
    Viewport,
    Network,
    Canvas2D,
    Other,
}

/// Houdini's visible pane tabs in remote-desktop pixels.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct PaneMap {
    panes: Vec<(PaneKind, [i32; 4])>,
    /// Scene viewers' 3D views without their toolbars (the helper's `view`).
    views: Vec<[i32; 4]>,
}
impl PaneMap {
    /// Panes as (kind, [x, y, width, height]) in remote-desktop pixels.
    pub fn new(panes: Vec<(PaneKind, [i32; 4])>) -> Self {
        Self { panes, views: Vec::new() }
    }
    /// The helper's `panes` reply: {"panes": [{"type", "rect": [x, y, w, h],
    /// "view"?: [x, y, w, h]}]}.
    #[cfg(feature = "network")]
    pub fn parse(text: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(text).ok()?;
        let panes = value.get("panes")?.as_array()?;
        let rect = |pane: &serde_json::Value, key: &str| -> Option<[i32; 4]> {
            let rect = pane.get(key)?.as_array()?;
            let number = |index: usize| -> Option<i32> { rect.get(index)?.as_i64().map(|value| value as i32) };
            Some([number(0)?, number(1)?, number(2)?, number(3)?])
        };
        Some(Self {
            panes: panes
                .iter()
                .filter_map(|pane| {
                    let kind = match pane.get("type")?.as_str()? {
                        "SceneViewer" | "ShaderViewer" => PaneKind::Viewport,
                        "NetworkEditor" | "ApexEditor" => PaneKind::Network,
                        "ChannelEditor"
                        | "ChannelViewer"
                        | "CompositorViewer"
                        | "IPRViewer"
                        | "ContextViewer"
                        | "OutputViewer"
                        | "PerformanceMonitor"
                        | "RenderGallery" => PaneKind::Canvas2D,
                        _ => PaneKind::Other,
                    };
                    Some((kind, rect(pane, "rect")?))
                })
                .collect(),
            views: panes.iter().filter_map(|pane| rect(pane, "view")).collect(),
        })
    }
    pub fn is_empty(&self) -> bool {
        self.panes.is_empty()
    }
    /// The largest 3D view overlapping `area` ([x, y, width, height],
    /// remote-desktop pixels), clipped to it; a whole viewport pane when the
    /// helper sent no views (an older helper).
    pub fn viewport_in(&self, area: [i32; 4]) -> Option<[i32; 4]> {
        let panes = self.panes.iter().filter(|(kind, _)| *kind == PaneKind::Viewport).map(|(_, rect)| rect);
        let views: Vec<&[i32; 4]> = if self.views.is_empty() { panes.collect() } else { self.views.iter().collect() };
        views
            .into_iter()
            .filter_map(|[x, y, width, height]| {
                let (left, top) = ((*x).max(area[0]), (*y).max(area[1]));
                let right = (x + width).min(area[0] + area[2]);
                let bottom = (y + height).min(area[1] + area[3]);
                (right > left && bottom > top).then_some([left, top, right - left, bottom - top])
            })
            .max_by_key(|[_, _, width, height]| i64::from(*width) * i64::from(*height))
    }
    /// The pane at a remote-desktop point; the smallest one wins when panes
    /// overlap (a floating panel above the main window).
    pub fn at(&self, x: f32, y: f32) -> PaneKind {
        self.panes
            .iter()
            .filter(|(_, [left, top, width, height])| {
                x >= *left as f32
                    && y >= *top as f32
                    && x < (*left + *width) as f32
                    && y < (*top + *height) as f32
            })
            .min_by_key(|(_, [_, _, width, height])| i64::from(*width) * i64::from(*height))
            .map_or(PaneKind::Other, |(kind, _)| *kind)
    }
}

/// A trackpad event as AppKit reports it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Trackpad {
    /// Two-finger scroll in points; `phase`/`momentum` are NSEventPhase bits.
    /// Momentum events follow a flick after the fingers lift.
    Scroll {
        dx: f64,
        dy: f64,
        phase: u64,
        momentum: u64,
    },
    /// Pinch: change in magnification.
    Magnify { amount: f64, phase: u64 },
    /// A sideways wheel turn (a mouse's thumb or tilt wheel) in points: the
    /// server has no sideways wheel, so over a Houdini pane it pans sideways
    /// as a sideways swipe would, until the wheel stops turning.
    Side { dx: f64 },
}
const PHASE_BEGAN: u64 = 1;
const PHASE_CHANGED: u64 = 4;
const PHASE_ENDED: u64 = 8;
const PHASE_CANCELLED: u64 = 16;
const PHASE_MAY_BEGIN: u64 = 32;

/// Modifier keys held on the Mac during a trackpad event.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Modifiers {
    pub shift: bool,
    pub option: bool,
    pub command: bool,
}

/// What to send to the remote desktop.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Action {
    /// Release modifier keys held on the Mac at the server for the drag
    /// (Houdini reads Shift as "precise", Ctrl/Alt as other tools).
    SuspendModifiers,
    /// A key (macOS keycode) down or up.
    Key(u16, bool),
    /// The pointer at `anchor + offset` (remote-desktop pixels) with buttons
    /// (PCoIP bits: 1 left, 2 middle, 4 right).
    Pointer { offset: (f32, f32), buttons: u8 },
    /// The gesture is over: send the real pointer position again and press
    /// the suspended modifiers that are still held.
    Restore,
}

const SPACE: u16 = 0x31;
const LEFT: u8 = 1;
const MIDDLE: u8 = 2;
const RIGHT: u8 = 4;
/// Pinch to Space + right-drag. Houdini's network editor zooms in on a drag
/// to the right by 1.2^(pixels / 25) (nodegraphbase.ViewScaleHandler), so
/// 137 pixels per unit of magnification zooms as much as Houdini's own pinch
/// (factor ≈ e^m). Its viewport dollies the other way: a drag to the left
/// moves in, by about e^(0.00175 per pixel) (measured on Houdini 21.0.700:
/// 100 points right took the camera from 4.58 to 5.38 units, 100 left from
/// 5.38 to 4.44), so about 570 pixels per unit of magnification.
const ZOOM_PIXELS: f64 = 25.0 / 0.182_321_556_793_954_6;
const DOLLY_PIXELS: f64 = 570.0;
/// Pixels of right-drag per unit of zoom-in for a pane.
fn zoom_pixels(pane: PaneKind) -> f64 {
    if pane == PaneKind::Viewport { -DOLLY_PIXELS } else { ZOOM_PIXELS }
}
/// After the fingers lift, how long to wait for macOS to start momentum
/// (a flick) before releasing the buttons.
const LIFT_GRACE: Duration = Duration::from_millis(60);
/// Momentum that stops arriving without an end event is over.
const COAST_TIMEOUT: Duration = Duration::from_millis(150);


/// The Houdini navigation a gesture performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Navigation {
    Pan,
    Tumble,
    Zoom,
}
/// Houdini's mouse binding for a navigation in a pane (help: basics/view,
/// network/navigate): (buttons, hold Space).
fn binding(navigation: Navigation, pane: PaneKind) -> (u8, bool) {
    match (pane, navigation) {
        (PaneKind::Network, Navigation::Zoom) => (RIGHT, true),
        // Space + left, not a plain middle drag: a middle press on a node
        // shows its info instead of panning (user report 2026-10-12); with
        // Space the view tool pans wherever the drag starts.
        (PaneKind::Network, _) => (LEFT, true),
        (PaneKind::Canvas2D, Navigation::Zoom) => (RIGHT, true),
        // 2D viewers/graphs (Channel Editor, COP Viewer, Render View, Motion FX,
        // Performance Monitor) pan with Space + middle without grabbing keyframes.
        (PaneKind::Canvas2D, _) => (MIDDLE, true),
        (_, Navigation::Pan) => (MIDDLE, true),
        (_, Navigation::Tumble) => (LEFT, true),
        (_, Navigation::Zoom) => (RIGHT, true),
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Touch {
    /// Fingers on the trackpad.
    Fingers,
    /// Fingers lifted at this time; momentum may follow.
    Lifted(Instant),
    /// Coasting on momentum; last event at this time.
    Coasting(Instant),
}

#[derive(Debug)]
struct Drag {
    navigation: Navigation,
    pane: PaneKind,
    pinch: bool,
    buttons: u8,
    space: bool,
    offset: (f64, f64),
    touch: Touch,
}

/// Trackpad gestures to Houdini mouse navigation, as Houdini's own trackpad
/// gestures behave on a Mac (help: basics/view "Trackpad gestures"):
///
/// | Pane | Swipe | ⇧ swipe | ⌥ swipe | Pinch |
/// |---|---|---|---|---|
/// | Viewport | pan (Space + middle) | tumble (Space + left) | dolly | dolly (Space + right) |
/// | Network editor | pan (Space + left) | pan | zoom | zoom (Space + right) |
///
/// ⌘ swipe stays ordinary wheel scrolling. "Swipe tumbles" swaps pan and
/// tumble (Houdini's Two-Finger Swipe preference). A flick keeps moving with
/// macOS momentum, and touching the trackpad again catches it. Directions
/// follow the Mac's scrolling setting, as Houdini's gestures do.
#[derive(Debug, Default)]
pub struct Gestures {
    drag: Option<Drag>,
    pub swipe_tumbles: bool,
}
impl Gestures {
    /// A drag is in progress (the real pointer must not be sent meanwhile).
    pub fn active(&self) -> bool {
        self.drag.is_some()
    }
    /// A 2D canvas or network-editor pan: the content follows the pointer one
    /// to one, so the latency hider can shift it.
    pub fn plain_pan(&self) -> bool {
        self.drag.as_ref().is_some_and(|drag| {
            matches!(drag.pane, PaneKind::Network | PaneKind::Canvas2D)
                && drag.navigation == Navigation::Pan
        })
    }
    /// Translate one trackpad event over `pane`. `scale` is remote-desktop
    /// pixels per point. Returns `None` when the event is not a gesture
    /// there (ordinary scrolling applies).
    pub fn event(
        &mut self,
        event: Trackpad,
        pane: PaneKind,
        modifiers: Modifiers,
        scale: f64,
        now: Instant,
    ) -> Option<Vec<Action>> {
        match event {
            Trackpad::Magnify { amount, phase } => {
                let mut actions = Vec::new();
                if !self.drag.as_ref().is_some_and(|drag| drag.pinch) {
                    if pane == PaneKind::Other {
                        return None;
                    }
                    actions.extend(self.finish());
                    actions.extend(self.start(Navigation::Zoom, pane, true));
                }
                let drag = self.drag.as_mut()?;
                drag.offset.0 += amount * zoom_pixels(drag.pane);
                actions.push(drag.pointer());
                if phase & (PHASE_ENDED | PHASE_CANCELLED) != 0 {
                    actions.extend(self.finish());
                }
                Some(actions)
            }
            Trackpad::Side { dx } => {
                let mut actions = Vec::new();
                let panning = self.drag.as_ref().is_some_and(|drag| !drag.pinch && drag.navigation == Navigation::Pan);
                if !panning {
                    if pane == PaneKind::Other {
                        return None;
                    }
                    actions.extend(self.finish());
                    actions.extend(self.start(Navigation::Pan, pane, false));
                }
                let drag = self.drag.as_mut()?;
                // Released by `tick` once the turns stop (a swipe's fingers
                // keep theirs).
                if !(panning && drag.touch == Touch::Fingers) {
                    drag.touch = Touch::Coasting(now);
                }
                drag.apply(dx, 0.0, scale);
                actions.push(drag.pointer());
                Some(actions)
            }
            Trackpad::Scroll {
                dx,
                dy,
                phase,
                momentum,
            } => {
                if momentum != 0 {
                    let Some(drag) = self.drag.as_mut().filter(|drag| !drag.pinch && drag.touch != Touch::Fingers) else {
                        // Momentum of a gesture already over: never let it
                        // reach Houdini as wheel zooming.
                        return (pane != PaneKind::Other || self.drag.is_some()).then(Vec::new);
                    };
                    if momentum & (PHASE_ENDED | PHASE_CANCELLED) != 0 {
                        drag.touch = Touch::Lifted(now);
                        return Some(Vec::new());
                    }
                    drag.touch = Touch::Coasting(now);
                    drag.apply(dx, dy, scale);
                    return Some(vec![drag.pointer()]);
                }
                if phase & PHASE_CANCELLED != 0 {
                    return self.drag.is_some().then(|| self.finish());
                }
                if phase & PHASE_ENDED != 0 {
                    let drag = self.drag.as_mut().filter(|drag| !drag.pinch)?;
                    drag.touch = Touch::Lifted(now);
                    return Some(Vec::new());
                }
                if phase & PHASE_MAY_BEGIN != 0 {
                    // Fingers down again: stop coasting, keep the drag.
                    if let Some(drag) = self.drag.as_mut().filter(|drag| !drag.pinch) {
                        drag.touch = Touch::Fingers;
                        return Some(Vec::new());
                    }
                    return (pane != PaneKind::Other).then(Vec::new);
                }
                if phase & (PHASE_BEGAN | PHASE_CHANGED) == 0 {
                    return None; // Not a trackpad gesture (no phase).
                }
                let navigation = match (modifiers.command, modifiers.option, modifiers.shift != self.swipe_tumbles) {
                    (true, _, _) => None,
                    (_, true, _) => Some(Navigation::Zoom),
                    (_, _, true) => Some(Navigation::Tumble),
                    _ => Some(Navigation::Pan),
                }
                .map(|navigation| match (pane, navigation) {
                    (PaneKind::Network | PaneKind::Canvas2D, Navigation::Tumble) => Navigation::Pan,
                    _ => navigation,
                });
                let mut actions = Vec::new();
                let continuing = self.drag.as_ref().is_some_and(|drag| {
                    !drag.pinch && navigation.is_some_and(|navigation| drag.navigation == navigation)
                });
                if !continuing {
                    let navigation = navigation.filter(|_| pane != PaneKind::Other);
                    let Some(navigation) = navigation else {
                        return self.drag.is_some().then(|| self.finish());
                    };
                    actions.extend(self.finish());
                    actions.extend(self.start(navigation, pane, false));
                }
                let drag = self.drag.as_mut()?;
                drag.touch = Touch::Fingers;
                drag.apply(dx, dy, scale);
                actions.push(drag.pointer());
                Some(actions)
            }
        }
    }
    /// Release a drag whose fingers lifted without momentum, or whose
    /// momentum ran out. Call every window pass.
    pub fn tick(&mut self, now: Instant) -> Vec<Action> {
        let expired = self.drag.as_ref().is_some_and(|drag| match drag.touch {
            Touch::Fingers => false,
            Touch::Lifted(at) => now.saturating_duration_since(at) >= LIFT_GRACE,
            Touch::Coasting(at) => now.saturating_duration_since(at) >= COAST_TIMEOUT,
        });
        if expired { self.finish() } else { Vec::new() }
    }
    fn start(&mut self, navigation: Navigation, pane: PaneKind, pinch: bool) -> Vec<Action> {
        let navigation = match (pane, navigation) {
            (PaneKind::Network, Navigation::Tumble) => Navigation::Pan,
            _ => navigation,
        };
        let (buttons, space) = binding(navigation, pane);
        let mut actions = vec![Action::SuspendModifiers];
        if space {
            actions.push(Action::Key(SPACE, true));
        }
        actions.push(Action::Pointer {
            offset: (0.0, 0.0),
            buttons,
        });
        self.drag = Some(Drag {
            navigation,
            pane,
            pinch,
            buttons,
            space,
            offset: (0.0, 0.0),
            touch: Touch::Fingers,
        });
        actions
    }
    /// End the drag: release the button where it is, then Space, then return
    /// the pointer. Also used when a real button or focus change interrupts.
    pub fn finish(&mut self) -> Vec<Action> {
        let Some(drag) = self.drag.take() else {
            return Vec::new();
        };
        let mut actions = vec![Action::Pointer {
            offset: (drag.offset.0 as f32, drag.offset.1 as f32),
            buttons: 0,
        }];
        if drag.space {
            actions.push(Action::Key(SPACE, false));
        }
        actions.push(Action::Restore);
        actions
    }
}
impl Drag {
    /// Move by a scroll delta. Pan and tumble follow the scroll direction
    /// (the fingers, with natural scrolling); a swipe right or up zooms in.
    fn apply(&mut self, dx: f64, dy: f64, scale: f64) {
        if self.navigation == Navigation::Zoom {
            self.offset.0 += (dx - dy) * scale * zoom_pixels(self.pane).signum();
        } else {
            self.offset.0 += dx * scale;
            self.offset.1 += dy * scale;
        }
    }
    fn pointer(&self) -> Action {
        Action::Pointer {
            offset: (self.offset.0 as f32, self.offset.1 as f32),
            buttons: self.buttons,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "network")]
    #[test]
    fn viewport_prefers_the_view_without_toolbars() {
        // Measured on studio Houdini 21 (2026-10-29).
        let map = PaneMap::parse(
            r#"{"panes": [{"type": "SceneViewer", "rect": [7, 157, 1945, 933], "view": [41, 223, 1885, 867]},
                          {"type": "NetworkEditor", "rect": [1959, 757, 1241, 868]}]}"#,
        )
        .unwrap();
        assert_eq!(map.viewport_in([0, 0, 3200, 1760]), Some([41, 223, 1885, 867]));
        assert_eq!(map.at(20.0, 170.0), PaneKind::Viewport); // gestures still use the pane
        let older = PaneMap::parse(r#"{"panes": [{"type": "SceneViewer", "rect": [7, 157, 1945, 933]}]}"#).unwrap();
        assert_eq!(older.viewport_in([0, 0, 3200, 1760]), Some([7, 157, 1945, 933]));
    }

    #[cfg(feature = "network")]
    #[test]
    fn pane_map_finds_the_pane_under_the_pointer() {
        let map = PaneMap::parse(
            r#"{"panes": [
                {"type": "SceneViewer", "name": "panetab1", "rect": [0, 0, 2000, 1200]},
                {"type": "NetworkEditor", "name": "panetab2", "rect": [2000, 0, 1024, 1200]},
                {"type": "Parm", "name": "panetab3", "rect": [2000, 1200, 1024, 698]},
                {"type": "NetworkEditor", "name": "float", "rect": [100, 100, 400, 300]}
            ]}"#,
        )
        .unwrap();
        assert_eq!(map.at(1000.0, 600.0), PaneKind::Viewport);
        assert_eq!(map.at(2500.0, 600.0), PaneKind::Network);
        assert_eq!(map.at(2500.0, 1500.0), PaneKind::Other);
        // A floating network editor over the viewport wins (smaller).
        assert_eq!(map.at(200.0, 200.0), PaneKind::Network);
        assert_eq!(map.at(5000.0, 5000.0), PaneKind::Other);
        assert!(PaneMap::parse("{\"error\": \"offline\"}").is_none());
    }

    const NONE: Modifiers = Modifiers { shift: false, option: false, command: false };
    const SHIFT: Modifiers = Modifiers { shift: true, option: false, command: false };
    fn scroll(dx: f64, dy: f64, phase: u64, momentum: u64) -> Trackpad {
        Trackpad::Scroll { dx, dy, phase, momentum }
    }

    /// The reply of `houdini_context.py panes` from a real Houdini 21.0.700
    /// (default desktop on a Retina Mac, physical pixels).
    #[cfg(feature = "network")]
    #[test]
    fn real_houdini_pane_map_is_understood() {
        let map = PaneMap::parse(include_str!("../tests/fixtures/houdini-21-panes-local.json")).unwrap();
        assert_eq!(map.at(1200.0, 1200.0), PaneKind::Viewport);
        assert_eq!(map.at(3000.0, 1700.0), PaneKind::Network);
        assert_eq!(map.at(3000.0, 700.0), PaneKind::Other); // parameters
        assert_eq!(map.at(1200.0, 100.0), PaneKind::Other); // shelf and menus
    }

    #[test]
    fn network_swipe_pans_and_a_flick_coasts_on_momentum() {
        let t = Instant::now();
        let ms = |n: u64| t + Duration::from_millis(n);
        let mut gestures = Gestures::default();
        let first = gestures.event(scroll(10.0, -4.0, PHASE_BEGAN, 0), PaneKind::Network, NONE, 2.0, t).unwrap();
        assert_eq!(
            first,
            [
                Action::SuspendModifiers,
                Action::Key(SPACE, true),
                Action::Pointer { offset: (0.0, 0.0), buttons: LEFT },
                Action::Pointer { offset: (20.0, -8.0), buttons: LEFT }
            ]
        );
        assert!(gestures.plain_pan());
        let next = gestures.event(scroll(5.0, 0.0, PHASE_CHANGED, 0), PaneKind::Network, NONE, 2.0, ms(10)).unwrap();
        assert_eq!(next, [Action::Pointer { offset: (30.0, -8.0), buttons: LEFT }]);
        // Lifting keeps the button down, waiting for momentum.
        assert_eq!(gestures.event(scroll(0.0, 0.0, PHASE_ENDED, 0), PaneKind::Network, NONE, 2.0, ms(20)).unwrap(), []);
        assert!(gestures.tick(ms(30)).is_empty());
        // The flick coasts.
        let coast = gestures.event(scroll(3.0, 1.0, 0, PHASE_BEGAN), PaneKind::Network, NONE, 2.0, ms(35)).unwrap();
        assert_eq!(coast, [Action::Pointer { offset: (36.0, -6.0), buttons: LEFT }]);
        assert!(gestures.tick(ms(100)).is_empty());
        gestures.event(scroll(0.0, 0.0, 0, PHASE_ENDED), PaneKind::Network, NONE, 2.0, ms(120)).unwrap();
        assert_eq!(
            gestures.tick(ms(200)),
            [Action::Pointer { offset: (36.0, -6.0), buttons: 0 }, Action::Key(SPACE, false), Action::Restore]
        );
        assert!(!gestures.active());
        // Late momentum never becomes wheel zooming over a Houdini pane.
        assert_eq!(gestures.event(scroll(3.0, 3.0, 0, PHASE_CHANGED), PaneKind::Network, NONE, 2.0, ms(210)).unwrap(), []);
        // A lift with no flick releases after the grace period.
        gestures.event(scroll(1.0, 0.0, PHASE_BEGAN, 0), PaneKind::Network, NONE, 1.0, ms(300));
        gestures.event(scroll(0.0, 0.0, PHASE_ENDED, 0), PaneKind::Network, NONE, 1.0, ms(310));
        assert_eq!(gestures.tick(ms(310) + LIFT_GRACE).last(), Some(&Action::Restore));
    }

    /// The MX Master's thumb wheel pans the network editor sideways and
    /// lets go once it stops; elsewhere it is not a gesture.
    #[test]
    fn a_sideways_wheel_pans_until_it_stops_turning() {
        let t = Instant::now();
        let ms = |n: u64| t + Duration::from_millis(n);
        let mut gestures = Gestures::default();
        assert_eq!(gestures.event(Trackpad::Side { dx: 4.0 }, PaneKind::Other, NONE, 2.0, t), None);
        let first = gestures.event(Trackpad::Side { dx: -4.0 }, PaneKind::Network, SHIFT, 2.0, t).unwrap();
        assert_eq!(
            first,
            [
                Action::SuspendModifiers,
                Action::Key(SPACE, true),
                Action::Pointer { offset: (0.0, 0.0), buttons: LEFT },
                Action::Pointer { offset: (-8.0, 0.0), buttons: LEFT }
            ],
            "a plain pan even with Shift held"
        );
        let next = gestures.event(Trackpad::Side { dx: -3.0 }, PaneKind::Network, NONE, 2.0, ms(16)).unwrap();
        assert_eq!(next, [Action::Pointer { offset: (-14.0, 0.0), buttons: LEFT }]);
        assert!(gestures.tick(ms(16) + COAST_TIMEOUT / 2).is_empty());
        assert_eq!(
            gestures.tick(ms(16) + COAST_TIMEOUT),
            [Action::Pointer { offset: (-14.0, 0.0), buttons: 0 }, Action::Key(SPACE, false), Action::Restore]
        );
        // In the viewport it tracks (Space + middle).
        let viewport = gestures.event(Trackpad::Side { dx: 1.0 }, PaneKind::Viewport, NONE, 1.0, ms(400)).unwrap();
        assert_eq!(viewport[1], Action::Key(SPACE, true));
    }

    #[test]
    fn touching_again_catches_a_coasting_drag() {
        let t = Instant::now();
        let ms = |n: u64| t + Duration::from_millis(n);
        let mut gestures = Gestures::default();
        gestures.event(scroll(4.0, 0.0, PHASE_BEGAN, 0), PaneKind::Viewport, SHIFT, 1.0, t);
        gestures.event(scroll(0.0, 0.0, PHASE_ENDED, 0), PaneKind::Viewport, SHIFT, 1.0, ms(5));
        gestures.event(scroll(9.0, 0.0, 0, PHASE_BEGAN), PaneKind::Viewport, SHIFT, 1.0, ms(10));
        gestures.event(scroll(0.0, 0.0, PHASE_MAY_BEGIN, 0), PaneKind::Viewport, SHIFT, 1.0, ms(20));
        assert!(gestures.tick(ms(500)).is_empty(), "fingers are down");
        // The same tumble continues: no new press, no Space toggling.
        let more = gestures.event(scroll(1.0, 0.0, PHASE_BEGAN, 0), PaneKind::Viewport, SHIFT, 1.0, ms(30)).unwrap();
        assert_eq!(more, [Action::Pointer { offset: (14.0, 0.0), buttons: LEFT }]);
    }

    #[test]
    fn viewport_swipe_pans_and_shift_tumbles_like_houdini() {
        let t = Instant::now();
        let mut pan = Gestures::default();
        let start = pan.event(scroll(1.0, 1.0, PHASE_BEGAN, 0), PaneKind::Viewport, NONE, 1.0, t).unwrap();
        assert_eq!(start[1], Action::Key(SPACE, true));
        assert_eq!(start[2], Action::Pointer { offset: (0.0, 0.0), buttons: MIDDLE });
        assert_eq!(pan.finish()[1], Action::Key(SPACE, false));
        let mut tumble = Gestures::default();
        let start = tumble.event(scroll(1.0, 1.0, PHASE_BEGAN, 0), PaneKind::Viewport, SHIFT, 1.0, t).unwrap();
        assert_eq!(start[2], Action::Pointer { offset: (0.0, 0.0), buttons: LEFT });
        // Houdini's Two-Finger Swipe preference: swipe tumbles, ⇧ pans.
        let mut swapped = Gestures { swipe_tumbles: true, ..Default::default() };
        let start = swapped.event(scroll(1.0, 1.0, PHASE_BEGAN, 0), PaneKind::Viewport, NONE, 1.0, t).unwrap();
        assert_eq!(start[2], Action::Pointer { offset: (0.0, 0.0), buttons: LEFT });
        // ⌥ swipe right or up dollies in: a drag to the left in Houdini's viewport.
        let option = Modifiers { option: true, ..NONE };
        let dolly = Gestures::default()
            .event(scroll(3.0, -2.0, PHASE_BEGAN, 0), PaneKind::Viewport, option, 2.0, t)
            .unwrap();
        assert_eq!(dolly[2..], [
            Action::Pointer { offset: (0.0, 0.0), buttons: RIGHT },
            Action::Pointer { offset: (-10.0, 0.0), buttons: RIGHT }
        ]);
        // ⌘ swipe and other panes stay ordinary scrolling.
        let command = Modifiers { command: true, ..NONE };
        assert!(Gestures::default().event(scroll(1.0, 1.0, PHASE_BEGAN, 0), PaneKind::Viewport, command, 1.0, t).is_none());
        assert!(Gestures::default().event(scroll(1.0, 1.0, PHASE_BEGAN, 0), PaneKind::Other, NONE, 1.0, t).is_none());
        assert!(Gestures::default().event(scroll(1.0, 1.0, 0, PHASE_CHANGED), PaneKind::Other, NONE, 1.0, t).is_none());
    }

    #[test]
    fn pinch_is_a_smooth_space_right_drag_zoom() {
        let t = Instant::now();
        let mut gestures = Gestures::default();
        let pinch = |amount, phase| Trackpad::Magnify { amount, phase };
        let start = gestures.event(pinch(0.1, PHASE_BEGAN), PaneKind::Network, NONE, 2.0, t).unwrap();
        assert_eq!(start[1], Action::Key(SPACE, true));
        assert_eq!(start[2], Action::Pointer { offset: (0.0, 0.0), buttons: RIGHT });
        let Action::Pointer { offset, .. } = start[3] else { panic!() };
        // Houdini zooms 1.2^(x / 25): e^0.1 for a 0.1 pinch.
        assert!((1.2f64.powf(f64::from(offset.0) / 25.0) - 0.1f64.exp()).abs() < 1e-3);
        let end = gestures.event(pinch(-0.05, PHASE_ENDED), PaneKind::Network, NONE, 2.0, t).unwrap();
        assert_eq!(end.last(), Some(&Action::Restore));
        assert!(!gestures.active());
        // A pinch that starts during a swipe ends the swipe first.
        let mut both = Gestures::default();
        both.event(scroll(1.0, 0.0, PHASE_BEGAN, 0), PaneKind::Viewport, NONE, 1.0, t);
        let switched = both.event(pinch(0.02, PHASE_BEGAN), PaneKind::Viewport, NONE, 1.0, t).unwrap();
        assert!(switched.contains(&Action::Restore));
        assert!(switched.contains(&Action::Pointer { offset: (0.0, 0.0), buttons: RIGHT }));
        assert!(Gestures::default().event(pinch(0.5, PHASE_CHANGED), PaneKind::Other, NONE, 1.0, t).is_none());
        // Pinching out in the viewport dollies in: Space + right-drag to the left.
        let mut viewport = Gestures::default();
        let dolly = viewport.event(pinch(0.1, PHASE_BEGAN), PaneKind::Viewport, NONE, 2.0, t).unwrap();
        assert_eq!(dolly[3], Action::Pointer { offset: (-57.0, 0.0), buttons: RIGHT });
    }
}
