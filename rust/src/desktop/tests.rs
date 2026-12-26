#[cfg(test)]
mod native_cursor_tests {
    use super::super::NativeCursor;
    use crate::cursor_overlay::CursorShape;

    /// The server pointer image becomes a real NSCursor at Retina and 1x
    /// scales; invalid shapes fall back (None) instead of crashing.
    #[test]
    fn server_pointer_image_becomes_native_cursor() {
        let shape = CursorShape {
            width: 16,
            height: 24,
            hotspot_x: 1,
            hotspot_y: 2,
            pixels: (0..16 * 24)
                .map(|i| if i % 3 == 0 { 0xff00_0000 } else { 0x80ff_ffff })
                .collect(),
        };
        for points in [0.5, 1.0] {
            let cursor = NativeCursor::new(&shape, points).expect("native cursor");
            cursor.set();
        }
        NativeCursor::set_arrow();
        let invalid = CursorShape {
            width: 0,
            height: 0,
            hotspot_x: 0,
            hotspot_y: 0,
            pixels: vec![],
        };
        assert!(NativeCursor::new(&invalid, 1.0).is_none());
    }
}

#[cfg(test)]
mod geometry_tests {
    use super::super::ViewGeometry;
    use crate::video::Frame;

    fn frame(width: usize, height: usize) -> Frame {
        Frame {
            width,
            height,
            pixels: vec![0; width * height],
            surface: None,
        }
    }

    /// Fullscreen on a Retina display: 1512×945 points at 2×, desktop
    /// 3024×1890. Pointer maps 1:1 to desktop pixels, outside clamps.
    #[test]
    fn mouse_maps_onto_desktop_in_any_window_size() {
        let mut geometry = ViewGeometry {
            width: 1512.0,
            height: 945.0,
            scale: 2.0,
            mouse: (0.0, 0.0),
            covered: false,
            resize_zone: false,
        };
        assert_eq!(geometry.pixels(), (3024, 1890));
        // Desktop Size: like the Mac (1 desktop pixel per point), medium,
        // large; never more pixels than the panel has.
        assert_eq!(geometry.pixels_at(Some(1.0)), (1512, 945));
        assert_eq!(geometry.pixels_at(Some(1.25)), (1890, 1181));
        assert_eq!(geometry.pixels_at(Some(0.8)), (1210, 756));
        let plain = ViewGeometry { scale: 1.0, ..geometry };
        assert_eq!(plain.pixels_at(Some(1.25)), (1512, 945));
        let desktop = frame(3024, 1890);
        assert_eq!(geometry.desktop_position(&desktop), (0.0, 0.0));
        geometry.mouse = (756.0, 472.5);
        assert!(geometry.inside());
        // Another window in front there: not under the pointer.
        geometry.covered = true;
        assert!(!geometry.inside());
        geometry.covered = false;
        assert_eq!(geometry.desktop_position(&desktop), (1512.0, 945.0));
        geometry.mouse = (2000.0, -10.0);
        assert!(!geometry.inside());
        assert_eq!(geometry.desktop_position(&desktop), (3023.0, 0.0));
        // Before the server has applied the new size, an older 1920×1080
        // frame is stretched over the window and the mapping follows it.
        geometry.mouse = (1512.0 - 0.5, 945.0 - 0.5);
        let (x, y) = geometry.desktop_position(&frame(1920, 1080));
        assert!(x > 1918.0 && x <= 1919.0 && y > 1078.0 && y <= 1079.0);
    }
}

#[cfg(test)]
mod title_bar_tests {
    use super::super::{TITLE_FADE_IN, TITLE_FADE_OUT, TitleBar, ViewGeometry};
    use std::time::Duration;

    #[test]
    fn title_bar_fades_smoothly_both_ways() {
        let ms = Duration::from_millis;
        assert_eq!(TitleBar::fade_value(true, 0.0, ms(0)), (0.0, false));
        let (early, _) = TitleBar::fade_value(true, 0.0, ms(30));
        let (late, _) = TitleBar::fade_value(true, 0.0, ms(150));
        assert!(
            early > 0.3 && early < late && late < 1.0,
            "ease-out: fast start ({early}, {late})"
        );
        assert_eq!(TitleBar::fade_value(true, 0.0, TITLE_FADE_IN), (1.0, true));
        let (start_out, _) = TitleBar::fade_value(false, 1.0, ms(30));
        assert!(start_out > 0.95, "ease-in: slow start ({start_out})");
        assert_eq!(
            TitleBar::fade_value(false, 1.0, TITLE_FADE_OUT),
            (0.0, true)
        );
        // Reversed halfway: finishes in about half the time, never overshoots.
        assert_eq!(
            TitleBar::fade_value(false, 0.5, TITLE_FADE_OUT / 2),
            (0.0, true)
        );
        for step in 0..=40 {
            let (value, _) = TitleBar::fade_value(true, 0.25, ms(step * 5));
            assert!((0.25..=1.0).contains(&value));
        }
    }

    /// The window moves from a strip over most of the remote top panel while
    /// the bar is hidden; never in fullscreen or while the bar is shown.
    #[test]
    fn drag_strip_covers_most_of_the_remote_panel() {
        let bar = |revealed: bool, fullscreen: bool, opacity: f64| TitleBar {
            revealed,
            fullscreen,
            edge_since: None,
            away_since: None,
            opacity,
            fade: None,
            drawer_open: false,
        };
        // Retina at native pixels: 1612 desktop px in 806 pt.
        let retina = ViewGeometry { width: 806.0, height: 480.0, scale: 2.0, mouse: (0.0, 0.0), covered: false, resize_zone: false };
        assert_eq!(bar(false, false, 0.0).drag_strip(Some(&retina), 1612), 12.0);
        // A scaled display mode (1.68 pixels per point): about 14 pt.
        let scaled = ViewGeometry { width: 960.0, height: 572.0, scale: 1.68, mouse: (0.0, 0.0), covered: false, resize_zone: false };
        let strip = bar(false, false, 0.0).drag_strip(Some(&scaled), 1612);
        assert!((14.0..15.0).contains(&strip), "{strip}");
        // One desktop pixel per point (a 1x display): capped at 22 pt.
        let plain = ViewGeometry { width: 1368.0, height: 634.0, scale: 1.0, mouse: (0.0, 0.0), covered: false, resize_zone: false };
        assert_eq!(bar(false, false, 0.0).drag_strip(Some(&plain), 1368), 22.0);
        assert_eq!(bar(true, false, 1.0).drag_strip(Some(&retina), 1612), 0.0, "shown bar");
        assert_eq!(bar(false, false, 0.4).drag_strip(Some(&retina), 1612), 0.0, "fading out");
        assert_eq!(bar(false, true, 0.0).drag_strip(Some(&retina), 1612), 0.0, "fullscreen");
        assert_eq!(bar(false, false, 0.0).drag_strip(Some(&retina), 0), 0.0, "no picture yet");
    }
}

#[cfg(test)]
mod network_menu_tests {
    use super::super::{NetworkInfo, network_lines};
    use std::time::Duration;

    #[test]
    fn network_menu_reads_naturally() {
        assert_eq!(
            network_lines(None, "960×572 (Like the Mac)", ""),
            ["Not connected (offline test desktop)", "Displays: 960×572 (Like the Mac)"]
        );
        let info = NetworkInfo {
            round_trip: Some(Duration::from_micros(23_400)),
            received_bits: 24_300_000.0,
            sent_bits: 420_000.0,
            received_packets: 2140.0,
            sent_packets: 380.0,
            lost: 3,
            frames: 59.6,
            decode: Some(Duration::from_micros(4_100)),
            hardware: true,
            interrupted: false,
        };
        assert_eq!(
            network_lines(Some(&info), "", ""),
            [
                "Connected",
                "Round trip: 23 ms",
                "Download: 24.3 Mbit/s (2140 packets/s)",
                "Upload: 420 kbit/s (380 packets/s)",
                "Video: 60 frames/s, decode 4.1 ms (hardware)",
                "Lost or rejected packets: 3",
            ]
        );
        let quiet = NetworkInfo { round_trip: None, decode: None, interrupted: true, ..info };
        let lines = network_lines(Some(&quiet), "", "1 Mbit/s, paused while hidden");
        assert_eq!(lines[0], "Connection interrupted, reconnecting…");
        assert_eq!(lines[1], "Round trip: measuring…");
        assert_eq!(lines[4], "Video: 60 frames/s");
        assert_eq!(lines[6], "Bandwidth: 1 Mbit/s, paused while hidden");
        assert!(lines.len() <= super::super::NETWORK_LINES - 1, "room for the displays line");
    }
}

#[cfg(test)]
mod layout_change_tests {
    use super::super::{LayoutChange, layout_change};
    use crate::imaging::Display;

    /// Each reconfiguration has one reason; moving windows only (same sizes)
    /// is an arrangement change, which waits for the windows to rest.
    #[test]
    fn layout_changes_are_classified() {
        let at = |x: i32, width: u16| Display { x, y: 0, width, height: 600, rotation: 0 };
        let row = vec![at(0, 800), at(800, 800)];
        assert_eq!(layout_change(&[], &row), Some(LayoutChange::Initial));
        assert_eq!(layout_change(&row, &row), None);
        assert_eq!(layout_change(&row, &[at(800, 800), at(0, 800)]), Some(LayoutChange::Arrangement));
        assert_eq!(layout_change(&row, &[at(0, 960), at(960, 800)]), Some(LayoutChange::Size));
        assert_eq!(layout_change(&row, &row[..1]), Some(LayoutChange::Displays));
    }
}

#[cfg(test)]
mod strip_tests {
    use super::super::{NsPair, STRIP_HOLD, StripOutcome, measured_resize_zone, strip_claims, strip_decision};
    use std::time::Duration;

    /// The strip takes presses only inside the window's top band; the
    /// corners and the top edge keep resizing the window (user report
    /// 2026-10-11: corner resize hitboxes). Window coordinates, y up.
    #[test]
    fn drag_strip_leaves_the_resize_zones_to_macos() {
        let size = NsPair(600.0, 400.0);
        let zone = |x: f64, y: f64| measured_resize_zone(NsPair(x, y), size);
        let strip = |x: f64, y: f64| strip_claims(NsPair(x, y), size, 18.0) && !zone(x, y);
        assert!(strip(300.0, 390.0), "middle of the strip moves the window");
        assert!(!strip(300.0, 380.0), "below the strip: the desktop");
        for (x, y, what) in [
            (300.0, 399.0, "top edge, inside"),
            (300.0, 402.0, "top edge, outside"),
            (4.0, 392.0, "top-left corner"),
            (596.0, 392.0, "top-right corner"),
            (-2.0, 390.0, "left of the window"),
        ] {
            assert!(!strip(x, y), "{what} must resize, not move");
        }
        // Zones as measured on macOS 27: thin edges, corners up to 14 pt.
        assert!(zone(4.0, 4.0) && zone(596.0, 4.0), "bottom corners");
        assert!(zone(14.0, 4.0) && zone(586.0, 4.0) && zone(4.0, 14.0), "along the bottom and up the side");
        assert!(zone(1.0, 200.0) && zone(603.0, 200.0), "side edges inside and outside");
        assert!(!zone(300.0, 200.0) && !zone(12.0, 200.0), "the desktop");
        assert!(!zone(-6.0, 200.0), "beyond the outside margin");
        assert!(!zone(14.0, 14.0), "past the corner square");
    }

    /// Quick clicks and immediate drags go to the desktop; only a still hold
    /// moves the window.
    #[test]
    fn drag_strip_clicks_through_and_moves_only_on_hold() {
        let ms = Duration::from_millis;
        assert_eq!(strip_decision(true, 0.0, ms(50)), StripOutcome::Wait);
        assert_eq!(strip_decision(false, 0.0, ms(120)), StripOutcome::Click, "a click on a remote title");
        assert_eq!(strip_decision(false, 1.0, ms(280)), StripOutcome::Click, "a slow click still clicks");
        assert_eq!(strip_decision(true, 12.0, ms(80)), StripOutcome::DesktopDrag, "dragging a remote window");
        assert_eq!(strip_decision(true, 3.0, STRIP_HOLD - ms(1)), StripOutcome::Wait, "small tremor while waiting");
        assert_eq!(strip_decision(true, 2.0, STRIP_HOLD), StripOutcome::MoveWindow);
        assert_eq!(strip_decision(true, 30.0, ms(600)), StripOutcome::DesktopDrag, "moved before deciding");
    }
}

#[cfg(test)]
mod scroll_source_tests {
    use super::super::{posted_wheel_step, sideways_points, trackpad_scroll, wheel_units};

    /// The MX Master's wheel through Options+ counts a notch per event; the
    /// trackpad and Options+'s phased thumb wheel keep their precise scale.
    #[test]
    fn a_reposted_wheel_step_is_one_notch() {
        let options_plus = 1234;
        assert!(posted_wheel_step(true, options_plus, 0, 0));
        assert_eq!(wheel_units(false, -1.0, -13.0), -120.0, "a slow step: one notch");
        assert_eq!(wheel_units(false, -7.0, -72.0), -120.0, "a fast spin event: still one");
        assert!(!posted_wheel_step(true, 0, 0, 0), "trackpad momentum-less event");
        assert!(!posted_wheel_step(true, 0, 4, 0), "trackpad swipe");
        assert!(!posted_wheel_step(true, options_plus, 4, 0), "Options+ smooth thumb wheel");
        assert!(!posted_wheel_step(false, options_plus, 0, 0), "already notched");
    }

    /// Only a mouse's sideways-only scroll pans sideways.
    #[test]
    fn sideways_wheel_turns_become_side_pans() {
        assert_eq!(sideways_points(true, -6.0, 0.0), Some(-6.0), "the Options+ thumb wheel");
        assert_eq!(sideways_points(false, 1.0, 0.0), Some(20.0), "a tilt wheel line");
        assert_eq!(sideways_points(true, -6.0, 2.0), None, "diagonal: the vertical wheel wins");
        assert_eq!(sideways_points(true, 0.0, 0.0), None);
    }

    /// The official client's scale (its Qt 6.11, then 120 per notch): an
    /// Options+ wheel line (12–13 points) is about a fifth of a notch; a
    /// notched wheel event is one notch however fast macOS says it turned.
    #[test]
    fn scrolls_use_the_official_clients_units() {
        assert_eq!(wheel_units(true, -1.0, -13.0), -26.0);
        assert_eq!(wheel_units(true, -7.0, -72.0), -144.0);
        assert_eq!(wheel_units(false, -0.1, -1.0), -120.0);
        assert_eq!(wheel_units(false, 3.7, 37.0), 120.0);
        assert_eq!(wheel_units(false, 0.0, 0.0), 0.0);
    }

    /// The scroll shapes measured on the user's Mac (2026-10-12): only the
    /// built-in trackpad makes gestures.
    #[test]
    fn only_the_trackpad_makes_gestures() {
        let options_plus = 1234;
        assert!(trackpad_scroll(true, 0), "trackpad: precise, from the HID system");
        assert!(!trackpad_scroll(true, options_plus), "MX Master wheels posted by Logi Options+");
        assert!(!trackpad_scroll(false, 0), "a notched mouse wheel");
        assert!(!trackpad_scroll(true, -1), "made inside the app (no CGEvent)");
    }
}
#[cfg(test)]
mod bandwidth_tests {
    use super::super::{Conditions, bandwidth_policy};

    /// Hidden windows pause, a chosen limit wins over Automatic's own limits,
    /// and Automatic is the full rate on an ordinary network.
    #[test]
    fn bandwidth_follows_choice_visibility_and_network() {
        let normal = Conditions::default();
        assert_eq!(bandwidth_policy(None, normal), (12_500_000, "full (100 Mbit/s)".into()));
        assert_eq!(bandwidth_policy(Some(20), normal), (2_500_000, "20 Mbit/s, your limit".into()));
        let hotspot = Conditions { metered: true, ..normal };
        assert_eq!(bandwidth_policy(None, hotspot).0, 1_250_000);
        assert_eq!(bandwidth_policy(Some(50), hotspot).0, 6_250_000, "a chosen limit wins");
        let battery = Conditions { low_power: true, ..normal };
        assert_eq!(bandwidth_policy(None, battery).1, "10 Mbit/s, Low Power Mode");
        let hidden = Conditions { paused: true, ..hotspot };
        assert_eq!(bandwidth_policy(Some(50), hidden), (125_000, "1 Mbit/s, paused while hidden".into()));
    }
}

#[cfg(test)]
mod pointer_watch_tests {
    use super::super::{POINTER_RECOVERY, PointerWatch};
    use std::time::{Duration, Instant};

    /// Move the mouse every 50 ms for `length`, from `start`.
    fn moving(watch: &mut PointerWatch, start: Instant, length: Duration, pressed: bool) -> bool {
        let mut shown = false;
        for step in 0..=(length.as_millis() / 50) as u32 {
            let at = start + Duration::from_millis(50) * step;
            shown = watch.update(Some((10.0 + step as f64, 20.0)), pressed, at);
        }
        shown
    }

    /// A pointer the server leaves invisible while the mouse moves with no
    /// button held comes back; drags and idle hiding are left alone.
    #[test]
    fn stuck_invisible_pointer_is_recovered_but_drags_and_idle_hiding_are_not() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        // Server hides its pointer during a drag (e.g. a Houdini value ladder).
        let mut watch = PointerWatch::default();
        watch.visibility(false);
        watch.server(true);
        assert!(!moving(&mut watch, start, ms(3000), true), "a drag keeps the server's hidden pointer");
        // Released, still hidden, the mouse keeps moving: recovered.
        let released = start + ms(3100);
        assert!(!moving(&mut watch, released, POINTER_RECOVERY - ms(200), false), "too early");
        assert!(moving(&mut watch, released, POINTER_RECOVERY + ms(100), false), "stuck pointer recovered");
        assert_eq!(watch.stats(released + ms(2000)).recovered, 1);
        // Shown again by the server: recovery ends; hidden again starts over.
        watch.visibility(true);
        watch.server(false);
        assert!(!watch.update(Some((0.0, 0.0)), false, released + ms(2000)));
        watch.server(true);
        assert!(!watch.update(Some((1.0, 0.0)), false, released + ms(2050)));

        // Idle: hidden while the mouse rests (a video player) is left alone,
        // and short nudges with pauses never add up.
        let mut idle = PointerWatch::default();
        idle.server(true);
        for second in 0..10 {
            let at = start + Duration::from_secs(second);
            assert!(!idle.update(Some((5.0, 5.0)), false, at));
        }
        let nudges = start + Duration::from_secs(20);
        for nudge in 0..6u32 {
            let at = nudges + ms(1000) * nudge;
            assert!(!moving(&mut idle, at, ms(300), false), "nudge {nudge}");
        }
        // Outside the desktop windows nothing is watched.
        let mut away = PointerWatch::default();
        away.server(true);
        for step in 0..100u32 {
            assert!(!away.update(None, false, start + ms(50) * step));
        }
        assert_eq!(away.stats(start).longest_invisible, Duration::ZERO);
        let stats = idle.stats(nudges + ms(6000));
        assert!(stats.ended_invisible && stats.recovered == 0 && stats.longest_invisible >= Duration::from_secs(20));
    }
}

#[cfg(test)]
mod keyboard_tests {
    use super::super::{
        AutoRepeat, CAPS_LOCK, FLAGS_CHANGED, KEY_DOWN, KEY_UP, key_transitions, scancode,
        swap_command_control,
    };
    use std::time::{Duration, Instant};

    #[test]
    fn key_events_become_transitions() {
        assert_eq!(key_transitions(KEY_DOWN, 0x32, 0, false), [(0x32, true)]);
        assert_eq!(key_transitions(KEY_UP, 0x32, 0, false), [(0x32, false)]);
        // macOS auto-repeat is dropped; AutoRepeat uses the server's timing.
        assert!(key_transitions(KEY_DOWN, 0x32, 0, true).is_empty());
        // Modifier state follows the device bit, not a toggle: right Shift
        // pressed while left Shift is still down reports down.
        let command = (1 << 20) | 0x08;
        assert_eq!(
            key_transitions(FLAGS_CHANGED, 0x37, command, false),
            [(0x37, true)]
        );
        assert_eq!(
            key_transitions(FLAGS_CHANGED, 0x37, 0, false),
            [(0x37, false)]
        );
        assert_eq!(
            key_transitions(FLAGS_CHANGED, 0x3c, 0x02 | 0x04, false),
            [(0x3c, true)]
        );
        assert_eq!(
            key_transitions(FLAGS_CHANGED, 0x3e, 0x2000, false),
            [(0x3e, true)]
        );
        // Caps Lock reports once per toggle; the remote gets a full tap.
        assert_eq!(
            key_transitions(FLAGS_CHANGED, CAPS_LOCK, 0, false),
            [(CAPS_LOCK, true), (CAPS_LOCK, false)]
        );
        // Fn has no scancode and no transition.
        assert!(key_transitions(FLAGS_CHANGED, 0x3f, 1 << 23, false).is_empty());
    }

    #[test]
    fn auto_repeat_uses_its_timing_for_the_last_key() {
        let start = Instant::now();
        let mut repeat = AutoRepeat {
            delay: Duration::from_millis(500),
            interval: Duration::from_millis(30),
            held: None,
            disabled: false,
        };
        repeat.key(0x00, true, start); // A
        repeat.key(0x38, true, start); // Shift does not take over
        assert_eq!(repeat.due(start + Duration::from_millis(499)), None);
        assert_eq!(repeat.due(start + Duration::from_millis(500)), Some(0x00));
        assert_eq!(repeat.due(start + Duration::from_millis(520)), None);
        // A stalled loop repeats once, then resumes the interval.
        assert_eq!(repeat.due(start + Duration::from_millis(900)), Some(0x00));
        assert_eq!(repeat.due(start + Duration::from_millis(910)), None);
        repeat.key(0x01, true, start); // S takes over
        repeat.key(0x00, false, start); // releasing A leaves S repeating
        assert!(repeat.held.is_some_and(|(code, _)| code == 0x01));
        repeat.key(0x01, false, start);
        assert_eq!(repeat.due(start + Duration::from_secs(2)), None);
    }

    /// Holding a lock key toggles it once: repeats would toggle it again.
    #[test]
    fn lock_keys_never_auto_repeat() {
        use super::super::{AutoRepeat, NUM_LOCK, SCROLL_LOCK};
        let start = Instant::now();
        let mut repeat = AutoRepeat::default();
        for code in [CAPS_LOCK, NUM_LOCK, SCROLL_LOCK] {
            repeat.key(code, true, start);
            assert_eq!(repeat.due(start + Duration::from_secs(2)), None, "0x{code:02x}");
        }
    }

    #[test]
    fn lock_sync_follows_mac_caps_and_keeps_num_lock_on() {
        use super::super::{LockSync, NUM_LOCK};
        use crate::input_transport::{LOCK_CAPS, LOCK_NUM, parse_keyboard_locks};
        assert_eq!(
            parse_keyboard_locks(&[0, 10, 0, 7, 0, 0, 0, 9, 3, 0, 0, 0]).unwrap(),
            3
        );
        assert!(parse_keyboard_locks(&[0, 10, 0, 7, 0, 0, 0, 9, 3]).is_err());
        // HID LED order, as the agent reports them (updateLedState 0x640970).
        assert_eq!((LOCK_NUM, LOCK_CAPS), (1, 2));
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut sync = LockSync::default();
        // No report yet: Caps Lock key presses are forwarded instead.
        assert!(!sync.active() && sync.corrections(false, start).is_empty());
        sync.report(LOCK_CAPS); // remote Caps on, Num off
        assert_eq!(sync.corrections(false, at(0)), [CAPS_LOCK, NUM_LOCK]);
        // A report sent before the taps arrived cannot cause a second toggle.
        sync.report(LOCK_CAPS);
        assert!(sync.corrections(false, at(500)).is_empty());
        sync.report(LOCK_NUM);
        assert!(sync.corrections(false, at(2000)).is_empty());
        assert!(!sync.remote_caps());
        // Caps Lock turned on at the Mac: one tap.
        assert_eq!(sync.corrections(true, at(3000)), [CAPS_LOCK]);
        assert!(sync.remote_caps());
    }

    #[test]
    fn type_out_password_sends_deletes_and_return_without_panicking() {
        use super::super::TypeOut;
        let mut typed = TypeOut::password("aB1!");
        let mut emitted = Vec::new();
        while let Some(events) = typed.next(false) {
            emitted.push(events);
        }
        assert_eq!(emitted.len(), 40 + 4 + 1);
        assert_eq!(emitted[0], [(0x33, true), (0x33, false)]);
        assert_eq!(emitted.last().unwrap(), &[(0x24, true), (0x24, false)]);
    }

    /// A remote window can be dragged from one display's window onto
    /// another's (the drag no longer stays clamped to where it started).
    #[test]
    fn drags_follow_the_pointer_onto_another_display() {
        use super::super::{place_point, pointer_window};
        // Hovering: the window under the pointer, none between windows.
        assert_eq!(pointer_window(Some(1), None, None), Some(1));
        assert_eq!(pointer_window(None, None, None), None);
        // A drag from display 1 carried over display 2's window moves there.
        assert_eq!(pointer_window(Some(1), Some(0), Some(0)), Some(1));
        // Between windows it waits at the last window's edge, then goes on.
        assert_eq!(pointer_window(None, Some(0), Some(1)), Some(1));
        assert_eq!(pointer_window(None, Some(0), None), Some(0));
        assert_eq!(pointer_window(Some(0), Some(0), Some(1)), Some(0));
        // Released over display 2 (the release is reported at its position).
        let layout = crate::imaging::Display::layout(&[(1608, 960), (1368, 632)]);
        assert_eq!(
            place_point(&layout, 1, (100.0, 50.0)).map(|(point, _)| point),
            Some((1708.0, 50.0))
        );
    }
    /// A real two-display session ended with "invalid desktop pointer
    /// coordinates": after a resize the requested layout ran ahead of the
    /// pictures. Clicks are placed by the pictures and kept on the desktop.
    #[test]
    fn pointers_follow_the_pictures_shown_and_stay_on_the_desktop() {
        use super::super::{place_point, shown_layout};
        use crate::imaging::Display;
        // Asked for: 1608×960 and a smaller second display, 1368×656.
        let requested = Display::layout(&[(1608, 960), (1368, 656)]);
        // Still showing the second display's previous, larger picture.
        let row = crate::imaging::Arrangement::default();
        let shown = shown_layout(&[Some((1608, 960)), Some((1496, 760))], &requested, &row);
        assert_eq!((shown[1].x, shown[1].width, shown[1].height), (1608, 1496, 760));
        let ((x, y), bounds) = place_point(&shown, 1, (1495.0, 759.0)).unwrap();
        assert_eq!(bounds, (3104, 960));
        assert!(x < 3104.0 && y < 960.0, "{x},{y}");
        // With the requested layout that click was past the right edge.
        let (old_x, old_bounds) = (1608.0 + 1495.0, Display::bounds(&requested));
        assert!(old_x >= old_bounds.0 as f32);
        // Anything outside is clamped onto the desktop; a display without a
        // picture yet uses its requested size.
        assert_eq!(place_point(&shown, 1, (9999.0, -5.0)).unwrap().0, (3103.0, 0.0));
        let waiting = shown_layout(&[Some((1608, 960)), None], &requested, &row);
        assert_eq!((waiting[1].width, waiting[1].height), (1368, 656));
        assert!(place_point(&shown, 2, (0.0, 0.0)).is_none());
    }

    #[test]
    fn clipboard_text_becomes_us_key_presses() {
        use super::super::{TypeOut, is_type_clipboard_shortcut, us_key};
        assert_eq!(us_key('a'), Some((0x00, false)));
        assert_eq!(us_key('A'), Some((0x00, true)));
        assert_eq!(us_key('~'), Some((0x32, true)));
        assert_eq!(us_key('"'), Some((0x27, true)));
        assert_eq!(us_key('\\'), Some((0x2a, false)));
        assert_eq!(us_key(' '), Some((0x31, false)));
        assert_eq!(us_key('\n'), Some((0x24, false)));
        assert_eq!(us_key('é'), None);
        // Every printable ASCII character is typeable.
        assert!((' '..='~').all(|c| us_key(c).is_some()));
        // Each key maps back to the character the official scancode types.
        for c in ' '..='~' {
            let (code, _) = us_key(c).unwrap();
            assert!(scancode(code).is_some(), "{c:?}");
        }
        let mut text = TypeOut::new("Hi!\r\né");
        assert_eq!(text.skipped, 1);
        let shift = 0x38;
        assert_eq!(
            text.next(false).unwrap(),
            [(shift, true), (0x04, true), (0x04, false), (shift, false)]
        );
        // Remote Caps Lock on: a lowercase letter needs Shift, punctuation does not change.
        assert_eq!(
            text.next(true).unwrap(),
            [(shift, true), (0x22, true), (0x22, false), (shift, false)]
        );
        assert_eq!(
            text.next(true).unwrap(),
            [(shift, true), (0x12, true), (0x12, false), (shift, false)]
        );
        assert_eq!(text.next(false).unwrap(), [(0x24, true), (0x24, false)]);
        assert!(text.next(false).is_none());
        let (command, option) = (1 << 20, 1 << 19);
        assert!(is_type_clipboard_shortcut(
            KEY_DOWN,
            0x09,
            command | option | 0x28
        ));
        assert!(!is_type_clipboard_shortcut(KEY_DOWN, 0x09, command));
        assert!(!is_type_clipboard_shortcut(KEY_UP, 0x09, command | option));
        assert!(!is_type_clipboard_shortcut(
            KEY_DOWN,
            0x09,
            command | option | (1 << 17)
        ));
    }

    #[test]
    fn window_placement_round_trips_and_rejects_garbage() {
        use super::super::{NsRect, WindowPlacement};
        let placement = WindowPlacement::parse("120 140 1300 820 1\n").unwrap();
        assert_eq!(
            placement,
            WindowPlacement {
                frame: NsRect {
                    x: 120.0,
                    y: 140.0,
                    width: 1300.0,
                    height: 820.0
                },
                fullscreen: true,
                on_top: false
            }
        );
        assert_eq!(
            WindowPlacement::parse("-50 0 960 540 0").unwrap().frame.x,
            -50.0
        );
        // Keep This Display on Top is a sixth value (0 or 1).
        assert!(WindowPlacement::parse("10 20 960 540 0 1").unwrap().on_top);
        assert!(!WindowPlacement::parse("10 20 960 540 0 0").unwrap().on_top);
        for bad in [
            "",
            "1 2 3",
            "0 0 50 50 0",
            "0 0 NaN 800 0",
            "0 0 900 800 0 7",
            "a b c d e",
        ] {
            assert!(WindowPlacement::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn mac_shortcuts_trade_command_and_control() {
        let remote = |code, mac| scancode(swap_command_control(code, mac)).map(|(c, _)| c);
        assert_eq!(remote(0x37, false), Some(0x15b)); // Command -> Super
        assert_eq!(remote(0x3b, false), Some(0x1d)); // Control -> Ctrl
        assert_eq!(remote(0x37, true), Some(0x1d)); // Command -> Ctrl
        assert_eq!(remote(0x36, true), Some(0x11d)); // right Command -> right Ctrl
        assert_eq!(remote(0x3b, true), Some(0x15b)); // Control -> Super
        assert_eq!(remote(0x3e, true), Some(0x15c)); // right Control -> right Super
        assert_eq!(remote(0x3a, true), Some(0x38)); // Option stays Alt
        assert_eq!(remote(0x08, true), Some(0x2e)); // C unchanged
    }
}

#[cfg(test)]
mod window_home_tests {
    use super::super::{home_step, HomeAction};

    /// Unplugged, the window stays where macOS put it and its placement is
    /// kept; plugged back, it goes home (leaving a fullscreen first).
    #[test]
    fn a_window_returns_to_its_display_when_it_is_plugged_back_in() {
        let (mut displaced, mut returning) = (false, None);
        // On its display: nothing happens.
        assert_eq!(home_step(&mut displaced, &mut returning, true, false), HomeAction::Stay);
        assert!(!displaced && returning.is_none());
        // Unplugged: displaced, stays wherever macOS moved it, however long.
        for _ in 0..3 {
            assert_eq!(home_step(&mut displaced, &mut returning, false, false), HomeAction::Stay);
        }
        assert!(displaced);
        // Plugged back in, windowed: moves home once.
        assert_eq!(home_step(&mut displaced, &mut returning, true, false), HomeAction::MoveHome);
        assert_eq!(home_step(&mut displaced, &mut returning, true, false), HomeAction::Stay);
        assert!(!displaced && returning.is_none());
    }

    #[test]
    fn a_fullscreen_window_leaves_fullscreen_once_then_moves_home() {
        let (mut displaced, mut returning) = (true, None);
        assert_eq!(home_step(&mut displaced, &mut returning, true, true), HomeAction::LeaveFullscreen);
        // The exit animation: still fullscreen for a few passes, asked once.
        assert_eq!(home_step(&mut displaced, &mut returning, true, true), HomeAction::Stay);
        assert_eq!(home_step(&mut displaced, &mut returning, true, true), HomeAction::Stay);
        assert_eq!(home_step(&mut displaced, &mut returning, true, false), HomeAction::MoveHome);
        assert!(returning.is_none());
    }

    #[test]
    fn unplugged_again_on_the_way_home_waits_for_the_next_return() {
        let (mut displaced, mut returning) = (true, None);
        assert_eq!(home_step(&mut displaced, &mut returning, true, true), HomeAction::LeaveFullscreen);
        assert_eq!(home_step(&mut displaced, &mut returning, false, true), HomeAction::Stay);
        assert!(displaced && returning.is_none());
        assert_eq!(home_step(&mut displaced, &mut returning, true, false), HomeAction::MoveHome);
    }
}
