//! Input records as the Linux agent interprets them.
//! Keyboard: processKeyboardUpdateApdu 0x8907a0 passes the 32-bit code (bytes
//! 8..12) to `Keymap` (0x645430), keyed by set-1 codes with 0x100 for E0 keys,
//! matching the official macOS key table (PCoIPClient 0x94cf64).
//! Pointer: extractMouseData
//! 0x88d850 reads words 0..4 and bytes 18/19; mouse_cback 0x57a960 treats
//! mode bit 0 as absolute and button bits 0/1/2 as left/middle/right;
//! sendMouseEvent 0x626b60 injects REL_WHEEL = -wheel (one detent per unit).
use pcoip_rs::{desktop::LocalInput, desktop_input::InputEncoder};

fn wheel(record: &[u8; 20]) -> i16 {
    i16::from_be_bytes([record[16], record[17]])
}

fn encoder() -> InputEncoder {
    let mut encoder = InputEncoder::default();
    let pointer = LocalInput::Pointer {
        x: 960.0,
        y: 540.0,
        buttons: 0,
        width: 1920,
        height: 1080,
    };
    assert_eq!(encoder.process(pointer, 1).unwrap().records.len(), 1);
    encoder
}

fn scroll(encoder: &mut InputEncoder, vertical: f32) -> Vec<[u8; 20]> {
    encoder
        .process(
            LocalInput::Scroll {
                horizontal: 0.0,
                vertical,
            },
            2,
        )
        .unwrap()
        .records
}

#[test]
fn scroll_up_is_negative_wheel() {
    let mut encoder = encoder();
    let records = scroll(&mut encoder, 1.0);
    assert_eq!(records.len(), 1);
    assert_eq!(
        wheel(&records[0]),
        -1,
        "macOS scroll up -> agent REL_WHEEL +1"
    );
    assert_eq!(
        records[0][19] & 3,
        1,
        "absolute, not rejected (mode & 3 != 3)"
    );
    assert_eq!(wheel(&scroll(&mut encoder, -3.0)[0]), 3);
}

#[test]
fn fractional_trackpad_scroll_accumulates_to_detents() {
    let mut encoder = encoder();
    assert!(scroll(&mut encoder, 0.4).is_empty());
    assert!(scroll(&mut encoder, 0.4).is_empty());
    let records = scroll(&mut encoder, 0.4);
    assert_eq!(records.len(), 1);
    assert_eq!(wheel(&records[0]), -1);
}

#[test]
fn pointer_buttons_pass_through_as_pcoip_bits() {
    let mut encoder = encoder();
    // Bit 2 = button 3 (right) per the official header and agent mapping.
    let records = encoder
        .process(
            LocalInput::Pointer {
                x: 10.0,
                y: 10.0,
                buttons: 0b100,
                width: 1920,
                height: 1080,
            },
            3,
        )
        .unwrap()
        .records;
    assert_eq!(records[0][18], 0b100);
    assert_eq!(&records[0][..4], &[0, 10, 0, 2]);
}

/// A point off the desktop (a real two-display session clicked one during a
/// resize) is clamped onto it instead of ending the session; a desktop size
/// the agent cannot take drops the event.
#[test]
fn off_desktop_pointer_is_clamped_not_fatal() {
    let mut encoder = encoder();
    let pointer = |x: f32, y: f32, width: usize, height: usize| LocalInput::Pointer { x, y, buttons: 1, width, height };
    let records = encoder.process(pointer(3111.0, 700.0, 2980, 960), 2).unwrap().records;
    assert_eq!(records.len(), 1);
    // Absolute X: the last pixel, 2979 of 2980 → 65513 of 0..65535.
    let x = u16::from_be_bytes([records[0][8], records[0][9]]);
    assert_eq!(x, (2979u64 * 65535 / 2980) as u16);
    assert_eq!(encoder.process(pointer(-40.0, 5000.0, 2980, 960), 3).unwrap().records.len(), 1);
    let dropped = encoder.process(pointer(10.0, 10.0, 0, 960), 4).unwrap();
    assert!(dropped.records.is_empty());
    assert_eq!(dropped.dropped_pointer_events, 1);
    assert_eq!(encoder.process(pointer(f32::NAN, 1.0, 2980, 960), 5).unwrap().dropped_pointer_events, 1);
}

#[test]
fn extended_keys_use_official_0x100_form() {
    use pcoip_rs::desktop::scancode;
    for (mac_keycode, code) in [
        (0x7e, 0x148), // Up
        (0x7d, 0x150), // Down
        (0x7b, 0x14b), // Left
        (0x7c, 0x14d), // Right
        (0x75, 0x153), // forward Delete
        (0x73, 0x147), // Home
        (0x77, 0x14f), // End
        (0x74, 0x149), // Page Up
        (0x79, 0x151), // Page Down
        (0x3e, 0x11d), // right Control
        (0x3d, 0x138), // right Option
        (0x37, 0x15b), // Command
        (0x36, 0x15c), // right Command
        (0x00, 0x1e),  // A
        (0x3b, 0x1d),  // Control
        (0x32, 0x29),  // ` (minifb reported Unknown)
        (0x4b, 0x135), // keypad /
        (0x4c, 0x11c), // keypad Enter (minifb reported Return)
    ] {
        assert_eq!(
            scancode(mac_keycode).map(|(c, _)| c),
            Some(code),
            "0x{mac_keycode:02x}"
        );
    }
}

/// Every macOS keycode maps exactly as the official client's table
/// (PCoIPClient arm64, file offset 0x94cf64, u32 per keycode, 0xffffffff =
/// none), except the two client-side markers Fn (0xf03) and F15 (0x100).
#[test]
fn mac_keycodes_match_official_client_table() {
    use pcoip_rs::desktop::scancode;
    let client = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../analysis/slices/PCoIPClient.arm64"
    ))
    .expect("official client slice");
    let mut compared = 0;
    for mac_keycode in 0..0x7f_u16 {
        let offset = 0x94cf64 + 4 * usize::from(mac_keycode);
        let official = u32::from_le_bytes(client[offset..offset + 4].try_into().unwrap());
        let expected = match official {
            0xffff_ffff | 0xf03 | 0x100 => None,
            code => Some(code),
        };
        assert_eq!(
            scancode(mac_keycode).map(|(c, _)| c),
            expected,
            "0x{mac_keycode:02x}"
        );
        compared += usize::from(expected.is_some());
    }
    assert_eq!(compared, 105);
    for (mac_keycode, numpad) in [
        (0x41, true),
        (0x43, true),
        (0x45, true),
        (0x4b, true),
        (0x4c, true),
        (0x4e, true),
        (0x52, true),
        (0x5c, true),
        (0x47, false),
        (0x51, false),
        (0x24, false),
        (0x7e, false),
    ] {
        assert_eq!(
            scancode(mac_keycode).map(|(_, n)| n),
            Some(numpad),
            "0x{mac_keycode:02x}"
        );
    }
}

#[test]
fn wheel_notches_and_middle_presses_are_counted_for_the_session_log() {
    let mut encoder = encoder();
    let output = encoder.process(LocalInput::Scroll { horizontal: 0.0, vertical: -7.0 }, 2).unwrap();
    assert_eq!(output.wheel_notches, 7, "an Options+ burst of 7 lines");
    let press = |buttons| LocalInput::Pointer { x: 10.0, y: 10.0, buttons, width: 1920, height: 1080 };
    assert_eq!(encoder.process(press(0b010), 3).unwrap().middle_presses, 1);
    assert_eq!(encoder.process(press(0b011), 4).unwrap().middle_presses, 0, "still held");
    assert_eq!(encoder.process(press(0), 5).unwrap().middle_presses, 0);
}

#[test]
fn an_options_plus_wheel_line_is_a_fifth_of_a_notch_as_in_the_official_client() {
    let mut encoder = encoder();
    // 13-point lines: 26 units each; the fifth line passes 120 (10 carried).
    let sent: Vec<usize> = (0..5).map(|_| scroll(&mut encoder, -26.0 / 120.0).len()).collect();
    assert_eq!(sent, [0, 0, 0, 0, 1]);
    let records = scroll(&mut encoder, -110.0 / 120.0);
    assert_eq!(wheel(&records[0]), 1, "the carried 10 units complete the next notch");
}
