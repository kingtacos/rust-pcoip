//! Imaging slice acks and the unreliable UFCC channel.
use pcoip_rs::{
    data_header::DataHeader,
    imaging::{
        AckTable, DEFAULT_QUALITY, Display, SliceResult, apdu, apdu_type, cfg_ack, dmt_ack,
        topology,
    },
    transport_protocol::UnreliableChannel,
    video_transport::MediaPacket,
};
use serde_json::Value;

/// Original send_ack_msg 0x106a50 executed in Unicorn
/// (work/local-macos/video-feedback/slice_ack_probe.py).
#[test]
fn slice_ack_matches_native_send_ack_msg() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/arm64-slice-ack.json")).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for case in cases {
        let name = case["case"].as_str().unwrap();
        let slots: Vec<(u8, u8, bool)> = case["slots_before"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(seq, v)| {
                (
                    seq.parse().unwrap(),
                    v[0].as_u64().unwrap() as u8,
                    v[1].as_u64().unwrap() != 0,
                )
            })
            .collect();
        let mut table = AckTable::with_state(
            case["expected_index"].as_u64().unwrap() as u8,
            case["counter_before"].as_u64().unwrap() as u16,
            0x77,
            &slots,
        );
        let extra: Vec<u32> = case["extra_words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u32)
            .collect();
        let ack = table
            .encode(case["rate_stub"].as_u64().unwrap() as u32, &extra)
            .unwrap();
        assert_eq!(hex::encode(&ack), case["apdu"].as_str().unwrap(), "{name}");
        assert_eq!(apdu_type(&ack).unwrap(), apdu::SLICE_ACK);
        assert_eq!(
            u64::from(table.counter()),
            case["counter_after"].as_u64().unwrap(),
            "{name}"
        );
        let after = case["nonzero_states_after"].as_object().unwrap();
        for sequence in 0..=255u8 {
            let want = after
                .get(&sequence.to_string())
                .map_or(0, |v| v.as_u64().unwrap() as u8);
            assert_eq!(table.state(sequence), want, "{name} slot {sequence}");
        }
    }
}

fn tag(sequence: u8, ack_requested: bool) -> u64 {
    (u64::from(sequence) << 40) | (u64::from(ack_requested) << 39)
}

/// process_one_slice_result 0x10656c, read statically (not emulated).
#[test]
fn slice_results_follow_native_ack_policy() {
    let mut table = AckTable::default();
    assert_eq!(
        table
            .record(tag(0, false), SliceResult::Success, 0)
            .unwrap(),
        None
    );
    let ack = table
        .record(tag(1, true), SliceResult::Success, 0)
        .unwrap()
        .unwrap();
    assert_eq!(&ack[11..13], &[1, 1]);
    assert_eq!(&ack[13..15], &[0, 0], "unrequested success is not reported");
    // Slices 2 and 3 never completed: both become losses with the next result.
    let ack = table
        .record(tag(4, false), SliceResult::Success, 0)
        .unwrap()
        .unwrap();
    assert_eq!(&ack[11..19], &[4, 1, 3, 2, 2, 2, 1, 1]);
    let ack = table
        .record(tag(5, false), SliceResult::BadDecode, 0)
        .unwrap()
        .unwrap();
    assert_eq!(&ack[11..13], &[5, 4]);
    assert_eq!(
        u16::from_le_bytes([ack[8], ack[9]]),
        2,
        "ack counter increments"
    );
}

/// The agent drops slice acks whose byte 10 is not its current imaging
/// sub-session (`MgmtImgUFCC::processSliceAckMessage` 0x715590), which the
/// client learns from video packet headers (tag bits 48..51).
#[test]
fn slice_ack_carries_packet_sub_session() {
    let mut table = AckTable::default();
    let sub_session = |sequence: u8, value: u64| tag(sequence, true) | (value << 48);
    let ack = table
        .record(sub_session(0, 3), SliceResult::Success, 0)
        .unwrap()
        .unwrap();
    assert_eq!(ack[10], 3);
    let ack = table
        .record(sub_session(1, 4), SliceResult::Loss, 0)
        .unwrap()
        .unwrap();
    assert_eq!(ack[10], 4);
}

/// Layouts read from rx_cfg 0x100328, tx_topology 0x1008d0 and rx_dmt
/// 0x100bd0 disassembly (static, not emulated).
#[test]
fn imaging_replies_follow_native_layouts() {
    let display = [Display {
        x: -1,
        y: 2,
        width: 1920,
        height: 1080,
        rotation: 3,
    }];
    let entry = |bytes: &[u8]| {
        assert_eq!(&bytes[..4], &(-1i32).to_le_bytes());
        assert_eq!(&bytes[4..8], &2u32.to_le_bytes());
        assert_eq!(&bytes[8..12], &[0x80, 0x07, 0x38, 0x04]);
        assert_eq!(&bytes[12..16], &3u32.to_le_bytes());
    };
    let topology = topology(&display).unwrap();
    assert_eq!(topology.len(), 68);
    assert_eq!(apdu_type(&topology).unwrap(), apdu::TOPOLOGY_SET);
    entry(&topology[4..20]);
    assert!(
        topology[20..].iter().all(|b| *b == 0),
        "absent displays are zero"
    );

    let ack = cfg_ack(DEFAULT_QUALITY, &display).unwrap();
    assert_eq!(ack.len(), 76);
    assert_eq!(&ack[..12], &[0, 0, 0, 1, 40, 0, 0, 0, 80, 0, 0, 0]);
    entry(&ack[12..28]);

    let mut dmt = vec![0; 300];
    dmt[..4].copy_from_slice(&apdu::QUAD_DMT.to_be_bytes());
    for (index, byte) in dmt.iter_mut().enumerate().skip(4) {
        *byte = index as u8;
    }
    let ack = dmt_ack(&dmt).unwrap();
    assert_eq!(ack.len(), 296);
    assert_eq!(&ack[..4], &[0, 0, 0, 3]);
    assert_eq!(&ack[4..8], &dmt[4..8]);
    assert_eq!(
        &ack[8..0xe8],
        &dmt[0xc..0xec],
        "four 56-byte display timings"
    );
    assert_eq!(&ack[0xe8..], &dmt[0xec..], "64-byte tail");
    assert!(dmt_ack(&dmt[..299]).is_err());
}

/// Rate values read from the frozen official session (decoder-rate-state.json);
/// update rule from mgmt_img_decoder_capability_update 0xff0e4 (static).
#[test]
fn decoder_capability_uses_captured_rate_and_native_change_rule() {
    use pcoip_rs::imaging::{INITIAL_DECODER_RATE, capability_due, decoder_capability};
    assert_eq!(INITIAL_DECODER_RATE, 100_000 * 125);
    let message = decoder_capability(INITIAL_DECODER_RATE);
    assert_eq!(message[..4], [0, 0, 0, 9]);
    assert_eq!(
        u32::from_le_bytes(message[4..].try_into().unwrap()),
        12_500_000
    );
    assert_eq!(
        &decoder_capability(0x1f)[4..],
        &[0x20, 0, 0, 0],
        "native lsb rounding"
    );
    assert!(
        capability_due(INITIAL_DECODER_RATE, 0),
        "first estimate is advertised"
    );
    assert!(!capability_due(INITIAL_DECODER_RATE, INITIAL_DECODER_RATE));
    assert!(!capability_due(1000, 1100), "10% change is ignored");
    assert!(capability_due(1000, 1110), "11% change is advertised");
    assert!(!capability_due(0, 1000), "zero estimate is never sent");
}

#[test]
fn ufcc_channel_uses_unreliable_header_and_drops_stale_data() {
    let mut channel = UnreliableChannel::new(9).unwrap();
    for sequence in 0..2 {
        let packet = channel.send(&[2, 0, 1, 0]).unwrap();
        let parsed = MediaPacket::parse(&packet).unwrap();
        assert_eq!(parsed.header.bytes[..2], [9, 3]);
        assert_eq!(parsed.header.words, [sequence, 0]);
        assert_eq!(parsed.header.dwords, [0, 0]);
    }
    let data = |sequence| DataHeader {
        bytes: [9, 1, 0, 0],
        words: [sequence, 0],
        dwords: [0, 0],
    };
    assert!(channel.accept(data(7)));
    assert!(!channel.accept(data(7)), "duplicate");
    assert!(!channel.accept(data(6)), "stale");
    assert!(channel.accept(data(9)), "loss is not retransmitted");
    let control = DataHeader {
        bytes: [9, 8, 0, 0],
        ..data(10)
    };
    assert!(
        !channel.accept(control),
        "control packets are not UFCC data"
    );
}

/// Original mgmt_img_apdu_tlv_bstream_encode (0xf4c24) run in Unicorn with a
/// patterned settings struct (work/local-macos/imaging-ext/tlv_encode_probe.py).
#[test]
fn extended_ack_settings_match_native_tlv_encoder() {
    use pcoip_rs::imaging::{CfgSettings, cfg_ack_extended, dmt_ack_extended};
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/arm64-imaging-settings-tlv.json")).unwrap();
    let results = fixture["results"].as_array().unwrap();
    let pattern = hex::decode(results[0]["input_pattern"].as_str().unwrap()).unwrap();
    let field = |offset: usize| u32::from_le_bytes(pattern[offset..offset + 4].try_into().unwrap());
    let settings = CfgSettings {
        quality_preference: field(0x0c),
        build_to_lossless: field(0x10),
        max_frame_rate: field(0x14),
        client_config: field(0x18),
    };
    let display = [Display::default()];
    let ack = cfg_ack_extended((40, 80), &display, settings).unwrap();
    assert_eq!(ack.len(), 76 + 48);
    assert_eq!(ack[..76], cfg_ack((40, 80), &display).unwrap()[..]);
    assert_eq!(
        hex::encode(&ack[76..]),
        results[0]["bytes"].as_str().unwrap()
    );

    let mut dmt = vec![0; 300];
    dmt[..4].copy_from_slice(&apdu::QUAD_DMT.to_be_bytes());
    let ack = dmt_ack_extended(&dmt, field(0)).unwrap();
    assert_eq!(ack.len(), 296 + 12);
    assert_eq!(
        hex::encode(&ack[296..]),
        results[1]["bytes"].as_str().unwrap()
    );
}

/// Window-size display requests: clamped to 640×480–4096×2160, sides a
/// multiple of 8 (the workstation applies only those), and encoded into
/// TOPOLOGY_SET like the official 2560x1382 resize.
#[test]
fn window_resize_display_is_clamped_and_encoded() {
    let requested = Display::single(2560, 1382);
    assert_eq!((requested.width, requested.height), (2560, 1376));
    let odd = Display::single(1513, 983);
    assert_eq!((odd.width, odd.height), (1512, 976));
    // Seen live: an 860-wide window became an 856-wide display.
    assert_eq!(Display::single(860, 571).width, 856);
    let tiny = Display::single(100, 100);
    assert_eq!((tiny.width, tiny.height), (640, 480));
    // Larger than the limit: scaled down keeping the aspect ratio (5K 16:9).
    let five_k = Display::single(5120, 2880);
    assert_eq!((five_k.width, five_k.height), (3840, 2160));
    let huge = Display::single(10000, 9000);
    assert_eq!((huge.width, huge.height), (2400, 2160));
    // Built-in MacBook Pro display in fullscreen below the notch: unchanged.
    let fullscreen = Display::single(3024, 1890);
    assert_eq!((fullscreen.width, fullscreen.height), (3024, 1888));
    // The official client's resize, encoded as sent.
    let display = Display { width: 2560, height: 1382, ..requested };
    let apdu = topology(&[display]).unwrap();
    assert_eq!(apdu_type(&apdu).unwrap(), apdu::TOPOLOGY_SET);
    assert_eq!(
        &apdu[12..16],
        &[0x00, 0x0a, 0x66, 0x05],
        "width 2560, height 1382 little-endian"
    );
}

#[test]
fn displays_are_laid_out_left_to_right() {
    use pcoip_rs::imaging::Display;
    let layout = Display::layout(&[(3024, 1890), (1201, 1601), (5120, 2880)]);
    let places: Vec<_> = layout.iter().map(|d| (d.x, d.y, d.width, d.height)).collect();
    // Each display is fitted like a single one (multiples of 8, ≤ 4096×2160).
    assert_eq!(places, [(0, 0, 3024, 1888), (3024, 0, 1200, 1600), (4224, 0, 3840, 2160)]);
    assert_eq!(Display::bounds(&layout), (8064, 2160));
    // The topology carries at most four displays.
    assert_eq!(Display::layout(&[(800, 600); 6]).len(), 4);
    let topology = pcoip_rs::imaging::topology(&layout).unwrap();
    assert_eq!(i32::from_le_bytes(topology[4 + 16..8 + 16].try_into().unwrap()), 3024);
}

/// Remote displays follow how their windows lie on the Mac, whatever the
/// windows' sizes, screens or overlaps, and always tile without gaps or
/// overlaps.
#[test]
fn displays_follow_the_window_arrangement() {
    use pcoip_rs::imaging::{Arrangement, Display, Side};
    let places = |layout: &[Display]| layout.iter().map(|d| (d.x, d.y, d.width, d.height)).collect::<Vec<_>>();
    // Cocoa frames (y up). Display 2's window to the LEFT of display 1's, on a
    // denser screen: it goes to the left remotely too; tops aligned.
    let left = Arrangement::from_frames(&[(1000.0, 200.0, 800.0, 500.0), (100.0, 300.0, 600.0, 400.0)]);
    assert_eq!(left.0, [(1, 0, Side::Right)]);
    assert_eq!(places(&left.place(&[(1600, 1000), (1800, 1200)])), [(1800, 0, 1600, 1000), (0, 0, 1800, 1200)]);
    // An external monitor ABOVE the laptop (fullscreen windows = screens).
    let above = Arrangement::from_frames(&[(0.0, 0.0, 1512.0, 982.0), (-200.0, 982.0, 1920.0, 1080.0)]);
    assert_eq!(above.0, [(1, 0, Side::Below)]);
    assert_eq!(places(&above.place(&[(3024, 1964), (3840, 2160)])), [(0, 2160, 3024, 1960), (0, 0, 3840, 2160)]);
    // Overlapping windows: the axis that separates them most wins; identical
    // centres keep index order.
    let overlap = Arrangement::from_frames(&[(0.0, 0.0, 1000.0, 600.0), (300.0, -50.0, 1000.0, 600.0)]);
    assert_eq!(overlap.0, [(0, 1, Side::Right)]);
    let same = Arrangement::from_frames(&[(0.0, 0.0, 800.0, 600.0), (0.0, 0.0, 800.0, 600.0)]);
    assert_eq!(same.0, [(0, 1, Side::Right)]);
    // A cascaded new window (48 pt down and right) has not been arranged yet.
    let cascade = Arrangement::from_frames(&[(391.0, 367.0, 960.0, 572.0), (439.0, 319.0, 960.0, 572.0)]);
    assert_eq!(cascade.0, [(0, 1, Side::Right)]);
    // Overlapping but clearly lower: below.
    let lower = Arrangement::from_frames(&[(0.0, 400.0, 1000.0, 600.0), (100.0, 0.0, 1000.0, 600.0)]);
    assert_eq!(lower.0, [(0, 1, Side::Below)]);
    // Four windows in an L and a column: every pair stays apart, nothing
    // overlaps, everything is non-negative and the desktop starts at 0,0.
    let frames = [
        (0.0, 600.0, 1000.0, 600.0),   // top left
        (1000.0, 600.0, 700.0, 600.0), // top right
        (0.0, 0.0, 1000.0, 600.0),     // bottom left
        (1000.0, -400.0, 700.0, 1000.0), // tall, bottom right
    ];
    let sizes = [(2000, 1200), (1400, 1200), (2000, 1200), (1400, 2000)];
    let layout = Arrangement::from_frames(&frames).place(&sizes);
    assert_eq!(places(&layout), [(0, 0, 2000, 1200), (2000, 0, 1400, 1200), (0, 1200, 2000, 1200), (2000, 1200, 1400, 2000)]);
    for (index, a) in layout.iter().enumerate() {
        assert!(a.x >= 0 && a.y >= 0);
        for b in &layout[index + 1..] {
            let apart = a.x + i32::from(a.width) <= b.x
                || b.x + i32::from(b.width) <= a.x
                || a.y + i32::from(a.height) <= b.y
                || b.y + i32::from(b.height) <= a.y;
            assert!(apart, "{a:?} overlaps {b:?}");
        }
    }
    assert!(layout.iter().any(|d| d.x == 0) && layout.iter().any(|d| d.y == 0));
    // Without an arrangement (or for pairs it lacks): a row, as before.
    assert_eq!(Arrangement::default().place(&[(800, 600), (800, 600)]), Display::layout(&[(800, 600), (800, 600)]));
    assert_eq!(places(&left.place(&[(800, 600), (800, 600), (800, 600)]))[2], (1600, 0, 800, 600));
}
