use data_header::DataHeader;
use pcoip_rs::video_transport::{Assembler, Fragment};
pub use pcoip_rs::{Error, Result, data_header};
fn fragment(index: u16, end: bool, sequence: u16) -> Fragment {
    Fragment::from_header(DataHeader {
        bytes: [2, 1, 0, 0],
        words: [sequence, 0],
        dwords: [
            (2 << 22) | index as u32 | if end { 0x8000 } else { 0 },
            (1 << 21) | (3 << 16) | (254 << 8),
        ],
    })
    .unwrap()
}
#[test]
fn routing_and_out_of_order_wrap() {
    let f = fragment(2, true, 0);
    assert_eq!(
        (
            f.route.port,
            f.route.codec,
            f.route.sub_session,
            f.route.slice_sequence
        ),
        (2, 1, 3, 254)
    );
    assert_eq!(f.tag, (0x23fe00u64 << 32) | 0x808002);
    let mut a = Assembler::default();
    assert!(a.push(f, b"C").unwrap().is_none());
    assert!(a.push(fragment(0, false, 65534), b"A").unwrap().is_none());
    assert!(a.push(fragment(0, false, 65534), b"A").unwrap().is_none());
    let s = a.push(fragment(1, false, 65535), b"B").unwrap().unwrap();
    assert_eq!(s.payload, b"ABC");
    assert_eq!(s.tag, f.tag);
    assert_eq!(s.route, f.route);
}
#[test]
fn rejects_corrupt_chains_and_enforces_limits() {
    let mut a = Assembler::new(2, 1);
    a.push(fragment(0, false, 1), b"AA").unwrap();
    assert!(a.push(fragment(1, true, 2), b"B").is_err());
    assert_eq!(
        a.push(fragment(0, true, 3), b"C").unwrap().unwrap().payload,
        b"C"
    );
    a.push(fragment(0, false, 4), b"A").unwrap();
    assert!(a.push(fragment(1, true, 6), b"B").is_err());
    a.push(fragment(0, false, 1), b"A").unwrap();
    assert!(a.push(fragment(0, false, 1), b"X").is_err());
    a.expire(std::time::Duration::ZERO);
    a.clear();
    a.discard(fragment(0, true, 1).route);
}
#[test]
fn original_arm64_tag_extraction() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-video-tag.json")).unwrap();
    for f in fixtures["fixtures"].as_array().unwrap() {
        let high = f["descriptor_words"][0].as_u64().unwrap() as u32;
        let low = f["descriptor_words"][1].as_u64().unwrap() as u32;
        let h = DataHeader {
            bytes: [2, 1, 0, 0],
            words: [0, 0],
            dwords: [low, high],
        };
        assert_eq!(
            format!("{:014x}", Fragment::from_header(h).unwrap().tag),
            f["tag_hex"].as_str().unwrap()
        );
    }
}
#[test]
fn encrypted_media_to_complete_h264_payload() {
    use pcoip_rs::{
        data_crypto::{Receiver, Sender},
        video_transport::{H264Stream, MediaPacket},
    };
    let mut sender = Sender::new([42; 32], 123, 456, 0, [1, 2]).unwrap();
    let mut receiver = Receiver::new([42; 32], 123, 456).unwrap();
    let clip = include_bytes!("fixtures/video/baseline-320x180.h264");
    let pieces: Vec<_> = clip.chunks(900).collect();
    let mut stream = H264Stream::new(2, 1).unwrap();
    let mut complete = None;
    for (index, piece) in pieces.iter().enumerate() {
        let f = fragment(index as u16, index == pieces.len() - 1, index as u16);
        let h = DataHeader {
            bytes: [2, 1, 0, 0],
            words: [f.packet_sequence, 0],
            dwords: [f.tag as u32, (f.tag >> 32) as u32],
        };
        let plaintext = MediaPacket::encode(h, piece).unwrap();
        assert_eq!(plaintext.len() % 16, 12);
        assert_eq!(MediaPacket::parse(&plaintext).unwrap().body, *piece);
        let packet = sender.encrypt(&plaintext).unwrap();
        let result = stream.push_encrypted(&mut receiver, &packet).unwrap();
        if index != pieces.len() - 1 {
            assert!(result.is_none());
        } else {
            complete = result;
        }
    }
    assert_eq!(complete.unwrap().payload, clip);
    stream.reset();
    assert!(H264Stream::new(4, 0).is_err());
    let bad = DataHeader {
        bytes: [2, 1, 255, 0],
        words: [0, 0],
        dwords: [0, 0],
    }
    .encode();
    assert!(MediaPacket::parse(&bad).is_err());
}
#[test]
fn native_inner_padding_boundaries() {
    use pcoip_rs::video_transport::MediaPacket;
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-inner-padding.json")).unwrap();
    for fixture in fixtures["fixtures"].as_array().unwrap() {
        let length = fixture["body_length"].as_u64().unwrap() as usize;
        let header = DataHeader {
            bytes: [2, 1, 99, 7],
            words: [123, 456],
            dwords: [78, 90],
        };
        let body = vec![0x42; length];
        let encoded = MediaPacket::encode(header, &body).unwrap();
        let padding = fixture["padding"].as_u64().unwrap() as usize;
        assert_eq!(encoded.len(), 16 + length + padding);
        assert_eq!(encoded[2], padding as u8);
        assert!(encoded[16 + length..].iter().all(|b| *b == 0));
        let parsed = MediaPacket::parse(&encoded).unwrap();
        assert_eq!(parsed.body, body);
        assert_eq!(parsed.header.bytes, [2, 1, padding as u8, 7]);
        assert_eq!(parsed.header.words, header.words);
        assert_eq!(parsed.header.dwords, header.dwords);
    }
}

#[test]
fn negotiated_codec_id_controls_routing_and_assembly() {
    use pcoip_rs::video_transport::{H264Stream, MediaPacket};
    let packet = |index: u16, end: bool, codec: u32, port: u32, body: &[u8]| {
        MediaPacket::encode(
            DataHeader {
                bytes: [2, 1, 0, 0],
                words: [index, 0],
                dwords: [
                    (port << 22) | u32::from(index) | if end { 0x8000 } else { 0 },
                    (codec << 21) | (17 << 8),
                ],
            },
            body,
        )
        .unwrap()
    };
    let first = packet(0, false, 2, 0, b"A");
    let last = packet(1, true, 3, 0, b"B");
    let mut legacy = H264Stream::with_codec_id(0, 0, false).unwrap();
    assert!(legacy.push_plaintext(&first).unwrap().is_none());
    let slice = legacy.push_plaintext(&last).unwrap().unwrap();
    assert_eq!(slice.payload, b"AB");
    assert_eq!(slice.route.codec, 0);
    assert!(
        legacy
            .push_plaintext(&packet(0, true, 3, 1, b"wrong port"))
            .unwrap()
            .is_none()
    );
    let mut indexed = H264Stream::with_codec_id(0, 0, true).unwrap();
    assert!(
        indexed
            .push_plaintext(&packet(0, true, 2, 0, b"other codec"))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        indexed
            .push_plaintext(&packet(0, true, 0, 0, b"H264"))
            .unwrap()
            .unwrap()
            .payload,
        b"H264"
    );
    assert!(H264Stream::with_codec_id(0, 1, false).is_err());
}

/// A multi-display session accepts every port (native DataTagRouter routes
/// per port and codec slot) and keeps each display's slices apart, even when
/// their fragments interleave; other codec slots stay foreign.
#[test]
fn all_ports_stream_keeps_displays_apart() {
    use pcoip_rs::video_transport::{H264Stream, MediaPacket};
    let packet = |index: u16, end: bool, port: u32, codec: u32, body: &[u8]| {
        MediaPacket::encode(
            DataHeader {
                bytes: [2, 1, 0, 0],
                words: [index, 0],
                dwords: [
                    (port << 22) | u32::from(index) | if end { 0x8000 } else { 0 },
                    (codec << 21) | (17 << 8),
                ],
            },
            body,
        )
        .unwrap()
    };
    let mut stream = H264Stream::all_ports(0, true).unwrap();
    assert!(stream.push_plaintext(&packet(0, false, 0, 0, b"P0-")).unwrap().is_none());
    assert!(stream.push_plaintext(&packet(0, false, 1, 0, b"P1-")).unwrap().is_none());
    let second = stream.push_plaintext(&packet(1, true, 1, 0, b"b")).unwrap().unwrap();
    assert_eq!((second.route.port, second.payload.as_slice()), (1, &b"P1-b"[..]));
    let first = stream.push_plaintext(&packet(1, true, 0, 0, b"a")).unwrap().unwrap();
    assert_eq!((first.route.port, first.payload.as_slice()), (0, &b"P0-a"[..]));
    assert!(stream.push_plaintext(&packet(0, true, 3, 2, b"x")).unwrap().is_none());
    assert_eq!(stream.foreign_packets(), 1);
}

/// A slice whose fragment was lost does not block the slice that reuses its
/// 8-bit sequence after the wrap (it lost a picture at every wrap before).
#[test]
fn stale_incomplete_slice_is_replaced_after_sequence_wrap() {
    let mut a = Assembler::default();
    // Fragment 1 of a two-fragment slice is lost.
    assert!(a.push(fragment(0, false, 10), b"old").unwrap().is_none());
    std::thread::sleep(std::time::Duration::from_millis(300));
    // The same route and index after the wrap, with new data.
    assert!(a.push(fragment(0, false, 500), b"new").unwrap().is_none());
    let slice = a.push(fragment(1, true, 501), b"!").unwrap().unwrap();
    assert_eq!(slice.payload, b"new!");
}
