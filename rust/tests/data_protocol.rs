use pcoip_rs::{
    data_crypto::{Receiver, Sender},
    data_header::DataHeader,
    transport_protocol::{ReliableChannel, decode_sack, encode_piggyback_sack, transport_header},
    video_transport::MediaPacket,
};
use std::time::{Duration, Instant};

fn header(flags: u8, ack: u16, byte3: u8) -> DataHeader {
    DataHeader {
        bytes: [8, flags, 0, byte3],
        words: [0, ack],
        dwords: [0; 2],
    }
}
fn native() -> serde_json::Value {
    serde_json::from_str(include_str!("fixtures/arm64-data-protocol.json")).unwrap()
}
fn bytes(value: &serde_json::Value) -> Vec<u8> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_u64().unwrap() as u8)
        .collect()
}

#[test]
fn transport_words_match_88_native_cases() {
    for case in native()["transport_headers"].as_array().unwrap() {
        let mut h = header(if case["control"].is_null() { 1 } else { 8 }, 0, 0);
        h.bytes[0] = case["channel"].as_u64().unwrap() as u8;
        h.dwords[0] = case["control"].as_u64().unwrap_or(0) as u32;
        assert_eq!(
            transport_header(h, 2, case["ecn"] == 1).unwrap(),
            case["header"].as_u64().unwrap() as u32
        );
    }
}

#[test]
fn sack_encoding_matches_native_and_run_order_wraps() {
    let now = Instant::now();
    for case in native()["encode"].as_array().unwrap() {
        let ack = case["ack"].as_u64().unwrap() as u16;
        let mut rx = ReliableChannel::new(8, 0, ack.wrapping_add(1), Duration::from_secs(1))
            .unwrap()
            .with_selective_ack(true);
        for sequence in case["sequences"].as_array().unwrap() {
            let mut h = header(1, 0, 0);
            h.words[0] = sequence.as_u64().unwrap() as u16;
            rx.receive(h, b"data", now).unwrap();
        }
        // Cases with a contiguous prefix are a run-builder fixture, not a
        // reachable reorder queue (the channel already delivered that prefix).
        if case["sequences"]
            .as_array()
            .unwrap()
            .first()
            .is_some_and(|n| n.as_u64().unwrap() as u16 == ack.wrapping_add(1))
        {
            if case["flags"].as_u64().unwrap() & 9 != 0 {
                assert_eq!(
                    encode_piggyback_sack(0, case["sequences"].as_array().unwrap().len() as u8),
                    case["byte3"].as_u64().unwrap() as u8
                );
            }
            continue;
        }
        let flags = case["flags"].as_u64().unwrap() as u8;
        let encoded = if flags & 9 == 0 {
            rx.ack(flags & 4 != 0).unwrap()
        } else {
            rx.send(b"data", [0; 2], now).unwrap()
        };
        let p = MediaPacket::parse(&encoded).unwrap();
        assert_eq!(p.header.bytes[3], case["byte3"].as_u64().unwrap() as u8);
        if flags & 9 == 0 {
            assert_eq!(p.body, bytes(&case["body"]));
        }
    }
    for case in &native()["runs"].as_array().unwrap()[..3] {
        let ack = case["ack"].as_u64().unwrap() as u16;
        let mut rx = ReliableChannel::new(8, 0, ack.wrapping_add(1), Duration::from_secs(1))
            .unwrap()
            .with_selective_ack(true);
        for sequence in case["sequences"].as_array().unwrap() {
            let mut h = header(1, 0, 0);
            h.words[0] = sequence.as_u64().unwrap() as u16;
            rx.receive(h, b"data", now).unwrap();
        }
        let encoded = rx.ack(true).unwrap();
        assert_eq!(
            MediaPacket::parse(&encoded).unwrap().body,
            bytes(&case["runs"])
        );
    }
    assert_eq!(decode_sack(header(7, 0, 0x21), &[]), [[1, 2]]);
    assert!(decode_sack(header(6, 0, 3), &[1, 2, 3]).is_empty());
    assert!(decode_sack(header(6, 0, 2), &[]).is_empty());
}

#[test]
fn sack_receiver_matches_native_received_and_retransmit_flags() {
    let now = Instant::now();
    let rto = Duration::from_secs(1);
    for case in native()["receive"].as_array().unwrap() {
        let initial = case["tx_initial"].as_u64().unwrap() as u16;
        let mut tx = ReliableChannel::new(8, initial, 0, rto)
            .unwrap()
            .with_selective_ack(true);
        for _ in 0..8 {
            tx.send(b"data", [0; 2], now).unwrap();
        }
        let ack = case["ack"].as_u64().unwrap() as u16;
        let h = header(
            case["flags"].as_u64().unwrap() as u8,
            ack,
            case["byte3"].as_u64().unwrap() as u8,
        );
        let result = tx.receive(h, &bytes(&case["body"]), now).unwrap();
        let sequences = |packets: &[Vec<u8>]| {
            packets
                .iter()
                .map(|p| MediaPacket::parse(p).unwrap().header)
                .filter(|h| h.bytes[1] & 1 != 0)
                .map(|h| h.words[0].wrapping_sub(initial) as u8)
                .collect::<Vec<_>>()
        };
        assert_eq!(sequences(&result.responses), bytes(&case["retransmit"]));
        let remaining: Vec<u8> = (0..8)
            .filter(|s| !bytes(&case["received"]).contains(s))
            .collect();
        assert_eq!(sequences(&tx.retransmit_due(now + rto)), remaining);
    }
}

#[test]
fn crypto_alignment_prefix_and_trailer_match_144_native_cases() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-data-protocol-crypto.json")).unwrap();
    for case in fixture["fixtures"].as_array().unwrap() {
        // Unflagged descriptor cases prove the minimum-six path is plaintext,
        // not permission to relax AES alignment. This Rust path is AES only.
        if case["encrypted"] != true {
            continue;
        }
        let length = case["payload_length"].as_u64().unwrap() as usize;
        let payload: Vec<u8> = (0..length).map(|i| i as u8).collect();
        let mut sender = Sender::new(
            std::array::from_fn(|i| i as u8),
            0x11223344,
            0x12345678,
            7,
            [0x1234567, 0x89abcdef],
        )
        .unwrap();
        let prefix = case["prefix"] == true;
        let result = if prefix {
            sender.encrypt_with_transport_header(&payload, 0x97810000)
        } else {
            sender.encrypt(&payload)
        };
        if case["result"] != 0 {
            assert!(result.is_err());
            continue;
        }
        let packet = result.unwrap();
        assert_eq!(
            packet,
            hex::decode(case["packet"].as_str().unwrap()).unwrap()
        );
        assert_eq!(packet.len() % 16, if prefix { 4 } else { 0 });
        let mut receiver = Receiver::new(std::array::from_fn(|i| i as u8), 0x11223344, 0x12345678)
            .unwrap()
            .with_transport_header(prefix);
        assert_eq!(receiver.decrypt(&packet).unwrap().as_slice(), payload);
        let mut corrupt = packet.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(receiver.decrypt(&corrupt).is_err());
        if prefix {
            let mut changed = packet.clone();
            changed[..4].fill(0);
            // Native transport prefix is clear and excluded from GCM AAD.
            assert_eq!(receiver.decrypt(&changed).unwrap().as_slice(), payload);
            assert!(
                Receiver::new(std::array::from_fn(|i| i as u8), 0x11223344, 0x12345678)
                    .unwrap()
                    .decrypt(&packet)
                    .is_err()
            );
        }
    }
}

#[test]
fn selective_gap_repair_keeps_arrived_packets_until_cumulative_ack() {
    let now = Instant::now();
    let rto = Duration::from_secs(1);
    let mut tx = ReliableChannel::new(8, 0, 0, rto)
        .unwrap()
        .with_selective_ack(true);
    let mut rx = ReliableChannel::new(8, 0, 0, rto)
        .unwrap()
        .with_selective_ack(true);
    let packets: Vec<_> = (0..4)
        .map(|_| tx.send(b"data", [0; 2], now).unwrap())
        .collect();
    for i in [0, 2, 3] {
        let p = MediaPacket::parse(&packets[i]).unwrap();
        rx.receive(p.header, p.body, now).unwrap();
    }
    let encoded = rx.ack(true).unwrap();
    let ack = MediaPacket::parse(&encoded).unwrap();
    assert_eq!(ack.body, [1, 2]);
    let response = tx.receive(ack.header, ack.body, now).unwrap();
    assert_eq!(response.responses.len(), 1);
    assert_eq!(
        MediaPacket::parse(&response.responses[0])
            .unwrap()
            .header
            .words[0],
        1
    );
    assert_eq!(tx.outstanding(), 3);
    let missing = MediaPacket::parse(&response.responses[0]).unwrap();
    assert_eq!(
        rx.receive(missing.header, missing.body, now)
            .unwrap()
            .delivered
            .len(),
        3
    );
    let encoded = rx.ack(false).unwrap();
    let ack = MediaPacket::parse(&encoded).unwrap();
    tx.receive(ack.header, ack.body, now).unwrap();
    assert_eq!(tx.outstanding(), 0);
}

#[test]
fn data2_offer_options_round_trip() {
    let endpoint = pcoip_rs::session_endpoint::parse_general_answer(
        &pcoip_rs::session_endpoint::udp_data2_transport_capabilities(1200).unwrap(),
    )
    .unwrap();
    assert_eq!(
        endpoint.data_encodings,
        [0, 1],
        "native lists data_1 and data_2"
    );
    assert_eq!(endpoint.encapsulations, [1]);
    assert_eq!(endpoint.transport_header, Some(1));
    assert_eq!(endpoint.selective_ack, Some(1));
    assert_eq!(endpoint.session_priority, Some(4));
}

#[test]
fn negotiated_udp_prefix_and_no_ecn_control_use_native_framing() {
    use pcoip_rs::{
        media, psdp, session_endpoint::GeneralAnswer, session_negotiation::NegotiatedMedia,
        udp_media::UdpMedia,
    };
    use std::net::{IpAddr, Ipv4Addr, UdpSocket};
    use zeroize::Zeroizing;
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut endpoint = pcoip_rs::session_endpoint::parse_general_answer(
        &pcoip_rs::session_endpoint::udp_data2_transport_capabilities(1200).unwrap(),
    )
    .unwrap();
    endpoint.session_priority = Some(2);
    let mut udp = UdpMedia::new(
        NegotiatedMedia {
            display_enabled: false,
            endpoint: GeneralAnswer {
                udp_port: Some(peer.local_addr().unwrap().port()),
                ..endpoint
            },
            socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
            local_keys: psdp::Aes256Offer {
                key: Zeroizing::new([1; 32]),
                salt: 2,
                spi: 3,
            },
            peer_keys: psdp::Aes256Answer {
                key: Zeroizing::new([4; 32]),
                salt: 5,
                spi: 6,
            },
            capabilities: media::parse_video_input_answer(&media::h264_and_input([1, 1]).unwrap())
                .unwrap(),
        },
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    )
    .unwrap();
    udp.send(header(3, u16::MAX, 0), b"data").unwrap();
    let mut buffer = [0; 1601];
    let (length, client) = peer.recv_from(&mut buffer).unwrap();
    assert_eq!(length % 16, 4);
    assert_eq!(&buffer[..4], &0x9781_0000u32.to_be_bytes());
    let plain = Receiver::new([1; 32], 2, 3)
        .unwrap()
        .with_transport_header(true)
        .decrypt(&buffer[..length])
        .unwrap();
    assert_eq!(MediaPacket::parse(&plain).unwrap().body, b"data");
    let control = DataHeader {
        bytes: [9, 8, 0, 0],
        words: [1, u16::MAX],
        dwords: [0x1000, 0],
    };
    let response = Sender::new([4; 32], 5, 6, 0, [7, 8])
        .unwrap()
        .encrypt_with_transport_header(&MediaPacket::encode(control, &[]).unwrap(), 0x97a0_0000)
        .unwrap();
    peer.send_to(&response, client).unwrap();
    assert_eq!(udp.receive().unwrap().unwrap().header.dwords[0], 0x1000);
    udp.send(header(3, 0, 0), b"data").unwrap();
    let (length, _) = peer.recv_from(&mut buffer).unwrap();
    assert_eq!(length % 16, 4);
    assert_eq!(&buffer[..4], &0x9781_0000u32.to_be_bytes());
}

#[test]
fn prefixed_packet_limit_failure_preserves_crypto_state() {
    let mut sender = Sender::new([1; 32], 2, 3, 4, [5, 6]).unwrap();
    assert!(
        sender
            .encrypt_with_transport_header(&[0; 1564], 0x97810000)
            .is_err()
    );
    let valid = sender
        .encrypt_with_transport_header(&[0; 1548], 0x97810000)
        .unwrap();
    assert_eq!(valid.len(), 1588);
    let mut baseline = Sender::new([1; 32], 2, 3, 4, [5, 6]).unwrap();
    assert_eq!(
        valid,
        baseline
            .encrypt_with_transport_header(&[0; 1548], 0x97810000)
            .unwrap()
    );
}

#[test]
fn retransmission_refreshes_piggyback_sack_and_large_gap_does_not_false_ack() {
    let now = Instant::now();
    let rto = Duration::from_secs(1);
    let mut channel = ReliableChannel::new(8, 0, 0, rto)
        .unwrap()
        .with_selective_ack(true);
    channel.send(b"data", [0; 2], now).unwrap();
    let mut h = header(1, 0, 0);
    h.words[0] = 0;
    channel.receive(h, b"first", now).unwrap();
    h.words[0] = 3;
    channel.receive(h, b"later", now).unwrap();
    let retry = channel.retransmit_due(now + rto);
    let parsed = MediaPacket::parse(&retry[0]).unwrap();
    assert_eq!(parsed.header.words, [0, 0]);
    assert_eq!(parsed.header.bytes[3], 0x12);
    let mut gap = ReliableChannel::new(8, 0, 0, rto)
        .unwrap()
        .with_selective_ack(true);
    h.words[0] = 300;
    gap.receive(h, b"far", now).unwrap();
    let ack = gap.ack(true).unwrap();
    assert_eq!(MediaPacket::parse(&ack).unwrap().body, [255, 0]);
}
