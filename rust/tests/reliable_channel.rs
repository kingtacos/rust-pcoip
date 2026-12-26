use pcoip_rs::{transport_protocol::ReliableChannel, video_transport::MediaPacket};
use std::time::{Duration, Instant};
#[test]
fn gap_ack_requests_retransmit_then_delivery_advances_cumulatively() {
    let now = Instant::now();
    let mut tx = ReliableChannel::new(10, 0, 0, Duration::from_millis(100)).unwrap();
    let mut rx = ReliableChannel::new(10, 0, 0, Duration::from_millis(100)).unwrap();
    let first = tx.send(b"key down", [0, 0], now).unwrap();
    let second = tx.send(b"key up", [0, 0], now).unwrap();
    let parsed = MediaPacket::parse(&second).unwrap();
    let outcome = rx.receive(parsed.header, parsed.body, now).unwrap();
    assert!(outcome.delivered.is_empty());
    let gap = MediaPacket::parse(&outcome.responses[0]).unwrap();
    assert_eq!(gap.header.bytes[1], 6);
    assert_eq!(gap.header.words[1], u16::MAX);
    let retransmit = tx.receive(gap.header, gap.body, now).unwrap();
    assert_eq!(retransmit.responses.len(), 2);
    let parsed = MediaPacket::parse(&first).unwrap();
    let outcome = rx.receive(parsed.header, parsed.body, now).unwrap();
    assert_eq!(
        outcome
            .delivered
            .iter()
            .map(|(_, body)| body.as_slice())
            .collect::<Vec<_>>(),
        [b"key down".as_slice(), b"key up".as_slice()]
    );
    let ack = MediaPacket::parse(&outcome.responses[0]).unwrap();
    tx.receive(ack.header, ack.body, now).unwrap();
    assert_eq!(tx.outstanding(), 0);
    let duplicate = rx.receive(parsed.header, parsed.body, now).unwrap();
    assert!(duplicate.delivered.is_empty());
}
#[test]
fn sequence_wrap_and_timeout_preserve_original_media_sequence() {
    let now = Instant::now();
    let interval = Duration::from_millis(100);
    let mut tx = ReliableChannel::new(10, u16::MAX, 0, interval).unwrap();
    let packet = tx.send(b"first", [0, 0], now).unwrap();
    assert_eq!(
        MediaPacket::parse(&packet).unwrap().header.words[0],
        u16::MAX
    );
    assert!(tx.retransmit_due(now + interval / 2).is_empty());
    assert_eq!(tx.retransmit_due(now + interval), [packet]);
    let packet = tx.send(b"second", [0, 0], now + interval).unwrap();
    assert_eq!(MediaPacket::parse(&packet).unwrap().header.words[0], 0);
}

#[test]
fn unsent_ack_cannot_free_pending_data_or_request_retransmission() {
    use pcoip_rs::data_header::DataHeader;
    let now = Instant::now();
    let mut channel = ReliableChannel::new(10, 0, 0, Duration::from_millis(100)).unwrap();
    channel.send(b"input", [0, 0], now).unwrap();
    let outcome = channel
        .receive(
            DataHeader {
                bytes: [10, 6, 0, 0],
                words: [0, 100],
                dwords: [0, 0],
            },
            &[],
            now,
        )
        .unwrap();
    assert_eq!(channel.outstanding(), 1);
    assert!(outcome.responses.is_empty());
}
#[test]
fn distant_sequence_requests_missing_prefix_without_ending_channel() {
    use pcoip_rs::data_header::DataHeader;
    let now = Instant::now();
    let mut channel = ReliableChannel::new(2, 0, 0, Duration::from_millis(100)).unwrap();
    let outcome = channel
        .receive(
            DataHeader {
                bytes: [2, 1, 0, 0],
                words: [5000, 0],
                dwords: [0, 0],
            },
            b"video",
            now,
        )
        .unwrap();
    assert!(outcome.delivered.is_empty());
    assert_eq!(
        MediaPacket::parse(&outcome.responses[0])
            .unwrap()
            .header
            .bytes[1],
        6
    );
    let good = channel
        .receive(
            DataHeader {
                bytes: [2, 1, 0, 0],
                words: [0, 0],
                dwords: [0, 0],
            },
            b"first",
            now,
        )
        .unwrap();
    assert_eq!(good.delivered.len(), 1);
}
#[test]
fn oversized_input_does_not_consume_media_sequence() {
    let now = Instant::now();
    let mut channel = ReliableChannel::new(10, 0, 0, Duration::from_millis(100)).unwrap();
    assert!(channel.send(&[0; 1549], [0, 0], now).is_err());
    assert_eq!(channel.outstanding(), 0);
    let good = channel.send(b"input", [0, 0], now).unwrap();
    assert_eq!(MediaPacket::parse(&good).unwrap().header.words[0], 0);
}

/// The Network menu's round trip: the time from sending a packet to the ack
/// that covers it, smoothed 1/8 per sample as TCP does.
#[test]
fn acknowledged_packets_time_the_round_trip() {
    let start = Instant::now();
    let ms = Duration::from_millis;
    let mut tx = ReliableChannel::new(10, 0, 0, ms(100)).unwrap();
    let mut rx = ReliableChannel::new(10, 0, 0, ms(100)).unwrap();
    assert_eq!(tx.rtt(), None);
    let mut exchange = |sent: Duration, acked: Duration| {
        let packet = tx.send(b"pointer", [0, 0], start + sent).unwrap();
        let parsed = MediaPacket::parse(&packet).unwrap();
        let reply = rx.receive(parsed.header, parsed.body, start + sent).unwrap();
        let ack = MediaPacket::parse(&reply.responses[0]).unwrap();
        tx.receive(ack.header, ack.body, start + acked).unwrap();
        tx.rtt().unwrap()
    };
    assert_eq!(exchange(ms(0), ms(40)), ms(40));
    assert_eq!(exchange(ms(100), ms(180)), ms(45)); // (40 × 7 + 80) / 8
    // Everything sent was acknowledged.
    assert_eq!(tx.outstanding(), 0);
}

/// The retransmission timeout follows the measured round trip within
/// [40 ms, configured], and acks of resent packets do not time it (Karn).
#[test]
fn retransmission_timeout_adapts_to_measured_round_trip() {
    let start = Instant::now();
    let ms = Duration::from_millis;
    let mut tx = ReliableChannel::new(10, 0, 0, ms(125)).unwrap();
    let mut rx = ReliableChannel::new(10, 0, 0, ms(125)).unwrap();
    assert_eq!(tx.rto(), ms(125), "configured until a round trip is measured");
    let mut deliver = |tx: &mut ReliableChannel, packet: &[u8], at: Instant| {
        let parsed = MediaPacket::parse(packet).unwrap();
        let outcome = rx.receive(parsed.header, parsed.body, at).unwrap();
        let ack = MediaPacket::parse(&outcome.responses[0]).unwrap();
        tx.receive(ack.header, ack.body, at).unwrap();
    };
    // Steady 20 ms round trips: the timeout settles at the 40 ms floor.
    for step in 0..16u32 {
        let sent = start + ms(100) * step;
        let packet = tx.send(b"move", [0, 0], sent).unwrap();
        deliver(&mut tx, &packet, sent + ms(20));
    }
    assert_eq!(tx.rtt().map(|rtt| rtt.as_millis()), Some(20));
    assert_eq!(tx.rto(), ms(40));
    // A lost packet is resent after 40 ms, not 125 ms.
    let sent = start + ms(2000);
    let lost = tx.send(b"click", [0, 0], sent).unwrap();
    assert!(tx.retransmit_due(sent + ms(39)).is_empty());
    let resent = tx.retransmit_due(sent + ms(40));
    assert_eq!(resent.len(), 1);
    // Its late ack (ambiguous) leaves the round trip alone.
    deliver(&mut tx, &lost, sent + ms(300));
    assert_eq!(tx.rtt().map(|rtt| rtt.as_millis()), Some(20));
    // Slow round trips never push the timeout past the configured one.
    for step in 0..32u32 {
        let sent = start + ms(3000) + ms(1000) * step;
        let packet = tx.send(b"move", [0, 0], sent).unwrap();
        deliver(&mut tx, &packet, sent + ms(400));
    }
    assert_eq!(tx.rto(), ms(125));
}
