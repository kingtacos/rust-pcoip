//! Exercise the production data plane with encrypted loopback UDP peers.
#![cfg(feature = "network")]
use pcoip_rs::{
    audio::{AudioPacket, MicControl, payload},
    data_crypto::{Receiver, Sender},
    data_header::DataHeader,
    input::{keyboard_record, mouse_record},
    input_transport, media, psdp, segmentation,
    session_endpoint::GeneralAnswer,
    session_negotiation::NegotiatedMedia,
    session_runtime::DataPlane,
    video_transport::MediaPacket,
};
use std::{
    net::{IpAddr, Ipv4Addr, UdpSocket},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
const CLIENT_KEY: [u8; 32] = [0x31; 32];
const SERVER_KEY: [u8; 32] = [0x72; 32];
const CLIP: &[u8] = include_bytes!("fixtures/video/baseline-320x180.h264");
fn send(
    socket: &UdpSocket,
    sender: &mut Sender,
    target: std::net::SocketAddr,
    header: DataHeader,
    body: &[u8],
) {
    let plaintext = MediaPacket::encode(header, body).unwrap();
    socket
        .send_to(&sender.encrypt(&plaintext).unwrap(), target)
        .unwrap();
}
fn receive(
    socket: &UdpSocket,
    receiver: &mut Receiver,
) -> (DataHeader, Vec<u8>, std::net::SocketAddr) {
    let mut bytes = [0; 1601];
    loop {
        let (length, source) = socket.recv_from(&mut bytes).unwrap();
        let plaintext = receiver.decrypt(&bytes[..length]).unwrap();
        let packet = MediaPacket::parse(&plaintext).unwrap();
        // Like the agent's data manager, consume the client's NO_ECN_SUPPORT
        // (0x1000) and activation-state notification (0x20) control packets.
        if packet.header.bytes[0] == 9
            && packet.header.bytes[1] & 8 != 0
            && matches!(packet.header.dwords[0], 0x1000 | 0x20)
        {
            continue;
        }
        return (packet.header, packet.body.to_vec(), source);
    }
}
/// Imaging FCC (channel 8) and UFCC (channel 9) user-2 SCP invitations. These
/// peers do not exercise imaging, so they leave the invitations unanswered.
fn imaging_invite(packet: &DataHeader, body: &[u8]) -> bool {
    matches!(packet.bytes[0], 8 | 9) && body.starts_with(&[2, 0, 1])
}
fn header(channel: u8, flags: u8, sequence: u16, ack: u16, tags: [u32; 2]) -> DataHeader {
    DataHeader {
        bytes: [channel, flags, 0, 0],
        words: [sequence, ack],
        dwords: tags,
    }
}
#[test]
fn silent_peer_activation_can_be_cancelled_during_backoff() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let capabilities =
        media::parse_video_input_answer(&media::h264_and_input([1, 1]).unwrap()).unwrap();
    let negotiated = NegotiatedMedia {
        display_enabled: false,
        endpoint: GeneralAnswer {
            udp_port: Some(peer.local_addr().unwrap().port()),
            ..Default::default()
        },
        socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
        local_keys: psdp::Aes256Offer {
            key: Zeroizing::new(CLIENT_KEY),
            salt: 0x11223344,
            spi: 0x1234,
        },
        peer_keys: psdp::Aes256Answer {
            key: Zeroizing::new(SERVER_KEY),
            salt: 0x55667788,
            spi: 0x5678,
        },
        capabilities,
    };
    let start = Instant::now();
    let result = DataPlane::new_cancellable(negotiated, IpAddr::V4(Ipv4Addr::LOCALHOST), || {
        start.elapsed() >= Duration::from_millis(300)
    });
    assert!(matches!(result, Err(pcoip_rs::Error::Io(error))
        if error.kind() == std::io::ErrorKind::Interrupted));
    assert!(start.elapsed() < Duration::from_secs(2));
}
#[test]
fn encrypted_runtime_delivers_video_after_loss_and_native_input_records() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_port = peer.local_addr().unwrap().port();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let records = [
        keyboard_record(101, 0x1e, 1),
        keyboard_record(102, 0x1e, 0),
        mouse_record(103, [30000, 20000, 0, 0, 0], [1, 5]),
    ];
    let expected = records;
    let (finished_tx, finished_rx) = std::sync::mpsc::channel();
    let server = thread::spawn(move || {
        let mut receiver = Receiver::new(CLIENT_KEY, 0x11223344, 0x1234).unwrap();
        let mut sender = Sender::new(SERVER_KEY, 0x55667788, 0x5678, 0, [1, 2]).unwrap();
        let (invite, _, source) = receive(&peer, &mut receiver);
        assert_eq!(invite.bytes[0], 9);
        assert_eq!(invite.dwords[0], 0x100);
        // A corrupted response must not prevent a following valid response.
        let response = sender
            .encrypt(&MediaPacket::encode(header(9, 8, 1, 65535, [0x200, 0]), &[]).unwrap())
            .unwrap();
        let mut corrupt = response.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        peer.send_to(&corrupt, source).unwrap();
        peer.send_to(&response, source).unwrap();
        let (fcc, body, _) = receive(&peer, &mut receiver);
        assert_eq!(fcc.bytes[0], 8, "FCC KMP must precede HDC startup");
        assert_eq!(fcc.words[0], 0);
        assert_eq!(&body[..3], &[4, 0, 1]);
        let fcc_ack = segmentation::segment(&[2], &[4, 0, 2, 0], 1000, 0)
            .unwrap()
            .remove(0);
        send(
            &peer,
            &mut sender,
            source,
            header(8, 3, 0, 0, [0, 0]),
            &fcc_ack,
        );
        let fcc_open = segmentation::segment(&[0, 0, 0, 1, 0, 0, 0, 1], &[4, 0, 0, 0], 1000, 0)
            .unwrap()
            .remove(0);
        // Receiving only the FCC acknowledgement must not start HDC. The
        // server's separate comm_control request grants that startup.
        peer.set_read_timeout(Some(Duration::from_millis(30)))
            .unwrap();
        while let Ok((packet, body, _)) = {
            let mut bytes = [0; 1601];
            peer.recv_from(&mut bytes).map(|(length, source)| {
                let plaintext = receiver.decrypt(&bytes[..length]).unwrap();
                let packet = MediaPacket::parse(&plaintext).unwrap();
                (packet.header, packet.body.to_vec(), source)
            })
        } {
            if imaging_invite(&packet, &body) {
                continue;
            }
            assert_ne!(packet.bytes[0], 10, "HDC started before comm_control");
            assert!(body.is_empty(), "unexpected FCC application response");
        }
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        send(
            &peer,
            &mut sender,
            source,
            header(8, 3, 1, 0, [0, 0]),
            &fcc_open,
        );
        let (scp, body, _) = loop {
            let packet = receive(&peer, &mut receiver);
            if imaging_invite(&packet.0, &packet.1) {
                continue;
            }
            if packet.0.bytes[0] == 8 {
                assert!(
                    packet.1.is_empty(),
                    "comm_control needs no application reply"
                );
                continue;
            }
            break packet;
        };
        assert_eq!(scp.bytes[0], 10);
        assert_eq!(scp.words[0], 0);
        assert_eq!(&body[..3], &[0, 0, 1]);
        let control = segmentation::segment(&[2], &[0, 0, 2, 0], 1000, 0)
            .unwrap()
            .remove(0);
        send(
            &peer,
            &mut sender,
            source,
            header(10, 3, 0, 0, [0, 0]),
            &control,
        );
        let activation = input_transport::Encoder::default()
            .encode_payload(&[0, 10, 0, 0, 0, 0, 0, 1])
            .unwrap()
            .remove(0);
        send(
            &peer,
            &mut sender,
            source,
            header(10, 3, 1, 0, [0, 0]),
            &activation,
        );
        // The previous slice loses its first fragment permanently. The next slice
        // is reversed on the wire and must still complete without a reliable ACK gate.
        send(
            &peer,
            &mut sender,
            source,
            header(2, 1, 70, 0, [0x8001, 7 << 8]),
            b"incomplete previous slice",
        );
        let pieces: Vec<_> = CLIP.chunks(900).collect();
        for index in (0..pieces.len()).rev() {
            let tag = index as u32 | if index + 1 == pieces.len() { 0x8000 } else { 0 };
            send(
                &peer,
                &mut sender,
                source,
                // icif=0 leaves codec tag bits unspecified. Their changing
                // values must not discard or split this single H.264 slice.
                header(
                    2,
                    1,
                    100 + index as u16,
                    0,
                    [tag, ((index as u32 % 4) << 21) | (8 << 8)],
                ),
                pieces[index],
            );
        }
        let mut decoder = input_transport::Decoder::default();
        let mut received_input = Vec::new();
        loop {
            let (packet, body, _) = receive(&peer, &mut receiver);
            if imaging_invite(&packet, &body) {
                continue;
            }
            if packet.bytes[0] == 8 {
                assert!(body.is_empty());
                continue;
            }
            assert_eq!(
                packet.bytes[0], 10,
                "unreliable video must not generate ACKs"
            );
            if packet.bytes[1] & 1 == 0 {
                continue;
            }
            if body.get(2) != Some(&0) {
                continue;
            }
            if let Some(apdu) = decoder.push(&body).unwrap() {
                // One message per run of same-type records: the agent reads a
                // whole message as the type of its first record (0x890e10).
                received_input.push(apdu);
                if received_input.len() < 2 {
                    send(
                        &peer,
                        &mut sender,
                        source,
                        header(10, 2, 2, packet.words[0], [0, 0]),
                        &[],
                    );
                    continue;
                }
                assert_eq!(received_input, [expected[..2].concat(), expected[2].to_vec()]);
                assert_eq!(
                    packet.words[1], 1,
                    "input must acknowledge activation sequence"
                );
                send(
                    &peer,
                    &mut sender,
                    source,
                    header(10, 2, 2, packet.words[0], [0, 0]),
                    &[],
                );
                let close =
                    segmentation::segment(&[0, 0, 0, 1, 0, 0, 0, 0], &[4, 0, 0, 0], 1000, 0)
                        .unwrap()
                        .remove(0);
                send(
                    &peer,
                    &mut sender,
                    source,
                    header(8, 3, 2, 0, [0, 0]),
                    &close,
                );
                // Already-in-flight HDC data must not reactivate closed input.
                send(
                    &peer,
                    &mut sender,
                    source,
                    header(10, 3, 2, packet.words[0], [0, 0]),
                    &activation,
                );
                finished_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                return;
            }
        }
    });
    let capabilities =
        media::parse_video_input_answer(&media::h264_and_input([0, 1]).unwrap()).unwrap();
    let negotiated = NegotiatedMedia {
        display_enabled: false,
        endpoint: GeneralAnswer {
            udp_port: Some(peer_port),
            ..Default::default()
        },
        socket: client,
        local_keys: psdp::Aes256Offer {
            key: Zeroizing::new(CLIENT_KEY),
            salt: 0x11223344,
            spi: 0x1234,
        },
        peer_keys: psdp::Aes256Answer {
            key: Zeroizing::new(SERVER_KEY),
            salt: 0x55667788,
            spi: 0x5678,
        },
        capabilities,
    };
    let mut runtime = DataPlane::new(negotiated, IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
    assert!(
        runtime.enqueue_input(&records).is_err(),
        "input before server activation must not be replayed later"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut queued = false;
    let mut video = None;
    let mut input_closed = false;
    let mut closed_steps = 0;
    while Instant::now() < deadline {
        let result = runtime.step().unwrap();
        if result.input_reset {
            input_closed = true;
        }
        if input_closed {
            assert!(!runtime.input_active());
            assert!(runtime.enqueue_input(&records).is_err());
            closed_steps += 1;
        }
        for slice in result.slices {
            assert_eq!(slice.route.slice_sequence, 8);
            video = Some(slice.payload);
        }
        if runtime.input_active() && !queued {
            runtime.enqueue_input(&records).unwrap();
            queued = true;
        }
        if video.is_some() && queued && closed_steps >= 3 {
            break;
        }
    }
    assert!(queued, "KMP input never activated");
    assert!(input_closed, "FCC close did not reset input");
    assert_eq!(
        video.as_deref(),
        Some(CLIP),
        "complete next slice must survive previous loss and packet reordering"
    );
    finished_tx.send(()).unwrap();
    server.join().unwrap();
}

#[test]
fn negotiated_display_channel_announces_edid_before_hotplug() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_port = peer.local_addr().unwrap().port();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = thread::spawn(move || {
        let mut receiver = Receiver::new(CLIENT_KEY, 0x11223344, 0x1234).unwrap();
        let mut sender = Sender::new(SERVER_KEY, 0x55667788, 0x5678, 0, [1, 2]).unwrap();
        let (invite, _, source) = receive(&peer, &mut receiver);
        assert_eq!(invite.dwords[0], 0x100);
        send(
            &peer,
            &mut sender,
            source,
            header(9, 8, 1, 65535, [0x200, 0]),
            &[],
        );
        loop {
            let (packet, body, _) = receive(&peer, &mut receiver);
            if packet.bytes[0] == 8 && packet.bytes[1] & 1 != 0 {
                assert_eq!(&body[..3], &[0, 0, 1]);
                let reply = segmentation::segment(&[2], &[0, 0, 2, 0], 1000, 0).unwrap();
                send(
                    &peer,
                    &mut sender,
                    source,
                    header(8, 3, 0, packet.words[0], [0, 0]),
                    &reply[0],
                );
                break;
            }
        }
        let mut sar = segmentation::Reassembler::default();
        let expected = pcoip_rs::display_topology::single_1080p_startup().unwrap();
        let mut received = Vec::new();
        while received.len() < 2 {
            let (packet, body, _) = receive(&peer, &mut receiver);
            if packet.bytes[0] != 8 || packet.bytes[1] & 1 == 0 || imaging_invite(&packet, &body) {
                continue;
            }
            if body.first() == Some(&4) {
                assert_eq!(&body[..3], &[4, 0, 1]);
                let reply = segmentation::segment(&[2], &[4, 0, 2, 0], 1000, 0).unwrap();
                send(
                    &peer,
                    &mut sender,
                    source,
                    header(8, 3, 1, packet.words[0], [0, 0]),
                    &reply[0],
                );
                continue;
            }
            assert_eq!(&body[..3], &[0, 0, 0]);
            if let Some(apdu) = sar.push(&body[4..]).unwrap() {
                assert_eq!(apdu, expected[received.len()]);
                received.push(apdu);
            }
            send(
                &peer,
                &mut sender,
                source,
                header(8, 2, 2, packet.words[0], [0, 0]),
                &[],
            );
        }
    });
    let capabilities =
        media::parse_video_input_answer(&media::h264_and_input([1, 1]).unwrap()).unwrap();
    let negotiated = NegotiatedMedia {
        display_enabled: true,
        endpoint: GeneralAnswer {
            udp_port: Some(peer_port),
            ..Default::default()
        },
        socket: client,
        local_keys: psdp::Aes256Offer {
            key: Zeroizing::new(CLIENT_KEY),
            salt: 0x11223344,
            spi: 0x1234,
        },
        peer_keys: psdp::Aes256Answer {
            key: Zeroizing::new(SERVER_KEY),
            salt: 0x55667788,
            spi: 0x5678,
        },
        capabilities,
    };
    let mut runtime = DataPlane::new(negotiated, IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !server.is_finished() && Instant::now() < deadline {
        runtime.step().unwrap();
    }
    assert!(server.is_finished(), "display startup did not complete");
    server.join().unwrap();
}

/// Two display windows before the display channel opens: both ports get an
/// EDID and hotplug at startup; dropping back to one display unplugs port 1.
#[test]
fn extra_display_is_plugged_in_and_unplugged_over_ddc() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_port = peer.local_addr().unwrap().port();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let progress = Arc::new(AtomicUsize::new(0));
    let seen = progress.clone();
    let server = thread::spawn(move || {
        let mut receiver = Receiver::new(CLIENT_KEY, 0x11223344, 0x1234).unwrap();
        let mut sender = Sender::new(SERVER_KEY, 0x55667788, 0x5678, 0, [1, 2]).unwrap();
        let (invite, _, source) = receive(&peer, &mut receiver);
        assert_eq!(invite.dwords[0], 0x100);
        send(&peer, &mut sender, source, header(9, 8, 1, 65535, [0x200, 0]), &[]);
        loop {
            let (packet, body, _) = receive(&peer, &mut receiver);
            if packet.bytes[0] == 8 && packet.bytes[1] & 1 != 0 {
                assert_eq!(&body[..3], &[0, 0, 1]);
                let reply = segmentation::segment(&[2], &[0, 0, 2, 0], 1000, 0).unwrap();
                send(&peer, &mut sender, source, header(8, 3, 0, packet.words[0], [0, 0]), &reply[0]);
                break;
            }
        }
        let mut expected = pcoip_rs::display_topology::connect_ports(0, 2).unwrap();
        expected.extend(pcoip_rs::display_topology::disconnect_ports(1, 2).unwrap());
        assert_eq!(expected.len(), 5);
        let mut sar = segmentation::Reassembler::default();
        let mut received = Vec::new();
        while received.len() < expected.len() {
            let (packet, body, _) = receive(&peer, &mut receiver);
            if packet.bytes[0] != 8 || packet.bytes[1] & 1 == 0 || imaging_invite(&packet, &body) {
                continue;
            }
            if body.first() == Some(&4) {
                let reply = segmentation::segment(&[2], &[4, 0, 2, 0], 1000, 0).unwrap();
                send(&peer, &mut sender, source, header(8, 3, 1, packet.words[0], [0, 0]), &reply[0]);
                continue;
            }
            assert_eq!(&body[..3], &[0, 0, 0]);
            if let Some(apdu) = sar.push(&body[4..]).unwrap() {
                assert_eq!(apdu, expected[received.len()], "DDC APDU {}", received.len());
                received.push(apdu);
                seen.store(received.len(), Ordering::Release);
            }
            send(&peer, &mut sender, source, header(8, 2, 2, packet.words[0], [0, 0]), &[]);
        }
        // Port 1's EDID carries its own serial number.
        assert_ne!(received[0][4..132], received[2][4..132]);
        assert_eq!(received[2][260], 1);
    });
    let capabilities =
        media::parse_video_input_answer(&media::h264_and_input([1, 1]).unwrap()).unwrap();
    let negotiated = NegotiatedMedia {
        display_enabled: true,
        endpoint: GeneralAnswer {
            udp_port: Some(peer_port),
            ..Default::default()
        },
        socket: client,
        local_keys: psdp::Aes256Offer {
            key: Zeroizing::new(CLIENT_KEY),
            salt: 0x11223344,
            spi: 0x1234,
        },
        peer_keys: psdp::Aes256Answer {
            key: Zeroizing::new(SERVER_KEY),
            salt: 0x55667788,
            spi: 0x5678,
        },
        capabilities,
    };
    let mut runtime = DataPlane::new(negotiated, IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
    runtime.request_displays(&[(1920, 1080), (1280, 1024)]).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut unplugged = false;
    while !server.is_finished() && Instant::now() < deadline {
        runtime.step().unwrap();
        if !unplugged && progress.load(Ordering::Acquire) == 4 {
            runtime.request_displays(&[(1920, 1080)]).unwrap();
            unplugged = true;
        }
    }
    assert!(server.is_finished(), "display plug/unplug did not complete");
    server.join().unwrap();
    assert!(runtime.summary().contains("displays=1920x1080@0 "), "{}", runtime.summary());
}

#[test]
fn ufcc_imaging_session_carries_requested_slice_ack() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_port = peer.local_addr().unwrap().port();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = thread::spawn(move || {
        let mut receiver = Receiver::new(CLIENT_KEY, 0x11223344, 0x1234).unwrap();
        let mut sender = Sender::new(SERVER_KEY, 0x55667788, 0x5678, 0, [1, 2]).unwrap();
        let (invite, _, source) = receive(&peer, &mut receiver);
        assert_eq!(invite.dwords[0], 0x100);
        send(
            &peer,
            &mut sender,
            source,
            header(9, 8, 1, 65535, [0x200, 0]),
            &[],
        );
        // The client opens imaging UFCC user 2 itself, on unreliable channel 9.
        loop {
            let (packet, body, _) = receive(&peer, &mut receiver);
            if packet.bytes[0] == 9 && packet.bytes[1] & 8 == 0 {
                assert_eq!(packet.bytes[1], 3);
                assert_eq!(packet.words[1], 0, "unreliable data carries no ACK");
                assert_eq!(&body[..3], &[2, 0, 1]);
                break;
            }
        }
        let open = segmentation::segment(&[2], &[2, 0, 2, 0], 450, 0)
            .unwrap()
            .remove(0);
        send(
            &peer,
            &mut sender,
            source,
            header(9, 3, 0, 0, [0, 0]),
            &open,
        );
        // One complete slice, sequence 0, with the ack-request tag bit (39) set.
        send(
            &peer,
            &mut sender,
            source,
            header(2, 1, 1, 0, [0x8000, 0x80]),
            b"slice",
        );
        let mut sar = segmentation::Reassembler::default();
        let mut acked = false;
        let mut lowered = false;
        loop {
            let (packet, body, _) = receive(&peer, &mut receiver);
            if packet.bytes[0] != 9 || packet.bytes[1] & 8 != 0 || body.get(..3) != Some(&[2, 0, 0])
            {
                continue;
            }
            assert_eq!(packet.words[1], 0);
            if let Some(apdu) = sar.push(&body[4..]).unwrap() {
                if apdu[..4] == [0, 0, 0, 8] {
                    assert_eq!(apdu.len(), 44);
                    assert_eq!(&apdu[4..8], &12_500_000u32.to_le_bytes(), "decoder rate");
                    assert_eq!(&apdu[8..10], &[0, 0], "first ack counter");
                    assert_eq!(&apdu[11..15], &[0, 1, 0, 0], "slice 0 ok, nothing else");
                    acked = true;
                } else if !lowered {
                    assert!(acked, "capability follows the slice result");
                    assert_eq!(
                        apdu,
                        [0, 0, 0, 9, 0x20, 0xbc, 0xbe, 0x00],
                        "decoder capability"
                    );
                    lowered = true;
                } else {
                    // The client lowered its rate (bandwidth limit): sent at
                    // once, without waiting for another slice.
                    let mut expected = vec![0, 0, 0, 9];
                    expected.extend_from_slice(&1_250_016u32.to_le_bytes());
                    assert_eq!(apdu, expected, "lowered decoder capability");
                    return;
                }
            }
        }
    });
    let capabilities =
        media::parse_video_input_answer(&media::h264_and_input([0, 1]).unwrap()).unwrap();
    let negotiated = NegotiatedMedia {
        display_enabled: false,
        endpoint: GeneralAnswer {
            udp_port: Some(peer_port),
            ..Default::default()
        },
        socket: client,
        local_keys: psdp::Aes256Offer {
            key: Zeroizing::new(CLIENT_KEY),
            salt: 0x11223344,
            spi: 0x1234,
        },
        peer_keys: psdp::Aes256Answer {
            key: Zeroizing::new(SERVER_KEY),
            salt: 0x55667788,
            spi: 0x5678,
        },
        capabilities,
    };
    let mut runtime = DataPlane::new(negotiated, IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut slices = 0;
    while !server.is_finished() && Instant::now() < deadline {
        for slice in runtime.step().unwrap().slices {
            runtime
                .slice_result(slice.tag, pcoip_rs::imaging::SliceResult::Success)
                .unwrap();
            slices += 1;
            runtime.set_decoder_rate(1_250_000).unwrap();
            assert_eq!(runtime.decoder_rate(), 1_250_000);
        }
    }
    assert!(server.is_finished(), "slice ack was not sent");
    server.join().unwrap();
    assert_eq!(slices, 1);
}

fn imaging_exchange(extended: bool) {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_port = peer.local_addr().unwrap().port();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = thread::spawn(move || {
        let mut receiver = Receiver::new(CLIENT_KEY, 0x11223344, 0x1234).unwrap();
        let mut sender = Sender::new(SERVER_KEY, 0x55667788, 0x5678, 0, [1, 2]).unwrap();
        let (invite, _, source) = receive(&peer, &mut receiver);
        assert_eq!(invite.dwords[0], 0x100);
        send(
            &peer,
            &mut sender,
            source,
            header(9, 8, 1, 65535, [0x200, 0]),
            &[],
        );
        // Wait for the client's imaging FCC user-2 invitation on channel 8.
        let invite_sequence = loop {
            let (packet, body, _) = receive(&peer, &mut receiver);
            if packet.bytes[0] == 8 && packet.bytes[1] & 1 != 0 && body.starts_with(&[2, 0, 1]) {
                break packet.words[0];
            }
        };
        let segment = |apdu: &[u8], kind: u8| {
            segmentation::segment(apdu, &[2, 0, kind, 0], 1000, 0)
                .unwrap()
                .remove(0)
        };
        let mut cfg = vec![0; 64];
        cfg[..4].copy_from_slice(&[0, 0, 0, 0]);
        let mut dmt = vec![0; 300];
        dmt[..4].copy_from_slice(&[0, 0, 0, 2]);
        dmt[0xc..0x10].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        for (sequence, body) in [segment(&[2], 2), segment(&cfg, 0), segment(&dmt, 0)]
            .iter()
            .enumerate()
        {
            send(
                &peer,
                &mut sender,
                source,
                header(8, 3, sequence as u16, invite_sequence, [0, 0]),
                body,
            );
        }
        let mut sar = segmentation::Reassembler::default();
        let mut seen = std::collections::HashSet::new();
        let mut apdus = Vec::new();
        while apdus.len() < 3 {
            let (packet, body, _) = receive(&peer, &mut receiver);
            if packet.bytes[0] != 8
                || packet.bytes[1] & 1 == 0
                || body.get(..3) != Some(&[2, 0, 0])
                || !seen.insert(packet.words[0])
            {
                continue;
            }
            send(
                &peer,
                &mut sender,
                source,
                header(8, 2, 3, packet.words[0], [0, 0]),
                &[],
            );
            if let Some(apdu) = sar.push(&body[4..]).unwrap() {
                apdus.push(apdu);
            }
        }
        assert_eq!(apdus[0].len(), 68);
        assert_eq!(
            &apdus[0][..4],
            &[0, 0, 0, 0x0a],
            "topology precedes CFG_ACK"
        );
        assert_eq!(&apdus[0][12..16], &[0x80, 0x07, 0x38, 0x04], "1920x1080");
        assert_eq!(apdus[1].len(), if extended { 124 } else { 76 });
        assert_eq!(&apdus[1][..12], &[0, 0, 0, 1, 40, 0, 0, 0, 80, 0, 0, 0]);
        assert_eq!(apdus[2].len(), if extended { 308 } else { 296 });
        if extended {
            assert_eq!(&apdus[1][76..80], b"fvsq", "extended CFG_ACK settings");
            assert_eq!(&apdus[2][296..300], b"mtid", "extended DMT_ACK settings");
        }
        assert_eq!(&apdus[2][..4], &[0, 0, 0, 3]);
        assert_eq!(
            &apdus[2][8..12],
            &[0xaa, 0xbb, 0xcc, 0xdd],
            "DMT timing echoed"
        );
    });
    let mut capabilities =
        media::parse_video_input_answer(&media::h264_and_input([0, 1]).unwrap()).unwrap();
    if extended {
        // As in the captured server answer: pcoip_video_3 with an image cache.
        capabilities.legacy_video = Some(media::LegacyVideo {
            sack: true,
            image_cache: 11650,
        });
    }
    let negotiated = NegotiatedMedia {
        display_enabled: false,
        endpoint: GeneralAnswer {
            udp_port: Some(peer_port),
            ..Default::default()
        },
        socket: client,
        local_keys: psdp::Aes256Offer {
            key: Zeroizing::new(CLIENT_KEY),
            salt: 0x11223344,
            spi: 0x1234,
        },
        peer_keys: psdp::Aes256Answer {
            key: Zeroizing::new(SERVER_KEY),
            salt: 0x55667788,
            spi: 0x5678,
        },
        capabilities,
    };
    let mut runtime = DataPlane::new(negotiated, IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !server.is_finished() && Instant::now() < deadline {
        runtime.step().unwrap();
    }
    assert!(server.is_finished(), "imaging replies were not sent");
    server.join().unwrap();
}

#[test]
fn imaging_fcc_session_answers_cfg_and_dmt() {
    imaging_exchange(false);
}

#[test]
fn imaging_uses_extended_acks_when_answer_enables_image_cache() {
    imaging_exchange(true);
}

/// USB (FCC user 1), HDA audio (FCC user 3) and VCHAN (SCP user 0 on channel 6)
/// stand-ins open when the answer enables those media, as the captured server's did.
/// The HDA session's microphone control reaches the caller; a microphone
/// datagram goes out on channel 13 with its metadata in the header.
#[test]
fn enabled_usb_audio_and_vchan_stand_ins_open() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_port = peer.local_addr().unwrap().port();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (opened_tx, opened_rx) = std::sync::mpsc::channel();
    let (finished_tx, finished_rx) = std::sync::mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let mut receiver = Receiver::new(CLIENT_KEY, 0x11223344, 0x1234).unwrap();
        let mut sender = Sender::new(SERVER_KEY, 0x55667788, 0x5678, 0, [1, 2]).unwrap();
        let (invite, _, source) = receive(&peer, &mut receiver);
        assert_eq!(invite.dwords[0], 0x100);
        send(
            &peer,
            &mut sender,
            source,
            header(9, 8, 1, 65535, [0x200, 0]),
            &[],
        );
        let mut seen = std::collections::BTreeSet::new();
        let (mut fcc_sequence, mut vchan_sequence) = (0u16, 0u16);
        while seen.len() < 3 {
            let (packet, body, _) = receive(&peer, &mut receiver);
            if packet.bytes[1] & 1 == 0 || body.get(1..3) != Some(&[0, 1]) {
                continue;
            }
            let (channel, user) = (packet.bytes[0], body[0]);
            let key = match (channel, user) {
                (8, 1) => "usb",
                (8, 3) => "audio",
                (6, 0) => "vchan",
                _ => continue,
            };
            if !seen.insert(key) {
                continue;
            }
            let sequence = if channel == 6 {
                &mut vchan_sequence
            } else {
                &mut fcc_sequence
            };
            let open = segmentation::segment(&[2], &[user, 0, 2, 0], 1000, 0)
                .unwrap()
                .remove(0);
            send(
                &peer,
                &mut sender,
                source,
                header(channel, 3, *sequence, packet.words[0], [0, 0]),
                &open,
            );
            *sequence += 1;
            // Application data after the open is discarded without ending the
            // session; HDA microphone control is handed out.
            let mut apdus = vec![vec![0xde, 0xad, 0xbe, 0xef]];
            if user == 3 {
                apdus.push(MicControl::Start { stream: 0 }.encode());
                apdus.push(MicControl::Volume(i32::MIN).encode());
                // Standby request (type 0x53): not microphone control.
                apdus.push([0x53u32, 0, 0].iter().flat_map(|w| w.to_be_bytes()).collect());
            }
            for apdu in apdus {
                let data = segmentation::segment(&apdu, &[user, 0, 0, 0], 1000, 0)
                    .unwrap()
                    .remove(0);
                send(
                    &peer,
                    &mut sender,
                    source,
                    header(channel, 3, *sequence, packet.words[0], [0, 0]),
                    &data,
                );
                *sequence += 1;
            }
        }
        assert_eq!(seen.len(), 3);
        opened_tx.send(()).unwrap();
        loop {
            let (packet, body, _) = receive(&peer, &mut receiver);
            if packet.bytes[0] == 13 {
                // Byte 2 is the transport's padding count.
                assert_eq!((packet.bytes[0], packet.bytes[1], packet.dwords[0]), (13, 3, 0x0102_0304));
                assert_eq!(body, AudioPacket::encode(payload::L16_MONO, 0, 0, &[1, 2]));
                break;
            }
        }
        // Keep the socket open until the client has finished stepping.
        finished_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    let mut capabilities =
        media::parse_video_input_answer(&media::h264_and_input([0, 1]).unwrap()).unwrap();
    capabilities.enabled_media = vec![0, 1, 2, 3, 4, 5];
    let negotiated = NegotiatedMedia {
        display_enabled: false,
        endpoint: GeneralAnswer {
            udp_port: Some(peer_port),
            ..Default::default()
        },
        socket: client,
        local_keys: psdp::Aes256Offer {
            key: Zeroizing::new(CLIENT_KEY),
            salt: 0x11223344,
            spi: 0x1234,
        },
        peer_keys: psdp::Aes256Answer {
            key: Zeroizing::new(SERVER_KEY),
            salt: 0x55667788,
            spi: 0x5678,
        },
        capabilities,
    };
    let mut runtime = DataPlane::new(negotiated, IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut mic = Vec::new();
    while opened_rx.try_recv().is_err() {
        assert!(
            Instant::now() < deadline,
            "stand-in invitations not all seen"
        );
        mic.extend(runtime.step().unwrap().mic);
    }
    // Keep stepping briefly so the discarded APDUs are processed.
    let settle = Instant::now() + Duration::from_millis(100);
    while Instant::now() < settle {
        mic.extend(runtime.step().unwrap().mic);
    }
    assert_eq!(mic, [MicControl::Start { stream: 0 }, MicControl::Volume(i32::MIN)]);
    runtime
        .send_audio(&AudioPacket::encode(payload::L16_MONO, 0, 0, &[1, 2]), 0x0102_0304)
        .unwrap();
    finished_tx.send(()).unwrap();
    server.join().unwrap();
    assert!(!runtime.closed());
}

/// Native TX loop sends data-manager PING (control 2, value = ms clock) at
/// least every ~2.5 s; the peer's dropout timer restarts only on PING receipt.
#[test]
fn active_data_plane_sends_native_keepalive_pings() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
    let peer_port = peer.local_addr().unwrap().port();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<Vec<(u32, Instant)>>();
    let server = thread::spawn(move || {
        let mut receiver = Receiver::new(CLIENT_KEY, 0x11223344, 0x1234).unwrap();
        let mut sender = Sender::new(SERVER_KEY, 0x55667788, 0x5678, 0, [1, 2]).unwrap();
        let (invite, _, source) = receive(&peer, &mut receiver);
        assert_eq!(invite.dwords[0], 0x100);
        send(
            &peer,
            &mut sender,
            source,
            header(9, 8, 1, 65535, [0x200, 0]),
            &[],
        );
        let mut pings = Vec::new();
        while pings.len() < 2 {
            let (packet, _, _) = receive(&peer, &mut receiver);
            if packet.bytes[0] == 9 && packet.bytes[1] & 8 != 0 && packet.dwords[0] == 2 {
                pings.push((packet.dwords[1], Instant::now()));
            }
        }
        done_tx.send(pings).unwrap();
    });
    let mut capabilities =
        media::parse_video_input_answer(&media::h264_and_input([0, 1]).unwrap()).unwrap();
    capabilities.enabled_media = vec![2, 4];
    let negotiated = NegotiatedMedia {
        display_enabled: false,
        endpoint: GeneralAnswer {
            udp_port: Some(peer_port),
            ..Default::default()
        },
        socket: client,
        local_keys: psdp::Aes256Offer {
            key: Zeroizing::new(CLIENT_KEY),
            salt: 0x11223344,
            spi: 0x1234,
        },
        peer_keys: psdp::Aes256Answer {
            key: Zeroizing::new(SERVER_KEY),
            salt: 0x55667788,
            spi: 0x5678,
        },
        capabilities,
    };
    let mut runtime = DataPlane::new(negotiated, IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    let pings = loop {
        if let Ok(pings) = done_rx.try_recv() {
            break pings;
        }
        assert!(Instant::now() < deadline, "no keepalive pings");
        runtime.step().unwrap();
    };
    server.join().unwrap();
    let gap = pings[1].1.duration_since(pings[0].1);
    assert!(
        gap >= Duration::from_millis(2300) && gap <= Duration::from_millis(3200),
        "{gap:?}"
    );
    let clock_gap = pings[1].0.wrapping_sub(pings[0].0);
    assert!(
        (2400..=3100).contains(&clock_gap),
        "ping values are ms clock: {clock_gap}"
    );
}

/// Peer enforcing the Linux agent's gating (post-login-audit): MEDIA_ACTIVATION
/// only starts after every enabled media has OPENED (FCC users 0 DDC, 1 USB,
/// 2 imaging, 3 audio, 4 KMP; UFCC imaging user 2; VCHAN transport channel 6).
/// KMP activation then sends comm_control(1) and connects HDC; on HDC open the
/// agent sends feature_activation(1). Input must become active only via that path.
#[test]
fn agent_gating_peer_reaches_active_input() {
    agent_gating(false);
}

/// Same, with the first copy of every channel invitation lost: the client's
/// invite retries and reliable retransmission must still open all seven.
#[test]
fn agent_gating_survives_lost_invitations() {
    agent_gating(true);
}

fn agent_gating(lossy: bool) {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let peer_port = peer.local_addr().unwrap().port();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server = thread::spawn(move || {
        let mut receiver = Receiver::new(CLIENT_KEY, 0x11223344, 0x1234).unwrap();
        let mut sender = Sender::new(SERVER_KEY, 0x55667788, 0x5678, 0, [1, 2]).unwrap();
        let (invite, _, source) = receive(&peer, &mut receiver);
        assert_eq!(invite.dwords[0], 0x100);
        send(
            &peer,
            &mut sender,
            source,
            header(9, 8, 1, 65535, [0x200, 0]),
            &[],
        );
        let mut seq = std::collections::HashMap::<u8, u16>::new();
        let mut next = |channel: u8| {
            let value = seq.entry(channel).or_default();
            *value += 1;
            *value - 1
        };
        let mut opened = std::collections::BTreeSet::new();
        let required: std::collections::BTreeSet<String> =
            ["fcc0", "fcc1", "fcc2", "fcc3", "fcc4", "ufcc2", "vchan0"]
                .into_iter()
                .map(str::to_owned)
                .collect();
        let mut comm_sent = false;
        let mut hdc_open = false;
        let mut dropped = std::collections::BTreeSet::new();
        let mut input = input_transport::Decoder::default();
        let mut input_dropped = false;
        loop {
            let (packet, body, _) = receive(&peer, &mut receiver);
            let channel = packet.bytes[0];
            if packet.bytes[1] & 8 != 0 || body.len() < 3 || body[1] != 0 {
                continue; // data-manager control (pings) or ACK-only packets
            }
            let (user, kind) = (body[0], body[2]);
            if channel == 10 {
                assert!(comm_sent, "HDC must wait for comm_control");
                if kind == 1 {
                    let reply = segmentation::segment(&[2], &[0, 0, 2, 0], 1000, 0).unwrap();
                    let s = next(10);
                    send(
                        &peer,
                        &mut sender,
                        source,
                        header(10, 3, s, packet.words[0], [0, 0]),
                        &reply[0],
                    );
                }
                if kind == 1 || kind == 2 {
                    if !hdc_open {
                        hdc_open = true;
                        // Agent hdcConnectingProcessing: feature_activation(1) over HDC.
                        let activation = input_transport::Encoder::default()
                            .encode_payload(&[0, 10, 0, 0, 0, 0, 0, 1])
                            .unwrap()
                            .remove(0);
                        let s = next(10);
                        send(
                            &peer,
                            &mut sender,
                            source,
                            header(10, 3, s, packet.words[0], [0, 0]),
                            &activation,
                        );
                        // Floor control and other agent notices must be tolerated.
                        let floor = input_transport::Encoder::default()
                            .encode_payload(&[0, 10, 0, 0x30, 0, 0, 0, 1])
                            .unwrap()
                            .remove(0);
                        let s = next(10);
                        send(
                            &peer,
                            &mut sender,
                            source,
                            header(10, 3, s, packet.words[0], [0, 0]),
                            &floor,
                        );
                    }
                }
                if kind == 0 && hdc_open {
                    // Keyboard records over HDC. Lossy: the first copy is lost,
                    // so the client must retransmit before it is acknowledged.
                    if lossy && !input_dropped {
                        input_dropped = true;
                        continue;
                    }
                    if let Some(apdu) = input.push(&body).unwrap() {
                        assert_eq!(
                            apdu,
                            [keyboard_record(1, 0x1e, 1), keyboard_record(2, 0x1e, 0)].concat()
                        );
                        let s = seq.get(&10).copied().unwrap_or(0);
                        send(
                            &peer,
                            &mut sender,
                            source,
                            header(10, 2, s, packet.words[0], [0, 0]),
                            &[],
                        );
                        return opened;
                    }
                }
                continue;
            }
            if kind != 1 {
                continue;
            }
            let (key, mtu, flags) = match channel {
                8 if user <= 4 => (format!("fcc{user}"), 1000, 3),
                9 if user == 2 && packet.bytes[1] & 1 != 0 => ("ufcc2".to_owned(), 450, 3),
                6 if user == 0 => ("vchan0".to_owned(), 1000, 3),
                _ => continue,
            };
            if lossy && dropped.insert(key.clone()) {
                continue; // first invitation lost on the wire
            }
            if !opened.insert(key) {
                continue;
            }
            let reply = segmentation::segment(&[2], &[user, 0, 2, 0], mtu, 0).unwrap();
            let s = next(channel);
            let ack = if channel == 9 { 0 } else { packet.words[0] };
            send(
                &peer,
                &mut sender,
                source,
                header(channel, flags, s, ack, [0, 0]),
                &reply[0],
            );
            if !comm_sent && opened == required {
                // OPEN_MEDIA complete → MEDIA_ACTIVATION → KMP inactiveProcessing:
                // FCC comm_control(1) on user 4, then HDC connect from the agent.
                comm_sent = true;
                let comm = segmentation::segment(&[0, 0, 0, 1, 0, 0, 0, 1], &[4, 0, 0, 0], 1000, 0)
                    .unwrap()
                    .remove(0);
                let s = next(8);
                send(
                    &peer,
                    &mut sender,
                    source,
                    header(8, 3, s, packet.words[0], [0, 0]),
                    &comm,
                );
                let invite = segmentation::segment(&[1], &[0, 0, 1, 0], 1000, 0).unwrap();
                let s = next(10);
                send(
                    &peer,
                    &mut sender,
                    source,
                    header(10, 3, s, 0, [0, 0]),
                    &invite[0],
                );
            }
        }
    });
    let mut capabilities =
        media::parse_video_input_answer(&media::h264_and_input([0, 1]).unwrap()).unwrap();
    // The user's server: USB, audio, video, DDC, KMP, VCHAN, UVCHAN, collaboration, smartcard.
    capabilities.enabled_media = vec![0, 1, 2, 3, 4, 5, 6, 7, 9];
    let negotiated = NegotiatedMedia {
        display_enabled: true,
        endpoint: GeneralAnswer {
            udp_port: Some(peer_port),
            ..Default::default()
        },
        socket: client,
        local_keys: psdp::Aes256Offer {
            key: Zeroizing::new(CLIENT_KEY),
            salt: 0x11223344,
            spi: 0x1234,
        },
        peer_keys: psdp::Aes256Answer {
            key: Zeroizing::new(SERVER_KEY),
            salt: 0x55667788,
            spi: 0x5678,
        },
        capabilities,
    };
    let mut runtime = DataPlane::new(negotiated, IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while !runtime.input_active() {
        assert!(
            Instant::now() < deadline,
            "input never activated under agent gating"
        );
        runtime.step().unwrap();
    }
    // Input works: records are accepted for the server once active.
    runtime
        .enqueue_input(&[keyboard_record(1, 0x1e, 1), keyboard_record(2, 0x1e, 0)])
        .unwrap();
    // The peer returns once it has received (and acknowledged) the records.
    let finish = Instant::now() + Duration::from_secs(8);
    while !server.is_finished() {
        assert!(
            Instant::now() < finish,
            "keyboard records never reached the server"
        );
        runtime.step().unwrap();
    }
    let opened = server.join().unwrap();
    assert_eq!(opened.len(), 7);
}
