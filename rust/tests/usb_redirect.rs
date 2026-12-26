//! Independently implemented synthetic wire peer. No native execution or server.
use pcoip_rs::urboip::{self, Apdu, ClientParameter2, HostParameter, PluginAck, Reassembler};

// Peer is intentionally separate from production segment(), using fixed offsets.
fn peer(kind: u32, device: u32, total: u32, flag: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 16 + body.len()];
    bytes[0..4].copy_from_slice(&kind.to_be_bytes());
    bytes[4..8].copy_from_slice(&device.to_be_bytes());
    bytes[8..12].copy_from_slice(&total.to_be_bytes());
    bytes[12..14].copy_from_slice(&(body.len() as u16).to_be_bytes());
    bytes[14] = flag;
    bytes[16..].copy_from_slice(body);
    bytes
}

#[test]
fn peer_checks_exact_sender_bytes_and_zero_length_unplug() {
    let a = Apdu {
        kind: 0x22,
        device: 0x01020304,
        payload: (0..9).collect(),
    };
    let packets = urboip::segment(&a, 20, 64, 3).unwrap();
    assert_eq!(
        packets,
        vec![
            peer(0x22, 0x01020304, 9, 1, &[0, 1, 2, 3]),
            peer(0x22, 0x01020304, 9, 2, &[4, 5, 6, 7]),
            peer(0x22, 0x01020304, 9, 4, &[8])
        ]
    );
    let unplug = Apdu {
        kind: 0x12,
        device: 0x12345678,
        payload: vec![],
    };
    assert_eq!(
        hex::encode(&urboip::segment(&unplug, 1000, 64, 1).unwrap()[0]),
        "00000012123456780000000000000500"
    );
}

#[test]
fn independent_peer_reassembles_with_constant_identity_and_total() {
    let mut rx = Reassembler::new(1000, 4096, 8).unwrap();
    assert!(
        rx.receive(&peer(0x21, 0x12340001, 6, 1, b"ab"))
            .unwrap()
            .is_none()
    );
    assert!(
        rx.receive(&peer(0x21, 0x12340001, 6, 2, b"cd"))
            .unwrap()
            .is_none()
    );
    let done = rx
        .receive(&peer(0x21, 0x12340001, 6, 4, b"ef"))
        .unwrap()
        .unwrap();
    assert_eq!(
        (done.kind, done.device, done.payload.as_slice()),
        (0x21, 0x12340001, b"abcdef".as_slice())
    );
    assert_eq!(
        rx.receive(&peer(0x12, 0x12340001, 0, 5, b""))
            .unwrap()
            .unwrap()
            .payload
            .len(),
        0
    );
}

#[test]
fn malformed_segments_clear_partial_state_and_allow_clean_restart() {
    let first = peer(0x21, 7, 6, 1, b"ab");
    let mut trailing = peer(0x21, 7, 6, 4, b"cdef");
    trailing.push(0);
    let mut reserved = peer(0x21, 7, 6, 4, b"cdef");
    reserved[15] = 1;
    let attacks = vec![
        vec![0; 15],
        trailing,
        reserved,
        peer(0x22, 7, 6, 4, b"cdef"),
        peer(0x21, 8, 6, 4, b"cdef"),
        peer(0x21, 7, 7, 4, b"cdef"),
        peer(0x21, 7, 6, 1, b"ab"),
        peer(0x21, 7, 6, 4, b"c"),
        peer(0x21, 7, 6, 2, b"cdef"),
        peer(0x21, 7, 6, 2, b""),
        peer(0x21, 7, 6, 7, b"cdef"),
    ];
    for attack in attacks {
        let mut rx = Reassembler::new(32, 64, 4).unwrap();
        assert!(rx.receive(&first).unwrap().is_none());
        assert!(rx.receive(&attack).is_err());
        assert!(rx.receive(&peer(0x21, 7, 6, 4, b"cdef")).is_err());
        assert_eq!(
            rx.receive(&peer(0x11, 7, 4, 5, &[0; 4]))
                .unwrap()
                .unwrap()
                .payload,
            [0; 4]
        );
    }
}

#[test]
fn budgets_and_disconnect_reset_bound_host_input() {
    let mut rx = Reassembler::new(32, 64, 2).unwrap();
    assert!(rx.receive(&peer(0x21, 7, u32::MAX, 1, b"a")).is_err());
    assert!(rx.receive(&peer(0x21, 7, 64, 1, &[0; 17])).is_err());
    assert!(rx.receive(&peer(0x21, 7, 3, 1, b"a")).unwrap().is_none());
    assert!(rx.receive(&peer(0x21, 7, 3, 2, b"b")).unwrap().is_none());
    assert!(rx.receive(&peer(0x21, 7, 3, 4, b"c")).is_err());
    assert!(rx.receive(&peer(0x21, 7, 3, 1, b"a")).unwrap().is_none());
    rx.reset();
    assert!(rx.receive(&peer(0x21, 7, 3, 4, b"bc")).is_err());
    let a = Apdu {
        kind: 3,
        device: 0,
        payload: vec![0; 20],
    };
    assert!(urboip::segment(&a, 16, 64, 4).is_err());
    assert!(urboip::segment(&a, 20, 64, 4).is_err());
    assert!(urboip::segment(&a, 1000, 19, 1).is_err());
    assert!(Reassembler::new(1000, 64, 0).is_err());
}

#[test]
fn startup_peer_checks_mixed_endianness_and_blocked_result() {
    let params = ClientParameter2 {
        total_urbs: 32,
        max_urb_header_kib: 4,
        max_urb_buffer_kib: 64,
        total_memory_blocks: 128,
        memory_block_kib: 4,
    };
    assert_eq!(
        hex::encode(params.encode().unwrap()),
        "0000002000000004000000400000008000000004"
    );
    let host =
        HostParameter::decode(&hex::decode("0000000000000100000000010000000000001011").unwrap())
            .unwrap();
    assert_eq!((host.status, host.words), (0, [256, 1, 0, 4113]));
    assert!(HostParameter::decode(&[0; 16]).is_err());
    assert_eq!(
        PluginAck::decode(&[2, 0, 0, 0]).unwrap(),
        PluginAck::Blocked
    );
    assert!(PluginAck::decode(&[0, 0, 0, 2]).is_err());
    assert!(PluginAck::decode(&[3, 0, 0, 0]).is_err());
    assert_eq!(
        urboip::cancel_request_id(&[0x78, 0x56, 0x34, 0x12]).unwrap(),
        0x12345678
    );
    assert!(urboip::cancel_request_id(&[0; 8]).is_err());
    assert!(
        ClientParameter2 {
            max_urb_buffer_kib: 0x8001,
            ..params
        }
        .encode()
        .is_err()
    );
    assert!(
        ClientParameter2 {
            total_urbs: 0x10000,
            ..params
        }
        .encode()
        .is_err()
    );
}

// Independently constructed agent-shaped synthetic request. The peer checks
// returned completions using offsets rather than calling a production decoder.
fn host_transfer(control: bool, input: bool, requested: u32, data: &[u8]) -> Vec<u8> {
    let head = if control { 0x50usize } else { 0x48 };
    let mut bytes = vec![0; 24 + head];
    for (offset, value) in [
        (0, 0x12345678u32),
        (4, 3),
        (8, head as u32),
        (
            12,
            if control {
                0
            } else if input {
                1
            } else {
                2
            },
        ),
        (16, requested),
        (0x20, 0x11223344),
        (0x28, 0xaabbccdd),
        (
            0x2c,
            if input {
                if control { 1 } else { 3 }
            } else {
                0
            },
        ),
        (0x30, requested),
    ] {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes[24..26].copy_from_slice(&(head as u16).to_le_bytes());
    bytes[26..28].copy_from_slice(&(if control { 8u16 } else { 9 }).to_le_bytes());
    if control {
        bytes[0x60..0x68].copy_from_slice(&[
            if input { 0xa1 } else { 0x21 },
            0xfe,
            0,
            0,
            0,
            0,
            requested as u8,
            (requested >> 8) as u8,
        ]);
    }
    bytes.extend_from_slice(data);
    bytes
}

#[test]
fn peer_checks_control_and_bulk_short_completions() {
    use urboip::TransferRequest;
    for control in [false, true] {
        let bytes = host_transfer(control, true, 32, b"");
        let request = TransferRequest::decode(&bytes, 64).unwrap();
        assert_eq!(request.endpoint_handle(), 0xaabbccdd);
        assert_eq!(request.requested(), 32);
        assert!(request.out_data().is_empty());
        assert_eq!(request.setup().is_some(), control);
        let response = request.complete(0, 0, 5, b"hello").unwrap();
        let offset = if control { 0x58 } else { 0x50 };
        assert_eq!(response.len(), offset + 5);
        assert_eq!(&response[..8], &[0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0]);
        assert_eq!(&response[0x20..0x24], &[5, 0, 0, 0]);
        assert_eq!(&response[offset..], b"hello");
        assert!(request.complete(0, 0, 33, &[0; 33]).is_err());
        assert!(request.complete(0, 0, 4, b"hello").is_err());
        let failed = request.complete(0xc0000001, 0xc0000005, 0, b"").unwrap();
        assert_eq!(&failed[4..8], &[1, 0, 0, 0xc0]);
        assert_eq!(&failed[12..16], &[5, 0, 0, 0xc0]);
        // Carry through URBoIP segments; this remains an offline synthetic peer.
        let apdu = Apdu {
            kind: 0x22,
            device: 7,
            payload: response,
        };
        let mut rx = Reassembler::new(40, 256, 16).unwrap();
        let mut completed = None;
        for packet in urboip::segment(&apdu, 40, 256, 16).unwrap() {
            completed = rx.receive(&packet).unwrap();
        }
        assert_eq!(completed.unwrap().payload, apdu.payload);
    }
}

#[test]
fn out_completions_do_not_echo_payload_and_reject_unknown_urb_shapes() {
    use urboip::TransferRequest;
    for control in [false, true] {
        let bytes = host_transfer(control, false, 4, b"data");
        let request = TransferRequest::decode(&bytes, 64).unwrap();
        assert_eq!(request.out_data(), b"data");
        let reply = request.complete(0, 0, 4, b"").unwrap();
        assert_eq!(reply.len(), if control { 0x58 } else { 0x50 });
        assert!(request.complete(0, 0, 4, b"data").is_err());
        for cut in [0, 23, 31, bytes.len() - 1] {
            assert!(TransferRequest::decode(&bytes[..cut], 64).is_err());
        }
        assert!(TransferRequest::decode(&bytes, 3).is_err());
        for (offset, value) in [(4, 2), (8, 0x44), (26, 0), (12, 9), (0x30, 5), (0x2c, 8)] {
            let mut malformed = bytes.clone();
            malformed[offset] = value;
            assert!(TransferRequest::decode(&malformed, 64).is_err());
        }
    }
}
