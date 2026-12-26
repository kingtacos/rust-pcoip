//! Independent synthetic host peer; no native execution or workstation session.
use pcoip_rs::urboip::TransferRequest;
use pcoip_rs::urboip::enumeration::MassStorageConfigurationRequest;

fn request() -> Vec<u8> {
    let mut bytes = vec![0; 136];
    for (offset, value) in [
        (0, 0x12345678u32),
        (4, 3),
        (8, 80),
        (12, 3),
        (16, 32),
        (40, 80),
        (60, 2),
        (76, u32::MAX),
        (96, u32::MAX),
    ] {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes[24..26].copy_from_slice(&80u16.to_le_bytes());
    bytes[48..50].copy_from_slice(&56u16.to_le_bytes());
    bytes[104..].copy_from_slice(&[
        9, 2, 32, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 2, 8, 6, 0x50, 0, 7, 5, 1, 2, 64, 0, 0, 7, 5,
        0x81, 2, 64, 0, 0,
    ]);
    bytes
}

fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

// The host model reads offsets from recovered agent code, independently of the
// codec. It intentionally does not model a Linux driver or guarantee attach.
fn host_map(completion: &[u8]) -> Vec<(u8, u32)> {
    assert_eq!(le32(completion, 4), 0);
    assert_eq!(le32(completion, 12), 0);
    let descriptor = 8 + le32(completion, 24) as usize;
    assert_eq!(completion[descriptor + 1], 2);
    assert_eq!(completion[descriptor + 4], 1);
    let interface = 32;
    let count = le32(completion, interface + 12) as usize;
    (0..count)
        .map(|index| {
            let pipe = interface + 16 + index * 20;
            assert_eq!(le32(completion, pipe + 4), 2);
            (completion[pipe + 2], le32(completion, pipe + 8))
        })
        .collect()
}

#[test]
fn synthetic_host_recognizes_honest_msc_and_returned_pipe_handles() {
    let wire = request();
    let request = MassStorageConfigurationRequest::decode(&wire, 4096).unwrap();
    assert_eq!(request.request_id(), 0x12345678);
    assert_eq!(request.configuration_value(), 1);
    assert_eq!(request.interface_number(), 0);
    assert_eq!(request.endpoint_addresses(), [1, 0x81]);
    let completion = request
        .complete_success(0x100, 0x200, [0x301, 0x302], 65536)
        .unwrap();
    assert_eq!(completion.len(), 120);
    assert_eq!(le32(&completion, 0), 0x12345678);
    assert_eq!(le32(&completion, 28), 0x100);
    assert_eq!(le32(&completion, 40), 0x200);
    assert_eq!(&completion[36..39], &[8, 6, 0x50]);
    assert_eq!(&completion[88..], &wire[104..]);
    assert_eq!(host_map(&completion), [(1, 0x301), (0x81, 0x302)]);
    assert_eq!(le32(&completion, 60), 65536);
    assert_eq!(le32(&completion, 80), 65536);
}

#[test]
fn requested_pipe_transfer_limits_are_clamped_without_widening() {
    let mut wire = request();
    wire[76..80].copy_from_slice(&1024u32.to_le_bytes());
    wire[96..100].fill(0);
    let request = MassStorageConfigurationRequest::decode(&wire, 32).unwrap();
    let completion = request.complete_success(1, 2, [3, 4], 4096).unwrap();
    assert_eq!(le32(&completion, 60), 1024);
    assert_eq!(le32(&completion, 80), 4096);
}

#[test]
fn host_uses_configuration_handles_in_subsequent_bulk_records() {
    let wire = request();
    let configuration = MassStorageConfigurationRequest::decode(&wire, 32).unwrap();
    let complete = configuration.complete_success(1, 2, [3, 4], 4096).unwrap();
    let endpoints = host_map(&complete);
    for (index, (address, handle)) in endpoints.into_iter().enumerate() {
        let input = address & 0x80 != 0;
        let mut bulk = vec![0; 96 + if input { 0 } else { 4 }];
        for (offset, value) in [
            (0, 100 + index as u32),
            (4, 3),
            (8, 72),
            (12, if input { 1 } else { 2 }),
            (16, 4),
            (40, handle),
            (44, u32::from(input)),
            (48, 4),
        ] {
            bulk[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bulk[24..26].copy_from_slice(&72u16.to_le_bytes());
        bulk[26..28].copy_from_slice(&9u16.to_le_bytes());
        if !input {
            bulk[96..].copy_from_slice(b"test");
        }
        let request = TransferRequest::decode(&bulk, 4096).unwrap();
        assert_eq!(request.endpoint_handle(), handle);
        let complete = request
            .complete(0, 0, 4, if input { b"data" } else { b"" })
            .unwrap();
        assert_eq!(le32(&complete, 0), 100 + index as u32);
        assert_eq!(le32(&complete, 32), 4);
        assert_eq!(&complete[80..], if input { &b"data"[..] } else { &b""[..] });
    }
}

#[test]
fn malformed_envelopes_offsets_and_reserved_pipe_requests_are_rejected() {
    let good = request();
    for (offset, value) in [
        (4, 4),
        (8, 79),
        (12, 0),
        (16, 31),
        (20, 1),
        (24, 79),
        (26, 8),
        (40, 79),
        (44, 1),
        (48, 55),
        (51, 1),
        (56, 1),
        (60, 1),
        (64, 1),
        (100, 1),
    ] {
        let mut wire = good.clone();
        wire[offset] = value;
        assert!(
            MassStorageConfigurationRequest::decode(&wire, 4096).is_err(),
            "offset {offset}"
        );
    }
    for len in 0..good.len() {
        assert!(MassStorageConfigurationRequest::decode(&good[..len], 4096).is_err());
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(MassStorageConfigurationRequest::decode(&trailing, 4096).is_err());
    assert!(MassStorageConfigurationRequest::decode(&good, 31).is_err());
}

#[test]
fn unsupported_descriptor_classes_alternates_and_endpoint_shapes_are_rejected() {
    let good = request();
    for (offset, value) in [
        (104, 8),
        (105, 3),
        (106, 31),
        (108, 2),
        (109, 0),
        (113, 8),
        (114, 5),
        (116, 1),
        (117, 1),
        (118, 0),
        (119, 0),
        (120, 0),
        (122, 6),
        (123, 4),
        (124, 0),
        (125, 3),
        (127, 0x80),
        (131, 2),
        (132, 1),
        (133, 0),
        (134, 2),
    ] {
        let mut wire = good.clone();
        wire[offset] = value;
        assert!(
            MassStorageConfigurationRequest::decode(&wire, 4096).is_err(),
            "offset {offset}"
        );
    }
}

#[test]
fn success_codec_rejects_missing_or_ambiguous_handles_and_zero_budget() {
    let wire = request();
    let request = MassStorageConfigurationRequest::decode(&wire, 4096).unwrap();
    for (config, interface, pipes, limit) in [
        (0, 2, [3, 4], 1024),
        (1, 0, [3, 4], 1024),
        (1, 2, [0, 4], 1024),
        (1, 2, [3, 3], 1024),
        (1, 2, [3, 4], 0),
    ] {
        assert!(
            request
                .complete_success(config, interface, pipes, limit)
                .is_err()
        );
    }
}
