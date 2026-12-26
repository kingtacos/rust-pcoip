use pcoip_rs::{session_endpoint, tlv};
#[test]
fn parses_native_general_endpoint_layout() {
    let mut bytes = Vec::new();
    for (tag, value) in [
        (b"cipa", b"192.0.2.4".as_slice()),
        (b"cmac", [0, 1, 2, 3, 4, 5].as_slice()),
        (b"cpri", 7u32.to_be_bytes().as_slice()),
        (b"cprt", 4172u16.to_be_bytes().as_slice()),
    ] {
        tlv::write(&mut bytes, u32::from_be_bytes(*tag), value).unwrap();
    }
    bytes.extend(session_endpoint::udp_legacy_transport_capabilities(1400).unwrap());
    tlv::write_u32(&mut bytes, u32::from_be_bytes(*b"psec"), 2).unwrap();
    let answer = session_endpoint::parse_general_answer(&bytes).unwrap();
    assert_eq!(answer.advertised_ip.unwrap().to_string(), "192.0.2.4");
    assert_eq!(answer.udp_port, Some(4172));
    assert_eq!(answer.mtu, Some(1400));
    assert_eq!(answer.data_encodings, [0]);
    assert_eq!(answer.encapsulations, [1]);
    assert_eq!(answer.packet_preferences[0].encryption, 2);
    let mut duplicate = bytes[..bytes.len() - 12].to_vec();
    tlv::write(
        &mut duplicate,
        u32::from_be_bytes(*b"cprt"),
        &4172u16.to_be_bytes(),
    )
    .unwrap();
    assert!(session_endpoint::parse_general_answer(&duplicate).is_err());
}
#[test]
fn rejects_malformed_general_capability_lengths() {
    for (tag, value) in [
        (b"cprt", &[1][..]),
        (b"cmac", &[0; 5][..]),
        (b"pprf", &[1, 1][..]),
        (b"pclr", &[1, 1][..]),
    ] {
        let mut out = Vec::new();
        tlv::write(&mut out, u32::from_be_bytes(*tag), value).unwrap();
        assert!(session_endpoint::parse_general_answer(&out).is_err());
    }
    assert!(session_endpoint::udp_legacy_transport_capabilities(1601).is_err());
}
#[test]
fn udp_capabilities_match_original_arm64_encoder() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-general-transport.json")).unwrap();
    let encoded = session_endpoint::udp_legacy_transport_capabilities(
        fixture["mtu"].as_u64().unwrap() as u32,
    )
    .unwrap();
    assert_eq!(
        encoded,
        hex::decode(fixture["hex"].as_str().unwrap()).unwrap()
    );
}
#[test]
fn general_answer_matches_original_arm64_context_output() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-general-answer.json")).unwrap();
    for case in fixture["fixtures"].as_array().unwrap() {
        let bytes = hex::decode(case["hex"].as_str().unwrap()).unwrap();
        let answer = session_endpoint::parse_general_answer(&bytes).unwrap();
        assert_eq!(
            answer.udp_port.unwrap() as u64,
            case["udp_port"].as_u64().unwrap()
        );
        assert_eq!(answer.mtu.unwrap() as u64, case["mtu"].as_u64().unwrap());
        assert_eq!(answer.data_encodings, [0]);
        assert_eq!(answer.encapsulations, [1]);
    }
}
