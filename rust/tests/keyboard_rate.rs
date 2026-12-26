use pcoip_rs::input_transport;
#[test]
fn keyboard_rate_matches_original_arm64_receiver() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-keyboard-rate.json")).unwrap();
    for case in fixture["fixtures"].as_array().unwrap() {
        let apdu = hex::decode(case["hex"].as_str().unwrap()).unwrap();
        let result = input_transport::parse_keyboard_rate(
            &apdu,
            case["client_auto_repeat"].as_bool().unwrap(),
        )
        .unwrap();
        assert_eq!(
            result.interval_ms as u64,
            case["interval_ms"].as_u64().unwrap()
        );
        assert_eq!(result.delay_ms as u64, case["delay_ms"].as_u64().unwrap());
    }
}
#[test]
fn keyboard_rate_is_exposed_after_scp_reassembly() {
    let mut session = input_transport::Session::default();
    session.begin().unwrap();
    let ack = pcoip_rs::segmentation::segment(&[2], &[0, 0, 2, 0], 1000, 0).unwrap();
    session.receive(&ack[0]).unwrap();
    let payload = [0, 10, 0, 6, 0, 0, 0, 0, 0, 40, 1, 244];
    let packets = session.encoder.encode_payload(&payload).unwrap();
    let received = session.receive(&packets[0]).unwrap();
    assert_eq!(
        received.keyboard_rate,
        Some(input_transport::KeyboardRate {
            interval_ms: 40,
            delay_ms: 500
        })
    );
    session.configure_auto_repeat(false);
    assert!(
        session
            .receive(&packets[0])
            .unwrap()
            .keyboard_rate
            .unwrap()
            .disabled()
    );
    assert!(input_transport::parse_keyboard_rate(&payload[..11], true).is_err());
    let malformed = session.encoder.encode_payload(&payload[..11]).unwrap();
    assert!(session.receive(&malformed[0]).is_err());
}
