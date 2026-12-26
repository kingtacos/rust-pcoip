use pcoip_rs::input_transport::{self, Decoder, Encoder, timestamp};
pub use pcoip_rs::{Error, Result, segmentation};
#[test]
fn native_timestamp_conversion() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-input-timestamp.json")).unwrap();
    for f in fixtures["fixtures"].as_array().unwrap() {
        let duration = std::time::Duration::new(
            f["seconds"].as_u64().unwrap(),
            f["nanoseconds"].as_u64().unwrap() as u32,
        );
        assert_eq!(timestamp(duration), f["timestamp"].as_u64().unwrap() as u32);
    }
}
#[test]
fn native_scp_sar_input_layout_and_boundaries() {
    assert_eq!((input_transport::CHANNEL, input_transport::TAG), (10, 0));
    let keyboard = pcoip_rs::input::keyboard_record(123, 0x1e, 1);
    let mouse = pcoip_rs::input::mouse_record(456, [1, 2, 3, 4, 5], [1, 5]);
    let encoder = Encoder::default();
    let bodies = encoder.encode(&[keyboard, mouse]).unwrap();
    assert_eq!(bodies.len(), 1);
    assert_eq!(&bodies[0][..12], &[0, 0, 0, 0, 0, 0, 0, 40, 0, 40, 4, 0]);
    assert_eq!(&bodies[0][12..32], &keyboard);
    assert_eq!(&bodies[0][32..], &mouse);
    let mut decoder = Decoder::default();
    assert_eq!(
        decoder.push(&bodies[0]).unwrap().unwrap(),
        [keyboard, mouse].concat()
    );
    let records = vec![keyboard; 100];
    let mut encoder = encoder;
    encoder.mtu = 100;
    let bodies = encoder.encode(&records).unwrap();
    assert!(bodies.len() > 1);
    let mut complete = None;
    for body in bodies {
        assert!(body.len() <= 100);
        let p = decoder.push(&body).unwrap();
        if p.is_some() {
            complete = p;
        }
    }
    assert_eq!(complete.unwrap(), records.concat());
    assert!(encoder.encode(&vec![keyboard; 1639]).is_err());
    assert!(encoder.encode(&[[0; 20]]).is_err());
    assert!(encoder.encode(&[]).unwrap().is_empty());
    assert!(decoder.push(&[1]).is_err());
    decoder.reset();
}
#[test]
fn original_arm64_hdc_scp_header() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-input-transport.json")).unwrap();
    let native = &fixtures["fixtures"][0];
    assert_eq!(native["hdc_user"], 0);
    assert_eq!(native["scp_user"], 0);
    let encoder = Encoder {
        scp_reserved: 0xa5,
        ..Default::default()
    };
    let payload = pcoip_rs::input::keyboard_record(0, 0, 0);
    let bodies = encoder.encode(&[payload]).unwrap();
    assert_eq!(hex::encode(&bodies[0][..4]), native["header_hex"]);
}
#[test]
fn scp_open_activation_and_feature_status() {
    use input_transport::{Session, State};
    let mut session = Session::default();
    let invite = session.begin().unwrap();
    assert_eq!(&invite[0], &[0, 0, 1, 0, 0, 0, 0, 1, 0, 1, 4, 0, 1]);
    assert_eq!(session.retry_invite().unwrap(), invite);
    assert_eq!(session.state(), State::Connecting);
    assert!(!session.active());
    assert!(
        session
            .input(&[pcoip_rs::input::keyboard_record(0, 1, 1)])
            .is_err()
    );
    let peerok = [0, 0, 2, 0, 0, 0, 0, 1, 0, 1, 4, 0, 2];
    session.receive(&peerok).unwrap();
    assert_eq!(session.state(), State::Open);
    let encoder = Encoder::default();
    for active in [1u8, 0] {
        let activation = encoder
            .encode_payload(&[0, 10, 0, 0, 0, 0, 0, active])
            .unwrap();
        session.receive(&activation[0]).unwrap();
        assert_eq!(session.active(), active != 0);
    }
    let query = encoder.encode_payload(&[0, 10, 0, 10]).unwrap();
    let response = session.receive(&query[0]).unwrap();
    let mut decoder = Decoder::default();
    assert_eq!(
        decoder.push(&response.outgoing[0]).unwrap().unwrap(),
        [0, 10, 0, 11, 0, 0, 0, 0]
    );
    session.reset();
    let reply = session.receive(&invite[0]).unwrap();
    assert_eq!(reply.outgoing[0], peerok);
}
#[test]
fn original_arm64_activation_values() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-kmp-activation.json")).unwrap();
    let mut session = input_transport::Session::default();
    let invite = session.begin().unwrap();
    session.receive(&invite[0]).unwrap();
    for f in fixtures["fixtures"].as_array().unwrap() {
        let value = f["value"].as_u64().unwrap() as u32;
        let mut apdu = vec![0, 10, 0, 0];
        apdu.extend_from_slice(&value.to_be_bytes());
        let encoded = session.encoder.encode_payload(&apdu).unwrap();
        session.receive(&encoded[0]).unwrap();
        assert_eq!(session.active(), f["active_byte"].as_u64().unwrap() != 0);
    }
}
