use pcoip_rs::{
    data_crypto::{Receiver, Sender},
    data_header::DataHeader,
    transport_protocol::{Activation, State},
    video_transport::MediaPacket,
};
#[test]
fn activation_invite_round_trips_through_native_encrypted_packet() {
    let mut activation = Activation::default();
    let invite = activation.invite().unwrap();
    assert_eq!(
        &invite[..16],
        &[9, 8, 12, 0, 0, 1, 255, 255, 0, 0, 1, 0, 0, 0, 0, 0]
    );
    let mut sender = Sender::new([1; 32], 2, 3, 0, [4, 5]).unwrap();
    let mut receiver = Receiver::new([1; 32], 2, 3).unwrap();
    let packet = sender.encrypt(&invite).unwrap();
    let opened = receiver.decrypt(&packet).unwrap();
    let parsed = MediaPacket::parse(&opened).unwrap();
    assert_eq!(parsed.header.dwords, [0x100, 0]);
    assert!(parsed.body.is_empty());
}
#[test]
fn activation_stops_retrying_on_invite_ok_and_echoes_ping_timestamp() {
    let mut state = Activation::default();
    state.invite().unwrap();
    let header = DataHeader {
        bytes: [9, 8, 0, 0],
        words: [0, 0],
        dwords: [0x200, 0],
    };
    state.receive(header).unwrap();
    assert_eq!(state.state(), State::Active);
    assert!(state.invite().is_err());
    let mut ping = header;
    ping.dwords = [2, 123456];
    let pong = state.receive(ping).unwrap().unwrap();
    assert_eq!(DataHeader::decode(&pong).unwrap().dwords, [4, 123456]);
}
#[test]
fn activation_retry_budget_is_bounded() {
    let mut state = Activation::default();
    for _ in 0..8 {
        state.invite().unwrap();
    }
    assert!(state.exhausted());
    assert!(state.invite().is_err());
}
