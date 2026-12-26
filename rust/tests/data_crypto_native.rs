use pcoip_rs::data_crypto::{Receiver, Sender};

#[test]
fn native_alignment_rejection_does_not_consume_sequence_or_iv() {
    let mut sender = Sender::new([7; 32], 8, 9, 10, [11, 12]).unwrap();
    assert!(sender.encrypt(&[0; 15]).is_err());
    let valid = sender.encrypt(&[3; 14]).unwrap();
    let mut baseline = Sender::new([7; 32], 8, 9, 10, [11, 12]).unwrap();
    assert_eq!(valid, baseline.encrypt(&[3; 14]).unwrap());
}

#[test]
fn native_receive_window_includes_1024_and_duplicates() {
    let packet = |sequence| {
        Sender::new([7; 32], 8, 9, sequence, [11, 12])
            .unwrap()
            .encrypt(&[3; 14])
            .unwrap()
    };
    let mut receiver = Receiver::new([7; 32], 8, 9).unwrap();
    receiver.decrypt(&packet(2000)).unwrap();
    receiver.decrypt(&packet(976)).unwrap();
    receiver.decrypt(&packet(976)).unwrap();
    assert!(receiver.decrypt(&packet(975)).is_err());
}

#[test]
fn unauthenticated_high_sequence_does_not_advance_window() {
    let packet = |sequence| {
        Sender::new([7; 32], 8, 9, sequence, [11, 12])
            .unwrap()
            .encrypt(&[3; 14])
            .unwrap()
    };
    let mut receiver = Receiver::new([7; 32], 8, 9).unwrap();
    receiver.decrypt(&packet(100)).unwrap();
    let mut forged = packet(10000);
    *forged.last_mut().unwrap() ^= 1;
    assert!(receiver.decrypt(&forged).is_err());
    receiver.decrypt(&packet(101)).unwrap();
}
