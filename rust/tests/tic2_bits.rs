use pcoip_rs::tic2::LaneBitReader;

fn words(value: &serde_json::Value) -> [u16; 16] {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| u16::try_from(v.as_u64().unwrap()).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

#[test]
fn packed_lane_reads_match_native_refills_and_fail_atomically() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-tic2-bits.json")).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let wire = hex::decode(case["refill_hex"].as_str().unwrap()).unwrap();
        let before_words = words(&case["cached_words"]);
        let before_masks = words(&case["positions"]);
        let widths = words(&case["widths"]).map(|v| u8::try_from(v).unwrap());
        let consumed = case["native_refill_bytes"].as_u64().unwrap() as usize;
        // Native loads ahead; only the words actually consumed are required.
        let mut reader =
            LaneBitReader::from_state(&wire[..consumed], before_words, before_masks).unwrap();
        assert_eq!(reader.read(widths).unwrap(), words(&case["native_values"]));
        assert_eq!(reader.consumed_bytes(), consumed);
        assert_eq!(reader.cached_words(), words(&case["native_cached_words"]));
        assert_eq!(reader.position_masks(), words(&case["native_positions"]));
        for cut in 0..consumed {
            let mut short =
                LaneBitReader::from_state(&wire[..cut], before_words, before_masks).unwrap();
            assert!(short.read(widths).is_err());
            assert_eq!(short.consumed_bytes(), 0);
            assert_eq!(short.cached_words(), before_words);
            assert_eq!(short.position_masks(), before_masks);
        }
        let mut invalid = LaneBitReader::from_state(&wire, before_words, before_masks).unwrap();
        assert!(invalid.read([17; 16]).is_err());
        assert_eq!(invalid.cached_words(), before_words);
        assert_eq!(invalid.position_masks(), before_masks);
        assert_eq!(invalid.consumed_bytes(), 0);
    }
    assert!(LaneBitReader::from_state(&[], [0; 16], [0; 16]).is_err());
    assert!(LaneBitReader::from_state(&[], [0; 16], [3; 16]).is_err());
    let mut reader = LaneBitReader::new(&[0x34, 0x12, 0xef, 0xcd]);
    let mut widths = [0; 16];
    widths[0] = 16;
    assert_eq!(reader.read(widths).unwrap()[0], 0x1234);
    assert_eq!(reader.read(widths).unwrap()[0], 0xcdef);
    assert_eq!(reader.position_masks(), [0x8000; 16]);
    assert_eq!(reader.read([0; 16]).unwrap(), [0; 16]);
    assert_eq!(reader.consumed_bytes(), 4);
}
