use pcoip_rs::tic2::{LaneBitReader, TileControlContext, TileParameters, read_tile_controls};

fn parameters(state: &[u8]) -> TileParameters {
    let word = |at| u16::from_le_bytes(state[at..at + 2].try_into().unwrap());
    let dword = |at| u32::from_le_bytes(state[at..at + 4].try_into().unwrap());
    TileParameters {
        auxiliary_bytes: state[0x1b0..0x1b8].try_into().unwrap(),
        enhanced_triplet: dword(0x1dc),
        enhanced_words: std::array::from_fn(|i| word(0x1e0 + i * 2)),
        enhanced_pair: [dword(0x200), dword(0x204)],
    }
}

#[test]
fn tile_parameters_match_complete_native_function_and_reject_partial_updates() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-tic2-control.json")).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let boolean = |field| case[field].as_bool().unwrap();
        let context = TileControlContext {
            change_enabled: boolean("change_enabled"),
            build_enabled: boolean("build_enabled"),
            auxiliary_command: boolean("auxiliary_command"),
            previous_auxiliary_present: true,
            enhanced_update: boolean("enhanced_update"),
            change_quantizer: case["change_quantizer"].as_u64().unwrap() as u16,
            change_sos_threshold: case["change_sos_threshold"].as_i64().unwrap() as i16,
            retained_flag: boolean("retained_flag"),
        };
        let wire = hex::decode(case["wire_hex"].as_str().unwrap()).unwrap();
        let before = parameters(&hex::decode(case["previous_tile_hex"].as_str().unwrap()).unwrap());
        let expected = parameters(&hex::decode(case["native_tile_hex"].as_str().unwrap()).unwrap());
        let native = hex::decode(case["native_tile_set_hex"].as_str().unwrap()).unwrap();
        let dword = |at| u64::from_le_bytes(native[at..at + 8].try_into().unwrap());
        let consumed = case["native_refill_bytes"].as_u64().unwrap() as usize;
        let mut reader = LaneBitReader::new(&wire[..consumed]);
        let mut active = before.clone();
        let info = read_tile_controls(&mut reader, context, &mut active).unwrap();
        assert_eq!(active, expected);
        assert_eq!(info.change_mode as u64, dword(0x18));
        assert_eq!(info.build_mode as u64, dword(0x30));
        assert_eq!(info.shared_mode, dword(0x70) != 0);
        assert_eq!(info.change_uses_sos, native[0x28] != 0);
        assert_eq!(info.auxiliary_present, native[0x48] != 0);
        assert_eq!(info.retained_flag, native[0x4f] != 0);
        assert_eq!(info.has_updates, native[0x78] != 0);
        assert_eq!(info.build_eligible, native[0x79] != 0);
        assert_eq!(info.change_eligible, native[0x7a] != 0);
        assert_eq!(reader.consumed_bytes(), consumed);
        for (lane, (mask, cache)) in reader
            .position_masks()
            .into_iter()
            .zip(reader.cached_words())
            .enumerate()
        {
            assert_eq!(
                u64::from(mask),
                case["native_positions"][lane].as_u64().unwrap()
            );
            assert_eq!(
                u64::from(cache),
                case["native_cached_words"][lane].as_u64().unwrap()
            );
        }
        for cut in 0..consumed {
            let mut reader = LaneBitReader::new(&wire[..cut]);
            let mut active = before.clone();
            assert!(read_tile_controls(&mut reader, context, &mut active).is_err());
            assert_eq!(active, before);
            assert_eq!(reader.consumed_bytes(), 0);
            assert_eq!(reader.position_masks(), [0x8000; 16]);
            assert_eq!(reader.cached_words(), [0; 16]);
        }
    }
}
