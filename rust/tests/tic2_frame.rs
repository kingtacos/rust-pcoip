use pcoip_rs::tic2::{CodecConfig, FrameGeometry, HeaderVersion, parse_slice};

fn config(state: &[u8]) -> CodecConfig {
    let u16_at = |offset| u16::from_le_bytes(state[offset..offset + 2].try_into().unwrap());
    let u64_at = |offset| u64::from_le_bytes(state[offset..offset + 8].try_into().unwrap());
    CodecConfig {
        sos_dwt_enabled: state[0] & 1 != 0,
        change_l1_uv_dwt_coeff_enable_qset: u16_at(2),
        build_l1_uv_dwt_coeff_enable_qset: u16_at(4),
        max_qset_for_l1_sos: u64_at(8),
        legacy_parameter: u64_at(16),
        drop_frame_on_data_tag_loss: state[24] & 1 != 0,
        pixel_format: state[25],
        colour_space: state[26],
        auxiliary_flag: state[27] & 1 != 0,
        max_recovery_frame_count_delay: u64_at(32),
    }
}

#[test]
fn frame_layout_and_prefix_match_native_and_truncation_is_atomic() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-tic2-frame.json")).unwrap();
    for row in fixture["geometry"].as_array().unwrap() {
        let layout = FrameGeometry::new(
            row["width"].as_u64().unwrap() as usize,
            row["height"].as_u64().unwrap() as usize,
        )
        .unwrap();
        let state = hex::decode(row["native_state_hex"].as_str().unwrap()).unwrap();
        let native_u64 =
            |offset| u64::from_le_bytes(state[offset..offset + 8].try_into().unwrap()) as usize;
        assert_eq!(layout.pixel_count, native_u64(16));
        assert_eq!(layout.tile_columns, native_u64(24));
        assert_eq!(layout.tile_rows, native_u64(32));
        assert_eq!(layout.padded_width, native_u64(80));
        assert_eq!(layout.padded_height, native_u64(88));
        assert_eq!(layout.native_row_stride, native_u64(96));
        assert_eq!(
            layout.index_capacity,
            u32::from_le_bytes(state[40..44].try_into().unwrap())
        );
    }
    assert!(FrameGeometry::new(0, 64).is_err());
    assert!(FrameGeometry::new(usize::MAX, 64).is_err());
    assert!(FrameGeometry::new(8192, 4096).is_err());
    for row in fixture["prefixes"].as_array().unwrap() {
        let index = row["slice_index"].as_u64().unwrap() as u8;
        let version = HeaderVersion::try_from(row["version"].as_u64().unwrap() as u32).unwrap();
        let wire = hex::decode(row["wire_hex"].as_str().unwrap()).unwrap();
        let before = config(&hex::decode(row["previous_config_hex"].as_str().unwrap()).unwrap());
        let expected = config(&hex::decode(row["native_config_hex"].as_str().unwrap()).unwrap());
        let consumed: usize = row["read_lengths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_u64().unwrap() as usize)
            .sum();
        let mut active = before.clone();
        let slice = parse_slice(index, version, &mut active, &wire).unwrap();
        assert_eq!(active, expected);
        assert_eq!(slice.tile_data, &wire[consumed..]);
        assert_eq!(slice.config_updated, consumed > 7);
        if let Some(header) = slice.frame_header {
            assert_eq!(
                header.frame_metadata as u64,
                row["native_frame_metadata"].as_u64().unwrap()
            );
            assert_eq!(
                header.timing_metadata as u64,
                row["native_timing_metadata"].as_u64().unwrap()
            );
        } else {
            assert_ne!(index, 0);
        }
        for cut in 0..consumed {
            let mut active = before.clone();
            assert!(parse_slice(index, version, &mut active, &wire[..cut]).is_err());
            assert_eq!(active, before);
        }
    }
}
