//! One bounded comparison with original ARM64 updates, including retained state.
use pcoip_rs::{
    Error,
    tic2::{CodecConfig, HeaderVersion},
};

fn fields(state: &[u8]) -> CodecConfig {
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
fn config_updates_match_native_versions_and_preserve_state_on_truncation() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-tic2-config.json")).unwrap();
    for row in fixtures["fixtures"].as_array().unwrap() {
        let version = HeaderVersion::try_from(row["version"].as_u64().unwrap() as u32).unwrap();
        let wire = hex::decode(row["wire_hex"].as_str().unwrap()).unwrap();
        let before = fields(&hex::decode(row["previous_state_hex"].as_str().unwrap()).unwrap());
        let expected = fields(&hex::decode(row["native_state_hex"].as_str().unwrap()).unwrap());
        for cut in 0..wire.len() {
            let mut config = before.clone();
            assert!(matches!(
                config.apply_update(version, &wire[..cut]),
                Err(Error::Truncated)
            ));
            assert_eq!(config, before);
        }
        let mut config = before;
        let mut with_tile_bytes = wire.clone();
        with_tile_bytes.extend_from_slice(&[0xf0, 0xf1, 0xf2]);
        assert_eq!(
            config.apply_update(version, &with_tile_bytes).unwrap(),
            wire.len()
        );
        assert_eq!(config, expected);
    }
    assert!(HeaderVersion::try_from(1005).is_err());
    assert!(HeaderVersion::try_from(1009).is_err());
}
