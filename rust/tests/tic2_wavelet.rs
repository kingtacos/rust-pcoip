use pcoip_rs::tic2::inverse_wavelet;

fn packed(hex_string: &str) -> [[i16; 16]; 256] {
    let bytes = hex::decode(hex_string).unwrap();
    assert_eq!(bytes.len(), 8192);
    std::array::from_fn(|v| {
        std::array::from_fn(|i| {
            let at = (v * 16 + i) * 2;
            i16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
        })
    })
}

#[test]
fn normal_inverse_wavelet_matches_complete_native_function() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-tic2-wavelet.json")).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let mut tile = packed(case["coefficients_hex"].as_str().unwrap());
        let expected = packed(case["native_samples_hex"].as_str().unwrap());
        inverse_wavelet(&mut tile);
        for (v, (actual, expected)) in tile.iter().zip(expected).enumerate() {
            assert_eq!(*actual, expected, "case {} vector {v}", case["name"]);
        }
    }
}
