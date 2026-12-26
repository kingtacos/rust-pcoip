use pcoip_rs::media::{self, CodecCapability};

#[test]
fn native_keyboard_mouse_offer() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-kmp-offer.json")).unwrap();
    for case in fixture["fixtures"].as_array().unwrap() {
        let modes: Vec<u8> = case["cursor_formats"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_u64().unwrap() as u8)
            .collect();
        assert_eq!(
            media::keyboard_mouse(&modes).unwrap(),
            hex::decode(case["hex"].as_str().unwrap()).unwrap()
        );
    }
    assert!(media::keyboard_mouse(&[]).is_ok());
    assert!(media::keyboard_mouse(&[6]).is_err());
    assert!(media::keyboard_mouse(&[5, 5]).is_err());
    assert_eq!(
        media::keyboard_mouse(&[5, 0]).unwrap(),
        media::keyboard_mouse(&[0, 5]).unwrap()
    );
}

#[test]
fn video_input_offer_preserves_native_order() {
    let codec = CodecCapability {
        identifier: *b"h264",
        parameters: b"{}",
    };
    let mut expected = media::modern_video(
        &[CodecCapability {
            identifier: codec.identifier,
            parameters: codec.parameters,
        }],
        [0, 0],
    )
    .unwrap();
    expected.extend(media::keyboard_mouse(&[]).unwrap());
    assert_eq!(media::video_and_input(&[codec], [0, 0]).unwrap(), expected);
}

#[test]
fn parses_selected_video_and_input_capabilities() {
    let offered = media::video_and_input(
        &[CodecCapability {
            identifier: *b"h264",
            parameters: b"{}",
        }],
        [1, 1],
    )
    .unwrap();
    let answer = media::parse_video_input_answer(&offered).unwrap();
    assert_eq!(answer.codecs[0].identifier, *b"h264");
    assert_eq!(answer.codecs[0].parameters, b"{}");
    assert!(answer.keyboard_mouse_enabled && answer.client_auto_repeat);
    assert!(!answer.numpad_flag && !answer.unified_input);
    assert_eq!((answer.codec_id_field, answer.simultaneous_codecs), (1, 1));
    let mut duplicate = offered.clone();
    duplicate.extend(media::keyboard_mouse(&[]).unwrap());
    assert!(media::parse_video_input_answer(&duplicate).is_err());
    let mut invalid = offered;
    pcoip_rs::tlv::write(&mut invalid, u32::from_be_bytes(*b"kmpn"), &[1]).unwrap();
    assert!(media::parse_video_input_answer(&invalid).is_err());
}

#[test]
fn h264_offer_matches_native_software_capabilities_byte_for_byte() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/native-h264-offer-icp0.json")).unwrap();
    assert_eq!(fixture["length"], 347);
    assert_eq!(
        media::H264_CAPABILITIES,
        fixture["utf8"].as_str().unwrap().as_bytes()
    );
    // Same values as the original software capability constructor (Unicorn).
    let constructed: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-h264-capabilities.json")).unwrap();
    let software = constructed["fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "software")
        .unwrap();
    let rust: serde_json::Value = serde_json::from_slice(media::H264_CAPABILITIES).unwrap();
    assert_eq!(rust["Software"], software["capabilities"]);
    for key in ["BitDepth", "ColorSpace", "Scale", "Subsampling"] {
        assert_eq!(rust[key], software["capabilities"][key]);
    }
    let offer = media::h264_and_input([1, 1]).unwrap();
    let parsed = media::parse_video_input_answer(&offer).unwrap();
    assert_eq!(parsed.codecs.len(), 1);
    assert_eq!(parsed.codecs[0].identifier, *b"h264");
    assert_eq!(
        parsed.codecs[0].parameters.len(),
        347,
        "native length includes the NUL"
    );
    assert_eq!(
        parsed.codecs[0].parameters.strip_suffix(&[0]).unwrap(),
        media::H264_CAPABILITIES
    );
}

#[test]
fn negotiated_numpad_offer_and_reply_use_native_flag_semantics() {
    let offer = media::h264_display_input_with_cursor([1, 1], &[0]).unwrap();
    assert!(media::parse_video_input_answer(&offer).unwrap().numpad_flag);
    for (value, enabled) in [
        (0, false),
        (1, true),
        (2, false),
        (255, false),
        (256, false),
        (257, true),
    ] {
        let mut answer = media::h264_and_input([1, 1]).unwrap();
        pcoip_rs::tlv::write_u32(&mut answer, u32::from_be_bytes(*b"kmpn"), value).unwrap();
        assert_eq!(
            media::parse_video_input_answer(&answer)
                .unwrap()
                .numpad_flag,
            enabled
        );
    }
}

#[cfg(feature = "network")]
#[test]
fn h264_answers_commit_the_native_intersection() {
    use media::{H264Profile, LEGACY_H264_PROFILE, Subsampling};
    let offered = media::h264_and_input([1, 1]).unwrap();
    let mut answer = media::parse_video_input_answer(&offered).unwrap();
    let both = H264Profile {
        subsampling: Subsampling::Yuv444,
        full_range: true,
        limited_range: true,
    };
    assert_eq!(
        answer.validate_h264_legacy_input().unwrap(),
        both,
        "our own offer"
    );
    // The captured official session committed 4:4:4 with both ranges.
    let set = |answer: &mut media::VideoInputAnswer, json: &str| {
        answer.codecs[0].parameters = json.as_bytes().to_vec()
    };
    set(
        &mut answer,
        r#"{"BitDepth":["8BPP"],"ColorSpace":["BT709"],"Scale":["Full","Limited"],"Subsampling":["4:4:4"]}"#,
    );
    assert_eq!(answer.validate_h264_legacy_input().unwrap(), both);
    set(
        &mut answer,
        r#"{"BitDepth":["8BPP"],"ColorSpace":["BT709"],"Scale":["Limited"],"Subsampling":["4:2:0"]}"#,
    );
    assert_eq!(
        answer.validate_h264_legacy_input().unwrap(),
        H264Profile {
            subsampling: Subsampling::Yuv420,
            full_range: false,
            limited_range: true
        }
    );
    for legacy in ["", "{}", "{}garbage", "null\n"] {
        set(&mut answer, legacy);
        assert_eq!(
            answer.validate_h264_legacy_input().unwrap(),
            LEGACY_H264_PROFILE,
            "{legacy:?}"
        );
    }
    // "null\n\0" is not a legacy marker natively and is not valid JSON.
    answer.codecs[0].parameters = b"null\n\0".to_vec();
    assert!(answer.validate_h264_legacy_input().is_err());
    for incompatible in [
        r#"{"BitDepth":["10BPP"],"ColorSpace":["BT709"],"Scale":["Full"],"Subsampling":["4:4:4"]}"#,
        r#"{"BitDepth":["8BPP"],"ColorSpace":["BT601"],"Scale":["Full"],"Subsampling":["4:4:4"]}"#,
        r#"{"BitDepth":["8BPP"],"ColorSpace":["BT709"],"Scale":[],"Subsampling":["4:4:4"]}"#,
        r#"{"BitDepth":["8BPP"],"ColorSpace":["BT709"],"Scale":["Full"],"Subsampling":["4:2:2"]}"#,
        r#"{"BitDepth":["8BPP"],"ColorSpace":["BT709"],"Scale":["Full"]}"#,
    ] {
        set(&mut answer, incompatible);
        assert!(
            answer.validate_h264_legacy_input().is_err(),
            "{incompatible}"
        );
    }
}

#[cfg(feature = "network")]
#[test]
fn rejects_unimplemented_selected_video_modes() {
    let offered = media::h264_and_input([1, 1]).unwrap();
    let mut answer = media::parse_video_input_answer(&offered).unwrap();
    answer.validate_h264_legacy_input().unwrap();
    answer.codecs[0].parameters.push(0);
    assert!(
        answer.validate_h264_legacy_input().is_err(),
        "two terminal NULs"
    );
    answer.codecs[0].parameters = media::H264_CAPABILITIES.to_vec();
    answer.codecs[0].parameters[1] = 0;
    assert!(answer.validate_h264_legacy_input().is_err(), "interior NUL");
    answer.codecs[0].parameters = media::H264_CAPABILITIES.to_vec();
    answer.codecs[0].identifier = *b"tic2";
    assert!(answer.validate_h264_legacy_input().is_err());
    answer.codecs[0].identifier = *b"h264";
    // Unified input APDU is accepted: the captured server enabled it.
    answer.unified_input = true;
    answer.validate_h264_legacy_input().unwrap();
    // An answer that keeps only older video encodings has no H.264 path.
    answer.video_encodings = vec![2];
    assert!(answer.validate_h264_legacy_input().is_err());
}
