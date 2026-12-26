//! The complete native PSDP offer and the captured server answer.
use pcoip_rs::media;
use serde_json::Value;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/native-psdp-media.json")).unwrap()
}

#[test]
fn media_offer_matches_captured_official_offer_byte_for_byte() {
    let native = hex::decode(fixture()["offer"].as_str().unwrap()).unwrap();
    assert_eq!(native.len(), 2228);
    let ours = media::native_media_offer().unwrap();
    if ours != native {
        let at = ours
            .iter()
            .zip(&native)
            .position(|(a, b)| a != b)
            .unwrap_or(ours.len().min(native.len()));
        panic!(
            "first difference at byte {at} (ours {} bytes, native {})",
            ours.len(),
            native.len()
        );
    }
}

#[test]
fn transport_offer_matches_captured_official_fields() {
    let native: Value = serde_json::from_str(include_str!(
        "../../work/local-macos/native-offer/native-psdp-hex.json"
    ))
    .unwrap();
    let ours = pcoip_rs::session_endpoint::udp_data2_transport_capabilities(1200).unwrap();
    let mut reader = pcoip_rs::tlv::Reader::new(&ours).unwrap();
    let mut fields = Vec::new();
    while let Some(field) = reader.read().unwrap() {
        fields.push((
            String::from_utf8(field.tag.to_be_bytes().to_vec()).unwrap(),
            hex::encode(field.value),
        ));
    }
    let expected: Vec<(String, String)> = native["offer"]
        .as_array()
        .unwrap()
        .iter()
        .skip_while(|f| f[0] != "penc")
        .take_while(|f| f[0] != "psec")
        .map(|f| {
            let tag = f[0].as_str().unwrap().to_owned();
            // stag is withheld from the hex dump; the captured client value is 32 zero bytes.
            let value = f[2].as_str().map_or_else(|| "00".repeat(32), str::to_owned);
            (tag, value)
        })
        .collect();
    assert_eq!(fields, expected);
}

#[cfg(feature = "network")]
#[test]
fn captured_server_answer_parses_and_commits_h264_444() {
    use media::{LegacyVideo, Subsampling};
    let answer = hex::decode(fixture()["answer"].as_str().unwrap()).unwrap();
    let parsed = media::parse_video_input_answer(&answer).unwrap();
    assert_eq!(parsed.video_encodings, [2, 3]);
    assert_eq!(
        parsed.legacy_video,
        Some(LegacyVideo {
            sack: true,
            image_cache: 11650
        })
    );
    let profile = parsed.validate_h264_legacy_input().unwrap();
    assert_eq!(profile.subsampling, Subsampling::Yuv444);
    assert!(profile.full_range && profile.limited_range);
    assert_eq!((parsed.codec_id_field, parsed.simultaneous_codecs), (1, 1));
    assert!(parsed.keyboard_mouse_enabled && parsed.client_auto_repeat);
    assert_eq!(parsed.cursor_formats, [0, 1]);
    assert!(parsed.numpad_flag && parsed.unicode_keys && parsed.unified_input);
    assert!(!parsed.horizontal_scroll);
    let kmp = &parsed.kmp;
    assert_eq!(
        (kmp.pointer_caches, kmp.pointer_cache_size),
        (Some(16), Some(8192))
    );
    assert_eq!(kmp.pointer_max_size, Some((128, 128)));
    assert!(
        kmp.multiple_locale
            && kmp.relative_mouse
            && kmp.hid_over_ip
            && kmp.floor_control
            && kmp.kmpr
    );
    assert!(!kmp.touch_input, "server answered kmpt=0");
    // USB (0), audio (1) and VCHAN (5) enabled: their stand-ins must open.
    // Type 8 was answered menb=0.
    assert_eq!(parsed.enabled_media, [0, 1, 2, 3, 4, 5, 6, 7, 9]);
    // Audio encodings 1–6 (6 = Opus): the microphone sends Opus.
    assert_eq!(parsed.audio_encodings, [1, 2, 3, 4, 5, 6]);
    assert_eq!(pcoip_rs::audio::MicCodec::negotiated(&parsed.audio_encodings), pcoip_rs::audio::MicCodec::Opus);
    let ddc = pcoip_rs::display_topology::parse_ddc_answer(&answer).unwrap();
    eprintln!("ddc answer: {ddc:?}");
}

#[test]
fn our_offer_parses_with_our_own_parser() {
    let ours = media::native_media_offer().unwrap();
    let parsed = media::parse_video_input_answer(&ours).unwrap();
    assert_eq!(parsed.video_encodings, [0, 1, 2, 3]);
    let codecs: Vec<_> = parsed.codecs.iter().map(|c| c.identifier).collect();
    assert_eq!(codecs, [*b"h264", *b"samp", *b"tic2"]);
}

/// The complete captured INVITE_OK shape (general fields from
/// work/local-macos/native-offer/native-full-psdp.json in captured order and
/// values; address, tags and key material synthetic) through every check
/// `negotiate_h264_input` performs on the plain (no mutual auth) path.
#[cfg(feature = "network")]
#[test]
fn captured_answer_shape_passes_plain_negotiation_checks() {
    use pcoip_rs::{psdp, session_endpoint, tlv};
    let tag = |t: &[u8; 4]| u32::from_be_bytes(*t);
    let mut answer = Vec::new();
    tlv::write(&mut answer, tag(b"cipa"), b"198.51.100.20").unwrap();
    tlv::write(&mut answer, tag(b"cmac"), &[0, 0x0f, 1, 0, 1, 0]).unwrap();
    tlv::write_u32(&mut answer, tag(b"cpri"), 0).unwrap();
    tlv::write(&mut answer, tag(b"ctag"), b"AAAAAAAAAAAA").unwrap();
    tlv::write(&mut answer, tag(b"cprt"), &4172u16.to_be_bytes()).unwrap();
    tlv::write(&mut answer, tag(b"penc"), &[0, 1]).unwrap();
    tlv::write(&mut answer, tag(b"pcap"), &[1]).unwrap();
    tlv::write_u32(&mut answer, tag(b"plnk"), 1_000_000).unwrap();
    tlv::write_u32(&mut answer, tag(b"pmtu"), 1200).unwrap();
    tlv::write(&mut answer, tag(b"pclr"), &[1]).unwrap();
    tlv::write(&mut answer, tag(b"pspr"), &[2]).unwrap();
    tlv::write(&mut answer, tag(b"psak"), &[1]).unwrap();
    tlv::write_u32(&mut answer, tag(b"psrp"), 1200).unwrap();
    tlv::write(&mut answer, tag(b"stag"), &[0x33; 32]).unwrap();
    // Key scrambling is disabled after a valid VERSION (Core 0x48dd8), so the
    // modern answer carries the data key unmasked.
    let data_key = [0x5a; 32];
    tlv::write_u32(&mut answer, tag(b"psec"), 2).unwrap();
    tlv::write(&mut answer, tag(b"2key"), &data_key).unwrap();
    tlv::write_u32(&mut answer, tag(b"2slt"), 810_628_051).unwrap();
    tlv::write_u32(&mut answer, tag(b"2spi"), 2_096_258_931).unwrap();
    answer.extend(hex::decode(fixture()["answer"].as_str().unwrap()).unwrap());
    assert_eq!(
        answer.len(),
        1200 + 296,
        "captured answer total 1,496 bytes"
    );

    let endpoint = session_endpoint::parse_general_answer(&answer).unwrap();
    assert!(endpoint.data_encodings.contains(&1));
    assert!(endpoint.encapsulations.is_empty() || endpoint.encapsulations == [1]);
    assert_eq!(endpoint.udp_port, Some(4172));
    assert_eq!(endpoint.transport_header, Some(1));
    assert_eq!(endpoint.selective_ack, Some(1));
    let keys = psdp::parse_unscrambled_aes256_answer(&answer, None).unwrap();
    assert_eq!(*keys.key, data_key);
    assert_eq!(keys.spi, 2_096_258_931);
    let video = media::parse_video_input_answer(&answer).unwrap();
    video.validate_h264_legacy_input().unwrap();
    let ddc = pcoip_rs::display_topology::parse_ddc_answer(&answer)
        .unwrap()
        .unwrap();
    assert!(ddc.enabled && ddc.encoding == Some(0), "DDC must open");
}

/// Sound ▸ Uncompressed Audio: the same offer without encoding 6 (Opus) and
/// its channel-mode field; everything else unchanged.
#[test]
fn uncompressed_audio_offer_drops_only_opus() {
    let native = media::native_media_offer().unwrap();
    let uncompressed = media::media_offer(media::AudioOffer::Uncompressed).unwrap();
    // Opus block: menc 6, audf [0], audi 1, audy 1, audm 1 (tag + length + value each).
    // Tag, big-endian length, value padded to four bytes.
    let tlv = |tag: &[u8; 4], value: &[u8]| {
        let mut out = tag.to_vec();
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
        out.resize(8 + value.len().div_ceil(4) * 4, 0);
        out
    };
    let one = 1u32.to_be_bytes();
    let block = [
        tlv(b"menc", &6u32.to_be_bytes()),
        tlv(b"audf", &[0]),
        tlv(b"audi", &one),
        tlv(b"audy", &one),
        tlv(b"audm", &one),
    ]
    .concat();
    let at = native.windows(block.len()).position(|window| window == block.as_slice()).expect("Opus block in the native offer");
    let mut expected = native.clone();
    expected.drain(at..at + block.len());
    assert_eq!(uncompressed, expected);
}
