use pcoip_rs::display_topology;
#[test]
fn ddc_startup_matches_original_arm64_thread() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-ddc-startup.json")).unwrap();
    let port = fixture["port"].as_u64().unwrap() as u8;
    let edid = hex::decode(fixture["edid"].as_str().unwrap()).unwrap();
    let native = fixture["fixtures"].as_array().unwrap();
    assert_eq!(
        display_topology::edid_apdu(port, &edid).unwrap().as_slice(),
        hex::decode(native[0]["hex"].as_str().unwrap()).unwrap()
    );
    assert_eq!(
        display_topology::hotplug_apdu(port, true)
            .unwrap()
            .as_slice(),
        hex::decode(native[1]["hex"].as_str().unwrap()).unwrap()
    );
    assert!(
        native
            .iter()
            .all(|apdu| apdu["user"] == display_topology::FCC_USER)
    );
}
#[test]
fn generated_monitor_has_valid_checksum_and_1080p_timing() {
    let edid = display_topology::single_1080p_edid();
    assert_eq!(edid.iter().fold(0u8, |sum, &v| sum.wrapping_add(v)), 0);
    let timing = &edid[54..72];
    let width = u16::from(timing[2]) | ((u16::from(timing[4]) & 0xf0) << 4);
    let height = u16::from(timing[5]) | ((u16::from(timing[7]) & 0xf0) << 4);
    assert_eq!((width, height), (1920, 1080));
    assert_eq!(u16::from_le_bytes(timing[..2].try_into().unwrap()), 14850);
    let horizontal_blank = u16::from(timing[3]) | ((u16::from(timing[4]) & 0xf) << 8);
    let vertical_blank = u16::from(timing[6]) | ((u16::from(timing[7]) & 0xf) << 8);
    assert_eq!(
        148_500_000u32
            / ((u32::from(width + horizontal_blank)) * (u32::from(height + vertical_blank))),
        60
    );
    let packets = display_topology::single_1080p_startup().unwrap();
    assert_eq!((packets[0].len(), packets[1].len()), (264, 12));
    assert_eq!(packets[1][4..8], [1, 0, 0, 0]);
    assert!(display_topology::hotplug_apdu(4, true).is_err());
    let mut damaged = edid;
    damaged[20] ^= 1;
    assert!(display_topology::edid_apdu(0, &damaged).is_err());
}
#[test]
fn display_offer_and_answer_are_bounded_and_in_native_order() {
    let offer = pcoip_rs::media::h264_display_input([1, 1]).unwrap();
    let mut reader = pcoip_rs::tlv::Reader::new(&offer).unwrap();
    let mut types = Vec::new();
    while let Some(field) = reader.read().unwrap() {
        if field.tag == u32::from_be_bytes(*b"mtyp") {
            types.push(field.u32().unwrap());
        }
    }
    assert_eq!(types, [2, 3, 4]);
    let selected = display_topology::parse_ddc_answer(&offer).unwrap().unwrap();
    assert!(selected.enabled && selected.asynchronous_edid);
    assert_eq!(selected.encoding, Some(0));
    let mut duplicate = offer.clone();
    duplicate.extend(display_topology::capability_offer().unwrap());
    assert!(display_topology::parse_ddc_answer(&duplicate).is_err());
    let absent = pcoip_rs::media::h264_and_input([1, 1]).unwrap();
    assert_eq!(display_topology::parse_ddc_answer(&absent).unwrap(), None);
    let mut incomplete = Vec::new();
    pcoip_rs::tlv::write_u32(&mut incomplete, u32::from_be_bytes(*b"mtyp"), 3).unwrap();
    pcoip_rs::tlv::write_u32(&mut incomplete, u32::from_be_bytes(*b"menb"), 1).unwrap();
    assert!(display_topology::parse_ddc_answer(&incomplete).is_err());
}
