use pcoip_rs::{
    cursor::{Decoder, Update},
    cursor_overlay::{self, CursorShape},
    video::Frame,
};

#[test]
fn cursor_messages_match_original_arm64_callbacks_and_cache() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/arm64-cursor.json")).unwrap();
    let mut decoder = Decoder::default();
    let mut original = None;
    for fixture in fixture["fixtures"].as_array().unwrap() {
        let wire = hex::decode(fixture["apdu_hex"].as_str().unwrap()).unwrap();
        let native = &fixture["native_callback"][0];
        match decoder.receive(&wire).unwrap().unwrap() {
            Update::Shape(Some(shape)) => {
                assert_eq!(
                    shape.width,
                    native["dimensions"][0].as_u64().unwrap() as usize
                );
                assert_eq!(
                    shape.height,
                    native["dimensions"][1].as_u64().unwrap() as usize
                );
                assert_eq!(
                    shape.hotspot_x,
                    native["hotspot"][0].as_u64().unwrap() as usize
                );
                let pixels: Vec<_> = hex::decode(native["bitmap_hex"].as_str().unwrap())
                    .unwrap()
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|p| u32::from_le_bytes(*p))
                    .collect();
                assert_eq!(shape.pixels, pixels);
                if let Some(previous) = &original {
                    assert_eq!(&shape, previous);
                }
                original = Some(shape);
            }
            Update::Position { x, y } => {
                assert_eq!(u64::from(x), native["position"][0].as_u64().unwrap());
                assert_eq!(u64::from(y), native["position"][1].as_u64().unwrap());
            }
            Update::Visibility(visible) => {
                assert_eq!(visible, native["visible"].as_u64().unwrap() != 0)
            }
            _ => panic!("unexpected cursor update"),
        }
    }
    assert!(
        decoder
            .receive(&[0, 10, 0, 4, 0, 0, 0, 0, 255, 0, 0, 0])
            .unwrap()
            .is_some()
    );
    assert!(decoder.receive(&[0, 10, 0, 3]).is_err());
}

#[test]
fn software_cursor_clips_blends_and_preserves_video() {
    let frame = Frame {
        width: 2,
        height: 1,
        pixels: vec![0x112233; 2],
        surface: None,
    };
    let shape = CursorShape {
        width: 2,
        height: 1,
        hotspot_x: 1,
        hotspot_y: 0,
        pixels: vec![0xffffffff, 0x80ff0000],
    };
    let mut pixels = Vec::new();
    cursor_overlay::blend_into(&frame, &mut pixels, &shape, 0, 0).unwrap();
    assert_eq!(pixels, [0x881019, 0x112233]);
    assert_eq!(frame.pixels, [0x112233; 2]);
    cursor_overlay::blend_into(&frame, &mut pixels, &shape, i32::MIN, 0).unwrap();
    assert_eq!(pixels, frame.pixels);
}
