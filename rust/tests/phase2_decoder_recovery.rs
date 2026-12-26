//! FFmpeg decoder recovery after a bad access unit (macOS only).
#![cfg(target_os = "macos")]
use pcoip_rs::{ffmpeg_video::FfmpegDecoder, video};

const CLIP: &[u8] = include_bytes!("fixtures/video/baseline-320x180.h264");

#[test]
fn bad_access_unit_does_not_poison_later_frames() {
    let nals = video::annex_b_nals(CLIP).unwrap();
    let units = video::access_units(&nals).unwrap();
    assert!(
        units[0].iter().any(|nal| nal[0] & 31 == 5),
        "clip starts with an IDR"
    );

    // The same keyframe with its slice data truncated and scrambled.
    let damaged: Vec<Vec<u8>> = units[0]
        .iter()
        .map(|nal| {
            if nal[0] & 31 == 5 {
                let mut bad = nal[..nal.len().min(24)].to_vec();
                for byte in bad.iter_mut().skip(1) {
                    *byte ^= 0xa5;
                }
                bad
            } else {
                nal.to_vec()
            }
        })
        .collect();
    let damaged: Vec<&[u8]> = damaged.iter().map(Vec::as_slice).collect();

    let mut decoder = FfmpegDecoder::new().expect("FFmpeg dylibs available");
    let damaged_result = decoder.decode_access_unit(&damaged).map(|f| f.len());
    let mut frames = Vec::new();
    for unit in &units[..10] {
        frames.extend(
            decoder
                .decode_access_unit(unit)
                .expect("an earlier bad unit must not fail later units"),
        );
    }
    assert_eq!(frames.len(), 10, "one frame per unit after a bad unit");
    for frame in &frames {
        assert_eq!((frame.width, frame.height), (320, 180));
        frame.validate().unwrap();
    }
    // Playback loops: flushing must leave the decoder usable from the next IDR.
    decoder.flush().unwrap();
    assert_eq!(decoder.decode_access_unit(&units[0]).unwrap().len(), 1);
    eprintln!("damaged unit result: {damaged_result:?}");
}

/// BT.709 conversion through the same path as decoded frames. Expected RGB
/// values are the BT.709 primaries at the given 8-bit YUV (limited range).
#[test]
fn colour_conversion_is_bt709_with_stream_range() {
    let mut decoder = FfmpegDecoder::new().expect("FFmpeg dylibs available");
    let rgb = |pixel: u32| [(pixel >> 16) & 0xff, (pixel >> 8) & 0xff, pixel & 0xff];
    let near = |got: [u32; 3], want: [u32; 3], label: &str| {
        for (g, w) in got.iter().zip(want) {
            assert!(g.abs_diff(w) <= 3, "{label}: got {got:?}, want {want:?}");
        }
    };
    for format in ["yuv420p", "yuv444p"] {
        let convert = |d: &mut FfmpegDecoder, yuv, full| {
            rgb(d.convert_uniform(format, 16, 16, yuv, full).unwrap().pixels[8 * 16 + 8])
        };
        near(
            convert(&mut decoder, [235, 128, 128], false),
            [255, 255, 255],
            "limited white",
        );
        near(
            convert(&mut decoder, [16, 128, 128], false),
            [0, 0, 0],
            "limited black",
        );
        near(
            convert(&mut decoder, [255, 128, 128], true),
            [255, 255, 255],
            "full white",
        );
        near(
            convert(&mut decoder, [0, 128, 128], true),
            [0, 0, 0],
            "full black",
        );
        // BT.709 limited-range primaries (BT.601 would give visibly different values).
        near(
            convert(&mut decoder, [63, 102, 240], false),
            [255, 0, 0],
            "709 red",
        );
        near(
            convert(&mut decoder, [173, 42, 26], false),
            [0, 255, 0],
            "709 green",
        );
        near(
            convert(&mut decoder, [32, 240, 118], false),
            [0, 0, 255],
            "709 blue",
        );
    }
}

/// Opt-in: decode an H.264 access unit recovered from the captured official
/// session (user's server; 4:4:4, profile 244). The file stays outside the
/// repository; only frame properties are reported.
/// `PCOIP_CAPTURED_AU=<file> cargo test --test phase2_decoder_recovery -- --ignored`
#[test]
#[ignore]
fn captured_server_444_keyframe_decodes() {
    let path = std::env::var("PCOIP_CAPTURED_AU").expect("PCOIP_CAPTURED_AU");
    let bytes = std::fs::read(path).unwrap();
    let nals = video::annex_b_nals(&bytes).unwrap();
    assert_eq!(nals[0][0] & 31, 7);
    assert_eq!(nals[0][1], 244, "High 4:4:4 Predictive");
    let mut decoder = FfmpegDecoder::new().expect("FFmpeg dylibs available");
    let mut frames = decoder.decode_access_unit(&nals).unwrap();
    frames.extend(decoder.flush().unwrap());
    assert!(!frames.is_empty(), "no frame decoded");
    let frame = &frames[0];
    eprintln!(
        "decoded {} frame(s): {}x{}, {} pixels",
        frames.len(),
        frame.width,
        frame.height,
        frame.pixels.len()
    );
    assert_eq!(frame.pixels.len(), frame.width * frame.height);
    assert!(frame.width >= 640 && frame.height >= 360);
}
