//! VideoToolbox decoding and the window's Metal drawing against the FFmpeg
//! path (latency audit 2). Fixtures: synthetic desktop streams encoded by
//! `work/local-macos/latency-audit-2/x264_desktop_stream.c` as High 4:4:4
//! Predictive (profile 244, the server's profile), limited range with three
//! slices and full range with one.
#![cfg(target_os = "macos")]
use pcoip_rs::{
    ffmpeg_video::FfmpegDecoder,
    metal_view::{Draw, Renderer},
    reprojection::{Region, shifted},
    video::{self, Frame},
    vt_video::{Decoder, HARDWARE_DECODING, VtDecoder},
};

const FIXTURES: [&str; 2] = [
    "tests/fixtures/video/desktop-444-limited-3slices-352x208.h264",
    "tests/fixtures/video/desktop-444-full-352x208.h264",
];

fn decode_all(path: &str, mut decode: impl FnMut(&[&[u8]]) -> Vec<Frame>) -> Vec<Frame> {
    let bytes = std::fs::read(path).unwrap();
    let nals = video::annex_b_nals(&bytes).unwrap();
    video::access_units(&nals).unwrap().iter().flat_map(|unit| decode(unit)).collect()
}

/// Hardware pictures convert to exactly the FFmpeg path's pixels: the same
/// decoded samples and the same BT.709 arithmetic, in both ranges.
#[test]
fn hardware_decoding_matches_ffmpeg_exactly() {
    for path in FIXTURES {
        let mut hardware = VtDecoder::default();
        let decoded = decode_all(path, |unit| hardware.decode_access_unit(unit).unwrap());
        let mut software = FfmpegDecoder::new().unwrap();
        let reference = decode_all(path, |unit| software.decode_access_unit(unit).unwrap());
        assert_eq!(decoded.len(), 45, "{path}");
        assert_eq!(decoded.len(), reference.len(), "{path}");
        for (index, (frame, expected)) in decoded.iter().zip(&reference).enumerate() {
            frame.validate().unwrap();
            let surface = frame.surface.as_ref().expect("a hardware picture");
            assert!(frame.pixels.is_empty());
            assert_eq!((frame.width, frame.height), (352, 208));
            assert_eq!(surface.full_range, path.contains("full"), "{path}");
            assert!(surface.to_pixels() == expected.pixels, "{path} frame {index} differs");
        }
        assert_eq!(hardware.last_slices, if path.contains("3slices") { 3 } else { 1 }, "{path}");
        // The Dock icon's thumbnail reads either kind of picture the same way.
        let (frame, expected) = (decoded.last().unwrap(), reference.last().unwrap());
        let thumbnail = frame.thumbnail(128);
        assert_eq!((thumbnail.0, thumbnail.1), (128, 75), "{path}");
        assert!(thumbnail == expected.thumbnail(128), "{path}: thumbnails differ");
        assert!(frame.thumbnail(1000).0 == 352, "never larger than the picture");
    }
}

/// The shader's YCbCr conversion matches the CPU conversion within rounding,
/// pixel pictures pass through unchanged, and the predicted shift and the
/// interrupted dimming match the CPU versions they replace.
#[test]
fn metal_drawing_matches_the_cpu_paths() {
    let mut renderer = Renderer::headless().expect("Metal device");
    for path in FIXTURES {
        let mut hardware = VtDecoder::default();
        let frames = decode_all(path, |unit| hardware.decode_access_unit(unit).unwrap());
        let frame = frames.last().unwrap();
        let expected = frame.surface.as_ref().unwrap().to_pixels();
        let drawn = renderer.render(frame, Draw::default(), frame.width, frame.height).unwrap();
        let worst = drawn
            .iter()
            .zip(&expected)
            .map(|(a, b)| (0..3).map(|shift| ((a >> (8 * shift)) & 255).abs_diff((b >> (8 * shift)) & 255)).max().unwrap())
            .max()
            .unwrap();
        assert!(worst <= 1, "{path}: shader differs by {worst}");

        let pixels = Frame::from_pixels(frame.width, frame.height, expected.clone());
        let same = renderer.render(&pixels, Draw { changed: true, ..Draw::default() }, frame.width, frame.height).unwrap();
        assert!(same.iter().zip(&expected).all(|(a, b)| a & 0xff_ffff == b & 0xff_ffff));

        let region = Region { x: 40, y: 30, width: 200, height: 120 };
        let shift = renderer
            .render(&pixels, Draw { shift: Some((region, 7, -5)), ..Draw::default() }, frame.width, frame.height)
            .unwrap();
        let reference = shifted(&pixels, region, 7, -5);
        assert!(shift.iter().zip(&reference.pixels).all(|(a, b)| a & 0xff_ffff == b & 0xff_ffff));

        let dim = renderer.render(&pixels, Draw { dim: true, ..Draw::default() }, frame.width, frame.height).unwrap();
        assert!(dim.iter().zip(&expected).all(|(a, b)| {
            (0..3).all(|shift| ((a >> (8 * shift)) & 255).abs_diff(((b >> (8 * shift)) & 255) / 2) <= 1)
        }));
    }
}

/// `Decoder` uses the hardware first and FFmpeg when hardware decoding is
/// turned off, switching at a keyframe.
#[test]
fn decoder_switches_at_keyframes() {
    let bytes = std::fs::read(FIXTURES[0]).unwrap();
    let nals = video::annex_b_nals(&bytes).unwrap();
    let units = video::access_units(&nals).unwrap();
    let mut decoder = Decoder::new().unwrap();
    assert!(decoder.is_hardware());
    let first = decoder.decode_access_unit(&units[0]).unwrap();
    assert!(first[0].surface.is_some());
    HARDWARE_DECODING.store(false, std::sync::atomic::Ordering::Relaxed);
    // A P-frame keeps the current decoder; the next keyframe switches.
    assert!(decoder.decode_access_unit(&units[1]).unwrap().iter().all(|frame| frame.surface.is_some()));
    assert!(decoder.is_hardware());
    let again = decoder.decode_access_unit(&units[0]).unwrap();
    HARDWARE_DECODING.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(!decoder.is_hardware());
    assert!(again[0].surface.is_none() && again[0].pixels.len() == 352 * 208);

    // A keyframe VideoToolbox refuses (High 4:2:2, synthetic x264 stream from
    // work/local-macos/latency-audit-3/decode/x264_422_stream.c) is decoded
    // by FFmpeg once. This used to switch back and forth until the stack
    // overflowed (latency audit 3, decode.md 6).
    let bytes = std::fs::read("tests/fixtures/video/desktop-422.h264").unwrap();
    let nals = video::annex_b_nals(&bytes).unwrap();
    let refused = video::access_units(&nals).unwrap();
    let mut decoder = Decoder::new().unwrap();
    let frames = decoder.decode_access_unit(&refused[0]).unwrap();
    assert!(!decoder.is_hardware());
    assert!(frames.iter().all(|frame| frame.surface.is_none() && !frame.pixels.is_empty()));
    // The same stream's next keyframe does not try hardware again…
    decoder.decode_access_unit(&refused[0]).unwrap();
    assert!(!decoder.is_hardware());
    // …a different stream does.
    assert!(decoder.decode_access_unit(&units[0]).unwrap()[0].surface.is_some());
    assert!(decoder.is_hardware());
}
