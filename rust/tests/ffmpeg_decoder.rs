
/// The fast 4:4:4 converter (used for the user's 4:4:4 stream) matches
/// libswscale's BT.709 output within ±2 per channel: full range across the
/// whole cube, limited range across its legal codes (Y 16–235, chroma
/// 16–240). Outside them libswscale's generic path wraps (U=252 gave blue 0);
/// ours clamps, as a limited-range decoder should.
#[test]
fn fast_444_conversion_matches_swscale() {
    let mut decoder = pcoip_rs::ffmpeg_video::FfmpegDecoder::new().unwrap();
    let mut worst = 0;
    for full_range in [false, true] {
        let (luma, chroma) = if full_range { ((0, 255), (0, 255)) } else { ((16, 235), (16, 240)) };
        let steps = |(low, high): (u16, u16)| (0..=6).map(move |i| low + (high - low) * i / 6);
        for y in steps(luma) {
            for u in steps(chroma) {
                for v in steps(chroma) {
                    let yuv = [y as u8, u as u8, v as u8];
                    let ours = decoder.convert_uniform("yuv444p", 16, 4, yuv, full_range).unwrap();
                    let theirs = decoder.convert_uniform_swscale(16, 4, yuv, full_range).unwrap();
                    let (a, b) = (ours.pixels[0], theirs.pixels[0]);
                    for shift in [0, 8, 16] {
                        let difference = ((a >> shift) & 255).abs_diff((b >> shift) & 255);
                        worst = worst.max(difference);
                        assert!(difference <= 2, "{yuv:?} full={full_range}: {a:08x} vs {b:08x}");
                    }
                }
            }
        }
    }
    eprintln!("largest channel difference: {worst}");
}
