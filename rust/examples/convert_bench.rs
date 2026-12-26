//! Latency audit: time the decoder's YUV → BGRA conversion at real sizes.
//! `cargo run --release --example convert_bench`
fn main() {
    let mut decoder = pcoip_rs::ffmpeg_video::FfmpegDecoder::new().expect("FFmpeg");
    for (format, width, height) in [
        ("yuv444p", 3024, 1898),
        ("yuv420p", 3024, 1898),
        ("yuv444p", 3840, 2160),
        ("yuv444p", 1920, 1080),
    ] {
        // Warm up (allocations, scaler setup), then time 20 conversions.
        decoder.convert_uniform(format, width, height, [120, 128, 128], false).unwrap();
        let mut times = Vec::new();
        for _ in 0..20 {
            let start = std::time::Instant::now();
            let frame = decoder.convert_uniform(format, width, height, [120, 128, 128], false).unwrap();
            times.push(start.elapsed().as_secs_f64() * 1000.0);
            std::hint::black_box(frame);
        }
        times.sort_by(f64::total_cmp);
        println!("{format} {width}x{height}: median {:.1} ms, max {:.1} ms", times[10], times[19]);
    }
}
