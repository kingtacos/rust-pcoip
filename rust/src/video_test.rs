//! Offline macOS FFmpeg decode/window/input harness; never contacts a server.
use crate::{
    Error, Result, desktop, desktop_input::InputEncoder, video, vt_video::Decoder,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
#[derive(Default)]
pub struct Statistics {
    pub decoded_frames: u64,
    pub keyboard_records: u64,
    pub pointer_records: u64,
    pub unsupported_keys: u64,
    pub width: usize,
    pub height: usize,
    /// Decoding (and, in software, colour conversion) per picture.
    pub decode: crate::desktop::Timing,
    pub hardware: bool,
}
pub fn run(bytes: Vec<u8>, fps: u32) -> Result<Statistics> {
    run_for(bytes, fps, None)
}
pub fn run_for(bytes: Vec<u8>, fps: u32, duration: Option<Duration>) -> Result<Statistics> {
    if !(1..=120).contains(&fps) {
        return Err(Error::Invalid("invalid video test frame rate"));
    }
    // Validate the sample before spawning any platform thread/window.
    video::access_units(&video::annex_b_nals(&bytes)?)?;
    let (frame_tx, frame_rx) = mpsc::sync_channel(2);
    let (input_tx, input_rx) = mpsc::sync_channel(256);
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = stop.clone();
    let worker = thread::spawn(move || -> Result<Statistics> {
        let nals = video::annex_b_nals(&bytes)?;
        let units = video::access_units(&nals)?;
        let mut decoder = Decoder::new()?;
        let mut statistics = Statistics::default();
        let mut input = InputEncoder::default();
        let start = Instant::now();
        let interval = Duration::from_secs_f64(1.0 / f64::from(fps));
        let mut position = 0;
        let mut deadline = Instant::now();
        while !worker_stop.load(Ordering::Acquire) {
            if duration.is_some_and(|limit| start.elapsed() >= limit) {
                break;
            }
            for event in input_rx.try_iter() {
                let encoded = input.process(event, start.elapsed().as_millis() as u32)?;
                statistics.unsupported_keys += encoded.unsupported_keys;
                for record in encoded.records {
                    if record[3] == 1 {
                        statistics.keyboard_records += 1;
                    } else {
                        statistics.pointer_records += 1;
                    }
                }
                if encoded.closed {
                    return Ok(statistics);
                }
            }
            if Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
                continue;
            }
            let frames = decoder.decode_access_unit(&units[position])?;
            let mut produced = false;
            if let Some((decode, convert)) = decoder.last_timing() {
                statistics.decode.add(decode + convert);
            }
            statistics.hardware = decoder.is_hardware();
            for frame in frames {
                frame.validate()?;
                statistics.decoded_frames += 1;
                statistics.width = frame.width;
                statistics.height = frame.height;
                match frame_tx.try_send(frame) {
                    Ok(()) | Err(mpsc::TrySendError::Full(_)) => (),
                    Err(mpsc::TrySendError::Disconnected(_)) => return Ok(statistics),
                }
                produced = true;
            }
            position += 1;
            if position == units.len() {
                for frame in decoder.flush()? {
                    statistics.decoded_frames += 1;
                    let _ = frame_tx.try_send(frame);
                }
                if statistics.decoded_frames == 0 {
                    return Err(Error::Invalid("video sample produced no frames"));
                }
                position = 0;
            }
            if produced {
                deadline = Instant::now() + interval;
            }
        }
        let released = input.process(
            crate::desktop::LocalInput::FocusLost,
            start.elapsed().as_millis() as u32,
        )?;
        for record in released.records {
            if record[3] == 1 {
                statistics.keyboard_records += 1;
            } else {
                statistics.pointer_records += 1;
            }
        }
        Ok(statistics)
    });
    let initial = match frame_rx.recv_timeout(Duration::from_secs(15)) {
        Ok(frame) => frame,
        Err(_) => {
            stop.store(true, Ordering::Release);
            return match worker.join() {
                Ok(Err(error)) => Err(error),
                _ => Err(Error::Invalid(
                    "video decoder did not produce an initial frame",
                )),
            };
        }
    };
    let window_result = desktop::run(frame_rx, input_tx, initial);
    stop.store(true, Ordering::Release);
    let statistics = worker
        .join()
        .map_err(|_| Error::Invalid("video worker failed"))??;
    window_result?;
    Ok(statistics)
}
