//! Dedicated H.264/VideoToolbox decode thread for `live_desktop`.
use crate::{
    Error, Result, desktop,
    video_transport::{H264Stream, Slice},
    vt_video::Decoder,
};
use std::{
    sync::{Arc, Mutex, mpsc},
    thread,
};

pub(super) type DecodeSnapshot = (desktop::Timing, desktop::Timing, (u64, u64, u64), u64);

pub(super) struct VideoWorker {
    slice_tx: Option<mpsc::SyncSender<Slice>>,
    result_rx: mpsc::Receiver<(u64, bool, u64)>,
    timing: Arc<Mutex<DecodeSnapshot>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl VideoWorker {
    pub(super) fn spawn(frames: desktop::FrameMailbox) -> Result<Self> {
        // One H.264 stream per display port (video fragment bits 22..24).
        // VideoToolbox first (pictures stay on the GPU), FFmpeg fallback.
        let mut decoders: [Option<Decoder>; crate::imaging::MAX_DISPLAYS] = Default::default();
        decoders[0] = Some(Decoder::new()?);
        // Decode on its own thread so keyboard/mouse records and network
        // handling never wait behind a slow frame. Results return in
        // slice order, so slice acks keep native ordering.
        let (slice_tx, slice_rx) = mpsc::sync_channel::<Slice>(256);
        let (result_tx, result_rx) = mpsc::channel::<(u64, bool, u64)>();
        // Decode, conversion, slices per picture as (pictures, total, max),
        // and pictures decoded in hardware.
        let timing = Arc::new(Mutex::new((
            desktop::Timing::default(),
            desktop::Timing::default(),
            (0u64, 0u64, 0u64),
            0u64,
        )));
        let decoder_timing = timing.clone();
        let thread = thread::spawn(move || {
            super::interactive_thread();
            for slice in slice_rx {
                let port = usize::from(slice.route.port);
                let decoder = match decoders.get_mut(port) {
                    Some(Some(decoder)) => Some(decoder),
                    Some(slot) => Decoder::new().ok().map(|decoder| slot.insert(decoder)),
                    None => None,
                };
                let (ok, count) = match decoder.map(|decoder| H264Stream::decode_slice(decoder, &slice)) {
                    Some(Ok(decoded)) => {
                        let count = decoded.len() as u64;
                        if let Some(Some(decoder)) = decoders.get(port)
                            && let Some((decode, convert)) = decoder.last_timing()
                            && count > 0
                            && let Ok(mut stats) = decoder_timing.lock()
                        {
                            stats.0.add(decode);
                            stats.1.add(convert);
                            let slices = decoder.last_slices() as u64;
                            if decoder.is_hardware() {
                                stats.3 += 1;
                            }
                            stats.2 = (stats.2.0 + 1, stats.2.1 + slices, stats.2.2.max(slices));
                        }
                        // Only the newest picture of a display matters.
                        if let Some(frame) = decoded.into_iter().last() {
                            frames.put(port, frame);
                        }
                        (true, count)
                    }
                    _ => (false, 0),
                };
                if result_tx.send((slice.tag, ok, count)).is_err() {
                    return;
                }
                // The worker acks the slice now, not after its socket wait.
                crate::udp_media::wake_worker();
            }
        });
        Ok(Self {
            slice_tx: Some(slice_tx),
            result_rx,
            timing,
            thread: Some(thread),
        })
    }

    pub(super) fn send(&self, slice: Slice) -> Result<()> {
        // Blocks only if 256 slices are already waiting.
        self.slice_tx
            .as_ref()
            .and_then(|tx| tx.send(slice).ok())
            .ok_or(Error::Invalid("video decoder stopped"))
    }

    pub(super) fn drain_results(&self) -> impl Iterator<Item = (u64, bool, u64)> + '_ {
        self.result_rx.try_iter()
    }

    pub(super) fn snapshot(&self) -> DecodeSnapshot {
        self.timing.lock().map(|t| *t).unwrap_or_default()
    }

    pub(super) fn shutdown(mut self) {
        self.slice_tx.take();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}
