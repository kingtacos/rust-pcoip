//! Hardware H.264 decoding with VideoToolbox (latency audit 2).
//!
//! Apple silicon's media engine decodes the server's H.264 4:4:4 (profile
//! 244) bit-exactly with FFmpeg, in about 2.5 ms a 3K picture whatever the
//! slice count (`work/local-macos/latency-audit-2`). Pictures stay in
//! IOSurface-backed buffers that the window draws through Metal with no CPU
//! conversion or upload (`video::Surface`). `Decoder` uses this first and
//! falls back to FFmpeg when VideoToolbox will not take a stream or keeps
//! failing, or when Displays ▸ Hardware Video Decoding is off (switched at
//! the next keyframe).
use crate::{
    Error, Result,
    ffmpeg_video::FfmpegDecoder,
    video::{Frame, Surface, sequence_info},
};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Displays ▸ Hardware Video Decoding: on unless turned off there (kept in
/// `~/Library/Application Support/Rust PCoIP/hardware-decoding`) or by
/// `PCOIP_SOFTWARE_DECODE=1`.
pub static HARDWARE_DECODING: AtomicBool = AtomicBool::new(true);
/// Whether new pictures should be decoded in hardware.
pub fn hardware_wanted() -> bool {
    static LOADED: std::sync::Once = std::sync::Once::new();
    LOADED.call_once(|| {
        let preference = std::env::var_os("HOME").and_then(|home| {
            std::fs::read_to_string(std::path::Path::new(&home).join("Library/Application Support/Rust PCoIP/hardware-decoding")).ok()
        });
        if std::env::var_os("PCOIP_SOFTWARE_DECODE").is_some() || preference.is_some_and(|value| value.trim() == "off") {
            HARDWARE_DECODING.store(false, Ordering::Relaxed);
        }
    });
    HARDWARE_DECODING.load(Ordering::Relaxed)
}

type CFTypeRef = *mut c_void;
#[repr(C)]
#[derive(Clone, Copy)]
struct CMTime {
    value: i64,
    timescale: i32,
    flags: u32,
    epoch: i64,
}
#[repr(C)]
struct CMSampleTimingInfo {
    duration: CMTime,
    presentation: CMTime,
    decode: CMTime,
}
#[repr(C)]
struct OutputCallback {
    callback: unsafe extern "C" fn(*mut c_void, *mut c_void, i32, u32, CFTypeRef, CMTime, CMTime),
    refcon: *mut c_void,
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFBooleanTrue: CFTypeRef;
    static kCFAllocatorNull: CFTypeRef;
    static kCFTypeDictionaryKeyCallBacks: [usize; 6];
    static kCFTypeDictionaryValueCallBacks: [usize; 5];
    fn CFDictionaryCreateMutable(allocator: CFTypeRef, capacity: isize, keys: *const c_void, values: *const c_void) -> CFTypeRef;
    fn CFDictionarySetValue(dictionary: CFTypeRef, key: CFTypeRef, value: CFTypeRef);
    fn CFNumberCreate(allocator: CFTypeRef, kind: isize, value: *const c_void) -> CFTypeRef;
    fn CFRelease(object: CFTypeRef);
}
#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    static kCVPixelBufferIOSurfacePropertiesKey: CFTypeRef;
    static kCVPixelBufferMetalCompatibilityKey: CFTypeRef;
    static kCVPixelBufferPixelFormatTypeKey: CFTypeRef;
}
/// 8-bit bi-planar YCbCr in the stream's own range ('444v'/'444f',
/// '420v'/'420f'): a video-range format for a full-range stream would make
/// VideoToolbox rescale the samples. Without a format it picks a
/// memory-compressed variant ('&8v4') the CPU cannot read (the scroll
/// predictor compares luma); asking for the plain one costs nothing.
const FORMAT_444_VIDEO: i32 = 0x3434_3476;
const FORMAT_444_FULL: i32 = 0x3434_3466;
const FORMAT_420_VIDEO: i32 = 0x3432_3076;
const FORMAT_420_FULL: i32 = 0x3432_3066;
const NUMBER_SINT32: isize = 3;
#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    fn CMVideoFormatDescriptionCreateFromH264ParameterSets(
        allocator: CFTypeRef,
        count: usize,
        pointers: *const *const u8,
        sizes: *const usize,
        length_size: i32,
        description: *mut CFTypeRef,
    ) -> i32;
    fn CMBlockBufferCreateWithMemoryBlock(
        allocator: CFTypeRef,
        memory: *mut c_void,
        length: usize,
        block_allocator: CFTypeRef,
        custom_source: *const c_void,
        offset: usize,
        data_length: usize,
        flags: u32,
        block: *mut CFTypeRef,
    ) -> i32;
    fn CMSampleBufferCreateReady(
        allocator: CFTypeRef,
        data: CFTypeRef,
        description: CFTypeRef,
        samples: isize,
        timing_entries: isize,
        timing: *const CMSampleTimingInfo,
        size_entries: isize,
        sizes: *const usize,
        sample: *mut CFTypeRef,
    ) -> i32;
}
#[link(name = "VideoToolbox", kind = "framework")]
unsafe extern "C" {
    static kVTVideoDecoderSpecification_RequireHardwareAcceleratedVideoDecoder: CFTypeRef;
    static kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder: CFTypeRef;
    fn VTDecompressionSessionCreate(
        allocator: CFTypeRef,
        description: CFTypeRef,
        specification: CFTypeRef,
        attributes: CFTypeRef,
        callback: *const OutputCallback,
        session: *mut CFTypeRef,
    ) -> i32;
    fn VTDecompressionSessionDecodeFrame(
        session: CFTypeRef,
        sample: CFTypeRef,
        flags: u32,
        frame_refcon: *mut c_void,
        info: *mut u32,
    ) -> i32;
    fn VTDecompressionSessionWaitForAsynchronousFrames(session: CFTypeRef) -> i32;
    fn VTDecompressionSessionInvalidate(session: CFTypeRef);
}
const INVALID_SESSION: i32 = -12903;
/// kVTDecodeFrame_EnableAsynchronousDecompression.
const ENABLE_ASYNCHRONOUS_DECOMPRESSION: u32 = 1;

/// Invalidate and release a session and its format description.
fn retire(session: CFTypeRef, description: CFTypeRef) {
    unsafe {
        if !session.is_null() {
            VTDecompressionSessionWaitForAsynchronousFrames(session);
            VTDecompressionSessionInvalidate(session);
            CFRelease(session);
        }
        if !description.is_null() {
            CFRelease(description);
        }
    }
}

/// The first VideoToolbox session in a process takes 75–94 ms to create
/// (the hardware decoder is loaded and connected); later ones about 1 ms.
/// Creating and dropping a small one while the session is being set up takes
/// that off the first picture (latency audit 3, decode.md 1). Once per
/// process, on its own thread; harmless if the first keyframe comes first.
pub fn prewarm() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    if !hardware_wanted() {
        return;
    }
    STARTED.call_once(|| {
        let _ = std::thread::Builder::new().name("vt-prewarm".into()).spawn(|| {
            // 352×208 High 4:4:4 Predictive parameter sets: the synthetic x264
            // test stream's (tests/fixtures/video/desktop-444-limited-…).
            const SPS: [u8; 26] = [
                0x67, 0xf4, 0x00, 0x15, 0x91, 0x96, 0x81, 0x61, 0xba, 0x6a, 0x02, 0x02, 0x02, 0x80, 0x00, 0x00, 0x03, 0x00,
                0x80, 0x00, 0x00, 0x3c, 0x47, 0x8b, 0x17, 0x50,
            ];
            const PPS: [u8; 6] = [0x68, 0xef, 0x02, 0x31, 0x92, 0x19];
            let mut decoder = VtDecoder::default();
            let _ = decoder.open(&SPS, &PPS);
        });
    });
}

/// Where the output callback leaves the picture (decoding is synchronous).
struct Output {
    surface: Option<Surface>,
    status: i32,
    full_range: bool,
}
unsafe extern "C" fn decoded(
    refcon: *mut c_void,
    _: *mut c_void,
    status: i32,
    _: u32,
    image: CFTypeRef,
    _: CMTime,
    _: CMTime,
) {
    let output = unsafe { &mut *refcon.cast::<Output>() };
    output.status = status;
    if status == 0 && !image.is_null() {
        output.surface = Some(unsafe { Surface::retain(image, output.full_range) });
    }
}

/// VideoToolbox H.264 decoder, hardware only, 8-bit 4:4:4 and 4:2:0.
pub struct VtDecoder {
    session: CFTypeRef,
    description: CFTypeRef,
    /// The SPS and PPS the session was made for.
    parameter_sets: Option<(Vec<u8>, Vec<u8>)>,
    output: Box<Output>,
    /// VideoToolbox refused the stream (no hardware decoder for it).
    pub unsupported: bool,
    /// Decode time of the last picture (no conversion: the GPU draws it).
    pub last_timing: Option<(Duration, Duration)>,
    pub last_slices: usize,
}
// Owned exclusively and used from one thread at a time.
unsafe impl Send for VtDecoder {}
impl Default for VtDecoder {
    fn default() -> Self {
        Self {
            session: std::ptr::null_mut(),
            description: std::ptr::null_mut(),
            parameter_sets: None,
            output: Box::new(Output {
                surface: None,
                status: 0,
                full_range: false,
            }),
            unsupported: false,
            last_timing: None,
            last_slices: 0,
        }
    }
}
impl VtDecoder {
    fn release(&mut self) {
        retire(std::mem::replace(&mut self.session, std::ptr::null_mut()), std::mem::replace(&mut self.description, std::ptr::null_mut()));
    }
    /// A session for these parameter sets: hardware decoder required,
    /// Metal-compatible IOSurface output in the decoder's own format.
    /// The previous session (a new picture size) is invalidated on another
    /// thread once the new one exists: draining it on the decode path cost
    /// 1.1–2.8 ms per change (latency audit 3, decode.md 4).
    fn open(&mut self, sps: &[u8], pps: &[u8]) -> Result<()> {
        let previous = (
            std::mem::replace(&mut self.session, std::ptr::null_mut()),
            std::mem::replace(&mut self.description, std::ptr::null_mut()),
        );
        let previous_output = std::mem::replace(
            &mut self.output,
            Box::new(Output {
                surface: None,
                status: 0,
                full_range: false,
            }),
        );
        let opened = self.create(sps, pps);
        if !previous.0.is_null() {
            let previous = (previous.0 as usize, previous.1 as usize);
            let output_ptr = Box::into_raw(previous_output) as usize;
            let spawned = std::thread::Builder::new()
                .name("vt-retire".into())
                .spawn(move || {
                    retire(previous.0 as CFTypeRef, previous.1 as CFTypeRef);
                    unsafe { drop(Box::from_raw(output_ptr as *mut Output)) };
                });
            if let Err(error) = spawned {
                let _ = error;
                retire(previous.0 as CFTypeRef, previous.1 as CFTypeRef);
                unsafe { drop(Box::from_raw(output_ptr as *mut Output)) };
            }
        } else if !previous.1.is_null() {
            retire(std::ptr::null_mut(), previous.1);
            drop(previous_output);
        }
        opened
    }
    fn create(&mut self, sps: &[u8], pps: &[u8]) -> Result<()> {
        let info = sequence_info(sps)?;
        self.output.full_range = info.full_range;
        unsafe {
            let pointers = [sps.as_ptr(), pps.as_ptr()];
            let sizes = [sps.len(), pps.len()];
            let mut description = std::ptr::null_mut();
            if CMVideoFormatDescriptionCreateFromH264ParameterSets(
                std::ptr::null_mut(),
                2,
                pointers.as_ptr(),
                sizes.as_ptr(),
                4,
                &mut description,
            ) != 0
            {
                return Err(Error::Invalid("VideoToolbox rejected the H.264 parameter sets"));
            }
            self.description = description;
            let dictionary = || {
                CFDictionaryCreateMutable(
                    std::ptr::null_mut(),
                    0,
                    (&raw const kCFTypeDictionaryKeyCallBacks).cast(),
                    (&raw const kCFTypeDictionaryValueCallBacks).cast(),
                )
            };
            let specification = dictionary();
            CFDictionarySetValue(specification, kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder, kCFBooleanTrue);
            CFDictionarySetValue(specification, kVTVideoDecoderSpecification_RequireHardwareAcceleratedVideoDecoder, kCFBooleanTrue);
            let attributes = dictionary();
            let surface_properties = dictionary();
            CFDictionarySetValue(attributes, kCVPixelBufferIOSurfacePropertiesKey, surface_properties);
            CFDictionarySetValue(attributes, kCVPixelBufferMetalCompatibilityKey, kCFBooleanTrue);
            let format = match (info.chroma_format, info.full_range) {
                (3, false) => FORMAT_444_VIDEO,
                (3, true) => FORMAT_444_FULL,
                (1, false) => FORMAT_420_VIDEO,
                (1, true) => FORMAT_420_FULL,
                _ => {
                    CFRelease(surface_properties);
                    CFRelease(attributes);
                    CFRelease(specification);
                    self.unsupported = true;
                    return Err(Error::Invalid("H.264 4:2:2/monochrome is decoded in software"));
                }
            };
            let number = CFNumberCreate(std::ptr::null_mut(), NUMBER_SINT32, (&raw const format).cast());
            CFDictionarySetValue(attributes, kCVPixelBufferPixelFormatTypeKey, number);
            CFRelease(number);
            let callback = OutputCallback {
                callback: decoded,
                refcon: (&raw mut *self.output).cast(),
            };
            let mut session = std::ptr::null_mut();
            let status = VTDecompressionSessionCreate(
                std::ptr::null_mut(),
                self.description,
                specification,
                attributes,
                &callback,
                &mut session,
            );
            CFRelease(surface_properties);
            CFRelease(attributes);
            CFRelease(specification);
            if status != 0 {
                self.unsupported = true;
                return Err(Error::Invalid("no hardware decoder for this H.264 stream"));
            }
            self.session = session;
        }
        self.parameter_sets = Some((sps.to_vec(), pps.to_vec()));
        Ok(())
    }
    /// Decode one access unit (NAL units without start codes).
    pub fn decode_access_unit(&mut self, nals: &[&[u8]]) -> Result<Vec<Frame>> {
        let started = Instant::now();
        let kind = |nal: &&[u8]| nal.first().map_or(0, |header| header & 31);
        let sps = nals.iter().rev().find(|nal| kind(nal) == 7);
        let pps = nals.iter().rev().find(|nal| kind(nal) == 8);
        if let (Some(sps), Some(pps)) = (sps, pps)
            && (self.session.is_null()
                || self
                    .parameter_sets
                    .as_ref()
                    .is_none_or(|(old_sps, old_pps)| old_sps != sps || old_pps != pps))
        {
            self.open(sps, pps)?;
        }
        if self.session.is_null() {
            return Err(Error::Invalid("H.264 picture before its parameter sets"));
        }
        // AVCC: 4-byte big-endian lengths; parameter sets and delimiters go
        // in the format description, not the sample.
        let mut sample_data = Vec::new();
        let mut slices = 0;
        for nal in nals {
            match kind(nal) {
                7..=9 => continue,
                1 | 5 => slices += 1,
                _ => {}
            }
            if nal.is_empty() || nal.len() > 16 * 1024 * 1024 {
                return Err(Error::Invalid("invalid video NAL unit"));
            }
            sample_data.extend_from_slice(&(nal.len() as u32).to_be_bytes());
            sample_data.extend_from_slice(nal);
        }
        self.last_slices = slices;
        if slices == 0 {
            return Ok(Vec::new());
        }
        self.output.surface = None;
        self.output.status = 0;
        let status = unsafe {
            let mut block = std::ptr::null_mut();
            if CMBlockBufferCreateWithMemoryBlock(
                std::ptr::null_mut(),
                sample_data.as_mut_ptr().cast(),
                sample_data.len(),
                kCFAllocatorNull,
                std::ptr::null(),
                0,
                sample_data.len(),
                0,
                &mut block,
            ) != 0
            {
                return Err(Error::Invalid("cannot wrap H.264 access unit"));
            }
            let size = sample_data.len();
            let mut sample = std::ptr::null_mut();
            let created = CMSampleBufferCreateReady(
                std::ptr::null_mut(),
                block,
                self.description,
                1,
                0,
                std::ptr::null(),
                1,
                &size,
                &mut sample,
            );
            let status = if created == 0 {
                let mut info = 0;
                // Asynchronous, then the wait: returns 0.15–0.25 ms sooner
                // than a synchronous decode (latency audit 3, decode.md 2).
                // The callback has run when the wait returns.
                let status = VTDecompressionSessionDecodeFrame(
                    self.session,
                    sample,
                    ENABLE_ASYNCHRONOUS_DECOMPRESSION,
                    std::ptr::null_mut(),
                    &mut info,
                );
                VTDecompressionSessionWaitForAsynchronousFrames(self.session);
                CFRelease(sample);
                status
            } else {
                created
            };
            CFRelease(block);
            status
        };
        if status == INVALID_SESSION || self.output.status == INVALID_SESSION {
            // The decoder went away (sleep, GPU reset): start again from the
            // parameter sets we have; this picture is lost.
            if let Some((sps, pps)) = self.parameter_sets.take() {
                let _ = self.open(&sps, &pps);
            }
        }
        let surface = self.output.surface.take();
        let (Some(surface), 0, 0) = (surface, status, self.output.status) else {
            return Err(Error::Invalid("VideoToolbox could not decode the H.264 access unit"));
        };
        let (width, height) = surface.size();
        let frame = Frame {
            width,
            height,
            pixels: Vec::new(),
            surface: Some(surface),
        };
        frame.validate()?;
        self.last_timing = Some((started.elapsed(), Duration::ZERO));
        Ok(vec![frame])
    }
}
impl Drop for VtDecoder {
    fn drop(&mut self) {
        self.release();
    }
}

/// Hardware decoding first, FFmpeg when VideoToolbox will not take the
/// stream, keeps failing, or is turned off.
pub enum Decoder {
    Hardware(VtDecoder, u32),
    Software(Box<FfmpegDecoder>, Fallback),
}
/// Why the software decoder is in use, which decides when hardware is tried
/// again (at a keyframe, where the other decoder can start cleanly).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fallback {
    /// Hardware decoding is turned off: try again once it is turned on.
    Chosen,
    /// VideoToolbox refused the stream with this SPS: try again only for a
    /// different one (a refused keyframe used to switch back and forth until
    /// the decoder thread's stack overflowed).
    Refused(Vec<u8>),
    /// Hardware failed `HARDWARE_FAILURES` times in a row: not again in this
    /// session unless the menu toggle is switched off and on.
    Failing,
}
/// Consecutive hardware failures before FFmpeg takes over for good.
const HARDWARE_FAILURES: u32 = 30;
impl Decoder {
    pub fn new() -> Result<Self> {
        Ok(if hardware_wanted() {
            Self::Hardware(VtDecoder::default(), 0)
        } else {
            Self::Software(Box::new(FfmpegDecoder::new()?), Fallback::Chosen)
        })
    }
    pub fn is_hardware(&self) -> bool {
        matches!(self, Self::Hardware(..))
    }
    pub fn last_timing(&self) -> Option<(Duration, Duration)> {
        match self {
            Self::Hardware(decoder, _) => decoder.last_timing,
            Self::Software(decoder, _) => decoder.last_timing,
        }
    }
    pub fn last_slices(&self) -> usize {
        match self {
            Self::Hardware(decoder, _) => decoder.last_slices,
            Self::Software(decoder, _) => decoder.last_slices,
        }
    }
    pub fn decode_access_unit(&mut self, nals: &[&[u8]]) -> Result<Vec<Frame>> {
        // The menu toggle takes effect at a keyframe with its parameter sets,
        // where the other decoder can start cleanly.
        let wanted = hardware_wanted();
        let kind = |nal: &&[u8]| nal.first().map_or(0, |header| header & 31);
        let keyframe = [5, 7, 8].iter().all(|wanted_kind| nals.iter().any(|nal| kind(nal) == *wanted_kind));
        let sps = nals.iter().rev().find(|nal| kind(nal) == 7).copied();
        if keyframe {
            match self {
                Self::Hardware(..) if !wanted => *self = Self::Software(Box::new(FfmpegDecoder::new()?), Fallback::Chosen),
                Self::Software(_, fallback) if !wanted => *fallback = Fallback::Chosen,
                Self::Software(_, Fallback::Chosen) => *self = Self::Hardware(VtDecoder::default(), 0),
                Self::Software(_, Fallback::Refused(refused)) if sps.is_some_and(|sps| sps != refused.as_slice()) => {
                    *self = Self::Hardware(VtDecoder::default(), 0);
                }
                _ => {}
            }
        }
        if let Self::Hardware(decoder, failures) = self {
            match decoder.decode_access_unit(nals) {
                Ok(frames) => {
                    *failures = 0;
                    return Ok(frames);
                }
                Err(error) => {
                    *failures += 1;
                    let fallback = if decoder.unsupported {
                        Fallback::Refused(sps.map(<[u8]>::to_vec).unwrap_or_default())
                    } else if *failures >= HARDWARE_FAILURES {
                        Fallback::Failing
                    } else {
                        return Err(error);
                    };
                    *self = Self::Software(Box::new(FfmpegDecoder::new()?), fallback);
                }
            }
        }
        match self {
            Self::Software(decoder, _) => decoder.decode_access_unit(nals),
            Self::Hardware(..) => unreachable!("hardware decoding returned above"),
        }
    }
    /// Drain and reset (decoding continues from the next keyframe).
    pub fn flush(&mut self) -> Result<Vec<Frame>> {
        match self {
            Self::Software(decoder, _) => decoder.flush(),
            Self::Hardware(decoder, _) => {
                decoder.release();
                Ok(Vec::new())
            }
        }
    }
}
