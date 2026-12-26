//! H.264 software decoding through FFmpeg libavcodec, loaded at runtime.
//!
//! The official client bundles upstream FFmpeg n6.1.5 (LGPL) and decodes its
//! captured 4:4:4 session with `H264DecoderFFmpeg`. These are open-source
//! libraries, not the proprietary PCoIP engine. Libraries are found in
//! `PCOIP_FFMPEG_DIR`, beside the executable (or the app bundle's Frameworks),
//! or in the development copy at `tools/ffmpeg-hp-6.1.5`.
use crate::{
    Error, Result,
    video::{Frame, MAX_PIXELS},
};
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    path::{Path, PathBuf},
    ptr,
    sync::OnceLock,
};
type Ptr = *mut c_void;

unsafe extern "C" {
    fn dlopen(path: *const c_char, mode: c_int) -> Ptr;
    fn dlsym(handle: Ptr, symbol: *const c_char) -> Ptr;
    fn dlerror() -> *const c_char;
}
const RTLD_NOW: c_int = 2;
const RTLD_LOCAL: c_int = 4;
/// AVERROR(EAGAIN) on Darwin.
const AVERROR_EAGAIN: c_int = -35;
const AVERROR_EOF: c_int = -0x2046_4f45;
/// AVPacket `data` and `size` offsets, stable since FFmpeg 1.x and checked at load.
const PACKET_DATA: usize = 24;
const PACKET_SIZE: usize = 32;
const SWS_BILINEAR: c_int = 2;
const SWS_CS_ITU709: c_int = 1;
/// AVColorRange value for full-range (JPEG) video.
const AVCOL_RANGE_JPEG: i64 = 2;

macro_rules! library {
    ($($field:ident: fn($($arg:ty),*) -> $ret:ty;)*) => {
        // Field names are the C symbol names, including swscale's camelCase.
        #[allow(non_snake_case)]
        struct Library { $($field: unsafe extern "C" fn($($arg),*) -> $ret,)* }
        impl Library {
            unsafe fn bind(handles: &[Ptr]) -> std::result::Result<Self, String> {
                Ok(Self { $($field: unsafe {
                    let name = CString::new(stringify!($field)).unwrap();
                    let symbol = handles.iter().map(|h| dlsym(*h, name.as_ptr())).find(|s| !s.is_null())
                        .ok_or_else(|| format!("missing FFmpeg symbol {}", stringify!($field)))?;
                    std::mem::transmute::<Ptr, unsafe extern "C" fn($($arg),*) -> $ret>(symbol)
                },)* })
            }
        }
    };
}
library! {
    av_frame_alloc: fn() -> Ptr;
    av_frame_free: fn(*mut Ptr) -> ();
    av_get_pix_fmt: fn(*const c_char) -> c_int;
    av_opt_set: fn(Ptr, *const c_char, *const c_char, c_int) -> c_int;
    av_opt_get_int: fn(Ptr, *const c_char, c_int, *mut i64) -> c_int;
    av_opt_get_pixel_fmt: fn(Ptr, *const c_char, c_int, *mut c_int) -> c_int;
    av_opt_get_image_size: fn(Ptr, *const c_char, c_int, *mut c_int, *mut c_int) -> c_int;
    avcodec_find_decoder_by_name: fn(*const c_char) -> Ptr;
    avcodec_alloc_context3: fn(Ptr) -> Ptr;
    avcodec_open2: fn(Ptr, Ptr, *mut Ptr) -> c_int;
    avcodec_free_context: fn(*mut Ptr) -> ();
    avcodec_send_packet: fn(Ptr, Ptr) -> c_int;
    avcodec_receive_frame: fn(Ptr, Ptr) -> c_int;
    av_packet_alloc: fn() -> Ptr;
    av_packet_free: fn(*mut Ptr) -> ();
    av_new_packet: fn(Ptr, c_int) -> c_int;
    av_packet_unref: fn(Ptr) -> ();
    avcodec_flush_buffers: fn(Ptr) -> ();
    sws_getCachedContext: fn(Ptr, c_int, c_int, c_int, c_int, c_int, c_int, c_int, Ptr, Ptr, *const f64) -> Ptr;
    sws_setColorspaceDetails: fn(Ptr, *const c_int, c_int, *const c_int, c_int, c_int, c_int, c_int) -> c_int;
    sws_getCoefficients: fn(c_int) -> *const c_int;
    sws_scale: fn(Ptr, *const *const u8, *const c_int, c_int, c_int, *const *mut u8, *const c_int) -> c_int;
    sws_freeContext: fn(Ptr) -> ();
}

fn search_directories() -> Vec<PathBuf> {
    let mut directories = Vec::new();
    if let Some(dir) = std::env::var_os("PCOIP_FFMPEG_DIR") {
        directories.push(PathBuf::from(dir));
    }
    if let Some(exe) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf))
    {
        directories.push(exe.join("../Frameworks"));
        // The desktop app nested in Rust PCoIP.app (Contents/Helpers).
        directories.push(exe.join("../../../../Frameworks"));
        directories.push(exe.clone());
    }
    directories.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../tools/ffmpeg-hp-6.1.5"));
    directories
}

fn open(path: &Path) -> std::result::Result<Ptr, String> {
    let name = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
    let handle = unsafe { dlopen(name.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
    if handle.is_null() {
        let message = unsafe { dlerror() };
        return Err(if message.is_null() {
            "dlopen failed".into()
        } else {
            unsafe { CStr::from_ptr(message) }
                .to_string_lossy()
                .into_owned()
        });
    }
    Ok(handle)
}

fn load() -> std::result::Result<Library, String> {
    let mut last = String::from("FFmpeg libraries not found");
    for directory in search_directories() {
        let avutil = directory.join("libavutil.58.dylib");
        if !avutil.is_file() {
            continue;
        }
        // libavutil first: libavcodec and libswscale name it by @rpath.
        let handles = (|| {
            Ok::<_, String>(vec![
                open(&avutil)?,
                open(&directory.join("libswscale.7.dylib"))?,
                open(&directory.join("libavcodec.60.dylib"))?,
            ])
        })();
        match handles.and_then(|handles| unsafe { Library::bind(&handles) }) {
            Ok(library) => return Ok(library),
            Err(error) => last = error,
        }
    }
    Err(last)
}

fn library() -> Result<&'static Library> {
    static LIBRARY: OnceLock<std::result::Result<Library, String>> = OnceLock::new();
    LIBRARY
        .get_or_init(load)
        .as_ref()
        .map_err(|_| Error::Invalid("FFmpeg libraries are not available"))
}

/// Whether the FFmpeg decoder can be used on this machine.
pub fn available() -> bool {
    library().is_ok()
}

fn c(text: &str) -> CString {
    CString::new(text).unwrap()
}

pub struct FfmpegDecoder {
    lib: &'static Library,
    context: Ptr,
    packet: Ptr,
    frame: Ptr,
    scaler: Ptr,
    bgra: c_int,
    /// 8-bit 4:4:4 formats converted by `convert_444` instead of libswscale.
    yuv444: [c_int; 2],
    /// Decode and colour-conversion time of the last frame (latency audit).
    pub last_timing: Option<(std::time::Duration, std::time::Duration)>,
    /// H.264 slices in the last access unit: slice threads decode them in
    /// parallel, so this bounds the decoder's parallelism (latency audit).
    pub last_slices: usize,
    converting: std::time::Duration,
}
// The FFmpeg objects are owned exclusively and used from one thread at a time.
unsafe impl Send for FfmpegDecoder {}
impl FfmpegDecoder {
    pub fn new() -> Result<Self> {
        let lib = library()?;
        unsafe {
            let codec = (lib.avcodec_find_decoder_by_name)(c("h264").as_ptr());
            if codec.is_null() {
                return Err(Error::Invalid("FFmpeg has no H.264 decoder"));
            }
            let bgra = (lib.av_get_pix_fmt)(c("bgra").as_ptr());
            if bgra < 0 {
                return Err(Error::Invalid("FFmpeg has no BGRA pixel format"));
            }
            let decoder = Self {
                lib,
                context: (lib.avcodec_alloc_context3)(codec),
                packet: (lib.av_packet_alloc)(),
                frame: (lib.av_frame_alloc)(),
                scaler: ptr::null_mut(),
                bgra,
                yuv444: [
                    (lib.av_get_pix_fmt)(c("yuv444p").as_ptr()),
                    (lib.av_get_pix_fmt)(c("yuvj444p").as_ptr()),
                ],
                last_timing: None,
                last_slices: 0,
                converting: std::time::Duration::ZERO,
            };
            if decoder.context.is_null() || decoder.packet.is_null() || decoder.frame.is_null() {
                return Err(Error::Invalid("cannot allocate FFmpeg decoder"));
            }
            // Low delay and slice threads only: frames are needed as soon as each
            // access unit completes. Frame threading would hold pictures back
            // (one per thread); slice threading decodes the slices of one
            // picture in parallel and adds no delay.
            for (name, value) in [("threads", "0"), ("thread_type", "slice"), ("flags", "+low_delay")] {
                if (lib.av_opt_set)(decoder.context, c(name).as_ptr(), c(value).as_ptr(), 0) < 0 {
                    return Err(Error::Invalid("cannot configure FFmpeg decoder"));
                }
            }
            if (lib.avcodec_open2)(decoder.context, codec, ptr::null_mut()) < 0 {
                return Err(Error::Invalid("cannot open FFmpeg H.264 decoder"));
            }
            Ok(decoder)
        }
    }

    /// Decode one complete access unit. An error affects only this unit.
    pub fn decode_access_unit(&mut self, nals: &[&[u8]]) -> Result<Vec<Frame>> {
        let mut size = 0usize;
        for nal in nals {
            if nal.is_empty() || nal.len() > 16 * 1024 * 1024 || nal[0] & 0x80 != 0 {
                return Err(Error::Invalid("invalid video NAL unit"));
            }
            size = size.checked_add(nal.len() + 4).ok_or(Error::Limit)?;
        }
        if size == 0 || size > 32 * 1024 * 1024 {
            return Err(Error::Limit);
        }
        let started = std::time::Instant::now();
        unsafe {
            if (self.lib.av_new_packet)(self.packet, size as c_int) < 0 {
                return Err(Error::Invalid("cannot allocate FFmpeg packet"));
            }
            let data = *(self.packet.cast::<u8>().add(PACKET_DATA).cast::<*mut u8>());
            let declared = *(self.packet.cast::<u8>().add(PACKET_SIZE).cast::<c_int>());
            if data.is_null() || declared as usize != size {
                (self.lib.av_packet_unref)(self.packet);
                return Err(Error::Invalid("unexpected FFmpeg packet layout"));
            }
            let out = std::slice::from_raw_parts_mut(data, size);
            let mut at = 0;
            for nal in nals {
                out[at..at + 4].copy_from_slice(&[0, 0, 0, 1]);
                out[at + 4..at + 4 + nal.len()].copy_from_slice(nal);
                at += 4 + nal.len();
            }
        }
        let mut frames = Vec::new();
        self.converting = std::time::Duration::ZERO;
        let mut sent = unsafe { (self.lib.avcodec_send_packet)(self.context, self.packet) };
        if sent == AVERROR_EAGAIN {
            match self.receive() {
                Ok(drained) => {
                    frames.extend(drained);
                    sent = unsafe { (self.lib.avcodec_send_packet)(self.context, self.packet) };
                }
                Err(error) => {
                    unsafe { (self.lib.av_packet_unref)(self.packet) };
                    return Err(error);
                }
            }
        }
        unsafe { (self.lib.av_packet_unref)(self.packet) };
        if sent < 0 && sent != AVERROR_EAGAIN {
            return Err(Error::Invalid("FFmpeg rejected H.264 access unit"));
        }
        self.last_slices = nals.iter().filter(|nal| matches!(nal[0] & 31, 1 | 5)).count();
        frames.extend(self.receive()?);
        if !frames.is_empty() {
            let converting = self.converting;
            self.last_timing = Some((started.elapsed().saturating_sub(converting), converting));
        }
        Ok(frames)
    }

    /// Drain frames still held by the decoder, then reset it so decoding can
    /// continue from the next keyframe.
    pub fn flush(&mut self) -> Result<Vec<Frame>> {
        unsafe {
            (self.lib.avcodec_send_packet)(self.context, ptr::null_mut());
        }
        let frames = self.receive();
        unsafe { (self.lib.avcodec_flush_buffers)(self.context) };
        frames
    }

    fn receive(&mut self) -> Result<Vec<Frame>> {
        let mut frames = Vec::new();
        loop {
            let status = unsafe { (self.lib.avcodec_receive_frame)(self.context, self.frame) };
            if status == AVERROR_EAGAIN || status == AVERROR_EOF {
                return Ok(frames);
            }
            if status < 0 {
                return Err(Error::Invalid("FFmpeg failed to decode H.264 frame"));
            }
            let converting = std::time::Instant::now();
            frames.push(self.convert()?);
            self.converting += converting.elapsed();
        }
    }

    fn option(&self, name: &str) -> Result<i64> {
        let mut value = 0;
        if unsafe { (self.lib.av_opt_get_int)(self.context, c(name).as_ptr(), 0, &mut value) } < 0 {
            return Err(Error::Invalid("cannot read FFmpeg stream property"));
        }
        Ok(value)
    }

    /// Convert the decoded frame to packed BGRA with the stream's matrix and range.
    fn convert(&mut self) -> Result<Frame> {
        let (mut width, mut height) = (0, 0);
        if unsafe {
            (self.lib.av_opt_get_image_size)(
                self.context,
                c("video_size").as_ptr(),
                0,
                &mut width,
                &mut height,
            )
        } < 0
        {
            return Err(Error::Invalid("cannot read FFmpeg frame size"));
        }
        let width = usize::try_from(width).map_err(|_| Error::Limit)?;
        let height = usize::try_from(height).map_err(|_| Error::Limit)?;
        if width == 0 || height == 0 || width > 8192 || height > 8192 || width * height > MAX_PIXELS
        {
            return Err(Error::Limit);
        }
        let mut format = -1;
        if unsafe {
            (self.lib.av_opt_get_pixel_fmt)(
                self.context,
                c("pixel_format").as_ptr(),
                0,
                &mut format,
            )
        } < 0
            || format < 0
        {
            return Err(Error::Invalid("cannot read FFmpeg pixel format"));
        }
        let full_range = self.option("color_range")? == AVCOL_RANGE_JPEG;
        // AVFrame begins with data[8] then linesize[8]; stable across FFmpeg versions.
        let (planes, strides) = unsafe {
            let planes = std::slice::from_raw_parts(self.frame.cast::<*const u8>(), 3);
            let strides =
                std::slice::from_raw_parts(self.frame.cast::<u8>().add(64).cast::<c_int>(), 3);
            (
                [planes[0], planes[1], planes[2]],
                [strides[0], strides[1], strides[2]],
            )
        };
        unsafe { self.scale(width, height, format, full_range, &planes, &strides) }
    }

    /// Convert planar YUV to BGRA. The official client converts only with BT.709
    /// coefficients (`transform{Full,Limited}Range709_{420,444}`), choosing the
    /// range per stream; this does the same through libswscale.
    ///
    /// Safety: `planes`/`strides` must describe valid planes of `format`.
    unsafe fn scale(
        &mut self,
        width: usize,
        height: usize,
        format: c_int,
        full_range: bool,
        planes: &[*const u8; 3],
        strides: &[c_int; 3],
    ) -> Result<Frame> {
        if self.yuv444.contains(&format)
            && width > 0
            && height > 0
            && planes.iter().all(|plane| !plane.is_null())
            && strides
                .iter()
                .all(|&stride| stride >= 0 && stride as usize >= width)
        {
            // libswscale has no fast 4:4:4 → BGRA path on Apple silicon
            // (12 ms at 3024×1898, 17 ms at 3840×2160 in the latency audit).
            return Ok(unsafe { convert_444(width, height, full_range, planes, strides) });
        }
        unsafe { self.scale_swscale(width, height, format, full_range, planes, strides) }
    }
    /// The libswscale conversion (4:2:0 and anything unusual).
    unsafe fn scale_swscale(
        &mut self,
        width: usize,
        height: usize,
        format: c_int,
        full_range: bool,
        planes: &[*const u8; 3],
        strides: &[c_int; 3],
    ) -> Result<Frame> {
        let matrix = SWS_CS_ITU709;
        let full_range = c_int::from(full_range);
        let mut pixels = vec![0u32; width * height];
        unsafe {
            self.scaler = (self.lib.sws_getCachedContext)(
                self.scaler,
                width as c_int,
                height as c_int,
                format,
                width as c_int,
                height as c_int,
                self.bgra,
                SWS_BILINEAR,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            );
            if self.scaler.is_null() {
                return Err(Error::Invalid("cannot create FFmpeg colour converter"));
            }
            let coefficients = (self.lib.sws_getCoefficients)(matrix);
            (self.lib.sws_setColorspaceDetails)(
                self.scaler,
                coefficients,
                full_range,
                coefficients,
                1,
                0,
                1 << 16,
                1 << 16,
            );
            let destination = [pixels.as_mut_ptr().cast::<u8>()];
            let destination_stride = [(width * 4) as c_int];
            let rows = (self.lib.sws_scale)(
                self.scaler,
                planes.as_ptr(),
                strides.as_ptr(),
                0,
                height as c_int,
                destination.as_ptr(),
                destination_stride.as_ptr(),
            );
            if rows != height as c_int {
                return Err(Error::Invalid("FFmpeg colour conversion failed"));
            }
        }
        Ok(Frame {
            width,
            height,
            pixels,
            surface: None,
        })
    }
}
impl FfmpegDecoder {
    /// Convert one uniform 8-bit planar YUV image ("yuv420p" or "yuv444p") with
    /// the decoder's colour path, for conversion tests.
    #[doc(hidden)]
    pub fn convert_uniform(
        &mut self,
        format: &str,
        width: usize,
        height: usize,
        yuv: [u8; 3],
        full_range: bool,
    ) -> Result<Frame> {
        let format = unsafe { (self.lib.av_get_pix_fmt)(c(format).as_ptr()) };
        if format < 0 || width == 0 || height == 0 || width % 2 != 0 || height % 2 != 0 {
            return Err(Error::Invalid("unsupported test image"));
        }
        let luma = vec![yuv[0]; width * height];
        let chroma = [vec![yuv[1]; width * height], vec![yuv[2]; width * height]];
        let planes = [luma.as_ptr(), chroma[0].as_ptr(), chroma[1].as_ptr()];
        // Full-size chroma planes are large enough for both 4:2:0 and 4:4:4.
        let chroma_stride = if format == unsafe { (self.lib.av_get_pix_fmt)(c("yuv420p").as_ptr()) }
        {
            width / 2
        } else {
            width
        };
        let strides = [
            width as c_int,
            chroma_stride as c_int,
            chroma_stride as c_int,
        ];
        unsafe { self.scale(width, height, format, full_range, &planes, &strides) }
    }
}
/// BT.709 8-bit 4:4:4 → 0xFFRRGGBB, the same coefficients the official client
/// uses (`transform{Full,Limited}Range709_444`), in 16.16 fixed point, split
/// into row bands across the CPU cores. The output is written once (no
/// zero-fill of a 23 MB buffer per frame).
///
/// Safety: `planes`/`strides` must describe three valid `width`×`height`
/// 8-bit planes (Y, Cb, Cr).
/// One row of BT.709 YCbCr → 0xAARRGGBB; coefficients (luma scale, luma
/// offset, Cr→R, Cb→G, Cr→G, Cb→B) × 65536.
fn convert_row_scalar(luma: &[u8], cb: &[u8], cr: &[u8], out: &mut [std::mem::MaybeUninit<u32>], k: [i32; 6]) {
    let [scale, offset, rv, gu, gv, bu] = k;
    for x in 0..out.len() {
        let l = (i32::from(luma[x]) - offset) * scale + 32768;
        let u = i32::from(cb[x]) - 128;
        let v = i32::from(cr[x]) - 128;
        let r = ((l + rv * v) >> 16).clamp(0, 255) as u32;
        let g = ((l - gu * u - gv * v) >> 16).clamp(0, 255) as u32;
        let b = ((l + bu * u) >> 16).clamp(0, 255) as u32;
        out[x].write(0xff00_0000 | r << 16 | g << 8 | b);
    }
}
/// The same arithmetic 16 pixels at a time (latency audit 3, colour.md 4):
/// the offsets folded into one bias per channel (exact in i32), shift and
/// clamp by saturating narrows, stored as B, G, R, A bytes. Bit-exact with
/// the scalar row over all 2^24 inputs in both ranges.
#[cfg(target_arch = "aarch64")]
fn convert_row(luma: &[u8], cb: &[u8], cr: &[u8], out: &mut [std::mem::MaybeUninit<u32>], k: [i32; 6]) {
    use std::arch::aarch64::*;
    let [scale, offset, rv, gu, gv, bu] = k;
    let width = out.len();
    let (luma, cb, cr) = (&luma[..width], &cb[..width], &cr[..width]);
    let base = 32768 - offset * scale;
    let mut x = 0;
    // SAFETY: NEON is always present on aarch64; every load and store below
    // stays within `x + 16 <= width`.
    unsafe {
        let (vs, vrv, vgu, vgv, vbu) = (vdupq_n_s32(scale), vdupq_n_s32(rv), vdupq_n_s32(gu), vdupq_n_s32(gv), vdupq_n_s32(bu));
        let bias_r = vdupq_n_s32(base - 128 * rv);
        let bias_g = vdupq_n_s32(base + 128 * gu + 128 * gv);
        let bias_b = vdupq_n_s32(base - 128 * bu);
        let alpha = vdupq_n_u8(255);
        let quarters = |v: uint8x16_t| -> [int32x4_t; 4] {
            let lo = vmovl_u8(vget_low_u8(v));
            let hi = vmovl_high_u8(v);
            [
                vreinterpretq_s32_u32(vmovl_u16(vget_low_u16(lo))),
                vreinterpretq_s32_u32(vmovl_high_u16(lo)),
                vreinterpretq_s32_u32(vmovl_u16(vget_low_u16(hi))),
                vreinterpretq_s32_u32(vmovl_high_u16(hi)),
            ]
        };
        let narrow = |q: [int32x4_t; 4]| -> uint8x16_t {
            let lo = vqshrun_high_n_s32::<16>(vqshrun_n_s32::<16>(q[0]), q[1]);
            let hi = vqshrun_high_n_s32::<16>(vqshrun_n_s32::<16>(q[2]), q[3]);
            vqmovn_high_u16(vqmovn_u16(lo), hi)
        };
        while x + 16 <= width {
            let y = quarters(vld1q_u8(luma.as_ptr().add(x)));
            let u = quarters(vld1q_u8(cb.as_ptr().add(x)));
            let v = quarters(vld1q_u8(cr.as_ptr().add(x)));
            let mut r = [vdupq_n_s32(0); 4];
            let mut g = [vdupq_n_s32(0); 4];
            let mut b = [vdupq_n_s32(0); 4];
            for i in 0..4 {
                let l = vmulq_s32(y[i], vs);
                r[i] = vmlaq_s32(vaddq_s32(l, bias_r), v[i], vrv);
                g[i] = vmlsq_s32(vmlsq_s32(vaddq_s32(l, bias_g), u[i], vgu), v[i], vgv);
                b[i] = vmlaq_s32(vaddq_s32(l, bias_b), u[i], vbu);
            }
            vst4q_u8(out.as_mut_ptr().add(x).cast::<u8>(), uint8x16x4_t(narrow(b), narrow(g), narrow(r), alpha));
            x += 16;
        }
    }
    convert_row_scalar(&luma[x..], &cb[x..], &cr[x..], &mut out[x..], k);
}
#[cfg(not(target_arch = "aarch64"))]
fn convert_row(luma: &[u8], cb: &[u8], cr: &[u8], out: &mut [std::mem::MaybeUninit<u32>], k: [i32; 6]) {
    convert_row_scalar(luma, cb, cr, out, k);
}
unsafe fn convert_444(
    width: usize,
    height: usize,
    full_range: bool,
    planes: &[*const u8; 3],
    strides: &[c_int; 3],
) -> Frame {
    // (luma scale, luma offset, Cr→R, Cb→G, Cr→G, Cb→B), × 65536.
    let (scale, offset, rv, gu, gv, bu): (i32, i32, i32, i32, i32, i32) = if full_range {
        (65536, 0, 103206, 12277, 30679, 121609)
    } else {
        (76309, 16, 117489, 13975, 34925, 138438)
    };
    let mut pixels: Vec<u32> = Vec::with_capacity(width * height);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get()).clamp(1, 8);
    // Byte slices of the three planes (positive strides, checked by the
    // caller), shareable with the worker threads.
    let data: [&[u8]; 3] = std::array::from_fn(|index| unsafe {
        std::slice::from_raw_parts(planes[index], strides[index] as usize * (height - 1) + width)
    });
    let plane = |index: usize, y: usize| {
        let start = y * strides[index] as usize;
        &data[index][start..start + width]
    };
    let coefficients = [scale, offset, rv, gu, gv, bu];
    // 32-row chunks handed out in turn, so the efficiency cores do not finish
    // last with an equal band each (0.9 → 0.7 ms at 3K; latency audit 3,
    // colour.md 3).
    const CHUNK_ROWS: usize = 32;
    let next = std::sync::atomic::AtomicUsize::new(0);
    let chunks: Vec<std::sync::Mutex<Option<&mut [std::mem::MaybeUninit<u32>]>>> = pixels
        .spare_capacity_mut()[..width * height]
        .chunks_mut(CHUNK_ROWS * width)
        .map(|chunk| std::sync::Mutex::new(Some(chunk)))
        .collect();
    std::thread::scope(|scope| {
        for _ in 0..threads.min(chunks.len()) {
            let (next, chunks, plane) = (&next, &chunks, &plane);
            scope.spawn(move || {
                loop {
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(slot) = chunks.get(index) else { break };
                    let Some(rows) = slot.lock().ok().and_then(|mut slot| slot.take()) else { continue };
                    for (row, out) in rows.chunks_mut(width).enumerate() {
                        let y = index * CHUNK_ROWS + row;
                        convert_row(plane(0, y), plane(1, y), plane(2, y), out, coefficients);
                    }
                }
            });
        }
    });
    // Every chunk was written above.
    unsafe { pixels.set_len(width * height) };
    Frame {
        width,
        height,
        pixels,
        surface: None,
    }
}
impl FfmpegDecoder {
    /// libswscale's conversion of a uniform test image, to check `convert_444`.
    #[doc(hidden)]
    pub fn convert_uniform_swscale(
        &mut self,
        width: usize,
        height: usize,
        yuv: [u8; 3],
        full_range: bool,
    ) -> Result<Frame> {
        let format = unsafe { (self.lib.av_get_pix_fmt)(c("yuv444p").as_ptr()) };
        let luma = vec![yuv[0]; width * height];
        let chroma = [vec![yuv[1]; width * height], vec![yuv[2]; width * height]];
        let planes = [luma.as_ptr(), chroma[0].as_ptr(), chroma[1].as_ptr()];
        let strides = [width as c_int; 3];
        unsafe { self.scale_swscale(width, height, format, full_range, &planes, &strides) }
    }
}
impl Drop for FfmpegDecoder {
    fn drop(&mut self) {
        unsafe {
            if !self.scaler.is_null() {
                (self.lib.sws_freeContext)(self.scaler);
            }
            (self.lib.av_frame_free)(&mut self.frame);
            (self.lib.av_packet_free)(&mut self.packet);
            (self.lib.avcodec_free_context)(&mut self.context);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vector row matches the scalar one for every (Y, Cb, Cr) in both
    /// ranges, including the scalar tail of an odd width.
    #[test]
    fn vector_row_matches_scalar_row() {
        let coefficients = [[76309, 16, 117489, 13975, 34925, 138438], [65536, 0, 103206, 12277, 30679, 121609]];
        const WIDTH: usize = 256 + 7;
        for k in coefficients {
            for cb in 0..=255u8 {
                for cr in 0..=255u8 {
                    let luma: Vec<u8> = (0..WIDTH).map(|x| (x % 256) as u8).collect();
                    let (cbs, crs) = (vec![cb; WIDTH], vec![cr; WIDTH]);
                    let mut fast = vec![std::mem::MaybeUninit::new(0u32); WIDTH];
                    let mut slow = vec![std::mem::MaybeUninit::new(0u32); WIDTH];
                    convert_row(&luma, &cbs, &crs, &mut fast, k);
                    convert_row_scalar(&luma, &cbs, &crs, &mut slow, k);
                    let read = |row: &[std::mem::MaybeUninit<u32>]| row.iter().map(|p| unsafe { p.assume_init() }).collect::<Vec<_>>();
                    assert_eq!(read(&fast), read(&slow), "cb={cb} cr={cr}");
                }
            }
        }
    }
}
