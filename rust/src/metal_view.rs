//! The desktop window's own Metal drawing (latency audit 2).
//!
//! Replaces minifb's per-frame path (CPU copy into a power-of-two texture on
//! the main thread, 1.8 ms at 3K) with:
//! - hardware pictures (`video::Surface`, IOSurface-backed Y + CbCr planes)
//!   drawn straight from the decoder's memory through `CVMetalTextureCache`,
//!   converted BT.709 → RGB in the fragment shader: no CPU conversion, no
//!   upload;
//! - CPU pictures (FFmpeg fallback, offline desktop) uploaded once into one
//!   of three shared textures.
//!
//! The scroll prediction's shift (C4) and the dimming while the connection is
//! interrupted are done in the shader too, so neither copies the picture any
//! more. The view stays paused and is drawn on demand; this object becomes
//! its delegate. Pictures are stretched to the drawable, as minifb did.
use crate::{
    reprojection::Region,
    video::{Frame, Surface},
};
use std::ffi::{CStr, c_void};

type Object = *mut c_void;
type CFTypeRef = *mut c_void;

#[link(name = "objc")]
unsafe extern "C" {
    fn sel_registerName(name: *const std::ffi::c_char) -> Object;
    fn objc_getClass(name: *const std::ffi::c_char) -> Object;
    fn objc_msgSend();
    fn objc_allocateClassPair(superclass: Object, name: *const std::ffi::c_char, extra: usize) -> Object;
    fn objc_registerClassPair(class: Object);
    fn class_addMethod(class: Object, selector: Object, implementation: *const c_void, types: *const std::ffi::c_char) -> bool;
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}
#[link(name = "Metal", kind = "framework")]
unsafe extern "C" {
    fn MTLCreateSystemDefaultDevice() -> Object;
}
#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    fn CVMetalTextureCacheCreate(
        allocator: CFTypeRef,
        attributes: CFTypeRef,
        device: Object,
        texture_attributes: CFTypeRef,
        cache: *mut CFTypeRef,
    ) -> i32;
    fn CVMetalTextureCacheCreateTextureFromImage(
        allocator: CFTypeRef,
        cache: CFTypeRef,
        image: CFTypeRef,
        texture_attributes: CFTypeRef,
        format: usize,
        width: usize,
        height: usize,
        plane: usize,
        texture: *mut CFTypeRef,
    ) -> i32;
    fn CVMetalTextureGetTexture(texture: CFTypeRef) -> Object;
    fn CVMetalTextureCacheFlush(cache: CFTypeRef, options: u64);
}
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(object: CFTypeRef);
}

const R8_UNORM: usize = 10;
const RG8_UNORM: usize = 30;
const BGRA8_UNORM: usize = 80;
const TRIANGLE_STRIP: usize = 4;
const COMPLETED: usize = 4;
const USAGE_SHADER_READ: usize = 1;
const USAGE_RENDER_TARGET: usize = 4;
const STORAGE_SHARED: usize = 0;

fn selector(name: &CStr) -> Object {
    unsafe { sel_registerName(name.as_ptr()) }
}
/// `[receiver name]` returning an object.
unsafe fn send(receiver: Object, name: &CStr) -> Object {
    let call: unsafe extern "C" fn(Object, Object) -> Object = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { call(receiver, selector(name)) }
}
/// `[receiver name:argument]` returning an object.
unsafe fn send1(receiver: Object, name: &CStr, argument: Object) -> Object {
    let call: unsafe extern "C" fn(Object, Object, Object) -> Object =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { call(receiver, selector(name), argument) }
}
unsafe fn send_usize(receiver: Object, name: &CStr) -> usize {
    let call: unsafe extern "C" fn(Object, Object) -> usize = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { call(receiver, selector(name)) }
}
unsafe fn set_usize(receiver: Object, name: &CStr, value: usize) {
    let call: unsafe extern "C" fn(Object, Object, usize) = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { call(receiver, selector(name), value) }
}
unsafe fn set_bool(receiver: Object, name: &CStr, value: bool) {
    let call: unsafe extern "C" fn(Object, Object, bool) = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { call(receiver, selector(name), value) }
}
unsafe fn string(text: &CStr) -> Object {
    let call: unsafe extern "C" fn(Object, Object, *const std::ffi::c_char) -> Object =
        unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    unsafe { call(objc_getClass(c"NSString".as_ptr()), selector(c"stringWithUTF8String:"), text.as_ptr()) }
}

const SHADERS: &CStr = cr#"
#include <metal_stdlib>
using namespace metal;
struct Uniforms {
    float2 size;      // picture size in pixels
    float dim;        // 1, or 0.5 while the connection is interrupted
    uint full_range;  // YCbCr range of a hardware picture
    float4 region;    // predicted pane shift: x0, y0, x1, y1 (pixels)
    float2 shift;     // pixels; uncovered pixels repeat the pane's edge
    float sharpness;  // CAS sharpening strength (0 = off, 0..1)
    float _padding;
};
struct Varying {
    float4 position [[position]];
    float2 uv;
};
vertex Varying vertex_main(uint id [[vertex_id]]) {
    float2 corner = float2(id & 1, id >> 1);
    Varying out;
    out.position = float4(corner.x * 2 - 1, 1 - corner.y * 2, 0, 1);
    out.uv = corner;
    return out;
}
static float2 source(float2 uv, constant Uniforms& u) {
    float2 p = uv * u.size;
    if (p.x >= u.region.x && p.y >= u.region.y && p.x < u.region.z && p.y < u.region.w) {
        p = clamp(p - u.shift, u.region.xy + 0.5, u.region.zw - 0.5);
    }
    return p / u.size;
}
constexpr sampler picture_sampler(filter::linear, address::clamp_to_edge);
// 5-tap Contrast Adaptive Sharpening (FidelityFX CAS) for upscaled desktops.
static float3 cas_rgb(texture2d<float> picture, float2 uv, float2 texel, float sharpness) {
    float3 e = picture.sample(picture_sampler, uv).rgb;
    if (sharpness <= 0.0) {
        return e;
    }
    float3 b = picture.sample(picture_sampler, uv + float2(0.0, -texel.y)).rgb;
    float3 d = picture.sample(picture_sampler, uv + float2(-texel.x, 0.0)).rgb;
    float3 f = picture.sample(picture_sampler, uv + float2(texel.x, 0.0)).rgb;
    float3 h = picture.sample(picture_sampler, uv + float2(0.0, texel.y)).rgb;
    float3 mn = min(min(min(b, d), min(f, h)), e);
    float3 mx = max(max(max(b, d), max(f, h)), e);
    float3 amp = sqrt(saturate(min(mn, 1.0 - mx) / max(mx, float3(1e-5))));
    float s = saturate(sharpness);
    float peak = -1.0 / mix(8.0, 5.0, s);
    float3 w = amp * (peak * s);
    return saturate((e + w * (b + d + f + h)) / (1.0 + 4.0 * w));
}
static float cas_luma(texture2d<float> luma, float2 uv, float2 texel, float sharpness) {
    float e = luma.sample(picture_sampler, uv).r;
    if (sharpness <= 0.0) {
        return e;
    }
    float b = luma.sample(picture_sampler, uv + float2(0.0, -texel.y)).r;
    float d = luma.sample(picture_sampler, uv + float2(-texel.x, 0.0)).r;
    float f = luma.sample(picture_sampler, uv + float2(texel.x, 0.0)).r;
    float h = luma.sample(picture_sampler, uv + float2(0.0, texel.y)).r;
    float mn = min(min(min(b, d), min(f, h)), e);
    float mx = max(max(max(b, d), max(f, h)), e);
    float amp = sqrt(saturate(min(mn, 1.0 - mx) / max(mx, 1e-5)));
    float s = saturate(sharpness);
    float peak = -1.0 / mix(8.0, 5.0, s);
    float w = amp * (peak * s);
    return saturate((e + w * (b + d + f + h)) / (1.0 + 4.0 * w));
}
fragment float4 pixels_main(Varying in [[stage_in]], texture2d<float> picture [[texture(0)]],
                            constant Uniforms& u [[buffer(0)]]) {
    float2 uv = source(in.uv, u);
    float3 rgb = cas_rgb(picture, uv, 1.0 / u.size, u.sharpness);
    return float4(rgb * u.dim, 1);
}
// BT.709, as the FFmpeg path (transform{Full,Limited}Range709 in the native client).
fragment float4 ycbcr_main(Varying in [[stage_in]], texture2d<float> luma [[texture(0)]],
                           texture2d<float> chroma [[texture(1)]], constant Uniforms& u [[buffer(0)]]) {
    float2 uv = source(in.uv, u);
    float y = cas_luma(luma, uv, 1.0 / u.size, u.sharpness) * 255;
    float2 c = chroma.sample(picture_sampler, uv).rg * 255 - 128;
    float l = u.full_range != 0 ? y / 255 : (y - 16) / 219;
    float2 cbcr = u.full_range != 0 ? c / 255 : c / 224;
    float3 rgb = float3(l + 1.5748 * cbcr.y, l - 0.187324 * cbcr.x - 0.468124 * cbcr.y, l + 1.8556 * cbcr.x);
    return float4(saturate(rgb) * u.dim, 1);
}
"#;

/// MTLRegion: origin x, y, z and size width, height, depth.
#[repr(C)]
struct MtlRegion([usize; 6]);
/// MTLOrigin or MTLSize.
#[repr(C)]
struct Triple([usize; 3]);
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Uniforms {
    size: [f32; 2],
    dim: f32,
    full_range: u32,
    region: [f32; 4],
    shift: [f32; 2],
    sharpness: f32,
    _padding: f32,
}

/// How to draw the current picture.
#[derive(Debug, Clone, Copy, Default)]
pub struct Draw {
    /// The picture is new since the last draw.
    pub changed: bool,
    /// Half brightness (connection interrupted).
    pub dim: bool,
    /// Predicted shift of a pane (C4).
    pub shift: Option<(Region, i32, i32)>,
    /// When the window took this new picture from the mailbox; the draw is
    /// then timed until macOS reports it on the display (`present[...]`).
    pub picked: Option<std::time::Instant>,
    /// Contrast Adaptive Sharpening strength (0.0 = off, 0.0..=1.0).
    pub sharpness: f32,
}

/// GPU resources one draw used, released when the GPU has finished with it.
#[derive(Default)]
struct InFlight {
    command: Object,
    textures: Vec<CFTypeRef>,
    surface: Option<Surface>,
}
/// What the next encode draws.
struct Prepared {
    pipeline: Object,
    textures: [Object; 2],
    uniforms: Uniforms,
}

pub struct Renderer {
    view: Object,
    device: Object,
    queue: Object,
    pixels_pipeline: Object,
    ycbcr_pipeline: Object,
    cache: CFTypeRef,
    delegate: Object,
    slots: [InFlight; 3],
    slot: usize,
    /// One upload texture per slot: (texture, width, height, generation).
    uploads: [(Object, usize, usize, u64); 3],
    generation: u64,
    prepared: Option<Prepared>,
    /// Copy the next presented picture back (`capture_next`).
    capture: bool,
    /// The last copied picture: (width, height, 0xAARRGGBB pixels).
    pub captured: Option<(usize, usize, Vec<u32>)>,
    /// `Draw::picked` of the draw being encoded.
    picked: Option<std::time::Instant>,
    /// The layer's `displaySyncEnabled` as last set.
    display_sync: Option<bool>,
    /// Draws since the last `CVMetalTextureCacheFlush`.
    draws_since_flush: u32,
}

thread_local! {
    /// The renderer whose view is being drawn (set around `[view draw]`).
    static DRAWING: std::cell::Cell<*mut Renderer> = const { std::cell::Cell::new(std::ptr::null_mut()) };
}
extern "C" fn draw_in_view(_: Object, _: Object, view: Object) {
    let renderer = DRAWING.with(std::cell::Cell::get);
    if let Some(renderer) = unsafe { renderer.as_mut() }
        && renderer.view == view
    {
        unsafe {
            let pass = send(view, c"currentRenderPassDescriptor");
            let drawable = send(view, c"currentDrawable");
            if !pass.is_null() && !drawable.is_null() {
                renderer.encode(pass, drawable);
            }
        }
    }
}
#[repr(C)]
struct Size(f64, f64);
extern "C" fn size_will_change(_: Object, _: Object, _: Object, _: Size) {}

impl Renderer {
    /// Draw `view` (a paused MTKView) from now on.
    pub fn attach(view: Object) -> Option<Self> {
        unsafe {
            let device = send(view, c"device");
            let format = send_usize(view, c"colorPixelFormat");
            let mut renderer = Self::new(device, format)?;
            static CLASS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            let class = *CLASS.get_or_init(|| {
                let class = objc_allocateClassPair(objc_getClass(c"NSObject".as_ptr()), c"RustPCoIPRenderer".as_ptr(), 0);
                class_addMethod(class, selector(c"drawInMTKView:"), draw_in_view as *const c_void, c"v@:@".as_ptr());
                class_addMethod(
                    class,
                    selector(c"mtkView:drawableSizeWillChange:"),
                    size_will_change as *const c_void,
                    c"v@:@{CGSize=dd}".as_ptr(),
                );
                objc_registerClassPair(class);
                class as usize
            }) as Object;
            renderer.delegate = send(send(class, c"alloc"), c"init");
            renderer.view = view;
            // MTKView holds its delegate weakly; this object owns it.
            send1(view, c"setDelegate:", renderer.delegate);
            Some(renderer)
        }
    }
    /// Without a window, for rendering into textures (tests).
    pub fn headless() -> Option<Self> {
        unsafe {
            let device = MTLCreateSystemDefaultDevice();
            let renderer = Self::new(device, BGRA8_UNORM);
            if !device.is_null() {
                send(device, c"release");
            }
            renderer
        }
    }
    fn new(device: Object, format: usize) -> Option<Self> {
        if device.is_null() {
            return None;
        }
        unsafe {
            let mut error: Object = std::ptr::null_mut();
            let compile: unsafe extern "C" fn(Object, Object, Object, Object, *mut Object) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let library = compile(
                device,
                selector(c"newLibraryWithSource:options:error:"),
                string(SHADERS),
                std::ptr::null_mut(),
                &mut error,
            );
            if library.is_null() {
                return None;
            }
            let pipeline = |fragment: &CStr| -> Option<Object> {
                let descriptor = send(send(objc_getClass(c"MTLRenderPipelineDescriptor".as_ptr()), c"alloc"), c"init");
                let vertex = send1(library, c"newFunctionWithName:", string(c"vertex_main"));
                let fragment = send1(library, c"newFunctionWithName:", string(fragment));
                send1(descriptor, c"setVertexFunction:", vertex);
                send1(descriptor, c"setFragmentFunction:", fragment);
                let at: unsafe extern "C" fn(Object, Object, usize) -> Object =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let attachment = at(send(descriptor, c"colorAttachments"), selector(c"objectAtIndexedSubscript:"), 0);
                set_usize(attachment, c"setPixelFormat:", format);
                let mut error: Object = std::ptr::null_mut();
                let create: unsafe extern "C" fn(Object, Object, Object, *mut Object) -> Object =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                let state = create(device, selector(c"newRenderPipelineStateWithDescriptor:error:"), descriptor, &mut error);
                for object in [vertex, fragment, descriptor] {
                    send(object, c"release");
                }
                (!state.is_null()).then_some(state)
            };
            let pixels_pipeline = pipeline(c"pixels_main");
            let ycbcr_pipeline = pipeline(c"ycbcr_main");
            send(library, c"release");
            let (pixels_pipeline, ycbcr_pipeline) = match (pixels_pipeline, ycbcr_pipeline) {
                (Some(p), Some(y)) => (p, y),
                (p, y) => {
                    if let Some(p) = p {
                        send(p, c"release");
                    }
                    if let Some(y) = y {
                        send(y, c"release");
                    }
                    return None;
                }
            };
            let mut cache = std::ptr::null_mut();
            let status = CVMetalTextureCacheCreate(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                device,
                std::ptr::null_mut(),
                &mut cache,
            );
            if status != 0 || cache.is_null() {
                send(pixels_pipeline, c"release");
                send(ycbcr_pipeline, c"release");
                return None;
            }
            Some(Self {
                view: std::ptr::null_mut(),
                device: send(device, c"retain"),
                queue: send(device, c"newCommandQueue"),
                pixels_pipeline,
                ycbcr_pipeline,
                cache,
                delegate: std::ptr::null_mut(),
                slots: Default::default(),
                slot: 0,
                uploads: [(std::ptr::null_mut(), 0, 0, 0); 3],
                generation: 0,
                prepared: None,
                capture: false,
                captured: None,
                picked: None,
                display_sync: None,
                draws_since_flush: 0,
            })
        }
    }

    /// Copy the next picture presented in the view back into `captured`
    /// (PCOIP_PRESENT_CHECK: the window server will not hand this process
    /// its own window's pixels without screen-recording permission).
    pub fn capture_next(&mut self) {
        if !self.view.is_null() {
            unsafe { set_bool(self.view, c"setFramebufferOnly:", false) };
            self.capture = true;
        }
    }
    /// Wait for the display's refresh before presenting (vsync), or present
    /// at once (latency audit 3, drawing.md 2).
    pub fn set_display_sync(&mut self, on: bool) {
        if self.view.is_null() || self.display_sync == Some(on) {
            return;
        }
        self.display_sync = Some(on);
        unsafe {
            // MTKView's layer is a CAMetalLayer.
            let layer = send(self.view, c"layer");
            if !layer.is_null() {
                set_bool(layer, c"setDisplaySyncEnabled:", on);
            }
        }
    }
    /// Present `frame` (or black) in the view now.
    pub fn draw(&mut self, frame: Option<&Frame>, options: Draw) {
        if self.view.is_null() {
            return;
        }
        unsafe {
            let pool = objc_autoreleasePoolPush();
            self.prepare(frame, options);
            self.picked = options.picked;
            DRAWING.with(|drawing| drawing.set(self));
            send(self.view, c"draw");
            DRAWING.with(|drawing| drawing.set(std::ptr::null_mut()));
            objc_autoreleasePoolPop(pool);
        }
    }

    /// Render `frame` into a new `width`×`height` picture and read it back
    /// (tests: compares the shader with the CPU conversion).
    pub fn render(&mut self, frame: &Frame, options: Draw, width: usize, height: usize) -> Option<Vec<u32>> {
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let Some(target) = self.texture(width, height, USAGE_SHADER_READ | USAGE_RENDER_TARGET) else {
                objc_autoreleasePoolPop(pool);
                return None;
            };
            let pass = send(objc_getClass(c"MTLRenderPassDescriptor".as_ptr()), c"renderPassDescriptor");
            let at: unsafe extern "C" fn(Object, Object, usize) -> Object = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let attachment = at(send(pass, c"colorAttachments"), selector(c"objectAtIndexedSubscript:"), 0);
            send1(attachment, c"setTexture:", target);
            set_usize(attachment, c"setLoadAction:", 2);
            set_usize(attachment, c"setStoreAction:", 1);
            self.prepare(Some(frame), options);
            self.encode(pass, std::ptr::null_mut());
            self.wait_all();
            let mut pixels = vec![0u32; width * height];
            let get: unsafe extern "C" fn(Object, Object, *mut c_void, usize, MtlRegion, usize) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            get(
                target,
                selector(c"getBytes:bytesPerRow:fromRegion:mipmapLevel:"),
                pixels.as_mut_ptr().cast(),
                width * 4,
                MtlRegion([0, 0, 0, width, height, 1]),
                0,
            );
            send(target, c"release");
            objc_autoreleasePoolPop(pool);
            Some(pixels)
        }
    }

    unsafe fn texture(&self, width: usize, height: usize, usage: usize) -> Option<Object> {
        unsafe {
            let make: unsafe extern "C" fn(Object, Object, usize, usize, usize, bool) -> Object =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let descriptor = make(
                objc_getClass(c"MTLTextureDescriptor".as_ptr()),
                selector(c"texture2DDescriptorWithPixelFormat:width:height:mipmapped:"),
                BGRA8_UNORM,
                width,
                height,
                false,
            );
            set_usize(descriptor, c"setUsage:", usage);
            set_usize(descriptor, c"setStorageMode:", STORAGE_SHARED);
            let texture = send1(self.device, c"newTextureWithDescriptor:", descriptor);
            (!texture.is_null()).then_some(texture)
        }
    }

    /// Wait until the GPU is done with a slot, then release what it used.
    fn retire(&mut self, slot: usize) {
        let used = std::mem::take(&mut self.slots[slot]);
        unsafe {
            if !used.command.is_null() {
                if send_usize(used.command, c"status") < COMPLETED {
                    send(used.command, c"waitUntilCompleted");
                }
                send(used.command, c"release");
            }
            for texture in used.textures {
                CFRelease(texture);
            }
        }
    }
    fn wait_all(&mut self) {
        for slot in 0..self.slots.len() {
            self.retire(slot);
        }
    }

    /// Textures and uniforms for the next encode, in a slot the GPU is done with.
    fn prepare(&mut self, frame: Option<&Frame>, options: Draw) {
        self.slot = (self.slot + 1) % self.slots.len();
        self.retire(self.slot);
        self.prepared = None;
        if options.changed {
            self.generation += 1;
        }
        let Some(frame) = frame.filter(|frame| frame.width > 0 && frame.height > 0) else {
            return;
        };
        let mut uniforms = Uniforms {
            size: [frame.width as f32, frame.height as f32],
            dim: if options.dim { 0.5 } else { 1.0 },
            sharpness: options.sharpness.clamp(0.0, 1.0),
            ..Default::default()
        };
        if let Some((region, dx, dy)) = options.shift {
            uniforms.region = [
                region.x as f32,
                region.y as f32,
                (region.x + region.width) as f32,
                (region.y + region.height) as f32,
            ];
            uniforms.shift = [dx as f32, dy as f32];
        }
        unsafe {
            if let Some(surface) = &frame.surface {
                let mut planes = [std::ptr::null_mut(); 2];
                for (plane, format) in [R8_UNORM, RG8_UNORM].into_iter().enumerate() {
                    let (width, height) = surface.plane_size(plane);
                    let mut texture = std::ptr::null_mut();
                    if CVMetalTextureCacheCreateTextureFromImage(
                        std::ptr::null_mut(),
                        self.cache,
                        surface.raw(),
                        std::ptr::null_mut(),
                        format,
                        width,
                        height,
                        plane,
                        &mut texture,
                    ) != 0
                        || texture.is_null()
                    {
                        return;
                    }
                    self.slots[self.slot].textures.push(texture);
                    planes[plane] = CVMetalTextureGetTexture(texture);
                }
                self.slots[self.slot].surface = Some(surface.clone());
                uniforms.full_range = u32::from(surface.full_range);
                self.prepared = Some(Prepared {
                    pipeline: self.ycbcr_pipeline,
                    textures: planes,
                    uniforms,
                });
            } else if frame.pixels.len() == frame.width * frame.height {
                let slot = self.slot;
                let (current, width, height, _) = self.uploads[slot];
                if current.is_null() || (width, height) != (frame.width, frame.height) {
                    if !current.is_null() {
                        send(current, c"release");
                    }
                    self.uploads[slot] = (std::ptr::null_mut(), 0, 0, 0);
                    let Some(new) = self.texture(frame.width, frame.height, USAGE_SHADER_READ) else {
                        return;
                    };
                    // Never uploaded yet.
                    self.uploads[slot] = (new, frame.width, frame.height, u64::MAX);
                }
                let (texture, _, _, generation) = self.uploads[slot];
                if generation != self.generation {
                    let replace: unsafe extern "C" fn(Object, Object, MtlRegion, usize, *const c_void, usize) =
                        std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                    replace(
                        texture,
                        selector(c"replaceRegion:mipmapLevel:withBytes:bytesPerRow:"),
                        MtlRegion([0, 0, 0, frame.width, frame.height, 1]),
                        0,
                        frame.pixels.as_ptr().cast(),
                        frame.width * 4,
                    );
                    self.uploads[slot].3 = self.generation;
                }
                self.prepared = Some(Prepared {
                    pipeline: self.pixels_pipeline,
                    textures: [texture, std::ptr::null_mut()],
                    uniforms,
                });
            }
        }
    }

    /// Encode the prepared picture into `pass` and present `drawable`.
    unsafe fn encode(&mut self, pass: Object, drawable: Object) {
        unsafe {
            let command = send(self.queue, c"commandBuffer");
            let encoder = send1(command, c"renderCommandEncoderWithDescriptor:", pass);
            if let Some(prepared) = &self.prepared {
                send1(encoder, c"setRenderPipelineState:", prepared.pipeline);
                let texture: unsafe extern "C" fn(Object, Object, Object, usize) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                for (index, object) in prepared.textures.iter().enumerate() {
                    if !object.is_null() {
                        texture(encoder, selector(c"setFragmentTexture:atIndex:"), *object, index);
                    }
                }
                let bytes: unsafe extern "C" fn(Object, Object, *const c_void, usize, usize) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                bytes(
                    encoder,
                    selector(c"setFragmentBytes:length:atIndex:"),
                    (&raw const prepared.uniforms).cast(),
                    std::mem::size_of::<Uniforms>(),
                    0,
                );
                let draw: unsafe extern "C" fn(Object, Object, usize, usize, usize) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                draw(encoder, selector(c"drawPrimitives:vertexStart:vertexCount:"), TRIANGLE_STRIP, 0, 4);
            }
            send(encoder, c"endEncoding");
            // Self-check: copy what is presented back (the view's drawable
            // texture, readable once framebufferOnly is off).
            let copy = if self.capture && !drawable.is_null() {
                self.capture = false;
                let texture = send(drawable, c"texture");
                let (width, height) = (send_usize(texture, c"width"), send_usize(texture, c"height"));
                if width > 0 && height > 0 {
                    let new_buffer: unsafe extern "C" fn(Object, Object, usize, usize) -> Object =
                        std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                    let buffer = new_buffer(self.device, selector(c"newBufferWithLength:options:"), width * height * 4, 0);
                    if !buffer.is_null() {
                        let blit = send(command, c"blitCommandEncoder");
                        let copy: unsafe extern "C" fn(Object, Object, Object, usize, usize, Triple, Triple, Object, usize, usize, usize) =
                            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                        copy(
                            blit,
                            selector(c"copyFromTexture:sourceSlice:sourceLevel:sourceOrigin:sourceSize:toBuffer:destinationOffset:destinationBytesPerRow:destinationBytesPerImage:"),
                            texture,
                            0,
                            0,
                            Triple([0, 0, 0]),
                            Triple([width, height, 1]),
                            buffer,
                            0,
                            width * 4,
                            width * height * 4,
                        );
                        send(blit, c"endEncoding");
                        Some((buffer, width, height))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if !drawable.is_null() {
                if let Some(picked) = self.picked.take() {
                    time_presentation(drawable, picked);
                }
                send1(command, c"presentDrawable:", drawable);
            }
            send(command, c"commit");
            if let Some((buffer, width, height)) = copy {
                send(command, c"waitUntilCompleted");
                let contents = send(buffer, c"contents") as *const u32;
                if !contents.is_null() {
                    self.captured = Some((width, height, std::slice::from_raw_parts(contents, width * height).to_vec()));
                }
                send(buffer, c"release");
            }
            self.slots[self.slot].command = send(command, c"retain");
            self.draws_since_flush = self.draws_since_flush.wrapping_add(1);
            if self.draws_since_flush >= 60 {
                self.draws_since_flush = 0;
                CVMetalTextureCacheFlush(self.cache, 0);
            }
        }
    }
}
/// On-glass timing of new pictures (latency audit 3): from the window taking
/// a picture from the mailbox to macOS reporting it on the display
/// (`addPresentedHandler`, `presentedTime`). This includes the window
/// server's composition and the wait for the display's refresh, which the
/// draw's own CPU time (`upload[...]`) does not show. In the session log as
/// `present[n avg max] present_skipped=N` (drawables replaced before they
/// reached the display).
struct Presentations {
    /// (drawable, media time the picture was taken) awaiting the handler.
    pending: Vec<(usize, f64)>,
    timing: crate::desktop::Timing,
    skipped: u64,
}
static PRESENTATIONS: std::sync::Mutex<Presentations> = std::sync::Mutex::new(Presentations {
    pending: Vec::new(),
    timing: crate::desktop::Timing { count: 0, total: std::time::Duration::ZERO, max: std::time::Duration::ZERO, max_at: None },
    skipped: 0,
});
#[link(name = "QuartzCore", kind = "framework")]
unsafe extern "C" {
    fn CACurrentMediaTime() -> f64;
}
/// Block literal (clang Block ABI) for `addPresentedHandler:`; global, no
/// captures, so Metal's copy of it is the same object.
#[repr(C)]
struct BlockDescriptor {
    reserved: usize,
    size: usize,
}
#[repr(C)]
struct PresentedBlock {
    isa: *const c_void,
    flags: i32,
    reserved: i32,
    invoke: unsafe extern "C" fn(*const PresentedBlock, Object),
    descriptor: &'static BlockDescriptor,
}
unsafe impl Sync for PresentedBlock {}
unsafe extern "C" {
    static _NSConcreteGlobalBlock: [usize; 32];
}
static PRESENTED: PresentedBlock = PresentedBlock {
    isa: (&raw const _NSConcreteGlobalBlock).cast(),
    flags: 1 << 28, // BLOCK_IS_GLOBAL
    reserved: 0,
    invoke: presented,
    descriptor: &BlockDescriptor { reserved: 0, size: std::mem::size_of::<PresentedBlock>() },
};
/// Called on a Metal thread once the drawable is on the display (or dropped).
unsafe extern "C" fn presented(_: *const PresentedBlock, drawable: Object) {
    let at: unsafe extern "C" fn(Object, Object) -> f64 = unsafe { std::mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
    let on_glass = unsafe { at(drawable, selector(c"presentedTime")) };
    if let Ok(mut log) = PRESENTATIONS.lock()
        && let Some(index) = log.pending.iter().position(|(pending, _)| *pending == drawable as usize)
    {
        let (_, picked) = log.pending.swap_remove(index);
        if on_glass > 0.0 {
            log.timing.add(std::time::Duration::from_secs_f64((on_glass - picked).max(0.0)));
        } else {
            log.skipped += 1;
        }
    }
}
fn time_presentation(drawable: Object, picked: std::time::Instant) {
    let picked = unsafe { CACurrentMediaTime() } - picked.elapsed().as_secs_f64();
    if let Ok(mut log) = PRESENTATIONS.lock() {
        // Handlers that never ran (a closed window) must not pile up.
        if log.pending.len() >= 16 {
            log.pending.remove(0);
        }
        log.pending.push((drawable as usize, picked));
    }
    unsafe { send1(drawable, c"addPresentedHandler:", (&raw const PRESENTED).cast_mut().cast()) };
}
/// Start timing a new session.
pub fn reset_presentations() {
    if let Ok(mut log) = PRESENTATIONS.lock() {
        log.pending.clear();
        log.timing = crate::desktop::Timing::default();
        log.skipped = 0;
    }
}
/// "present[n avg max at] present_skipped=N" for the session log.
pub fn presentations(start: std::time::Instant) -> String {
    PRESENTATIONS.lock().map_or_else(
        |_| String::new(),
        |log| format!("present[{}] present_skipped={}", log.timing.summary_from(start), log.skipped),
    )
}

// minifb's command queue (a global in its Cocoa backend).
unsafe extern "C" {
    static g_command_queue: Object;
}
thread_local! {
    /// minifb's view delegate while one of its draws is captured.
    static CAPTURE_ORIGINAL: std::cell::Cell<Object> = const { std::cell::Cell::new(std::ptr::null_mut()) };
    static CAPTURED: std::cell::RefCell<Option<(usize, usize, Vec<u32>)>> = const { std::cell::RefCell::new(None) };
}
extern "C" fn capture_draw(_: Object, _: Object, view: Object) {
    let original = CAPTURE_ORIGINAL.with(std::cell::Cell::get);
    unsafe {
        // minifb draws and presents as usual...
        send1(original, c"drawInMTKView:", view);
        // ...then the same drawable is copied back on minifb's own queue,
        // so the copy runs after its render pass.
        let drawable = send(view, c"currentDrawable");
        if drawable.is_null() || g_command_queue.is_null() {
            return;
        }
        let texture = send(drawable, c"texture");
        let (width, height) = (send_usize(texture, c"width"), send_usize(texture, c"height"));
        if width == 0 || height == 0 {
            return;
        }
        let new_buffer: unsafe extern "C" fn(Object, Object, usize, usize) -> Object = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let buffer = new_buffer(send(view, c"device"), selector(c"newBufferWithLength:options:"), width * height * 4, 0);
        if buffer.is_null() {
            return;
        }
        let command = send(g_command_queue, c"commandBuffer");
        let blit = send(command, c"blitCommandEncoder");
        let copy: unsafe extern "C" fn(Object, Object, Object, usize, usize, Triple, Triple, Object, usize, usize, usize) =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        copy(
            blit,
            selector(c"copyFromTexture:sourceSlice:sourceLevel:sourceOrigin:sourceSize:toBuffer:destinationOffset:destinationBytesPerRow:destinationBytesPerImage:"),
            texture,
            0,
            0,
            Triple([0, 0, 0]),
            Triple([width, height, 1]),
            buffer,
            0,
            width * 4,
            width * height * 4,
        );
        send(blit, c"endEncoding");
        send(command, c"commit");
        send(command, c"waitUntilCompleted");
        let contents = send(buffer, c"contents") as *const u32;
        if !contents.is_null() {
            let pixels = std::slice::from_raw_parts(contents, width * height).to_vec();
            CAPTURED.with(|captured| *captured.borrow_mut() = Some((width, height, pixels)));
        }
        send(buffer, c"release");
    }
}
/// Draw `view` once through minifb's own delegate (its upload path, the
/// fallback when `Renderer` is not used) and copy what it presented back:
/// (width, height, 0xAARRGGBB pixels). PCOIP_PRESENT_CHECK for that path.
pub fn capture_minifb_draw(view: Object) -> Option<(usize, usize, Vec<u32>)> {
    unsafe {
        let original = send(view, c"delegate");
        if original.is_null() {
            return None;
        }
        static CLASS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let class = *CLASS.get_or_init(|| {
            let class = objc_allocateClassPair(objc_getClass(c"NSObject".as_ptr()), c"RustPCoIPCaptureDelegate".as_ptr(), 0);
            class_addMethod(class, selector(c"drawInMTKView:"), capture_draw as *const c_void, c"v@:@".as_ptr());
            class_addMethod(class, selector(c"mtkView:drawableSizeWillChange:"), size_will_change as *const c_void, c"v@:@{CGSize=dd}".as_ptr());
            objc_registerClassPair(class);
            class as usize
        }) as Object;
        let pool = objc_autoreleasePoolPush();
        set_bool(view, c"setFramebufferOnly:", false);
        let proxy = send(send(class, c"alloc"), c"init");
        CAPTURE_ORIGINAL.with(|cell| cell.set(original));
        CAPTURED.with(|captured| *captured.borrow_mut() = None);
        send1(view, c"setDelegate:", proxy);
        send(view, c"draw");
        send1(view, c"setDelegate:", original);
        send(proxy, c"release");
        objc_autoreleasePoolPop(pool);
        CAPTURED.with(|captured| captured.borrow_mut().take())
    }
}
impl Drop for Renderer {
    fn drop(&mut self) {
        self.wait_all();
        unsafe {
            if !self.view.is_null() {
                send1(self.view, c"setDelegate:", std::ptr::null_mut());
            }
            for (texture, ..) in self.uploads {
                if !texture.is_null() {
                    send(texture, c"release");
                }
            }
            for object in [self.delegate, self.queue, self.pixels_pipeline, self.ycbcr_pipeline, self.device] {
                if !object.is_null() {
                    send(object, c"release");
                }
            }
            if !self.cache.is_null() {
                CFRelease(self.cache);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cas_sharpens_upscaled_edges_and_preserves_flat_regions() {
        let Some(mut renderer) = Renderer::headless() else {
            return;
        };
        // 16x16 frame: left half dark grey (0x40), right half light grey (0xc0),
        // with a 1-pixel softened transition column in the middle.
        let (w, h) = (16, 16);
        let mut pixels = vec![0u32; w * h];
        for y in 0..h {
            for x in 0..w {
                let v: u32 = if x < 7 {
                    0x40
                } else if x == 7 {
                    0x60
                } else if x == 8 {
                    0xa0
                } else {
                    0xc0
                };
                pixels[y * w + x] = (v << 16) | (v << 8) | v;
            }
        }
        let frame = Frame { width: w, height: h, pixels, surface: None };
        let soft = renderer
            .render(&frame, Draw { changed: true, sharpness: 0.0, ..Default::default() }, 32, 32)
            .expect("render with sharpness=0");
        let sharp = renderer
            .render(&frame, Draw { changed: false, sharpness: 0.7, ..Default::default() }, 32, 32)
            .expect("render with sharpness=0.7");

        // Flat regions away from the edge must stay identical.
        assert_eq!(soft[8 * 32 + 2] & 0xff, sharp[8 * 32 + 2] & 0xff);
        assert_eq!(soft[8 * 32 + 29] & 0xff, sharp[8 * 32 + 29] & 0xff);

        // Across the upscaled transition at row 8, CAS should increase peak local gradient.
        let max_grad = |buf: &[u32]| {
            (10..22)
                .map(|x| {
                    let a = (buf[8 * 32 + x] & 0xff) as i32;
                    let b = (buf[8 * 32 + x + 1] & 0xff) as i32;
                    (b - a).abs()
                })
                .max()
                .unwrap_or(0)
        };
        assert!(
            max_grad(&sharp) > max_grad(&soft),
            "expected CAS to sharpen upscaled edge (soft={}, sharp={})",
            max_grad(&soft),
            max_grad(&sharp)
        );
    }
}
