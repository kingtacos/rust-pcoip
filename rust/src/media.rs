//! Modern video and KMP PSDP media capabilities recovered from the ARM64 core.
//! Video JSON remains caller-supplied until decoder capabilities are validated.
use crate::{Error, Result, tlv};

pub struct CodecCapability<'a> {
    /// Opaque wire bytes. Do not infer byte order from a host-endian FourCC integer.
    pub identifier: [u8; 4],
    pub parameters: &'a [u8],
}
pub fn modern_video(codecs: &[CodecCapability<'_>], flags: [u8; 2]) -> Result<Vec<u8>> {
    if codecs.is_empty() || codecs.len() > 16 {
        return Err(Error::Invalid("invalid video codec count"));
    }
    let mut output = Vec::new();
    tlv::write_u32(&mut output, u32::from_be_bytes(*b"mtyp"), 2)?;
    tlv::write_u32(&mut output, u32::from_be_bytes(*b"menb"), 1)?;
    tlv::write_u32(&mut output, u32::from_be_bytes(*b"menc"), 3)?;
    let identifiers: Vec<u8> = codecs.iter().flat_map(|codec| codec.identifier).collect();
    tlv::write(&mut output, u32::from_be_bytes(*b"ticl"), &identifiers)?;
    for (index, codec) in codecs.iter().enumerate() {
        if codec.parameters.is_empty() || codec.parameters.len() > 512 {
            return Err(Error::Invalid("invalid codec parameter length"));
        }
        let tag = u32::from_be_bytes(*b"icp0") + index as u32;
        tlv::write(&mut output, tag, codec.parameters)?;
    }
    tlv::write(&mut output, u32::from_be_bytes(*b"icif"), &flags[..1])?;
    tlv::write(&mut output, u32::from_be_bytes(*b"ticc"), &flags[1..])?;
    if output.len() > 4000 {
        return Err(Error::Limit);
    }
    Ok(output)
}

/// Keyboard/mouse capabilities recovered at Core 0x19fb64 and parser 0x19fe48.
/// Encoding zero is PCoIP KMP v1. `kmpa` zero means client auto-repeat.
/// Cursor formats: 0 alpha, 1 color, 2 XOR, 3 compressed-alpha,
/// 4 compressed-color, 5 compressed-XOR; these are unrelated to input modes.
pub fn keyboard_mouse(cursor_formats: &[u8]) -> Result<Vec<u8>> {
    keyboard_mouse_with_numpad(cursor_formats, false)
}
/// Offer the separate numpad flag only when the event encoder implements it.
pub fn keyboard_mouse_with_numpad(cursor_formats: &[u8], numpad_flag: bool) -> Result<Vec<u8>> {
    if cursor_formats.len() > 6 {
        return Err(Error::Invalid("invalid cursor capability count"));
    }
    let mut seen = 0u8;
    for &mode in cursor_formats {
        if mode > 5 || seen & (1 << mode) != 0 {
            return Err(Error::Invalid("invalid or duplicate cursor format"));
        }
        seen |= 1 << mode;
    }
    let mut out = Vec::new();
    tlv::write_u32(&mut out, u32::from_be_bytes(*b"mtyp"), 4)?;
    tlv::write_u32(&mut out, u32::from_be_bytes(*b"menb"), 1)?;
    tlv::write_u32(&mut out, u32::from_be_bytes(*b"menc"), 0)?;
    tlv::write(&mut out, u32::from_be_bytes(*b"kmpa"), &[0])?;
    // The native encoder enumerates enabled modes in ascending order.
    let formats: Vec<u8> = (0..6).filter(|mode| seen & (1 << mode) != 0).collect();
    if !formats.is_empty() {
        tlv::write(&mut out, u32::from_be_bytes(*b"kmpb"), &formats)?;
    }
    if numpad_flag {
        tlv::write_u32(&mut out, u32::from_be_bytes(*b"kmpn"), 1)?;
    }
    Ok(out)
}

/// Encode the currently implemented video/input subset. Other media types are
/// omitted rather than advertised as implemented. Codec JSON is supplied by the
/// caller because decoder capabilities must be established on the target Mac.
pub fn video_and_input(codecs: &[CodecCapability<'_>], flags: [u8; 2]) -> Result<Vec<u8>> {
    let mut out = modern_video(codecs, flags)?;
    out.extend(keyboard_mouse(&[])?);
    if out.len() > 4000 {
        return Err(Error::Limit);
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
pub struct VideoInputAnswer {
    pub codecs: Vec<NegotiatedCodec>,
    pub codec_id_field: u8,
    pub simultaneous_codecs: u8,
    pub keyboard_mouse_enabled: bool,
    pub client_auto_repeat: bool,
    pub numpad_flag: bool,
    pub unicode_keys: bool,
    pub horizontal_scroll: bool,
    /// Unified input APDU (`kmpd`). Enabled by the captured server; the input
    /// encoder still sends legacy records until Phase 4a item 6.
    pub unified_input: bool,
    pub cursor_formats: Vec<u8>,
    /// Other answered KMP capabilities (parser 0x19fe48).
    pub kmp: KmpFeatures,
    /// Selected video encodings in answer order (`menc`); 3 is pcoip_video_4.
    pub video_encodings: Vec<u32>,
    /// Capabilities of an answered pcoip_video_3 (`menc=2`), if any.
    pub legacy_video: Option<LegacyVideo>,
    /// Media types the answer enabled (`menb` nonzero), in answer order.
    pub enabled_media: Vec<u32>,
    /// Audio encodings the answer kept (`menc` under `mtyp=1`; 6 is Opus).
    pub audio_encodings: Vec<u32>,
}
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KmpFeatures {
    pub pointer_caches: Option<u32>,
    pub pointer_cache_size: Option<u32>,
    pub pointer_max_size: Option<(u16, u16)>,
    pub multiple_locale: bool,
    pub relative_mouse: bool,
    pub touch_input: bool,
    pub hid_over_ip: bool,
    pub floor_control: bool,
    pub pointer_fadeout: bool,
    pub mouse_speed_update: bool,
    /// `kmpr`: offered and answered natively, but not parsed by 0x19fe48.
    pub kmpr: bool,
}
/// pcoip_video_3 capabilities kept by the captured server alongside H.264.
/// `vidh` enables SACK-driven retransmit requests and a nonzero `viCA` enables
/// user extended imaging configuration (`tera_mgmt_img_open` 0x10a460).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LegacyVideo {
    pub sack: bool,
    pub image_cache: u32,
}
#[derive(Debug, PartialEq, Eq)]
pub struct NegotiatedCodec {
    pub identifier: [u8; 4],
    /// Server capability bytes are opaque until the decoder matches them.
    pub parameters: Vec<u8>,
}

/// Parse supported video/input capability sections from a whole PSDP body.
/// Unknown media and unknown optional fields are skipped, matching native
/// extensibility. Duplicate critical fields and inconsistent codec indices fail.
pub fn parse_video_input_answer(bytes: &[u8]) -> Result<VideoInputAnswer> {
    if bytes.len() > 4000 {
        return Err(Error::Limit);
    }
    let mut result = VideoInputAnswer {
        codecs: Vec::new(),
        codec_id_field: 0,
        simultaneous_codecs: 0,
        keyboard_mouse_enabled: false,
        client_auto_repeat: false,
        numpad_flag: false,
        unicode_keys: false,
        horizontal_scroll: false,
        unified_input: false,
        cursor_formats: Vec::new(),
        kmp: KmpFeatures::default(),
        video_encodings: Vec::new(),
        legacy_video: None,
        enabled_media: Vec::new(),
        audio_encodings: Vec::new(),
    };
    let mut media_type = None;
    let mut enabled = None;
    let mut encoding = None;
    let mut video_seen = false;
    let mut input_seen = false;
    let mut critical = std::collections::BTreeSet::new();
    let mut parameters: [Option<Vec<u8>>; 16] = std::array::from_fn(|_| None);
    let mut reader = tlv::Reader::new(bytes)?;
    while let Some(field) = reader.read()? {
        let name = field.tag.to_be_bytes();
        if &name == b"mtyp" {
            let value = field.u32()?;
            if value == 2 {
                if video_seen {
                    return Err(Error::Invalid("duplicate video media"));
                }
                video_seen = true;
            }
            if value == 4 {
                if input_seen {
                    return Err(Error::Invalid("duplicate input media"));
                }
                input_seen = true;
            }
            media_type = Some(value);
            enabled = None;
            encoding = None;
            critical.clear();
            continue;
        }
        if &name == b"menb" && field.u32()? != 0 {
            if let Some(media) = media_type
                && !result.enabled_media.contains(&media)
            {
                result.enabled_media.push(media);
            }
        }
        if media_type == Some(1) && &name == b"menc" {
            result.audio_encodings.push(field.u32()?);
        }
        if !matches!(media_type, Some(2 | 4)) {
            continue;
        }
        if &name == b"menb" {
            if enabled.is_some() {
                return Err(Error::Invalid("duplicate media enable"));
            }
            let value = field.u32()?;
            if value > 1 {
                return Err(Error::Invalid("invalid media enable"));
            }
            enabled = Some(value == 1);
            continue;
        }
        if &name == b"menc" {
            if enabled != Some(true) {
                return Err(Error::Invalid("encoding in disabled media"));
            }
            let value = field.u32()?;
            if media_type == Some(2) {
                // The captured server answered pcoip_video_3 and _4 together.
                if value > 3 || result.video_encodings.contains(&value) {
                    return Err(Error::Invalid("invalid selected video encoding"));
                }
                result.video_encodings.push(value);
                if value == 2 {
                    result.legacy_video = Some(LegacyVideo::default());
                }
            } else {
                if encoding.is_some() {
                    return Err(Error::Invalid("multiple selected media encodings"));
                }
                if value != 0 {
                    return Err(Error::Invalid("unsupported selected media encoding"));
                }
                result.keyboard_mouse_enabled = true;
            }
            encoding = Some(value);
            critical.clear();
            continue;
        }
        if media_type == Some(2) && encoding == Some(2) {
            let legacy = result.legacy_video.as_mut().expect("set at menc 2");
            match &name {
                b"vidh" => legacy.sack = field.u32()? != 0,
                b"viCA" => legacy.image_cache = field.u32()?,
                _ => (),
            }
            continue;
        }
        if media_type == Some(2) && encoding != Some(3) {
            continue;
        }
        if media_type == Some(4) {
            let flag = |field: &tlv::Field<'_>| -> Result<bool> { Ok(field.u32()? & 255 != 0) };
            let handled = match &name {
                b"kmpc" => {
                    result.kmp.pointer_caches = Some(field.u32()?);
                    true
                }
                b"kmpx" => {
                    result.kmp.pointer_cache_size = Some(field.u32()?);
                    true
                }
                b"kmps" => {
                    let size = field.u32()?;
                    result.kmp.pointer_max_size = Some(((size >> 16) as u16, size as u16));
                    true
                }
                b"kmpl" => {
                    result.kmp.multiple_locale = flag(&field)?;
                    true
                }
                b"kmpR" => {
                    result.kmp.relative_mouse = flag(&field)?;
                    true
                }
                b"kmpt" => {
                    result.kmp.touch_input = flag(&field)?;
                    true
                }
                b"kmpi" => {
                    result.kmp.hid_over_ip = flag(&field)?;
                    true
                }
                b"kmpo" => {
                    result.kmp.floor_control = flag(&field)?;
                    true
                }
                b"kmpf" => {
                    result.kmp.pointer_fadeout = flag(&field)?;
                    true
                }
                b"kmpm" => {
                    result.kmp.mouse_speed_update = flag(&field)?;
                    true
                }
                b"kmpr" => {
                    result.kmp.kmpr = flag(&field)?;
                    true
                }
                _ => false,
            };
            if handled {
                if encoding.is_none() {
                    return Err(Error::Invalid("capability precedes media encoding"));
                }
                continue;
            }
        }
        let video_field = &name == b"ticl"
            || &name == b"icif"
            || &name == b"ticc"
            || (&name[..3] == b"icp" && (b'0'..=b'?').contains(&name[3]));
        let input_field = matches!(
            &name,
            b"kmpa" | b"kmpb" | b"kmpn" | b"kmpu" | b"kmph" | b"kmpd"
        );
        if (media_type == Some(2) && video_field) || (media_type == Some(4) && input_field) {
            if encoding.is_none() {
                return Err(Error::Invalid("capability precedes media encoding"));
            }
            if !critical.insert(field.tag) {
                return Err(Error::Invalid("duplicate media capability"));
            }
            match &name {
                b"ticl" => {
                    if field.value.is_empty()
                        || field.value.len() > 64
                        || field.value.len() % 4 != 0
                    {
                        return Err(Error::Invalid("invalid codec list"));
                    }
                    for &identifier in field.value.as_chunks::<4>().0 {
                        if result.codecs.iter().any(|c| c.identifier == identifier) {
                            return Err(Error::Invalid("duplicate codec identifier"));
                        }
                        result.codecs.push(NegotiatedCodec {
                            identifier,
                            parameters: Vec::new(),
                        });
                    }
                }
                b"icif" | b"ticc" => {
                    let &[value] = field.value else {
                        return Err(Error::Invalid("invalid video flag length"));
                    };
                    if &name == b"icif" {
                        result.codec_id_field = value;
                    } else {
                        result.simultaneous_codecs = value;
                    }
                }
                b"kmpa" => {
                    if field.value.len() > 100 {
                        return Err(Error::Limit);
                    }
                    result.client_auto_repeat = field.value.contains(&0);
                }
                b"kmpb" => {
                    if field.value.len() > 6 || field.value.iter().any(|format| *format > 5) {
                        return Err(Error::Invalid("invalid cursor capability"));
                    }
                    for &format in field.value {
                        if result.cursor_formats.contains(&format) {
                            return Err(Error::Invalid("duplicate cursor capability"));
                        }
                        result.cursor_formats.push(format);
                    }
                }
                b"kmpn" | b"kmpu" | b"kmph" | b"kmpd" => {
                    let active = field.u32()? & 255 != 0;
                    match &name {
                        // Native stores the low byte, then the active numpad
                        // getter0x111b74 enables the flag only for byte1.
                        b"kmpn" => result.numpad_flag = field.u32()? as u8 == 1,
                        b"kmpu" => result.unicode_keys = active,
                        b"kmph" => result.horizontal_scroll = active,
                        _ => result.unified_input = active,
                    }
                }
                _ => {
                    if field.value.len() > 512 {
                        return Err(Error::Limit);
                    }
                    parameters[(name[3] - b'0') as usize] = Some(field.value.to_vec());
                }
            }
        }
    }
    for (index, value) in parameters.into_iter().enumerate() {
        if let Some(value) = value {
            let codec = result
                .codecs
                .get_mut(index)
                .ok_or(Error::Invalid("codec parameters without identifier"))?;
            codec.parameters = value;
        }
    }
    Ok(result)
}

/// Native local H.264 capabilities exactly as the official 26.05.4 client
/// offers them in `icp0`: jsoncpp styled output of its software decoder
/// capabilities (Core 0x2d4cb0) with a nested `Software` group, read from the
/// frozen official session (`tests/fixtures/native-h264-offer-icp0.json`).
/// The software decoder is FFmpeg, as in the native client (`ffmpeg_video`).
pub const H264_CAPABILITIES: &[u8] = b"{\n\t\"BitDepth\" : \n\t[\n\t\t\"8BPP\"\n\t],\n\t\"ColorSpace\" : \n\t[\n\t\t\"BT709\"\n\t],\n\t\"Scale\" : \n\t[\n\t\t\"Full\",\n\t\t\"Limited\"\n\t],\n\t\"Software\" : \n\t{\n\t\t\"BitDepth\" : \n\t\t[\n\t\t\t\"8BPP\"\n\t\t],\n\t\t\"ColorSpace\" : \n\t\t[\n\t\t\t\"BT709\"\n\t\t],\n\t\t\"Scale\" : \n\t\t[\n\t\t\t\"Full\",\n\t\t\t\"Limited\"\n\t\t],\n\t\t\"Subsampling\" : \n\t\t[\n\t\t\t\"4:4:4\",\n\t\t\t\"4:2:0\"\n\t\t]\n\t},\n\t\"Subsampling\" : \n\t[\n\t\t\"4:4:4\",\n\t\t\"4:2:0\"\n\t]\n}\n";

fn native_h264_parameters() -> Vec<u8> {
    // The native codec factory includes its C-string terminator in icpN's
    // declared length. Confirmed in the connected 26.05.4 context and offer.
    let mut parameters = H264_CAPABILITIES.to_vec();
    parameters.push(0);
    parameters
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subsampling {
    Yuv444,
    Yuv420,
}
/// Committed H.264 configuration: the intersection of our offer and the answer.
/// Range is chosen per stream by the decoder; both allowed ranges are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H264Profile {
    pub subsampling: Subsampling,
    pub full_range: bool,
    pub limited_range: bool,
}
/// Native `H264Codec::negotiateCapabilities` 0x2ca974 fixed legacy profile.
pub const LEGACY_H264_PROFILE: H264Profile = H264Profile {
    subsampling: Subsampling::Yuv444,
    full_range: true,
    limited_range: false,
};

pub fn h264_and_input(flags: [u8; 2]) -> Result<Vec<u8>> {
    let parameters = native_h264_parameters();
    video_and_input(
        &[CodecCapability {
            identifier: *b"h264",
            parameters: &parameters,
        }],
        flags,
    )
}

#[cfg(feature = "network")]
impl VideoInputAnswer {
    /// Require the answer to select H.264 with legacy input, and commit the
    /// H.264 profile as native `CapabilityMatcher` does: every required feature
    /// must intersect our offer; the first offered subsampling present wins.
    pub fn validate_h264_legacy_input(&self) -> Result<H264Profile> {
        if self.codecs.len() != 1 || self.codecs[0].identifier != *b"h264" {
            return Err(Error::Invalid(
                "server did not select supported H.264 codec",
            ));
        }
        if !self.video_encodings.is_empty() && !self.video_encodings.contains(&3) {
            return Err(Error::Invalid(
                "server did not select modern video encoding",
            ));
        }
        if !self.keyboard_mouse_enabled {
            return Err(Error::Invalid(
                "server did not select supported input format",
            ));
        }
        if self.codec_id_field > 1 || self.simultaneous_codecs > 1 {
            return Err(Error::Invalid("unsupported codec multiplexing"));
        }
        // Native H264Codec::negotiateCapabilities 0x2ca974 checks these legacy
        // markers on the declared bytes, before any terminal NUL is removed.
        let bytes = self.codecs[0].parameters.as_slice();
        if bytes.is_empty() || bytes.starts_with(b"{}") || bytes == b"null\n" {
            return Ok(LEGACY_H264_PROFILE);
        }
        // Native offers can include one terminal NUL, while retained peer
        // capability JSON can omit it. Interior or multiple NULs stay invalid.
        let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
        let parameters: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|_| Error::Invalid("invalid server H.264 capability JSON"))?;
        let values = |name: &str| -> Result<Vec<&str>> {
            let values = parameters
                .get(name)
                .and_then(serde_json::Value::as_array)
                .ok_or(Error::Invalid("missing server H.264 capability"))?;
            if values.len() > 16 || values.iter().any(|v| !v.is_string()) {
                return Err(Error::Invalid("invalid server H.264 capability"));
            }
            Ok(values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect())
        };
        let incompatible = Error::Invalid("incompatible server H.264 capability");
        if !values("BitDepth")?.contains(&"8BPP") || !values("ColorSpace")?.contains(&"BT709") {
            return Err(incompatible);
        }
        let scale = values("Scale")?;
        let (full_range, limited_range) = (scale.contains(&"Full"), scale.contains(&"Limited"));
        let subsampling = values("Subsampling")?;
        let subsampling = if subsampling.contains(&"4:4:4") {
            Subsampling::Yuv444
        } else if subsampling.contains(&"4:2:0") {
            Subsampling::Yuv420
        } else {
            return Err(incompatible);
        };
        if !full_range && !limited_range {
            return Err(incompatible);
        }
        Ok(H264Profile {
            subsampling,
            full_range,
            limited_range,
        })
    }
}

/// Canonical native media order: imaging two, display DDC three, KMP four.
/// Call only when the FCC user-zero display runtime is available.
pub fn h264_display_input(flags: [u8; 2]) -> Result<Vec<u8>> {
    h264_display_input_with_cursor(flags, &[])
}
pub fn h264_display_input_with_cursor(flags: [u8; 2], cursor_formats: &[u8]) -> Result<Vec<u8>> {
    let parameters = native_h264_parameters();
    let mut out = modern_video(
        &[CodecCapability {
            identifier: *b"h264",
            parameters: &parameters,
        }],
        flags,
    )?;
    out.extend(crate::display_topology::capability_offer()?);
    out.extend(keyboard_mouse_with_numpad(cursor_formats, true)?);
    if out.len() > 4000 {
        return Err(Error::Limit);
    }
    Ok(out)
}

/// Native `samp` (sample codec) capabilities, `icp1` of the official offer.
pub const SAMPLE_CODEC_CAPABILITIES: &[u8] =
    b"{\n\t\"exampleMaxCapValue\" : 100,\n\t\"exampleMinCapValue\" : 1.0\n}\n";
/// Native `tic2` capabilities, `icp2` of the official offer. Offered as the
/// official client does; the captured server answered H.264 only.
pub const TIC2_CODEC_CAPABILITIES: &[u8] = b"{\n\t\"BinaryFormat\" : 1008,\n\t\"CodecsHash\" : \"022a54b9d2\",\n\t\"SupportedComponents\" : \n\t{\n\t\t\"BitStream\" : \n\t\t[\n\t\t\t1006\n\t\t],\n\t\t\"ColourSpace\" : \n\t\t[\n\t\t\t1006\n\t\t],\n\t\t\"ControlStructure\" : \n\t\t[\n\t\t\t1006\n\t\t],\n\t\t\"Encoder\" : \n\t\t[\n\t\t\t1006\n\t\t],\n\t\t\"Header\" : \n\t\t[\n\t\t\t1006,\n\t\t\t1007,\n\t\t\t1008\n\t\t],\n\t\t\"TextDetect\" : \n\t\t[\n\t\t\t1006\n\t\t],\n\t\t\"Transform\" : \n\t\t[\n\t\t\t1006\n\t\t]\n\t},\n\t\"SupportedOptions\" : \n\t{\n\t\t\"ColourSpace\" : \n\t\t[\n\t\t\t\"PCoIP1\"\n\t\t],\n\t\t\"UseCoeffBias\" : \n\t\t[\n\t\t\ttrue\n\t\t]\n\t}\n}\n";

enum Value<'a> {
    U32(u32),
    Bytes(&'a [u8]),
}
fn with_nul(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.push(0);
    out
}

/// The official 26.05.4 client's complete PSDP media offer (media types 0–10),
/// field for field, from the captured offer
/// (`tests/fixtures/native-psdp-media.json`). Every value is constant.
///
/// The client offers more than it implements, by user decision: USB (0),
/// audio (1), the older video encodings 0–2 and the `samp`/`tic2` codecs,
/// virtual channels (5), UVChan (6), collaboration display (7), media 8,
/// smartcard (9) and in-session service (10). What the server answers is
/// handled separately, with stand-ins where a feature is not needed.
pub fn native_media_offer() -> Result<Vec<u8>> {
    media_offer(AudioOffer::Native)
}
/// Which audio encodings to offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioOffer {
    /// The official client's: ADPCM, L16 and Opus (the server sends Opus).
    Native,
    /// Without Opus (Sound ▸ Uncompressed Audio): the agent's ADPCM-family
    /// encoder then sends L16 (uncompressed 16-bit PCM, 48 kHz stereo) when
    /// the connection allows, ADPCM otherwise (`AdpcmEncoder::adjustQuality`;
    /// work/local-macos/audio/README.md).
    Uncompressed,
}
/// The official offer, with the audio encodings `audio` chooses.
pub fn media_offer(audio: AudioOffer) -> Result<Vec<u8>> {
    use Value::{Bytes, U32};
    let h264 = native_h264_parameters();
    let sample = with_nul(SAMPLE_CODEC_CAPABILITIES);
    let tic2 = with_nul(TIC2_CODEC_CAPABILITIES);
    #[rustfmt::skip]
    let fields: &[(&[u8; 4], Value<'_>)] = &[
        // USB
        (b"mtyp", U32(0)), (b"menb", U32(7)), (b"menc", U32(3)),
        (b"usbc", U32(1)), (b"usbs", U32(1)), (b"usba", U32(200)),
        (b"usbp", U32(2)), (b"usbb", U32(2)),
        // Audio: encodings 0–6
        (b"mtyp", U32(1)), (b"menb", U32(1)),
        (b"menc", U32(0)), (b"audy", U32(1)),
        (b"menc", U32(1)), (b"audf", Bytes(&[0])), (b"audy", U32(1)),
        (b"menc", U32(2)), (b"audf", Bytes(&[0])), (b"audi", U32(1)), (b"audy", U32(1)),
        (b"menc", U32(3)), (b"audf", Bytes(&[0])), (b"audi", U32(1)), (b"audy", U32(1)),
        (b"menc", U32(4)), (b"audf", Bytes(&[0])), (b"audy", U32(1)),
        (b"menc", U32(5)), (b"audf", Bytes(&[0])), (b"audi", U32(1)), (b"audy", U32(1)),
        (b"menc", U32(6)), (b"audf", Bytes(&[0])), (b"audi", U32(1)), (b"audy", U32(1)),
        (b"audm", U32(1)),
        // Video: pcoip_video_1..3 capabilities, then pcoip_video_4
        (b"mtyp", U32(2)), (b"menb", U32(1)),
        (b"menc", U32(0)), (b"vidv", U32(1)), (b"vidh", U32(1)), (b"vidp", U32(1)),
        (b"vidm", U32(1)), (b"vidu", U32(1)), (b"vidy", U32(1)),
        (b"menc", U32(1)), (b"vidv", U32(1)), (b"vidh", U32(1)), (b"vidp", U32(1)),
        (b"vidu", U32(1)), (b"vidy", U32(1)), (b"vidd", Bytes(&[1])),
        (b"menc", U32(2)), (b"vidv", U32(1)), (b"vidh", U32(1)), (b"vidp", U32(1)),
        (b"vidC", Bytes(&[1, 8, 4, 2, 3, 6])), (b"viCA", U32(11650)),
        (b"vidu", U32(1)), (b"vidy", U32(1)), (b"vicf", U32(1)), (b"vidd", Bytes(&[1])),
        (b"menc", U32(3)), (b"ticl", Bytes(b"h264samptic2")),
        (b"icp0", Bytes(&h264)), (b"icp1", Bytes(&sample)), (b"icp2", Bytes(&tic2)),
        (b"icif", Bytes(&[1])), (b"ticc", Bytes(&[4])),
        // DDC
        (b"mtyp", U32(3)), (b"menb", U32(1)), (b"menc", U32(0)), (b"ddce", U32(1)),
        // KMP: auto repeat, pointer formats/caches/sizes, then feature enables
        (b"mtyp", U32(4)), (b"menb", U32(1)), (b"menc", U32(0)),
        (b"kmpa", Bytes(&[0])), (b"kmpb", Bytes(&[0, 1])), (b"kmpc", U32(16)),
        (b"kmpx", U32(8192)), (b"kmps", U32(0x0080_0080)), (b"kmpl", U32(1)),
        (b"kmpu", U32(1)), (b"kmpr", U32(1)), (b"kmpR", U32(1)), (b"kmpt", U32(1)),
        (b"kmpd", U32(1)), (b"kmpi", U32(1)), (b"kmpo", U32(1)), (b"kmpn", U32(0)),
        // Virtual channels, UVChan, collaboration display, media 8, smartcard, in-session service
        (b"mtyp", U32(5)), (b"menb", U32(1)), (b"menc", U32(0)),
        (b"vchc", U32(24)), (b"vchx", U32(1)), (b"vcpp", U32(1)),
        (b"mtyp", U32(6)), (b"menb", U32(1)), (b"menc", U32(0)), (b"uvcc", U32(24)),
        (b"mtyp", U32(7)), (b"menb", U32(1)), (b"menc", U32(0)), (b"cdis", U32(1)),
        (b"mtyp", U32(8)), (b"menb", U32(1)),
        (b"mtyp", U32(9)), (b"menb", U32(1)), (b"menc", U32(0)), (b"scrd", U32(1)),
        (b"mtyp", U32(10)), (b"menb", U32(1)), (b"menc", U32(0)), (b"issr", U32(1)),
    ];
    let mut fields: Vec<&(&[u8; 4], Value<'_>)> = fields.iter().collect();
    if audio == AudioOffer::Uncompressed {
        // Drop encoding 6 (pcoip_audio_opus_48k) and its channel-mode field.
        let audio_start = fields.iter().position(|(tag, value)| *tag == b"mtyp" && matches!(value, U32(1)));
        let opus = audio_start.and_then(|start| {
            let from = start + fields[start..].iter().position(|(tag, value)| *tag == b"menc" && matches!(value, U32(6)))?;
            let to = from + fields[from..].iter().position(|(tag, _)| *tag == b"audm")?;
            Some(from..=to)
        });
        if let Some(range) = opus {
            fields.drain(range);
        }
    }
    let mut out = Vec::new();
    for (tag, value) in fields {
        let tag = u32::from_be_bytes(**tag);
        match value {
            U32(number) => tlv::write_u32(&mut out, tag, *number)?,
            Bytes(bytes) => tlv::write(&mut out, tag, bytes)?,
        }
    }
    Ok(out)
}
