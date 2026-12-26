//! DDC display setup recovered from ARM64 0xce02c, 0xcdcf4, 0xcdd04.
//! These APDUs use FCC user zero, not the KMP HDC subchannel.
use crate::{Error, Result, tlv};
pub const FCC_USER: u8 = 0;
pub const PORT_COUNT: u8 = 4;

/// One virtual digital monitor, preferred 1920x1080 at 60 Hz, EDID 1.4.
/// This is a newly generated standards-based EDID, not a physical monitor's identity.
pub fn single_1080p_edid() -> [u8; 128] {
    edid_for_port(0)
}
/// The generated EDID for a display port: identical apart from the serial
/// number (port + 1), so the agent sees distinct monitors.
pub fn edid_for_port(port: u8) -> [u8; 128] {
    let serial = u32::from(port) + 1;
    let mut out = [0u8; 128];
    out[..8].copy_from_slice(&[0, 255, 255, 255, 255, 255, 255, 0]);
    out[8..10].copy_from_slice(&0x4a74u16.to_be_bytes()); // RST
    out[10..12].copy_from_slice(&1u16.to_le_bytes());
    out[12..16].copy_from_slice(&serial.to_le_bytes());
    out[16..25].copy_from_slice(&[1, 36, 1, 4, 0x80, 51, 29, 120, 0x0a]);
    // No standard timings; the detailed preferred timing below is authoritative.
    out[38..54].fill(1);
    out[54..72].copy_from_slice(&[
        0x02, 0x3a, 0x80, 0x18, 0x71, 0x38, 0x2d, 0x40, 0x58, 0x2c, 0x45, 0, 0xfe, 0x1f, 0x11, 0,
        0, 0x1e,
    ]);
    out[72..77].copy_from_slice(&[0, 0, 0, 0xfc, 0]);
    out[77..90].copy_from_slice(b"Rust PCoIP\n  ");
    out[90..95].copy_from_slice(&[0, 0, 0, 0xff, 0]);
    out[95..108].copy_from_slice(format!("{serial:08}\n    ").as_bytes());
    out[108..126].copy_from_slice(&[
        0, 0, 0, 0xfd, 0, 60, 60, 67, 67, 17, 0, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    ]);
    out[127] = 0u8.wrapping_sub(
        out[..127]
            .iter()
            .fold(0u8, |sum, &value| sum.wrapping_add(value)),
    );
    out
}
fn check_port(port: u8) -> Result<()> {
    if port >= PORT_COUNT {
        return Err(Error::Invalid("unsupported display port"));
    }
    Ok(())
}
pub fn edid_apdu(port: u8, edid: &[u8]) -> Result<[u8; 264]> {
    check_port(port)?;
    if !matches!(edid.len(), 128 | 256)
        || edid[..8] != [0, 255, 255, 255, 255, 255, 255, 0]
        || usize::from(edid[126]) + 1 != edid.len() / 128
    {
        return Err(Error::Invalid("invalid EDID structure"));
    }
    for block in edid.as_chunks::<128>().0 {
        if block.iter().fold(0u8, |sum, &v| sum.wrapping_add(v)) != 0 {
            return Err(Error::Invalid("invalid EDID checksum"));
        }
    }
    let mut out = [0; 264];
    out[..4].copy_from_slice(&2u32.to_be_bytes());
    out[4..4 + edid.len()].copy_from_slice(edid);
    out[260] = port;
    Ok(out)
}
pub fn hotplug_apdu(port: u8, connected: bool) -> Result<[u8; 12]> {
    check_port(port)?;
    let mut out = [0; 12];
    // Native encoder only swaps the APDU type. State is host-endian on ARM64.
    out[4..8].copy_from_slice(&u32::from(connected).to_le_bytes());
    out[8] = port;
    Ok(out)
}
pub fn single_1080p_startup() -> Result<Vec<Vec<u8>>> {
    connect_ports(0, 1)
}
/// EDID then hotplug-connected for ports `from..to` (DDC startup and
/// displays added mid-session).
pub fn connect_ports(from: u8, to: u8) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for port in from..to {
        out.push(edid_apdu(port, &edid_for_port(port))?.to_vec());
        out.push(hotplug_apdu(port, true)?.to_vec());
    }
    Ok(out)
}
/// Hotplug-disconnected for ports `from..to` (displays removed mid-session).
pub fn disconnect_ports(from: u8, to: u8) -> Result<Vec<Vec<u8>>> {
    (from..to)
        .map(|port| Ok(hotplug_apdu(port, false)?.to_vec()))
        .collect()
}
/// Advertise only after the FCC DDC runtime is available. Native DDC encoding
/// zero and ddce=1 are initialized at 0xcd8c0 and encoded at 0x19ccd8.
pub fn capability_offer() -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for (tag, value) in [(b"mtyp", 3), (b"menb", 1), (b"menc", 0), (b"ddce", 1)] {
        tlv::write_u32(&mut out, u32::from_be_bytes(*tag), value)?;
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DdcAnswer {
    pub enabled: bool,
    pub encoding: Option<u32>,
    /// `ddce` controls asynchronous EDID updates, not DDCCI command support.
    pub asynchronous_edid: bool,
}
pub fn parse_ddc_answer(bytes: &[u8]) -> Result<Option<DdcAnswer>> {
    if bytes.len() > 4000 {
        return Err(Error::Limit);
    }
    let mut reader = tlv::Reader::new(bytes)?;
    let mut selected = false;
    let mut found = None;
    let mut enable_seen = false;
    let mut asynchronous_seen = false;
    while let Some(field) = reader.read()? {
        let tag = field.tag.to_be_bytes();
        if &tag == b"mtyp" {
            selected = field.u32()? == 3;
            if selected {
                if found.is_some() {
                    return Err(Error::Invalid("duplicate DDC media"));
                }
                found = Some(DdcAnswer {
                    enabled: false,
                    encoding: None,
                    asynchronous_edid: false,
                });
            }
            continue;
        }
        if !selected {
            continue;
        }
        let answer = found.as_mut().unwrap();
        match &tag {
            b"menb" => {
                if enable_seen {
                    return Err(Error::Invalid("duplicate DDC media enable"));
                }
                let enabled = field.u32()?;
                if enabled > 1 {
                    return Err(Error::Invalid("invalid DDC media enable"));
                }
                answer.enabled = enabled == 1;
                enable_seen = true;
            }
            b"menc" => {
                if !answer.enabled || answer.encoding.is_some() {
                    return Err(Error::Invalid("invalid DDC selected encoding"));
                }
                let encoding = field.u32()?;
                if encoding != 0 {
                    return Err(Error::Invalid("unsupported DDC encoding"));
                }
                answer.encoding = Some(encoding);
            }
            b"ddce" => {
                if answer.encoding != Some(0) || asynchronous_seen {
                    return Err(Error::Invalid("invalid DDC asynchronous EDID capability"));
                }
                answer.asynchronous_edid = field.u32()? != 0;
                asynchronous_seen = true;
            }
            _ => {}
        }
    }
    if found.is_some_and(|answer| answer.enabled && answer.encoding.is_none()) {
        return Err(Error::Invalid("missing DDC selected encoding"));
    }
    Ok(found)
}
