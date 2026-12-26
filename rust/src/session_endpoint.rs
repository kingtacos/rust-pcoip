//! General PSDP answer fields recovered at Core ARM64 0x19e444.
//! The native client retains `cprt` but only logs the answer's `cipa` metadata;
//! use the authenticated allocated endpoint as the peer address.
use crate::{Error, Result, tlv};
use std::net::IpAddr;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct GeneralAnswer {
    pub advertised_ip: Option<IpAddr>,
    pub mac: Option<[u8; 6]>,
    pub priority: Option<u32>,
    pub udp_port: Option<u16>,
    pub data_encodings: Vec<u8>,
    pub encapsulations: Vec<u8>,
    pub mtu: Option<u32>,
    pub transport_header: Option<u8>,
    pub selective_ack: Option<u8>,
    pub session_priority: Option<u8>,
    pub packet_preferences: Vec<PacketPreference>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct PacketPreference {
    pub weight: u8,
    /// Native value zero IP, one UDP.
    pub encapsulation: u8,
    /// Native encryption identifier (0..3).
    pub encryption: u8,
}

pub fn parse_general_answer(bytes: &[u8]) -> Result<GeneralAnswer> {
    if bytes.len() > 4000 {
        return Err(Error::Limit);
    }
    let mut reader = tlv::Reader::new(bytes)?;
    let mut answer = GeneralAnswer::default();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(field) = reader.read()? {
        let tag = field.tag.to_be_bytes();
        if matches!(&tag, b"psec" | b"mtyp") {
            break;
        }
        let known = matches!(
            &tag,
            b"cipa"
                | b"cmac"
                | b"cpri"
                | b"cprt"
                | b"penc"
                | b"pcap"
                | b"pmtu"
                | b"pclr"
                | b"psak"
                | b"pspr"
                | b"pprf"
        );
        if known && !seen.insert(field.tag) {
            return Err(Error::Invalid("duplicate general answer field"));
        }
        match &tag {
            b"cipa" => {
                if field.value.is_empty() || field.value.len() > 255 {
                    return Err(Error::Invalid("invalid advertised IP length"));
                }
                let ip = std::str::from_utf8(field.value)
                    .map_err(|_| Error::Invalid("invalid advertised IP"))?;
                answer.advertised_ip = Some(
                    ip.parse()
                        .map_err(|_| Error::Invalid("invalid advertised IP"))?,
                );
            }
            b"cmac" => {
                answer.mac = Some(
                    field
                        .value
                        .try_into()
                        .map_err(|_| Error::Invalid("invalid MAC length"))?,
                )
            }
            b"cpri" => answer.priority = Some(field.u32()?),
            b"cprt" => {
                let raw: [u8; 2] = field
                    .value
                    .try_into()
                    .map_err(|_| Error::Invalid("invalid peer port length"))?;
                let port = u16::from_be_bytes(raw);
                if port == 0 {
                    return Err(Error::Invalid("invalid peer UDP port"));
                }
                answer.udp_port = Some(port);
            }
            b"penc" | b"pcap" => {
                if field.value.len() > 100 {
                    return Err(Error::Limit);
                }
                if &tag == b"penc" {
                    answer.data_encodings = field.value.to_vec();
                } else {
                    answer.encapsulations = field.value.to_vec();
                }
            }
            b"pmtu" => answer.mtu = Some(field.u32()?),
            b"pclr" | b"psak" | b"pspr" => {
                let &[value] = field.value else {
                    return Err(Error::Invalid("invalid transport option length"));
                };
                if &tag == b"pclr" {
                    answer.transport_header = Some(value);
                } else if &tag == b"psak" {
                    answer.selective_ack = Some(value);
                } else {
                    answer.session_priority = Some(value);
                }
            }
            b"pprf" => {
                let (triples, remainder) = field.value.as_chunks::<3>();
                if !remainder.is_empty() || triples.len() > 32 {
                    return Err(Error::Invalid("invalid packet preference length"));
                }
                let mut weights = std::collections::BTreeSet::new();
                for &[weight, encapsulation, encryption] in triples {
                    // Native parser discards unknown/invalid preference entries.
                    if weight == 0
                        || usize::from(weight) > triples.len()
                        || encapsulation > 1
                        || encryption > 3
                        || !weights.insert(weight)
                    {
                        continue;
                    }
                    answer.packet_preferences.push(PacketPreference {
                        weight,
                        encapsulation,
                        encryption,
                    });
                }
                answer.packet_preferences.sort_by_key(|p| p.weight);
            }
            _ => {}
        }
    }
    Ok(answer)
}

/// Native general transport fields between `cprt` and the AES key offer, in
/// the official client's order and encoding (captured offer,
/// `work/local-macos/native-offer/native-psdp-hex.json`). Values are the
/// native setting defaults read by `tera_mgmt_pcoip_data_prep_connection`
/// (0x11c85c): `pcoip.max_link_rate`, `enable_transport_hdr`,
/// `transport_session_priority`, `enable_selective_ack`,
/// `session_retry_timeout` (minutes × 60) and `session_timeout`.
/// `penc` lists both pcoip_data_1 (0) and pcoip_data_2 (1). `stag` is the
/// subsession tag, all zero for a non-collaboration client (captured).
pub fn udp_data2_transport_capabilities(mtu: u32) -> Result<Vec<u8>> {
    if !(576..=1600).contains(&mtu) {
        return Err(Error::Invalid("invalid UDP MTU"));
    }
    let tag = |name: &[u8; 4]| u32::from_be_bytes(*name);
    let mut out = Vec::new();
    tlv::write(&mut out, tag(b"penc"), &[0, 1])?;
    tlv::write(&mut out, tag(b"pcap"), &[1])?;
    tlv::write_u32(&mut out, tag(b"plnk"), 1_000_000)?;
    tlv::write_u32(&mut out, tag(b"pmtu"), mtu)?;
    tlv::write(&mut out, tag(b"pclr"), &[1])?;
    tlv::write(&mut out, tag(b"pspr"), &[4])?;
    tlv::write(&mut out, tag(b"psak"), &[1])?;
    tlv::write_u32(&mut out, tag(b"psrp"), 7200)?;
    tlv::write_u32(&mut out, tag(b"psrl"), 60)?;
    tlv::write(&mut out, tag(b"stag"), &[0; 32])?;
    Ok(out)
}

/// Offer the implemented UDP encapsulation and legacy data-header format.
/// AES-256-GCM encryption itself is composed separately (`psec`/`2key`/etc.).
pub fn udp_legacy_transport_capabilities(mtu: u32) -> Result<Vec<u8>> {
    if !(576..=1600).contains(&mtu) {
        return Err(Error::Invalid("invalid UDP MTU"));
    }
    let mut out = Vec::new();
    tlv::write(&mut out, u32::from_be_bytes(*b"penc"), &[0])?;
    tlv::write(&mut out, u32::from_be_bytes(*b"pcap"), &[1])?;
    tlv::write_u32(&mut out, u32::from_be_bytes(*b"pmtu"), mtu)?;
    // Packet preference: weight one, UDP, AES256-GCM (identifier two).
    tlv::write(&mut out, u32::from_be_bytes(*b"pprf"), &[1, 1, 2])?;
    Ok(out)
}
