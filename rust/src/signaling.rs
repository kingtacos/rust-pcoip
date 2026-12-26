//! SSIG APDUs. This is the message layer; socket framing and PSDP are separate.
//! Evidence: PCoIPCore ARM64 0x13af28–0x13b870 and 0x13bbe4.
use crate::{Error, Result, tlv};
use sha2::{Digest, Sha256};

pub const SSIG: u32 = u32::from_be_bytes(*b"ssig");
pub const BYE_CAUSE: u32 = u32::from_be_bytes(*b"byec");
/// Disconnect cause 0x406 (Core cause table 0x13ac8c): "SSIG negotiation
/// complete - closing TLS connection". Sent after ACK; media continues over UDP.
pub const NEGOTIATION_COMPLETE: u32 = 0x406;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum MessageType {
    Invite = 0,
    InviteOk = 1,
    NotAcceptable = 2,
    Ack = 3,
    Bye = 4,
    ByeOk = 5,
    Ping = 6,
    Pong = 7,
}
impl TryFrom<u32> for MessageType {
    type Error = Error;
    fn try_from(v: u32) -> Result<Self> {
        match v {
            0 => Ok(Self::Invite),
            1 => Ok(Self::InviteOk),
            2 => Ok(Self::NotAcceptable),
            3 => Ok(Self::Ack),
            4 => Ok(Self::Bye),
            5 => Ok(Self::ByeOk),
            6 => Ok(Self::Ping),
            7 => Ok(Self::Pong),
            _ => Err(Error::Invalid("unknown SSIG type")),
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub kind: MessageType,
    pub disconnect_reason: Option<u32>,
    pub payload: &'a [u8],
}

pub fn encode_control(kind: MessageType, reason: Option<u32>) -> Result<Vec<u8>> {
    if matches!(
        kind,
        MessageType::Invite | MessageType::InviteOk | MessageType::NotAcceptable
    ) {
        return Err(Error::Invalid(
            "this SSIG message needs a PSDP or response body",
        ));
    }
    if kind != MessageType::Bye && reason.is_some() {
        return Err(Error::Invalid("disconnect reason on non-BYE"));
    }
    let mut out = Vec::with_capacity(24);
    tlv::write_u32(&mut out, SSIG, kind as u32)?;
    if let Some(reason) = reason {
        tlv::write_u32(&mut out, BYE_CAUSE, reason)?;
    }
    Ok(out)
}
pub fn encode_invite(psdp: &[u8]) -> Result<Vec<u8>> {
    if psdp.is_empty() {
        return Err(Error::Invalid("empty PSDP offer"));
    }
    if psdp.len() > tlv::MAX_WIRE_BYTES - 12 {
        return Err(Error::Limit);
    }
    let mut out = Vec::with_capacity(12 + psdp.len());
    tlv::write_u32(&mut out, SSIG, MessageType::Invite as u32)?;
    out.extend_from_slice(psdp);
    Ok(out)
}
pub fn decode(bytes: &[u8]) -> Result<Message<'_>> {
    let mut reader = tlv::Reader::new(bytes)?;
    let field = reader.read()?.ok_or(Error::Truncated)?;
    if field.tag != SSIG {
        return Err(Error::Invalid("missing SSIG header"));
    }
    let kind = MessageType::try_from(field.u32()?)?;
    let payload = reader.remaining();
    let mut reason = None;
    if kind == MessageType::Bye {
        while let Some(field) = reader.read()? {
            if field.tag == BYE_CAUSE {
                if reason.is_some() {
                    return Err(Error::Invalid("duplicate disconnect cause"));
                }
                reason = Some(field.u32()?);
            }
        }
        // Original treats an absent cause as zero, and accepts unknown extra fields.
        reason = Some(reason.unwrap_or(0));
    } else if matches!(
        kind,
        MessageType::Ack | MessageType::ByeOk | MessageType::Ping | MessageType::Pong
    ) && !payload.is_empty()
    {
        return Err(Error::Invalid("unexpected control message payload"));
    }
    Ok(Message {
        kind,
        disconnect_reason: reason,
        payload,
    })
}
pub fn session_id_hash(id: &[u8; 8]) -> [u8; 32] {
    Sha256::digest(id).into()
}
