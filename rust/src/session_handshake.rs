//! Authentication boundary between broker allocation and binary SSIG negotiation.
//! Socket certificate verification must precede this exchange.
use crate::{
    Error, Result, mutual_auth::MutualAuthentication, session_http, session_version::VersionReply,
};
use zeroize::Zeroizing;

pub struct PendingAuthentication {
    /// None: plain HELLO without SECURITY, as the official client sends when
    /// no broker session key created a MutualAuthentication (connect client
    /// 0x13d2e8 branches on PRI+0x868; set by 0x133304 only for a non-empty
    /// key). The captured official HELLO to the user's 2.1 broker had none.
    authentication: Option<MutualAuthentication>,
    session_id: [u8; 8],
    connect_tag: Zeroizing<String>,
    offered_version: String,
}
pub struct AuthenticatedSession {
    pub negotiated_version: String,
    /// Peer/gateway SPI preference from VERSION, used for the PSDP offer.
    pub spi_preference: Option<u32>,
    /// Mutual-authentication key wrapping PSDP data keys; None on the plain
    /// path, where keys travel XOR-masked with the tag keys only.
    pub wrapping_key: Option<Zeroizing<[u8; 32]>>,
}
impl PendingAuthentication {
    pub fn new(
        request: &session_http::Hello<'_>,
        authentication: Option<MutualAuthentication>,
    ) -> Result<(Self, Zeroizing<Vec<u8>>)> {
        let hello = match &authentication {
            Some(authentication) => session_http::hello_with_security(request, authentication)?,
            None => session_http::hello(request)?,
        };
        Ok((
            Self {
                authentication,
                session_id: request.session_id,
                connect_tag: Zeroizing::new(request.connect_tag.to_owned()),
                offered_version: request.version.to_owned(),
            },
            hello,
        ))
    }
    /// Consuming the pending state prevents retrying a failed authentication or
    /// exposing the wrapping key before VERSION and SECURITY are both verified.
    pub fn finish(self, xml: &str) -> Result<AuthenticatedSession> {
        let Some(authentication) = self.authentication else {
            // Plain VERSION: only its signatures authenticate the peer
            // (tera_xml_validate_version 0x162e18).
            let reply = VersionReply::parse_legacy(xml)?;
            reply.verify(&self.connect_tag, &self.offered_version)?;
            return Ok(AuthenticatedSession {
                negotiated_version: reply.negotiated,
                spi_preference: reply.spi_preference,
                wrapping_key: None,
            });
        };
        let reply = VersionReply::parse(xml)?;
        reply.verify(&self.connect_tag, &self.offered_version)?;
        let security = reply
            .security
            .as_ref()
            .ok_or(Error::Invalid("missing mutual authentication SECURITY"))?;
        let wrapping_key = authentication.verify_peer(
            &security.public_key,
            &security.salt,
            &self.session_id,
            &security.signed_nonce,
        )?;
        Ok(AuthenticatedSession {
            negotiated_version: reply.negotiated,
            spi_preference: reply.spi_preference,
            wrapping_key: Some(wrapping_key),
        })
    }
}

/// Incremental signaling stream, preserving bytes across the XML/binary switch.
/// It exposes one bounded message at a time, including coalesced TLS reads.
#[derive(Default)]
pub struct SignalingStream {
    pending: Zeroizing<Vec<u8>>,
    binary: bool,
    failed: bool,
}
impl SignalingStream {
    pub fn push(&mut self, bytes: &[u8]) -> Result<()> {
        if self.failed {
            return Err(Error::Invalid("signaling stream failed"));
        }
        if self.pending.len().saturating_add(bytes.len()) > 16384 {
            self.failed = true;
            self.pending.clear();
            return Err(Error::Limit);
        }
        self.pending.extend_from_slice(bytes);
        Ok(())
    }
    pub fn next_message(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if self.failed {
            return Err(Error::Invalid("signaling stream failed"));
        }
        // Native scnet_recv_pkt (0x12bb90) classifies every message by its
        // first bytes; an HTTP/POST message after VERSION carries XML such as
        // <PCOIP><FAIL ...>. Report it (sanitized) instead of a framing error.
        if self.binary && (self.pending.starts_with(b"HTTP") || self.pending.starts_with(b"POST")) {
            return match session_http::decode(&self.pending) {
                Ok(None) => Ok(None),
                Ok(Some((xml, _))) => {
                    let shown: String = xml
                        .chars()
                        .filter(|c| c.is_ascii_graphic() || *c == ' ')
                        .take(40)
                        .collect();
                    self.failed = true;
                    self.pending.clear();
                    Err(Error::PeerReply(shown))
                }
                Err(error) => {
                    self.failed = true;
                    self.pending.clear();
                    Err(error)
                }
            };
        }
        let parsed = if self.binary {
            crate::secure_frame::decode(&self.pending)
                .map(|value| value.map(|(body, n)| (Zeroizing::new(body.to_vec()), n)))
        } else {
            session_http::decode(&self.pending)
                .map(|value| value.map(|(body, n)| (Zeroizing::new(body.as_bytes().to_vec()), n)))
        };
        match parsed {
            Ok(Some((body, consumed))) => {
                self.pending.drain(..consumed);
                Ok(Some(body))
            }
            Ok(None) => Ok(None),
            Err(error) => {
                self.failed = true;
                self.pending.clear();
                Err(error)
            }
        }
    }
    /// Call only after successfully authenticating the XML VERSION reply.
    pub fn switch_to_binary(&mut self, _session: &AuthenticatedSession) -> Result<()> {
        if self.failed || self.binary {
            return Err(Error::Invalid("invalid signaling state transition"));
        }
        self.binary = true;
        Ok(())
    }
}
