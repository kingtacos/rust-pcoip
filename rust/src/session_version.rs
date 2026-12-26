//! Legacy VERSION validation. Modern SECURITY mutual authentication is separate.
//! Evidence: ARM64 Core 0x165628, 0x165dd8, 0x162e18.
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub struct Intermediary {
    pub name: String,
    pub version: String,
    /// MITM HELLO `spi` (security gateway); None when absent or zero.
    pub spi: Option<u32>,
}
pub struct PeerSecurity {
    pub salt: Zeroizing<String>,
    pub public_key: Zeroizing<String>,
    pub signed_nonce: Zeroizing<String>,
}
pub struct VersionReply {
    pub security: Option<PeerSecurity>,
    pub requested: String,
    pub negotiated: String,
    pub intermediaries: Vec<Intermediary>,
    /// Optional VERSION `spi` (native parser 0x165628 "expected (optional)
    /// spi"); non-zero values become the client's AES SPI (0x13da54, 0x19a460).
    pub spi_preference: Option<u32>,
    requested_signature: [u8; 32],
    negotiated_signature: [u8; 32],
}
fn child<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
    name: &str,
) -> Result<roxmltree::Node<'a, 'input>> {
    let mut nodes = node.children().filter(|n| n.has_tag_name(name));
    let first = nodes
        .next()
        .ok_or(Error::Invalid("missing VERSION field"))?;
    if nodes.next().is_some() {
        return Err(Error::Invalid("duplicate VERSION field"));
    }
    Ok(first)
}
fn version(text: &str) -> Result<String> {
    if text.is_empty() || text.len() > 7 || !text.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(Error::Invalid("invalid VERSION string"));
    }
    Ok(text.to_owned())
}
fn signature(node: roxmltree::Node<'_, '_>) -> Result<[u8; 32]> {
    if node.children().any(|n| n.is_element()) {
        return Err(Error::Invalid("nested VERSION signature"));
    }
    let text = node.text().unwrap_or("").trim();
    if text.len() != 64 {
        return Err(Error::Invalid("invalid VERSION signature length"));
    }
    let mut result = [0; 32];
    fn digit(b: u8) -> Result<u8> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(Error::Invalid("invalid VERSION signature encoding")),
        }
    }
    for (out, pair) in result.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *out = digit(pair[0])? * 16 + digit(pair[1])?;
    }
    Ok(result)
}
impl VersionReply {
    pub fn parse_legacy(xml: &str) -> Result<Self> {
        let reply = Self::parse(xml)?;
        if reply.security.is_some() {
            return Err(Error::Invalid(
                "modern SECURITY requires mutual-authentication verification",
            ));
        }
        Ok(reply)
    }
    pub fn parse(xml: &str) -> Result<Self> {
        if xml.len() > 4096 {
            return Err(Error::Limit);
        }
        let doc = roxmltree::Document::parse(xml)?;
        let root = doc.root_element();
        if !root.has_tag_name("PCOIP") {
            return Err(Error::Invalid("unexpected VERSION envelope"));
        }
        let body = child(root, "VERSION")?;
        let version_spi = match body.attribute("spi") {
            None => None,
            Some(text) => Some(
                text.trim()
                    .parse::<u32>()
                    .map_err(|_| Error::Invalid("invalid VERSION spi"))?,
            )
            .filter(|spi| *spi != 0),
        };
        let mut security_nodes = body.children().filter(|n| n.has_tag_name("SECURITY"));
        let security = security_nodes
            .next()
            .map(|node| -> Result<PeerSecurity> {
                let field = |name: &str| -> Result<Zeroizing<String>> {
                    let value = node
                        .attribute(name)
                        .filter(|v| !v.is_empty())
                        .ok_or(Error::Invalid("missing SECURITY attribute"))?;
                    if value.len() > 4096 {
                        return Err(Error::Limit);
                    }
                    Ok(Zeroizing::new(value.to_owned()))
                };
                Ok(PeerSecurity {
                    salt: field("salt")?,
                    public_key: field("public_key")?,
                    signed_nonce: field("signed_nonce")?,
                })
            })
            .transpose()?;
        if security_nodes.next().is_some() {
            return Err(Error::Invalid("duplicate SECURITY stanza"));
        }
        let negotiation = child(body, "NEGOTIATION")?;
        let requested = version(
            negotiation
                .attribute("requested")
                .ok_or(Error::Invalid("missing requested version"))?,
        )?;
        let negotiated = version(
            negotiation
                .attribute("version")
                .ok_or(Error::Invalid("missing negotiated version"))?,
        )?;
        let mut intermediaries = Vec::new();
        let mut mitms = negotiation.children().filter(|n| n.has_tag_name("MITM"));
        if let Some(mitm) = mitms.next() {
            if mitms.next().is_some() {
                return Err(Error::Invalid("duplicate MITM field"));
            }
            for hello in mitm.children().filter(|n| n.has_tag_name("HELLO")) {
                if intermediaries.len() == 10 {
                    return Err(Error::Limit);
                }
                let name = hello
                    .attribute("name")
                    .ok_or(Error::Invalid("missing intermediary name"))?;
                if name.is_empty() || name.len() > 79 {
                    return Err(Error::Invalid("invalid intermediary name"));
                }
                let spi = match hello.attribute("spi") {
                    None => None,
                    Some(text) => Some(
                        text.trim()
                            .parse::<u32>()
                            .map_err(|_| Error::Invalid("invalid intermediary spi"))?,
                    )
                    .filter(|spi| *spi != 0),
                };
                intermediaries.push(Intermediary {
                    spi,
                    name: name.to_owned(),
                    version: version(
                        hello
                            .attribute("version")
                            .ok_or(Error::Invalid("missing intermediary version"))?,
                    )?,
                });
            }
        }
        // Native version_neg_trusted (0x13d724): the first non-zero MITM
        // HELLO spi (a security gateway's routing SPI) takes precedence over
        // the VERSION element's own spi; the result becomes the offered 2spi.
        let spi_preference = intermediaries
            .iter()
            .find_map(|intermediary| intermediary.spi)
            .or(version_spi);
        let signatures = child(body, "SIGNATURES")?;
        Ok(Self {
            security,
            requested,
            negotiated,
            intermediaries,
            spi_preference,
            requested_signature: signature(child(signatures, "REQUESTED")?)?,
            negotiated_signature: signature(child(signatures, "NEGOTIATED")?)?,
        })
    }
    pub fn verify(&self, connect_tag: &str, offered_version: &str) -> Result<()> {
        if self.requested != offered_version || !matches!(self.negotiated.as_str(), "1.0" | "1.1") {
            return Err(Error::Invalid("unsupported or mismatched session version"));
        }
        let digest = |negotiated: bool| -> [u8; 32] {
            let mut sha = Sha256::new();
            sha.update(connect_tag.as_bytes());
            sha.update(self.requested.as_bytes());
            if negotiated {
                sha.update(self.negotiated.as_bytes());
            }
            for intermediary in &self.intermediaries {
                sha.update(intermediary.name.as_bytes());
                sha.update(intermediary.version.as_bytes());
            }
            sha.finalize().into()
        };
        // Compare both complete hashes without a per-byte early exit.
        let requested = digest(false);
        let negotiated = digest(true);
        let difference = requested
            .iter()
            .zip(self.requested_signature)
            .chain(negotiated.iter().zip(self.negotiated_signature))
            .fold(0u8, |difference, (a, b)| difference | (a ^ b));
        if difference != 0 {
            return Err(Error::Crypto);
        }
        Ok(())
    }
}
