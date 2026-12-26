//! HTTP-shaped XML exchange inside the PCoIP secure signaling channel.
//! This is separate from the broker's HTTPS endpoint.
//! Evidence: PCoIPCore ARM64 0x161ae8, 0x162500, 0x16236c, 0x142210.
use crate::{Error, Result, broker};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub struct Hello<'a> {
    pub version: &'a str,
    pub session_id: [u8; 8],
    pub hash_session_id: bool,
    pub server_thumbprint: [u8; 32],
    pub server_name: &'a str,
    pub connect_tag: &'a str,
    pub spi: u32,
}
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        result.push(DIGITS[(b >> 4) as usize] as char);
        result.push(DIGITS[(b & 15) as usize] as char);
    }
    result
}
fn wrap(body: &str) -> Result<Zeroizing<Vec<u8>>> {
    if body.len() >= 0xf74 {
        return Err(Error::Limit);
    }
    let header = format!(
        "POST /pcoip-client HTTP/1.1\r\nFrom: pcoip_client@teradici.com\r\nUser-Agent: PCoIPClient/1.0\r\nContent-Type: text/xml\r\nContent-Length: {:4}\r\n\r\n",
        body.len()
    );
    let mut out = Zeroizing::new(header.into_bytes());
    out.extend_from_slice(body.as_bytes());
    Ok(out)
}
fn hello_internal(
    request: &Hello<'_>,
    security: Option<&crate::mutual_auth::MutualAuthentication>,
) -> Result<Zeroizing<Vec<u8>>> {
    if request.version.is_empty()
        || request.version.len() > 7
        || !request
            .version
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.')
    {
        return Err(Error::Invalid("invalid session XML version"));
    }
    if request.session_id == [0; 8] || request.server_thumbprint == [0; 32] {
        return Err(Error::Invalid("missing session ID or server thumbprint"));
    }
    if request.server_name.is_empty() || request.server_name.len() > 79 {
        return Err(Error::Invalid("invalid session server name length"));
    }
    if request.spi != 0 && !(256..=0x7fffffff).contains(&request.spi) {
        return Err(Error::Invalid("invalid session SPI"));
    }
    let mut sha = Sha256::new();
    sha.update(request.connect_tag.as_bytes());
    sha.update(request.server_thumbprint);
    sha.update(request.server_name.as_bytes());
    let signature = sha.finalize();
    let (id_attribute, id) = if request.hash_session_id {
        ("sessionIDHash", hex(&Sha256::digest(request.session_id)))
    } else {
        ("sessionID", hex(&request.session_id))
    };
    let mut body = Zeroizing::new(format!(
        "<PCOIP><HELLO version=\"{}\" {}=\"{}\" spi=\"{}\"><SESSION thumbprint=\"{}\" serverName=\"{}\" /><SIGNATURE>{}</SIGNATURE></HELLO></PCOIP>",
        request.version,
        id_attribute,
        id,
        request.spi,
        hex(&request.server_thumbprint),
        broker::escape(request.server_name),
        hex(&signature)
    ));
    if let Some(authentication) = security {
        let stanza = format!(
            "<SECURITY salt=\"{}\" public_key=\"{}\" />",
            authentication.salt_base64(),
            broker::escape(&authentication.public_key_pem()?)
        );
        let position = body.len() - 16;
        body.insert_str(position, &stanza);
    }
    wrap(&body)
}
pub fn hello(request: &Hello<'_>) -> Result<Zeroizing<Vec<u8>>> {
    hello_internal(request, None)
}
pub fn hello_with_security(
    request: &Hello<'_>,
    authentication: &crate::mutual_auth::MutualAuthentication,
) -> Result<Zeroizing<Vec<u8>>> {
    hello_internal(request, Some(authentication))
}

pub fn reject() -> Result<Zeroizing<Vec<u8>>> {
    wrap("<PCOIP><REJECT /></PCOIP>")
}

/// Extract one HTTP-shaped XML stanza from a TLS stream. Return its consumed
/// length so callers can retain a coalesced binary SSIG frame for the next state.
pub fn decode(bytes: &[u8]) -> Result<Option<(&str, usize)>> {
    const MAX_HEADER: usize = 1024;
    const MAX_BODY: usize = 4096;
    let Some(header_end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        if bytes.len() > MAX_HEADER {
            return Err(Error::Limit);
        }
        return Ok(None);
    };
    if header_end + 4 > MAX_HEADER {
        return Err(Error::Limit);
    }
    let header = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| Error::Invalid("invalid session HTTP header encoding"))?;
    // Native scnet_recv_pkt 0x12bb90 accepts messages starting "POST" or
    // "HTTP" and frames by a case-insensitive Content-Length header; the
    // classifier tera_xml_header_get_type 0x161358 requires the first line
    // to start "HTTP/1." and contain "200". Other header lines are ignored.
    let mut lines = header.split('\r').map(|line| line.trim_start_matches('\n'));
    let first = lines
        .next()
        .ok_or(Error::Invalid("missing session HTTP start line"))?;
    let accepted = (first.starts_with("HTTP/1.") && first.contains("200"))
        || first.starts_with("POST /pcoip-client HTTP/1.");
    if !accepted {
        let shown: String = first
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .take(40)
            .collect();
        return Err(Error::PeerReply(shown));
    }
    let mut length = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            let text = value.trim();
            if length.is_some() || text.is_empty() || !text.bytes().all(|c| c.is_ascii_digit()) {
                return Err(Error::Invalid("ambiguous session content length"));
            }
            length = Some(text.parse::<usize>().map_err(|_| Error::Limit)?);
        }
    }
    let length = length.ok_or(Error::Invalid("missing session content length"))?;
    if length == 0 || length > MAX_BODY {
        return Err(Error::Limit);
    }
    let end = header_end + 4 + length;
    if bytes.len() < end {
        return Ok(None);
    }
    // The native client parses the body as a C string, so a terminating NUL
    // counted in Content-Length (and anything after it) is not XML.
    let body = &bytes[header_end + 4..end];
    let body = &body[..body.iter().position(|&b| b == 0).unwrap_or(body.len())];
    let xml =
        std::str::from_utf8(body).map_err(|_| Error::Invalid("invalid session XML encoding"))?;
    let document = roxmltree::Document::parse(xml)?;
    if !document.root_element().has_tag_name("PCOIP") {
        return Err(Error::Invalid("unexpected session XML envelope"));
    }
    Ok(Some((xml, end)))
}
