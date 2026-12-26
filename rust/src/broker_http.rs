//! Broker HTTP/1.1 writer recovered from BrokerClient 0x89540.
//! Keep this separate from desktop signaling HTTP and from TLS fingerprints.
use crate::{Error, Result};
use std::{fmt::Write as _, io::Read};
use zeroize::Zeroizing;

pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

pub fn request(
    host: &str,
    log_id: Option<&str>,
    cookies: &str,
    xml: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    if host.is_empty()
        || [host, cookies, log_id.unwrap_or("")]
            .iter()
            .any(|value| value.bytes().any(|b| b < 32 || b == 127))
    {
        return Err(Error::Invalid("invalid broker HTTP request metadata"));
    }
    if xml.len() > MAX_BODY_BYTES || cookies.len() > MAX_HEADER_BYTES / 2 {
        return Err(Error::Limit);
    }
    let mut header = Zeroizing::new(format!(
        "POST /pcoip-broker/xml HTTP/1.1\r\nHost: {host}\r\n"
    ));
    if let Some(id) = log_id.filter(|id| !id.is_empty()) {
        write!(header, "Client-Log-Id: {id}\r\n").unwrap();
    }
    header.push_str(
        "Accept: text/*, application/octet-stream\r\nContent-Type: text/xml; charset=UTF-8\r\n",
    );
    if !cookies.is_empty() {
        // BrokerCookies already emits native map order by name. Sorting the
        // full name=value pairs would incorrectly place a0 before a.
        header.push_str("Cookie: ");
        header.push_str(cookies);
        header.push_str("\r\n");
    }
    write!(header, "User-Agent: Mozilla/4.0 (compatible; MSIE 6.0)\r\nContent-Length: {}\r\nConnection: Keep-Alive\r\nCache-Control: no-cache\r\n\r\n", xml.len()).unwrap();
    if header.len() > MAX_HEADER_BYTES {
        return Err(Error::Limit);
    }
    let mut bytes = Zeroizing::new(header.as_bytes().to_vec());
    bytes.extend_from_slice(xml.as_bytes());
    Ok(bytes)
}

pub struct Response {
    pub body: Zeroizing<Vec<u8>>,
    pub cookies: Vec<Zeroizing<String>>,
    pub close: bool,
}

fn line(reader: &mut impl Read, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    loop {
        let mut byte = [0];
        reader.read_exact(&mut byte)?;
        bytes.push(byte[0]);
        if bytes.len() > limit {
            return Err(Error::Limit);
        }
        if bytes.ends_with(b"\r\n") {
            let end = bytes.len() - 2;
            bytes.truncate(end);
            return Ok(bytes);
        }
        if byte[0] == b'\n' {
            return Err(Error::Invalid("malformed broker HTTP line"));
        }
    }
}

pub fn response(reader: &mut impl Read) -> Result<Response> {
    let start = line(reader, MAX_HEADER_BYTES)?;
    let status =
        std::str::from_utf8(&start).map_err(|_| Error::Invalid("invalid broker HTTP status"))?;
    let mut words = status.split(' ');
    let protocol = words.next().unwrap_or_default();
    if protocol != "HTTP/1.1" && protocol != "HTTP/1.0" {
        return Err(Error::Invalid("unsupported broker HTTP version"));
    }
    let code = words.next().unwrap_or_default();
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Invalid("invalid broker HTTP status"));
    }
    let code = code
        .parse::<u16>()
        .map_err(|_| Error::Invalid("invalid broker HTTP status"))?;
    if (300..400).contains(&code) {
        return Err(Error::Invalid("unexpected broker redirect"));
    }
    if code != 200 {
        return Err(Error::Invalid("broker returned unsuccessful HTTP status"));
    }
    let mut used = start.len() + 2;
    let mut length = None;
    let mut chunked = false;
    let mut saw_transfer_encoding = false;
    let mut cookies = Vec::new();
    let mut close = protocol == "HTTP/1.0";
    loop {
        let header = line(reader, MAX_HEADER_BYTES.saturating_sub(used))?;
        used += header.len() + 2;
        if used > MAX_HEADER_BYTES {
            return Err(Error::Limit);
        }
        if header.is_empty() {
            break;
        }
        let text = std::str::from_utf8(&header)
            .map_err(|_| Error::Invalid("invalid broker HTTP header"))?;
        let (name, raw_value) = text
            .split_once(':')
            .ok_or(Error::Invalid("malformed broker HTTP header"))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || raw_value
                .bytes()
                .any(|b| (b < 32 && b != b'\t') || b == 127)
        {
            return Err(Error::Invalid("malformed broker HTTP header"));
        }
        let value = raw_value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Invalid("ambiguous broker HTTP length"));
            }
            let n = value.parse::<usize>().map_err(|_| Error::Limit)?;
            if n > MAX_BODY_BYTES {
                return Err(Error::Limit);
            }
            length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if saw_transfer_encoding || !value.eq_ignore_ascii_case("chunked") {
                return Err(Error::Invalid("unsupported broker transfer encoding"));
            }
            saw_transfer_encoding = true;
            chunked = true;
        } else if name.eq_ignore_ascii_case("connection") {
            close |= value
                .split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("close"));
        } else if name.eq_ignore_ascii_case("content-encoding")
            && !value.eq_ignore_ascii_case("identity")
        {
            return Err(Error::Invalid("unsupported broker content encoding"));
        } else if name.eq_ignore_ascii_case("set-cookie") {
            if cookies.len() >= 64 {
                return Err(Error::Limit);
            }
            cookies.push(Zeroizing::new(raw_value.to_owned()));
        }
    }
    if chunked && length.is_some() {
        return Err(Error::Invalid("ambiguous broker HTTP framing"));
    }
    let mut body = Zeroizing::new(Vec::new());
    if chunked {
        let mut framing_bytes = 0usize;
        loop {
            let chunk_line = line(reader, 1024)?;
            framing_bytes += chunk_line.len() + 2;
            if framing_bytes > MAX_BODY_BYTES {
                return Err(Error::Limit);
            }
            let chunk_line = std::str::from_utf8(&chunk_line)
                .map_err(|_| Error::Invalid("invalid broker chunk length"))?;
            let digits = chunk_line.split(';').next().unwrap_or_default();
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::Invalid("invalid broker chunk length"));
            }
            let size = usize::from_str_radix(digits, 16).map_err(|_| Error::Limit)?;
            if size == 0 {
                // Trailers cannot alter framing or authenticated cookie state.
                let mut trailer_bytes = 0usize;
                loop {
                    let trailer = line(reader, MAX_HEADER_BYTES.saturating_sub(trailer_bytes))?;
                    trailer_bytes += trailer.len() + 2;
                    if trailer_bytes > MAX_HEADER_BYTES {
                        return Err(Error::Limit);
                    }
                    if trailer.is_empty() {
                        break;
                    }
                    if !trailer.contains(&b':') {
                        return Err(Error::Invalid("malformed broker HTTP trailer"));
                    }
                }
                break;
            }
            let new_len = body
                .len()
                .checked_add(size)
                .filter(|n| *n <= MAX_BODY_BYTES)
                .ok_or(Error::Limit)?;
            let begin = body.len();
            body.resize(new_len, 0);
            reader.read_exact(&mut body[begin..])?;
            let mut ending = [0; 2];
            reader.read_exact(&mut ending)?;
            if ending != *b"\r\n" {
                return Err(Error::Invalid("malformed broker HTTP chunk"));
            }
        }
    } else if let Some(length) = length {
        body.resize(length, 0);
        reader.read_exact(&mut body)?;
    } else if close {
        reader
            .take(MAX_BODY_BYTES as u64 + 1)
            .read_to_end(&mut body)?;
        if body.len() > MAX_BODY_BYTES {
            return Err(Error::Limit);
        }
    } else {
        return Err(Error::Invalid("broker response lacks bounded HTTP framing"));
    }
    Ok(Response {
        body,
        cookies,
        close,
    })
}
