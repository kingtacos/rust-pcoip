//! SCS connect tags as issued by the user's broker (captured official
//! session: 104 characters, no '=' padding). Native 0x47c80/0x48828.
use base64::{Engine, engine::general_purpose::STANDARD};
use pcoip_rs::session_identity::JanusIdentity;

fn key(fill: u8, flags: u8) -> [u8; 33] {
    let mut key = [fill; 33];
    key[32] = flags;
    key
}

#[test]
fn unpadded_session_part_keeps_first_eight_bytes() {
    // Janus magic: flags low byte & 0xc0 | high byte << 8 == 0x5a80.
    let session = [1, 2, 3, 4, 5, 6, 7, 8, 9];
    let tag = format!(
        "SCS1{}{}{}",
        STANDARD.encode(key(0x11, 0x80)),
        STANDARD.encode(key(0x22, 0x5a)),
        STANDARD.encode(session)
    );
    assert_eq!(tag.len(), 104);
    assert!(!tag.contains('='));
    let identity = JanusIdentity::parse(&tag).unwrap();
    assert_eq!(identity.session_id, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(identity.signaling_tag.as_str(), &tag[92..104]);
    assert!(identity.janus_compatible);
    // The padded 8-byte form used by earlier synthetic peers still parses.
    let padded = format!("{}{}", &tag[..92], STANDARD.encode(&session[..8]));
    assert_eq!(
        JanusIdentity::parse(&padded).unwrap().session_id,
        identity.session_id
    );
}

/// Plain handshake (no broker session key): HELLO carries no SECURITY, the
/// VERSION reply is checked by its signatures only, and no wrapping key
/// exists. Matches the captured official HELLO to the user's 2.1 broker.
#[test]
fn plain_handshake_without_mutual_authentication() {
    use pcoip_rs::{session_handshake::PendingAuthentication, session_http::Hello};
    use sha2::{Digest, Sha256};
    let request = Hello {
        version: "1.0",
        session_id: [5; 8],
        hash_session_id: false,
        server_thumbprint: [6; 32],
        server_name: "pcoip-default-sg-sni",
        connect_tag: "session-secret",
        spi: 4096,
    };
    let (pending, hello) = PendingAuthentication::new(&request, None).unwrap();
    let text = String::from_utf8(hello.to_vec()).unwrap();
    assert!(!text.contains("<SECURITY"));
    assert!(text.ends_with("</SIGNATURE></HELLO></PCOIP>"));
    let requested = hex::encode(Sha256::digest(b"session-secret1.0"));
    let negotiated = hex::encode(Sha256::digest(b"session-secret1.01.1"));
    let version = format!(
        "<PCOIP><VERSION><NEGOTIATION requested=\"1.0\" version=\"1.1\"/><SIGNATURES><REQUESTED>{requested}</REQUESTED><NEGOTIATED>{negotiated}</NEGOTIATED></SIGNATURES></VERSION></PCOIP>"
    );
    let session = pending.finish(&version).unwrap();
    assert_eq!(session.negotiated_version, "1.1");
    assert!(session.wrapping_key.is_none());
    let (pending, _) = PendingAuthentication::new(&request, None).unwrap();
    assert!(
        pending
            .finish(&version.replace(&negotiated, &"0".repeat(64)))
            .is_err()
    );
}

/// Desktop reply framing follows native scnet_recv_pkt / tera_xml_header_get_type:
/// any "HTTP/1.x" start line containing "200", case-insensitive Content-Length,
/// other header lines ignored; anything else is reported (sanitized).
#[test]
fn desktop_reply_start_lines_match_native_acceptance() {
    use pcoip_rs::{Error, session_http};
    let body = "<PCOIP><VERSION/></PCOIP>";
    for start in [
        "HTTP/1.1 200 OK",
        "HTTP/1.0 200 OK",
        "HTTP/1.1 200",
        "HTTP/1.1 200 Ok",
        "POST /pcoip-client HTTP/1.1",
    ] {
        let wire = format!(
            "{start}\r\nServer: gateway\r\nX-Note\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let (xml, used) = session_http::decode(wire.as_bytes()).unwrap().unwrap();
        assert_eq!((xml, used), (body, wire.len()), "{start}");
    }
    let wire = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    assert!(matches!(
        session_http::decode(wire.as_bytes()),
        Err(Error::PeerReply(start)) if start == "HTTP/1.1 403 Forbidden"
    ));
}

/// After VERSION the stream is binary, but an HTTP-framed XML message (e.g. a
/// FAIL) is reported with its sanitized start instead of a framing error.
#[test]
fn xml_after_version_is_reported() {
    use pcoip_rs::{
        Error,
        session_handshake::{AuthenticatedSession, SignalingStream},
    };
    let mut stream = SignalingStream::default();
    stream
        .switch_to_binary(&AuthenticatedSession {
            negotiated_version: "2.0".into(),
            spi_preference: None,
            wrapping_key: None,
        })
        .unwrap();
    let body = "<PCOIP><FAIL code=\"7\" /></PCOIP>";
    let wire = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.push(wire.as_bytes()).unwrap();
    assert!(matches!(
        stream.next_message(),
        Err(Error::PeerReply(text)) if text.starts_with("<PCOIP><FAIL")
    ));
}

/// The Linux agent's reply template (pcoip-server 0x189cf20): HTTP/1.0, a
/// Date header, padded Content-Length. A counted trailing NUL is tolerated.
#[test]
fn agent_reply_template_is_accepted() {
    use pcoip_rs::session_http::decode;
    let body = "<PCOIP><VERSION version=\"2.0\" /></PCOIP>\0";
    let wire = format!(
        "HTTP/1.0 200 OK\r\nDate: Sat, 10 Oct 2026 22:00:00 GMT\r\nContent-Type: text/xml\r\nContent-Length: {:>4}\r\n\r\n{body}",
        body.len()
    );
    let (xml, consumed) = decode(wire.as_bytes()).unwrap().unwrap();
    assert_eq!(xml, "<PCOIP><VERSION version=\"2.0\" /></PCOIP>");
    assert_eq!(consumed, wire.len());
}

/// Agent XML replies start with `<?xml version="1.0" encoding="UTF-8" ?>`
/// (pcoip-server template strings); the declaration must not break parsing.
#[test]
fn agent_xml_declaration_is_accepted() {
    use pcoip_rs::session_http::decode;
    let body = "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<PCOIP><FAIL code=\"1\" reason=\"x\"></FAIL></PCOIP>\n";
    let wire = format!(
        "HTTP/1.0 200 OK\r\nDate: Sat, 10 Oct 2026 22:00:00 GMT\r\nContent-Type: text/xml\r\nContent-Length: {:>4}\r\n\r\n{body}",
        body.len()
    );
    assert!(decode(wire.as_bytes()).unwrap().is_some());
}

/// SPI preference order from native version_neg_trusted (0x13d724): first
/// non-zero MITM HELLO spi, then the VERSION element's spi.
#[test]
fn version_spi_preference_follows_native_order() {
    use pcoip_rs::session_version::VersionReply;
    let xml = |version_spi: &str, mitm: &str| {
        format!(
            "<PCOIP><VERSION{version_spi}><NEGOTIATION requested=\"1.0\" version=\"1.1\"><MITM>{mitm}</MITM></NEGOTIATION><SIGNATURES><REQUESTED>{r}</REQUESTED><NEGOTIATED>{r}</NEGOTIATED></SIGNATURES></VERSION></PCOIP>",
            r = "00".repeat(32)
        )
    };
    let gateways = "<HELLO version=\"1.0\" name=\"a\" spi=\"0\" /><HELLO version=\"1.0\" name=\"b\" spi=\"9000\" />";
    let reply = VersionReply::parse(&xml(" spi=\"5000\"", gateways)).unwrap();
    assert_eq!(reply.spi_preference, Some(9000));
    let reply = VersionReply::parse(&xml(
        " spi=\"5000\"",
        "<HELLO version=\"1.0\" name=\"a\" />",
    ))
    .unwrap();
    assert_eq!(reply.spi_preference, Some(5000));
    let reply = VersionReply::parse(&xml("", "")).unwrap();
    assert_eq!(reply.spi_preference, None);
}
