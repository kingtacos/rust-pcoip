//! Real loopback TLS handshakes test session-bound pinning and proof of key possession.
#![cfg(feature = "network")]
use pcoip_rs::session_tls;
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::PathBuf,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};
static COUNTER: AtomicU64 = AtomicU64::new(0);
struct Identity {
    directory: PathBuf,
    cert: Vec<u8>,
    key: Vec<u8>,
    other_key: Vec<u8>,
}
impl Identity {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "pcoip-tls-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        let run = |arguments: &[&str]| {
            let output = Command::new("openssl")
                .args(arguments)
                .current_dir(&directory)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "openssl failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        run(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
        ]);
        run(&[
            "x509", "-in", "cert.pem", "-outform", "DER", "-out", "cert.der",
        ]);
        run(&[
            "pkcs8", "-topk8", "-nocrypt", "-in", "key.pem", "-outform", "DER", "-out", "key.der",
        ]);
        run(&[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            "other.pem",
        ]);
        run(&[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            "other.pem",
            "-outform",
            "DER",
            "-out",
            "other.der",
        ]);
        Self {
            cert: fs::read(directory.join("cert.der")).unwrap(),
            key: fs::read(directory.join("key.der")).unwrap(),
            other_key: fs::read(directory.join("other.der")).unwrap(),
            directory,
        }
    }
}
impl Drop for Identity {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}
#[derive(Debug)]
struct Resolver(Arc<CertifiedKey>);
impl ResolvesServerCert for Resolver {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}
fn handshake(
    version: &'static rustls::SupportedProtocolVersion,
    bad_pin: bool,
    wrong_session: bool,
    wrong_signing_key: bool,
) {
    let identity = Identity::new();
    let session = *b"12345678";
    let mut pin = session_tls::certificate_pin(&identity.cert, &session).unwrap();
    if bad_pin {
        pin[0] ^= 1;
    }
    let key = if wrong_signing_key {
        &identity.other_key
    } else {
        &identity.key
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let signing_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone())))
        .unwrap();
    // A resolver intentionally bypasses rustls' certificate/key consistency check, so
    // the negative case presents the pinned certificate but signs with another key.
    let certified = Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(identity.cert.clone())],
        signing_key,
    ));
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver(certified)));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(config)).unwrap(), socket);
        let mut input = [0u8; 4];
        let result = stream.read_exact(&mut input).and_then(|_| {
            if input != *b"ping" {
                return Err(std::io::Error::other("invalid test request"));
            }
            stream.write_all(b"pong")?;
            stream.flush()
        });
        result.is_ok()
    });
    let result = session_tls::connect(
        address,
        "localhost",
        if wrong_session { *b"87654321" } else { session },
        pin,
        Duration::from_secs(3),
    );
    if bad_pin || wrong_session || wrong_signing_key {
        assert!(result.is_err(), "invalid peer unexpectedly authenticated");
        assert!(!server.join().unwrap());
    } else {
        let mut stream = result.unwrap();
        assert_eq!(
            session_tls::protocol_version(&stream),
            Some(version.version)
        );
        assert!(matches!(
            session_tls::cipher_suite(&stream).unwrap(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        ));
        stream.write_all(b"ping").unwrap();
        stream.flush().unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"pong");
        assert!(server.join().unwrap());
    }
}
#[test]
fn pinned_tls12_and_tls13_exchange_data() {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        handshake(version, false, false, false);
    }
}
#[test]
fn incorrect_pin_and_session_are_rejected() {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        handshake(version, true, false, false);
        handshake(version, false, true, false);
    }
}
#[test]
fn pin_does_not_bypass_handshake_signature() {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        handshake(version, false, false, true);
    }
}

#[test]
fn allocated_scs_target_completes_authenticated_version_exchange() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use p256::{PublicKey, elliptic_curve::sec1::ToEncodedPoint, pkcs8::DecodePublicKey};
    use pcoip_rs::{
        broker::{self, DesktopTarget},
        mutual_auth::{MutualAuthentication, verification_token},
        session_http, session_probe,
    };
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;
    let identity = Identity::new();
    let sid = *b"12345678";
    let pin = session_tls::certificate_pin(&identity.cert, &sid).unwrap();
    let mut first = [0u8; 33];
    let mut second = [0u8; 33];
    first[16..32].copy_from_slice(&pin[16..]);
    second[16..32].copy_from_slice(&pin[..16]);
    first[32] = 0x81;
    second[32] = 0x5a;
    let tag = format!(
        "SCS1{}{}{}",
        STANDARD.encode(first),
        STANDARD.encode(second),
        STANDARD.encode(sid)
    );
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(identity.cert.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key.clone())),
            )
            .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_tag = tag.clone();
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(config)).unwrap(), socket);
        let mut wire = Vec::new();
        let mut buffer = [0; 512];
        let xml = loop {
            if let Some((xml, _)) = session_http::decode(&wire).unwrap() {
                break xml.to_owned();
            }
            let n = stream.read(&mut buffer).unwrap();
            assert!(n > 0);
            wire.extend_from_slice(&buffer[..n]);
        };
        let document = roxmltree::Document::parse(&xml).unwrap();
        let hello = document
            .root_element()
            .children()
            .find(|n| n.has_tag_name("HELLO"))
            .unwrap();
        assert_eq!(hello.attribute("sessionID").unwrap(), hex::encode(sid));
        let security = hello
            .children()
            .find(|n| n.has_tag_name("SECURITY"))
            .unwrap();
        // XML attributes normalize PEM line breaks, just as real VERSION parsing does.
        let raw_pem = security.attribute("public_key").unwrap();
        let compact: String = raw_pem
            .trim()
            .strip_prefix("-----BEGIN PUBLIC KEY-----")
            .unwrap()
            .strip_suffix("-----END PUBLIC KEY-----")
            .unwrap()
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let client_pem =
            format!("-----BEGIN PUBLIC KEY-----\n{compact}\n-----END PUBLIC KEY-----\n");
        let client = PublicKey::from_public_key_der(&STANDARD.decode(&compact).unwrap()).unwrap();
        let client_salt: [u8; 16] = STANDARD
            .decode(security.attribute("salt").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let peer = MutualAuthentication::generate(&mut rand::rngs::OsRng, &server_tag).unwrap();
        let key = peer
            .derive_key(&client_pem, security.attribute("salt").unwrap())
            .unwrap();
        let peer_pem = peer.public_key_pem().unwrap();
        let peer_key = PublicKey::from_public_key_pem(&peer_pem).unwrap();
        let peer_salt: [u8; 16] = STANDARD
            .decode(peer.salt_base64())
            .unwrap()
            .try_into()
            .unwrap();
        let xor = std::array::from_fn(|i| client_salt[i] ^ peer_salt[i]);
        let token = verification_token(
            &key,
            &xor,
            &sid,
            client.to_encoded_point(false).as_bytes(),
            peer_key.to_encoded_point(false).as_bytes(),
        )
        .unwrap();
        let requested = hex::encode(Sha256::digest(format!("{server_tag}1.0").as_bytes()));
        let negotiated = hex::encode(Sha256::digest(format!("{server_tag}1.01.1").as_bytes()));
        let xml = format!(
            "<PCOIP><VERSION><NEGOTIATION requested=\"1.0\" version=\"1.1\"/><SIGNATURES><REQUESTED>{requested}</REQUESTED><NEGOTIATED>{negotiated}</NEGOTIATED></SIGNATURES><SECURITY salt=\"{}\" public_key=\"{}\" signed_nonce=\"{token}\"/></VERSION></PCOIP>",
            peer.salt_base64(),
            broker::escape(&peer_pem)
        );
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{xml}",
            xml.len()
        );
        for fragment in reply.as_bytes().chunks(37) {
            stream.write_all(fragment).unwrap();
            stream.flush().unwrap();
        }
        key
    });
    let target = DesktopTarget {
        ip_address: "127.0.0.1".into(),
        hostname: "localhost".into(),
        sni: "localhost".into(),
        port: address.port(),
        session_id: Zeroizing::new("broker-label-not-wire-session-id".into()),
        connect_tag: Zeroizing::new(tag),
        certificate: None,
        xml: Zeroizing::new(String::new()),
        use_broker_address: false,
    };
    let desktop = session_probe::open(&target, false, true).unwrap();
    assert_eq!(desktop.authentication.negotiated_version, "1.1");
    assert_eq!(
        **desktop.authentication.wrapping_key.as_ref().unwrap(),
        *server.join().unwrap()
    );
}

/// The user's server as captured from the official session: 2.1 broker (no
/// session key), unpadded 104-character tag, Security Gateway SNI, single-label
/// hostname. HELLO has no SECURITY; VERSION is plain with a gateway MITM entry.
#[test]
fn plain_scs_target_matches_captured_official_session() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use pcoip_rs::{broker::DesktopTarget, session_http, session_probe};
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;
    let identity = Identity::new();
    let sid = *b"12345678";
    let pin = session_tls::certificate_pin(&identity.cert, &sid).unwrap();
    let mut first = [0u8; 33];
    let mut second = [0u8; 33];
    first[16..32].copy_from_slice(&pin[16..]);
    second[16..32].copy_from_slice(&pin[..16]);
    first[32] = 0x81;
    second[32] = 0x5a;
    let mut session_part = sid.to_vec();
    session_part.push(0x5c);
    let tag = format!(
        "SCS1{}{}{}",
        STANDARD.encode(first),
        STANDARD.encode(second),
        STANDARD.encode(&session_part)
    );
    assert_eq!(tag.len(), 104);
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(identity.cert.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key.clone())),
            )
            .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_tag = tag.clone();
    let server = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(config)).unwrap(), socket);
        let mut wire = Vec::new();
        let mut buffer = [0; 512];
        let xml = loop {
            if let Some((xml, _)) = session_http::decode(&wire).unwrap() {
                break xml.to_owned();
            }
            let n = stream.read(&mut buffer).unwrap();
            assert!(n > 0);
            wire.extend_from_slice(&buffer[..n]);
        };
        let document = roxmltree::Document::parse(&xml).unwrap();
        let hello = document
            .root_element()
            .children()
            .find(|n| n.has_tag_name("HELLO"))
            .unwrap();
        assert_eq!(hello.attribute("sessionID").unwrap(), hex::encode(sid));
        assert!(hello.children().all(|n| !n.has_tag_name("SECURITY")));
        let session = hello
            .children()
            .find(|n| n.has_tag_name("SESSION"))
            .unwrap();
        assert_eq!(
            session.attribute("serverName").unwrap(),
            "pcoip-default-sg-sni"
        );
        // Native HELLO carries spi="0"; the agent would adopt a non-zero one.
        assert_eq!(hello.attribute("spi"), Some("0"));
        let mut signature = Sha256::new();
        signature.update(server_tag.as_bytes());
        signature.update(hex::decode(session.attribute("thumbprint").unwrap()).unwrap());
        signature.update(b"pcoip-default-sg-sni");
        let signed = hello
            .children()
            .find(|n| n.has_tag_name("SIGNATURE"))
            .unwrap();
        assert_eq!(signed.text().unwrap(), hex::encode(signature.finalize()));
        // Plain VERSION with a gateway intermediary (name/version hashed, spi not).
        let requested = hex::encode(Sha256::digest(
            format!("{server_tag}1.0sg-host1.0").as_bytes(),
        ));
        let negotiated = hex::encode(Sha256::digest(
            format!("{server_tag}1.01.1sg-host1.0").as_bytes(),
        ));
        let xml = format!(
            "<PCOIP><VERSION spi=\"5000\"><NEGOTIATION requested=\"1.0\" version=\"1.1\"><MITM><HELLO version=\"1.0\" name=\"sg-host\" spi=\"34526663\" /></MITM></NEGOTIATION><SIGNATURES><REQUESTED>{requested}</REQUESTED><NEGOTIATED>{negotiated}</NEGOTIATED></SIGNATURES></VERSION></PCOIP>"
        );
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{xml}",
            xml.len()
        );
        stream.write_all(reply.as_bytes()).unwrap();
        stream.flush().unwrap();
    });
    let target = DesktopTarget {
        ip_address: "127.0.0.1".into(),
        hostname: "fixture-agent".into(),
        sni: "pcoip-default-sg-sni".into(),
        port: address.port(),
        session_id: Zeroizing::new("broker-label-not-wire-session-id".into()),
        connect_tag: Zeroizing::new(tag),
        certificate: None,
        xml: Zeroizing::new(String::new()),
        use_broker_address: false,
    };
    let desktop = session_probe::open(&target, false, false).unwrap();
    server.join().unwrap();
    assert_eq!(desktop.authentication.negotiated_version, "1.1");
    assert!(desktop.authentication.wrapping_key.is_none());
    // Native version_neg_trusted (0x13d724): the gateway's MITM HELLO spi
    // takes precedence over VERSION spi and becomes the offered SPI.
    assert_eq!(desktop.offered_spi, 34526663);
}
