//! Broker certificate fallback to macOS trust (native BrokerClient
//! CertValidatorHandlerPbp::postVerify "system verification").
#![cfg(all(feature = "network", target_os = "macos"))]
use pcoip_rs::wolf_tls::{Config, Stream};
use rustls::{
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use std::{
    fs,
    io::Read,
    net::{TcpListener, TcpStream, ToSocketAddrs},
    process::Command,
    sync::Arc,
    thread,
    time::Duration,
};

fn broker() -> Arc<Config> {
    Config::broker(&rustls_native_certs::load_native_certs().certs, &[]).unwrap()
}

/// A self-signed certificate is trusted by neither wolfSSL's roots nor macOS,
/// so the fallback must not admit it.
#[test]
fn untrusted_self_signed_broker_is_rejected() {
    let directory = std::env::temp_dir().join(format!("pcoip-systrust-{}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    let status = Command::new("openssl")
        .args([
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
            "-addext",
            "subjectAltName=DNS:localhost",
        ])
        .current_dir(&directory)
        .output()
        .unwrap();
    assert!(status.status.success());
    for (from, to, kind) in [
        ("cert.pem", "cert.der", "x509"),
        ("key.pem", "key.der", "pkcs8"),
    ] {
        let mut args = vec![kind, "-in", from, "-outform", "DER", "-out", to];
        if kind == "pkcs8" {
            args.splice(1..1, ["-topk8", "-nocrypt"]);
        }
        assert!(
            Command::new("openssl")
                .args(&args)
                .current_dir(&directory)
                .status()
                .unwrap()
                .success()
        );
    }
    let cert = fs::read(directory.join("cert.der")).unwrap();
    let key = fs::read(directory.join("key.der")).unwrap();
    let _ = fs::remove_dir_all(&directory);
    let server =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
            )
            .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(Arc::new(server)).unwrap(), socket);
        let _ = tls.read(&mut [0; 1]);
    });
    let socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert!(Stream::connect(broker(), socket, "localhost").is_err());
    peer.join().unwrap();
}

/// Live check against the user's broker, which omits its intermediate. Run
/// explicitly: `cargo test --test broker_system_trust -- --ignored`.
/// Set PCOIP_LIVE_BROKER to the broker hostname.
#[test]
#[ignore]
fn live_broker_without_intermediate() {
    let host = std::env::var("PCOIP_LIVE_BROKER").expect("PCOIP_LIVE_BROKER");
    let address = (host.as_str(), 443)
        .to_socket_addrs()
        .unwrap()
        .next()
        .unwrap();
    let open = || {
        let socket = TcpStream::connect_timeout(&address, Duration::from_secs(10)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        socket
    };
    assert!(
        Stream::connect(broker(), open(), &host).is_ok(),
        "system trust accepts"
    );
    assert!(
        Stream::connect(broker(), open(), "wrong-name.invalid").is_err(),
        "hostname still enforced"
    );
}
