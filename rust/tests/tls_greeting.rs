//! The replacement's actual TLS greetings against the installed native
//! library's fresh ClientHello (native-tls-clienthello.json).
#![cfg(feature = "network")]
use pcoip_rs::wolf_tls::{Config, Stream};
use rustls::pki_types::CertificateDer;
use serde_json::Value;
use std::{
    io::{self, Read, Write},
    sync::{Arc, Mutex},
};

/// Records the first flight; the absent peer aborts the handshake.
struct Capture(Arc<Mutex<Vec<u8>>>);
impl Read for Capture {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::ConnectionAborted.into())
    }
}
impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn greeting(config: Arc<Config>, hostname: &str) -> Vec<u8> {
    let bytes = Arc::new(Mutex::new(Vec::new()));
    assert!(Stream::connect(config, Capture(bytes.clone()), hostname).is_err());
    Arc::try_unwrap(bytes).unwrap().into_inner().unwrap()
}

/// Zero the per-connection client random and P-521 key-share point.
fn mask(mut hello: Vec<u8>) -> Vec<u8> {
    hello[11..43].fill(0);
    let share = hello
        .windows(4)
        .position(|w| w == [0x00, 0x19, 0x00, 0x85])
        .expect("P-521 key share");
    hello[share + 4..share + 4 + 133].fill(0);
    hello
}

fn native(profile: &str) -> (Vec<u8>, String) {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/native-tls-clienthello.json")).unwrap();
    (
        hex::decode(fixture["profiles"][profile].as_str().unwrap()).unwrap(),
        fixture["sni"].as_str().unwrap().to_owned(),
    )
}

/// Trust roots do not appear in the ClientHello; use the system set as
/// transport.rs does.
fn broker() -> Arc<Config> {
    let roots: Vec<CertificateDer<'static>> = rustls_native_certs::load_native_certs().certs;
    Config::broker(&roots, &[]).unwrap()
}

#[test]
fn broker_greeting_matches_native() {
    let (expected, sni) = native("broker_constructor");
    let actual = greeting(broker(), &sni);
    assert_eq!(actual.len(), 311);
    assert_eq!(hex::encode(mask(actual)), hex::encode(mask(expected)));
}

#[test]
fn desktop_greeting_matches_native() {
    let (expected, sni) = native("desktop_modern");
    let actual = greeting(Config::desktop().unwrap(), &sni);
    assert_eq!(hex::encode(mask(actual)), hex::encode(mask(expected)));
}

/// Native broker connect 0x81ab0 omits SNI for literal addresses; the hello
/// is otherwise the DNS greeting without the 24-byte server_name extension.
#[test]
fn broker_ip_greeting_omits_server_name() {
    let (expected, _) = native("broker_constructor");
    let actual = greeting(broker(), "192.0.2.1");
    assert_eq!(actual.len(), 311 - 24);
    let sni = [0x00, 0x00, 0x00, 0x14, 0x00, 0x12, 0x00, 0x00, 0x0f];
    assert!(!actual.windows(sni.len()).any(|w| w == sni));
    let mut without = mask(expected);
    let at = without.windows(sni.len()).position(|w| w == sni).unwrap();
    without.drain(at..at + 24);
    // Record, handshake and extension lengths shrink by 24.
    let mut fixed = without;
    let fix = |b: &mut [u8], at: usize, width: usize| {
        let mut v = 0usize;
        for i in 0..width {
            v = v << 8 | b[at + i] as usize;
        }
        v -= 24;
        for i in (0..width).rev() {
            b[at + i] = v as u8;
            v >>= 8;
        }
    };
    fix(&mut fixed, 3, 2);
    fix(&mut fixed, 6, 3);
    let ext = 43 + 1 + 2 + 8 + 1 + 1; // session id len, cipher len, 4 ciphers, compression
    fix(&mut fixed, ext, 2);
    assert_eq!(hex::encode(mask(actual)), hex::encode(fixed));
}
