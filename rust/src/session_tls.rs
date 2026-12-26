//! Session-bound desktop TLS pinning, distinct from broker HTTPS trust.
//! Evidence: Core ARM64 scnet_client_open 0x12cd28, scnet_check_cert 0x12d7b8.
use crate::{Error, Result};
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
#[cfg(not(target_os = "macos"))]
use rustls::{ClientConnection, StreamOwned};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;

/// Socket access shared by the wolfSSL (macOS) and rustls TLS streams. The
/// wolfSSL wrapper keeps its socket private because wolfSSL holds a pointer to
/// it: callers may adjust the socket in place but cannot replace it.
pub trait StreamSocket<T> {
    fn sock(&self) -> &T;
    fn sock_mut(&mut self) -> &mut T;
}
#[cfg(not(target_os = "macos"))]
impl<C, T: std::io::Read + std::io::Write> StreamSocket<T> for StreamOwned<C, T> {
    fn sock(&self) -> &T {
        &self.sock
    }
    fn sock_mut(&mut self) -> &mut T {
        &mut self.sock
    }
}

pub fn certificate_pin(certificate_der: &[u8], session_id: &[u8; 8]) -> Result<[u8; 32]> {
    if certificate_der.is_empty() || certificate_der.len() > 64 * 1024 {
        return Err(Error::Limit);
    }
    let mut digest = Sha256::new();
    digest.update(certificate_der);
    digest.update(Sha256::digest(session_id));
    Ok(digest.finalize().into())
}
struct SessionVerifier {
    session_id: [u8; 8],
    pin: Zeroizing<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}
impl fmt::Debug for SessionVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionVerifier { session-bound certificate pin }")
    }
}
impl ServerCertVerifier for SessionVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let digest = certificate_pin(end_entity.as_ref(), &self.session_id).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if digest
            .iter()
            .zip(self.pin.iter())
            .fold(0u8, |d, (a, b)| d | (a ^ b))
            != 0
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
/// Pin must originate from an allocation received over authenticated broker HTTPS.
/// This does not implement the native legacy client-certificate path.
pub fn config(session_id: [u8; 8], pin: [u8; 32]) -> Result<Arc<ClientConfig>> {
    if pin == [0; 32] {
        return Err(Error::Invalid("missing desktop certificate pin"));
    }
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites.retain(|suite| {
        matches!(
            suite.suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        )
    });
    let provider = Arc::new(provider);
    let verifier = Arc::new(SessionVerifier {
        session_id,
        pin: Zeroizing::new(pin),
        provider: provider.clone(),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| Error::Invalid("unsupported desktop TLS configuration"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}
#[cfg(target_os = "macos")]
pub type DesktopStream = crate::wolf_tls::Stream<TcpStream>;
#[cfg(not(target_os = "macos"))]
pub type DesktopStream = StreamOwned<ClientConnection, TcpStream>;
pub fn connect(
    address: SocketAddr,
    sni: &str,
    session_id: [u8; 8],
    pin: [u8; 32],
    timeout: Duration,
) -> Result<DesktopStream> {
    if timeout.is_zero() || timeout > Duration::from_secs(120) {
        return Err(Error::Invalid("invalid desktop TLS timeout"));
    }
    #[cfg(not(target_os = "macos"))]
    let server_name = ServerName::try_from(sni.to_owned())
        .map_err(|_| Error::Invalid("invalid desktop TLS server name"))?;
    let socket = TcpStream::connect_timeout(&address, timeout)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    socket.set_nodelay(true)?;
    #[cfg(target_os = "macos")]
    {
        if pin == [0; 32] {
            return Err(Error::Invalid("missing desktop certificate pin"));
        }
        let stream =
            crate::wolf_tls::Stream::connect(crate::wolf_tls::Config::desktop()?, socket, sni)?;
        let actual = certificate_pin(&stream.peer_certificate()?, &session_id)?;
        if actual
            .iter()
            .zip(pin)
            .fold(0u8, |difference, (a, b)| difference | (a ^ b))
            != 0
        {
            return Err(Error::Invalid("desktop session certificate binding failed"));
        }
        Ok(stream)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut socket = socket;
        let mut connection = ClientConnection::new(config(session_id, pin)?, server_name)
            .map_err(|_| Error::Invalid("cannot initialize desktop TLS"))?;
        while connection.is_handshaking() {
            connection.complete_io(&mut socket)?;
        }
        Ok(StreamOwned::new(connection, socket))
    }
}

/// Backend-independent diagnostics; cipher identity includes native DHE-RSA.
pub fn protocol_version(stream: &DesktopStream) -> Option<rustls::ProtocolVersion> {
    #[cfg(target_os = "macos")]
    {
        stream.protocol_version()
    }
    #[cfg(not(target_os = "macos"))]
    {
        stream.conn.protocol_version()
    }
}
pub fn cipher_suite(stream: &DesktopStream) -> Option<rustls::CipherSuite> {
    #[cfg(target_os = "macos")]
    {
        stream.cipher_suite()
    }
    #[cfg(not(target_os = "macos"))]
    {
        stream
            .conn
            .negotiated_cipher_suite()
            .map(|suite| suite.suite())
    }
}
