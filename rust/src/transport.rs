//! Broker HTTPS with the recovered native HTTP writer and established-socket IDs.
//! CA/hostname verification remains enabled; TLS fingerprint parity is separate.
use crate::session_tls::StreamSocket;
use crate::{Error, Result, broker::Response, broker_http};
use reqwest::Url;
use rustls::pki_types::{CertificateDer, pem::PemObject};
#[cfg(not(target_os = "macos"))]
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};
#[cfg(target_os = "macos")]
type TlsConfig = crate::wolf_tls::Config;
#[cfg(not(target_os = "macos"))]
type TlsConfig = ClientConfig;
use std::{
    io::{self, Read, Write},
    net::{IpAddr, TcpStream},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
pub const MAX_RESPONSE_BYTES: usize = broker_http::MAX_BODY_BYTES;

/// Enforce the deadline on each underlying socket operation, including partial
/// TLS records, rather than resetting a full timeout on every read.
struct DeadlineSocket {
    socket: TcpStream,
    deadline: Instant,
}
impl DeadlineSocket {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::TimedOut, "broker request deadline expired")
            })
    }
}
impl Read for DeadlineSocket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(bytes)
    }
}
impl Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
#[cfg(not(target_os = "macos"))]
type Stream = StreamOwned<ClientConnection, DeadlineSocket>;
#[cfg(target_os = "macos")]
type Stream = crate::wolf_tls::Stream<DeadlineSocket>;
struct Connection {
    stream: Option<Stream>,
    local: IpAddr,
    remote: IpAddr,
    cookies: crate::broker_cookies::BrokerCookies,
}
#[derive(Clone)]
pub struct AllocationMetadata {
    pub client_ip: String,
    /// Broker peer address, used when a target sets
    /// `use-broker-address-as-target` (BrokerClient Target 0x111d24).
    pub broker_ip: String,
    pub mac_address: String,
    pub timezone: String,
}
pub struct BrokerTransport {
    endpoint: Url,
    http_host: String,
    log_id: String,
    tls: Arc<TlsConfig>,
    connection: Mutex<Connection>,
}
impl BrokerTransport {
    pub fn new(server: &str, ca_pem: Option<&[u8]>) -> Result<Self> {
        let parsed = crate::broker_url::BrokerUrl::parse(server)?;
        let endpoint = parsed.endpoint;
        let http_host = parsed.hostname;
        #[cfg(not(target_os = "macos"))]
        crate::client_profile::install_broker_tls_provider()?;
        let loaded = rustls_native_certs::load_native_certs();
        let mut custom = Vec::new();
        if let Some(pem) = ca_pem {
            for certificate in CertificateDer::pem_slice_iter(pem) {
                custom.push(
                    certificate.map_err(|_| Error::Invalid("invalid broker CA certificate"))?,
                );
            }
            if custom.is_empty() {
                return Err(Error::Invalid("missing broker CA certificate"));
            }
        }
        #[cfg(target_os = "macos")]
        let tls = crate::wolf_tls::Config::broker(&loaded.certs, &custom)?;
        #[cfg(not(target_os = "macos"))]
        let tls = {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(loaded.certs);
            for certificate in custom {
                roots
                    .add(certificate)
                    .map_err(|_| Error::Invalid("invalid broker CA certificate"))?;
            }
            if roots.is_empty() {
                return Err(Error::Invalid("cannot load trusted broker CA certificates"));
            }
            Arc::new(
                ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        };
        let stream = Self::open(
            &endpoint,
            &http_host,
            tls.clone(),
            Instant::now() + Duration::from_secs(10),
        )?;
        let local = stream.sock().socket.local_addr()?.ip();
        let remote = stream.sock().socket.peer_addr()?.ip();
        #[cfg(target_os = "macos")]
        let node = crate::macos_host::local_mac(local);
        #[cfg(not(target_os = "macos"))]
        let node = [0; 6];
        let log_id = native_log_id(node)?;
        Ok(Self {
            endpoint,
            http_host,
            log_id,
            tls,
            connection: Mutex::new(Connection {
                stream: Some(stream),
                local,
                remote,
                cookies: crate::broker_cookies::BrokerCookies::default(),
            }),
        })
    }
    fn open(endpoint: &Url, host: &str, tls: Arc<TlsConfig>, deadline: Instant) -> Result<Stream> {
        #[cfg(not(target_os = "macos"))]
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| Error::Invalid("invalid broker TLS hostname"))?;
        let mut last_error = None;
        for address in endpoint.socket_addrs(|| Some(443))? {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|v| !v.is_zero())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "broker connection deadline expired",
                    )
                })?;
            let socket = match TcpStream::connect_timeout(&address, remaining) {
                Ok(socket) => socket,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            socket.set_nodelay(true)?;
            let socket = DeadlineSocket { socket, deadline };
            #[cfg(target_os = "macos")]
            return crate::wolf_tls::Stream::connect(tls.clone(), socket, host);
            #[cfg(not(target_os = "macos"))]
            {
                let mut socket = socket;
                let mut client = ClientConnection::new(tls.clone(), name.clone())
                    .map_err(|_| Error::Invalid("cannot initialize broker TLS"))?;
                while client.is_handshaking() {
                    client.complete_io(&mut socket).map_err(|error| if error.kind() == io::ErrorKind::InvalidData { Error::Invalid("Cannot reach or trust the broker. Check its address, network connection and CA certificate.") } else { Error::Io(error) })?;
                }
                return Ok(StreamOwned::new(client, socket));
            }
        }
        Err(last_error
            .map(Error::Io)
            .unwrap_or(Error::Invalid("broker address could not be resolved")))
    }
    #[cfg(target_os = "macos")]
    pub fn native_client_info(
        &self,
        supplied: &crate::broker::ClientInfo,
    ) -> Result<crate::broker::ClientInfo> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| Error::Invalid("broker connection unavailable"))?;
        let mut info = supplied.clone();
        info.product_name = crate::client_profile::text("broker_product_name").into();
        info.product_version = crate::client_profile::text("broker_product_version").into();
        info.platform = crate::macos_host::broker_platform()?;
        info.locale = crate::macos_host::broker_locale();
        info.hostname = crate::macos_host::hostname();
        info.serial_number =
            crate::macos_host::mac_text(crate::macos_host::local_mac(connection.local));
        info.server_ip = connection.remote.to_string();
        // Native send_hello0xbbaa0 gets the same parsed hostname as HTTP/SNI
        // from HttpsXmlClient::get_server_address0x8a500, not URL canonical form.
        info.server_hostname = self.http_host.clone();
        Ok(info)
    }
    pub fn allocation_metadata(&self) -> Result<AllocationMetadata> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| Error::Invalid("broker connection unavailable"))?;
        #[cfg(target_os = "macos")]
        let (mac_address, timezone) = (
            crate::macos_host::mac_text(crate::macos_host::local_mac(connection.local)),
            crate::macos_host::windows_timezone(),
        );
        #[cfg(not(target_os = "macos"))]
        let (mac_address, timezone) = (String::new(), String::new());
        Ok(AllocationMetadata {
            client_ip: connection.local.to_string(),
            broker_ip: connection.remote.to_string(),
            mac_address,
            timezone,
        })
    }
    pub fn post(&self, xml: &str) -> Result<Response> {
        self.post_with_timeout(xml, Duration::from_secs(30))
    }
    pub fn post_with_timeout(&self, xml: &str, timeout: Duration) -> Result<Response> {
        self.post_request(xml, timeout, true)
    }
    /// Cleanup must not reopen an ended/failed session or replay a request.
    pub(crate) fn post_if_connected(&self, xml: &str, timeout: Duration) -> Result<Response> {
        self.post_request(xml, timeout, false)
    }
    fn post_request(&self, xml: &str, timeout: Duration, reconnect: bool) -> Result<Response> {
        if timeout.is_zero() || timeout > Duration::from_secs(300) {
            return Err(Error::Invalid("invalid broker request timeout"));
        }
        let deadline = Instant::now() + timeout;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| Error::Invalid("broker connection unavailable"))?;
        if connection.stream.is_none() {
            if !reconnect {
                return Err(Error::Invalid("broker connection is already closed"));
            }
            let stream = Self::open(&self.endpoint, &self.http_host, self.tls.clone(), deadline)?;
            connection.local = stream.sock().socket.local_addr()?.ip();
            connection.remote = stream.sock().socket.peer_addr()?.ip();
            connection.stream = Some(stream);
        }
        let result = (|| -> Result<Response> {
            let cookie_text = connection.cookies.header();
            let request =
                broker_http::request(&self.http_host, Some(&self.log_id), &cookie_text, xml)?;
            let stream = connection
                .stream
                .as_mut()
                .ok_or(Error::Invalid("broker connection unavailable"))?;
            stream.sock_mut().deadline = deadline;
            stream.write_all(&request)?;
            stream.flush()?;
            let response = broker_http::response(stream)?;
            for cookie in &response.cookies {
                connection.cookies.set(cookie)?;
            }
            if response.close {
                connection.stream = None;
            }
            let mut body = response.body;
            let text = String::from_utf8(std::mem::take(&mut *body))
                .map_err(|_| Error::Invalid("non-UTF-8 broker response"))?;
            Response::parse(text)
        })();
        // Never replay a credential-bearing POST after an ambiguous write/read.
        if result.is_err() {
            connection.stream = None;
        }
        result
    }
}

// Broker generate_uuid0x65cb4: Unix seconds*10^7, version1, 14 random
// sequence bits and the lower-case interface MAC node. Not Gregorian UUID time.
fn native_log_id(mac: [u8; 6]) -> Result<String> {
    use rand::RngCore;
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Invalid("cannot read client log clock"))?
        .as_secs();
    let ticks = seconds.checked_mul(10_000_000).ok_or(Error::Limit)?;
    let sequence = (rand::rngs::OsRng.next_u32() as u16 & 0x3fff) | 0x8000;
    let node = mac
        .iter()
        .map(|value| format!("{value:02x}"))
        .collect::<String>();
    Ok(format!(
        "{:08x}-{:04x}-{:04x}-{sequence:04x}-{node}",
        ticks as u32,
        (ticks >> 32) & 0xffff,
        ((ticks >> 48) & 0xfff) | 0x1000
    ))
}
