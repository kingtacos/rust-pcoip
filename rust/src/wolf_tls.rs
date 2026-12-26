//! Source-built wolfSSL transport. No supplied proprietary library is linked.
//! Initial ClientHello settings are validated against the installed native TLS
//! library with memory-only I/O. Handshake/resumption parity is still bounded.
use crate::{Error, Result};
use rustls::pki_types::CertificateDer;
use std::{
    ffi::{CStr, CString, c_char, c_int, c_long, c_void},
    io::{self, Read, Write},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, OnceLock},
};
const CIPHERS: &[u8] = b"TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384\0";
type Callback = unsafe extern "C" fn(*mut c_void, *mut c_char, c_int, *mut c_void) -> c_int;
unsafe extern "C" {
    fn wolfSSL_Init() -> c_int;
    fn wolfSSL_get_version(ssl: *mut c_void) -> *const c_char;
    fn wolfSSL_get_current_cipher(ssl: *mut c_void) -> *mut c_void;
    fn wolfSSL_CIPHER_get_id(cipher: *mut c_void) -> u32;
    fn wolfSSLv23_client_method() -> *mut c_void;
    fn wolfSSLv23_method() -> *mut c_void;
    fn wolfSSL_CTX_new(method: *mut c_void) -> *mut c_void;
    fn wolfSSL_CTX_free(ctx: *mut c_void);
    fn wolfSSL_CTX_set_options(ctx: *mut c_void, options: c_long) -> c_long;
    fn wolfSSL_CTX_set_cipher_list(ctx: *mut c_void, ciphers: *const c_char) -> c_int;
    fn wolfSSL_CTX_set_verify(
        ctx: *mut c_void,
        mode: c_int,
        cb: Option<unsafe extern "C" fn(c_int, *mut c_void) -> c_int>,
    );
    fn wolfSSL_CTX_set_verify_depth(ctx: *mut c_void, depth: c_int);
    fn wolfSSL_CTX_load_verify_buffer(
        ctx: *mut c_void,
        bytes: *const u8,
        length: c_long,
        format: c_int,
    ) -> c_int;
    fn wolfSSL_new(ctx: *mut c_void) -> *mut c_void;
    fn wolfSSL_free(ssl: *mut c_void);
    fn wolfSSL_SSLSetIORecv(ssl: *mut c_void, cb: Callback);
    fn wolfSSL_SSLSetIOSend(ssl: *mut c_void, cb: Callback);
    fn wolfSSL_SetIOReadCtx(ssl: *mut c_void, ctx: *mut c_void);
    fn wolfSSL_SetIOWriteCtx(ssl: *mut c_void, ctx: *mut c_void);
    fn wolfSSL_set_connect_state(ssl: *mut c_void) -> c_int;
    fn wolfSSL_set_tlsext_host_name(ssl: *mut c_void, name: *const c_char) -> c_int;
    fn wolfSSL_check_domain_name(ssl: *mut c_void, name: *const c_char) -> c_int;
    fn wolfSSL_check_ip_address(ssl: *mut c_void, address: *const c_char) -> c_int;
    fn wolfSSL_connect(ssl: *mut c_void) -> c_int;
    fn wolfSSL_read(ssl: *mut c_void, bytes: *mut c_void, length: c_int) -> c_int;
    fn wolfSSL_write(ssl: *mut c_void, bytes: *const c_void, length: c_int) -> c_int;
    fn wolfSSL_get_error(ssl: *mut c_void, result: c_int) -> c_int;
    fn wolfSSL_get_peer_certificate(ssl: *mut c_void) -> *mut c_void;
    fn wolfSSL_X509_get_der(cert: *mut c_void, size: *mut c_int) -> *const u8;
    fn wolfSSL_X509_free(cert: *mut c_void);
    fn wolfSSL_X509_STORE_CTX_get_current_cert(store: *mut c_void) -> *mut c_void;
    fn wolfSSL_X509_STORE_CTX_get_error_depth(store: *mut c_void) -> c_int;
}
#[link(name = "Security", kind = "framework")]
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFDataCreate(allocator: *const c_void, bytes: *const u8, length: isize) -> *const c_void;
    fn CFStringCreateWithBytes(
        allocator: *const c_void,
        bytes: *const u8,
        length: isize,
        encoding: u32,
        external: u8,
    ) -> *const c_void;
    fn CFArrayCreate(
        allocator: *const c_void,
        values: *const *const c_void,
        count: isize,
        callbacks: *const c_void,
    ) -> *const c_void;
    fn CFRelease(value: *mut c_void);
    static kCFTypeArrayCallBacks: c_void;
    fn SecCertificateCreateWithData(allocator: *const c_void, data: *const c_void)
    -> *const c_void;
    fn SecPolicyCreateSSL(server: u8, hostname: *const c_void) -> *const c_void;
    fn SecPolicyCreateBasicX509() -> *const c_void;
    fn SecTrustCreateWithCertificates(
        certificates: *const c_void,
        policies: *const c_void,
        trust: *mut *const c_void,
    ) -> i32;
    fn SecTrustEvaluateWithError(trust: *const c_void, error: *mut *const c_void) -> u8;
}
/// Releases a CoreFoundation object when dropped; null is ignored.
struct Cf(*const c_void);
impl Drop for Cf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0.cast_mut()) }
        }
    }
}
/// macOS trust evaluation of one certificate. Depth 0 uses the SSL server
/// policy with the broker hostname; issuers use the basic X.509 policy. The
/// system may complete the chain itself (cached or AIA-fetched intermediates).
fn system_trusts(der: &[u8], hostname: Option<&[u8]>) -> bool {
    unsafe {
        let data = Cf(CFDataCreate(
            std::ptr::null(),
            der.as_ptr(),
            der.len() as isize,
        ));
        if data.0.is_null() {
            return false;
        }
        let certificate = Cf(SecCertificateCreateWithData(std::ptr::null(), data.0));
        if certificate.0.is_null() {
            return false;
        }
        let policy = Cf(match hostname {
            Some(name) => {
                // kCFStringEncodingUTF8
                let name = Cf(CFStringCreateWithBytes(
                    std::ptr::null(),
                    name.as_ptr(),
                    name.len() as isize,
                    0x0800_0100,
                    0,
                ));
                if name.0.is_null() {
                    return false;
                }
                SecPolicyCreateSSL(1, name.0)
            }
            None => SecPolicyCreateBasicX509(),
        });
        if policy.0.is_null() {
            return false;
        }
        let certificates = Cf(CFArrayCreate(
            std::ptr::null(),
            &certificate.0,
            1,
            &raw const kCFTypeArrayCallBacks,
        ));
        let mut trust = std::ptr::null();
        if certificates.0.is_null()
            || SecTrustCreateWithCertificates(certificates.0, policy.0, &mut trust) != 0
        {
            return false;
        }
        let trust = Cf(trust);
        SecTrustEvaluateWithError(trust.0, std::ptr::null_mut()) != 0
    }
}
thread_local! {
    /// Expected broker name during wolfSSL_connect on this thread. The verify
    /// callback runs synchronously inside that call; this build has no
    /// ex_data to reach the connection. Unset means the fallback rejects.
    static BROKER_HOSTNAME: std::cell::RefCell<Option<CString>> =
        const { std::cell::RefCell::new(None) };
}
/// Native BrokerClient CertValidatorHandlerPbp::postVerify (0x1591b8): when
/// wolfSSL's own chain check fails, the current certificate goes to the system
/// verifier and is accepted if the system trusts it ("system verification").
/// This admits brokers that omit intermediates, as the official client does.
/// Hostname mismatches still fail: the SSL policy checks the broker name.
unsafe extern "C" fn broker_certificate_callback(preverified: c_int, store: *mut c_void) -> c_int {
    if preverified != 0 {
        return 1;
    }
    let result = catch_unwind(|| unsafe {
        let certificate = wolfSSL_X509_STORE_CTX_get_current_cert(store);
        if certificate.is_null() {
            return false;
        }
        let mut size = 0;
        let der = wolfSSL_X509_get_der(certificate, &mut size);
        if der.is_null() || size <= 0 {
            return false;
        }
        let der = std::slice::from_raw_parts(der, size as usize);
        let depth = wolfSSL_X509_STORE_CTX_get_error_depth(store);
        BROKER_HOSTNAME.with_borrow(|hostname| match (depth, hostname) {
            (_, None) => false,
            (0, Some(name)) => system_trusts(der, Some(name.as_bytes())),
            (_, Some(_)) => system_trusts(der, None),
        })
    });
    c_int::from(result.unwrap_or(false))
}
unsafe extern "C" fn desktop_certificate_callback(_: c_int, _: *mut c_void) -> c_int {
    1
}
pub struct Config {
    context: *mut c_void,
    broker: bool,
}
// Context is immutable after construction; wolfSSL's non-SINGLE_THREADED build
// locks its shared internals. Individual SSL objects remain exclusively owned.
unsafe impl Send for Config {}
unsafe impl Sync for Config {}
impl Drop for Config {
    fn drop(&mut self) {
        unsafe { wolfSSL_CTX_free(self.context) }
    }
}
impl Config {
    fn new(broker: bool) -> Result<Self> {
        static INITIALIZED: OnceLock<bool> = OnceLock::new();
        if !*INITIALIZED.get_or_init(|| unsafe { wolfSSL_Init() == 1 }) {
            return Err(Error::Invalid("cannot initialize TLS provider"));
        }
        let method = unsafe {
            if broker {
                wolfSSLv23_client_method()
            } else {
                wolfSSLv23_method()
            }
        };
        let context = unsafe { wolfSSL_CTX_new(method) };
        if context.is_null() {
            return Err(Error::Invalid("cannot initialize TLS context"));
        }
        let config = Self { context, broker };
        unsafe {
            wolfSSL_CTX_set_options(context, if broker { 0x541033ff } else { 0x44003000 });
            if wolfSSL_CTX_set_cipher_list(context, CIPHERS.as_ptr().cast()) != 1 {
                return Err(Error::Invalid("cannot configure native TLS ciphers"));
            }
            // Broker chain verification; desktop trust is session-bound and
            // checked before any application data after this TLS handshake.
            // Native Core callback 0x12c9c8 returns1 regardless of CA status;
            // scnet_check_cert then validates the session-bound leaf before XML.
            wolfSSL_CTX_set_verify(
                context,
                1,
                if broker {
                    Some(broker_certificate_callback)
                } else {
                    Some(desktop_certificate_callback)
                },
            );
            if !broker {
                wolfSSL_CTX_set_verify_depth(context, 1);
            }
        }
        Ok(config)
    }
    pub fn broker(
        roots: &[CertificateDer<'_>],
        custom: &[CertificateDer<'_>],
    ) -> Result<Arc<Self>> {
        let config = Self::new(true)?;
        let mut loaded = 0;
        for root in roots {
            if unsafe {
                wolfSSL_CTX_load_verify_buffer(
                    config.context,
                    root.as_ptr(),
                    root.len() as c_long,
                    2,
                )
            } == 1
            {
                loaded += 1;
            }
        }
        for root in custom {
            if unsafe {
                wolfSSL_CTX_load_verify_buffer(
                    config.context,
                    root.as_ptr(),
                    root.len() as c_long,
                    2,
                )
            } != 1
            {
                return Err(Error::Invalid("invalid broker CA certificate"));
            }
            loaded += 1;
        }
        if loaded == 0 {
            return Err(Error::Invalid("cannot load trusted broker CA certificates"));
        }
        Ok(Arc::new(config))
    }
    pub fn desktop() -> Result<Arc<Self>> {
        Ok(Arc::new(Self::new(false)?))
    }
}
struct IoState<T> {
    socket: T,
    error: Option<io::Error>,
}
unsafe extern "C" fn recv<T: Read>(
    _: *mut c_void,
    bytes: *mut c_char,
    length: c_int,
    ctx: *mut c_void,
) -> c_int {
    if length <= 0 || bytes.is_null() || ctx.is_null() {
        return -1;
    }
    let state = unsafe { &mut *ctx.cast::<IoState<T>>() };
    let result = catch_unwind(AssertUnwindSafe(|| unsafe {
        state.socket.read(std::slice::from_raw_parts_mut(
            bytes.cast::<u8>(),
            length as usize,
        ))
    }));
    callback_result(result, &mut state.error)
}
unsafe extern "C" fn send<T: Write>(
    _: *mut c_void,
    bytes: *mut c_char,
    length: c_int,
    ctx: *mut c_void,
) -> c_int {
    if length <= 0 || bytes.is_null() || ctx.is_null() {
        return -1;
    }
    let state = unsafe { &mut *ctx.cast::<IoState<T>>() };
    let result = catch_unwind(AssertUnwindSafe(|| unsafe {
        state.socket.write(std::slice::from_raw_parts(
            bytes.cast::<u8>(),
            length as usize,
        ))
    }));
    callback_result(result, &mut state.error)
}
fn callback_result(
    result: std::thread::Result<io::Result<usize>>,
    error: &mut Option<io::Error>,
) -> c_int {
    match result {
        Ok(Ok(0)) => -5,
        Ok(Ok(size)) => size as c_int,
        Ok(Err(value)) => {
            // A short desktop signaling poll is allowed to find no data. Tell
            // wolfSSL to retain its partially read record and resume next call;
            // GENERAL would permanently poison an otherwise healthy session.
            // wolfSSL's WANT_READ and WANT_WRITE callback constants are both -2.
            let retry = matches!(
                value.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            );
            *error = Some(value);
            if retry { -2 } else { -1 }
        }
        Err(_) => {
            *error = Some(io::Error::other("TLS transport callback failed"));
            -1
        }
    }
}
pub struct Stream<T: Read + Write> {
    ssl: *mut c_void,
    _config: Arc<Config>,
    // Raw heap allocation shared with wolfSSL's I/O callbacks without Box noalias retagging.
    io: *mut IoState<T>,
}
// The heap allocation remains at a fixed address when ownership moves. SSL
// callbacks run synchronously under &mut self; there is no concurrent access.
unsafe impl<T: Read + Write + Send> Send for Stream<T> {}
impl<T: Read + Write> Drop for Stream<T> {
    fn drop(&mut self) {
        unsafe {
            wolfSSL_free(self.ssl);
            drop(Box::from_raw(self.io));
        }
    }
}
impl<T: Read + Write> Stream<T> {
    pub fn connect(config: Arc<Config>, socket: T, hostname: &str) -> Result<Self> {
        if hostname.is_empty() || hostname.len() > 253 {
            return Err(Error::Invalid("invalid TLS hostname"));
        }
        let name = CString::new(hostname).map_err(|_| Error::Invalid("invalid TLS hostname"))?;
        let ssl = unsafe { wolfSSL_new(config.context) };
        if ssl.is_null() {
            return Err(Error::Invalid("cannot initialize TLS connection"));
        }
        let io = Box::into_raw(Box::new(IoState {
            socket,
            error: None,
        }));
        let ptr = io.cast();
        let stream = Self {
            ssl,
            _config: config,
            io,
        };
        unsafe {
            wolfSSL_SSLSetIORecv(ssl, recv::<T>);
            wolfSSL_SSLSetIOSend(ssl, send::<T>);
            wolfSSL_SetIOReadCtx(ssl, ptr);
            wolfSSL_SetIOWriteCtx(ssl, ptr);
            wolfSSL_set_connect_state(ssl);
            // Native broker connect0x81ab0 sets SNI only after the numeric
            // address parser0x8f830 fails. Literal IPv4/IPv6 omit this extension.
            let broker_ip = stream._config.broker && hostname.parse::<std::net::IpAddr>().is_ok();
            if !broker_ip && wolfSSL_set_tlsext_host_name(ssl, name.as_ptr()) != 1 {
                return Err(Error::Invalid("cannot configure TLS server name"));
            }
            if stream._config.broker {
                // Native Broker 0x15a184 distinguishes IP identities from DNS
                // names. Match IP SAN entries rather than numeric DNS names.
                let configured = if hostname.parse::<std::net::IpAddr>().is_ok() {
                    wolfSSL_check_ip_address(ssl, name.as_ptr())
                } else {
                    wolfSSL_check_domain_name(ssl, name.as_ptr())
                };
                if configured != 1 {
                    return Err(Error::Invalid(
                        "cannot configure broker peer identity verification",
                    ));
                }
            }
            if stream._config.broker {
                BROKER_HOSTNAME.set(Some(name.clone()));
            }
            let result = wolfSSL_connect(ssl);
            BROKER_HOSTNAME.set(None);
            if result != 1 {
                if let Some(error) = (*stream.io).error.take() {
                    return Err(Error::Io(error));
                }
                return Err(Error::Invalid(
                    "TLS peer authentication or handshake failed",
                ));
            }
        }
        Ok(stream)
    }
    pub fn protocol_version(&self) -> Option<rustls::ProtocolVersion> {
        let value = unsafe { wolfSSL_get_version(self.ssl) };
        if value.is_null() {
            return None;
        }
        match unsafe { CStr::from_ptr(value) }.to_bytes() {
            b"TLSv1.3" => Some(rustls::ProtocolVersion::TLSv1_3),
            b"TLSv1.2" => Some(rustls::ProtocolVersion::TLSv1_2),
            _ => None,
        }
    }
    pub fn cipher_suite(&self) -> Option<rustls::CipherSuite> {
        let cipher = unsafe { wolfSSL_get_current_cipher(self.ssl) };
        if cipher.is_null() {
            return None;
        }
        let id = unsafe { wolfSSL_CIPHER_get_id(cipher) };
        (id != 0 && id <= u16::MAX as u32).then(|| rustls::CipherSuite::from(id as u16))
    }
    pub fn peer_certificate(&self) -> Result<Vec<u8>> {
        let certificate = unsafe { wolfSSL_get_peer_certificate(self.ssl) };
        if certificate.is_null() {
            return Err(Error::Invalid("missing TLS peer certificate"));
        }
        let mut size = 0;
        let pointer = unsafe { wolfSSL_X509_get_der(certificate, &mut size) };
        let result = if pointer.is_null() || size <= 0 || size > 64 * 1024 {
            Err(Error::Invalid("invalid TLS peer certificate"))
        } else {
            Ok(unsafe { std::slice::from_raw_parts(pointer, size as usize).to_vec() })
        };
        unsafe { wolfSSL_X509_free(certificate) };
        result
    }
    fn failure(&mut self, result: c_int) -> io::Error {
        unsafe { (*self.io).error.take() }.unwrap_or_else(|| {
            let code = unsafe { wolfSSL_get_error(self.ssl, result) };
            io::Error::new(
                match code {
                    2 | 3 => io::ErrorKind::WouldBlock,
                    6 => io::ErrorKind::UnexpectedEof,
                    _ => io::ErrorKind::InvalidData,
                },
                "TLS connection closed or failed",
            )
        })
    }
}
impl<T: Read + Write> crate::session_tls::StreamSocket<T> for Stream<T> {
    fn sock(&self) -> &T {
        unsafe { &(*self.io).socket }
    }
    fn sock_mut(&mut self) -> &mut T {
        unsafe { &mut (*self.io).socket }
    }
}
impl<T: Read + Write> Read for Stream<T> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        unsafe { (*self.io).error = None };
        let result = unsafe {
            wolfSSL_read(
                self.ssl,
                bytes.as_mut_ptr().cast(),
                bytes.len().min(c_int::MAX as usize) as c_int,
            )
        };
        if result > 0 {
            Ok(result as usize)
        } else if unsafe { wolfSSL_get_error(self.ssl, result) } == 6 {
            Ok(0)
        } else {
            Err(self.failure(result))
        }
    }
}
impl<T: Read + Write> Write for Stream<T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        unsafe { (*self.io).error = None };
        let result = unsafe {
            wolfSSL_write(
                self.ssl,
                bytes.as_ptr().cast(),
                bytes.len().min(c_int::MAX as usize) as c_int,
            )
        };
        if result > 0 {
            Ok(result as usize)
        } else {
            Err(self.failure(result))
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        unsafe { (*self.io).socket.flush() }
    }
}
