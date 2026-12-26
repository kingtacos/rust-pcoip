//! Connected UDP media socket and native AES framing; reliable sequencing is separate.
use crate::{
    Error, Result,
    data_crypto::{Receiver, Sender},
    data_header::DataHeader,
    session_negotiation::NegotiatedMedia,
    transport_protocol::{Activation, CONTROL_CHANNEL, State},
    video_transport::MediaPacket,
};
use rand::RngCore;
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
/// Native PCoIP UDP socket receive buffer: `SO_RCVBUF` 0x200000 at Core 0x1e064c.
/// The native send buffer depends on a socket mode (128 KiB–2 MiB) not mapped
/// to this socket, so it is left at the system default.
pub const NATIVE_RECEIVE_BUFFER: u32 = 0x20_0000;
/// Process-wide datagram counters for the session diagnostics log (one
/// desktop session runs at a time). Counts only; no packet contents.
pub mod counters {
    use std::sync::atomic::{AtomicU64, Ordering};
    pub static SENT: AtomicU64 = AtomicU64::new(0);
    pub static RECEIVED: AtomicU64 = AtomicU64::new(0);
    pub static REJECTED: AtomicU64 = AtomicU64::new(0);
    /// From the peer IP but not the negotiated peer port (accepted).
    pub static OTHER_PORT: AtomicU64 = AtomicU64::new(0);
    /// From another IP address (ignored).
    pub static FOREIGN: AtomicU64 = AtomicU64::new(0);
    /// Sends that failed because the network was down (counted as lost).
    pub static NETWORK_DOWN: AtomicU64 = AtomicU64::new(0);
    /// Datagram bytes sent and received from the peer (Network menu rates).
    pub static SENT_BYTES: AtomicU64 = AtomicU64::new(0);
    pub static RECEIVED_BYTES: AtomicU64 = AtomicU64::new(0);
    pub fn reset() {
        for counter in [
            &SENT,
            &RECEIVED,
            &REJECTED,
            &OTHER_PORT,
            &FOREIGN,
            &NETWORK_DOWN,
            &SENT_BYTES,
            &RECEIVED_BYTES,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }
    /// (sent, received, rejected by decryption or framing)
    pub fn snapshot() -> (u64, u64, u64) {
        (
            SENT.load(Ordering::Relaxed),
            RECEIVED.load(Ordering::Relaxed),
            REJECTED.load(Ordering::Relaxed),
        )
    }
    /// (from the peer IP on another port, from another IP)
    pub fn sources() -> (u64, u64) {
        (
            OTHER_PORT.load(Ordering::Relaxed),
            FOREIGN.load(Ordering::Relaxed),
        )
    }
    pub(super) fn add(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}
/// Bad datagrams skipped by one `receive` call before it returns.
const MAX_DROPPED_PER_RECEIVE: usize = 64;

unsafe extern "C" {
    fn setsockopt(socket: i32, level: i32, name: i32, value: *const u32, length: u32) -> i32;
}
#[cfg(target_os = "macos")]
const SOCKET_OPTIONS: (i32, i32) = (0xffff, 0x1002);
#[cfg(not(target_os = "macos"))]
const SOCKET_OPTIONS: (i32, i32) = (1, 8);
/// Request the native receive buffer. As natively, a different granted size is
/// not an error; a failed request is.
fn set_receive_buffer(socket: &UdpSocket, bytes: u32) -> Result<()> {
    use std::os::fd::AsRawFd;
    let (level, name) = SOCKET_OPTIONS;
    if unsafe { setsockopt(socket.as_raw_fd(), level, name, &bytes, 4) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
// No `SO_NET_SERVICE_TYPE` on the media socket. Latency audit 3 item 5 set
// `NET_SERVICE_TYPE_RV` (Wi-Fi video access category). With it, the
// workstation never delivered the microphone channel: the MCP bridge return
// path was dead, though the client sent its L16 packets and video and input
// worked. Five sessions failed with it (one earlier 100 s session did not);
// three bisect builds without it worked (2026-10-12, user's server).

/// Wakes the session worker's socket wait early, when the window queues
/// keyboard/mouse input or the decoder finishes a picture, instead of the
/// worker noticing only after the wait's 1 ms (latency audit 3, items 1–2).
/// One pair for the process (sessions run one at a time), never closed, so a
/// wake can never write to a reused descriptor.
fn waker() -> Option<&'static (std::os::unix::net::UnixDatagram, std::os::unix::net::UnixDatagram)> {
    static WAKER: std::sync::OnceLock<Option<(std::os::unix::net::UnixDatagram, std::os::unix::net::UnixDatagram)>> =
        std::sync::OnceLock::new();
    WAKER
        .get_or_init(|| {
            let (receive, send) = std::os::unix::net::UnixDatagram::pair().ok()?;
            receive.set_nonblocking(true).ok()?;
            send.set_nonblocking(true).ok()?;
            Some((receive, send))
        })
        .as_ref()
}
/// Wake the session worker (any thread). A full wake queue already wakes it.
pub fn wake_worker() {
    if let Some((_, send)) = waker() {
        let _ = send.send(&[0]);
    }
}
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}
unsafe extern "C" {
    fn poll(fds: *mut PollFd, count: u32, timeout_ms: i32) -> i32;
}
const POLLIN: i16 = 1;

pub struct Packet {
    pub header: DataHeader,
    pub body: Vec<u8>,
}
enum Received {
    Packet(Packet),
    Dropped,
    Idle,
}
pub struct UdpMedia {
    socket: UdpSocket,
    /// Native data manager does not connect its socket: it sends with
    /// sendto to the peer (vgmac context +0x8a0, 0x1e1f98) and accepts the
    /// peer's address on any source port. A connected socket would silently
    /// discard replies from a different gateway port.
    peer: SocketAddr,
    sender: Sender,
    receiver: Receiver,
    pub activation: Activation,
    dropped: u64,
    transport_header: bool,
    session_priority: u8,
    /// When the last authenticated datagram arrived from the peer.
    last_received: Instant,
}
/// macOS errors while the network is down or changing (Wi-Fi switch, sleep):
/// ENETDOWN, ENETUNREACH, EADDRNOTAVAIL, ENOBUFS, EHOSTDOWN, EHOSTUNREACH.
/// The datagram is lost, as on a lossy link; the session's resiliency
/// timeout, not the first failed send, decides when the connection is gone.
fn network_down(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(49 | 50 | 51 | 55 | 64 | 65))
}
impl UdpMedia {
    pub fn new(negotiated: NegotiatedMedia, allocated_ip: IpAddr) -> Result<Self> {
        let transport_header = negotiated.endpoint.transport_header.is_some_and(|v| v != 0);
        let session_priority = negotiated.endpoint.session_priority.unwrap_or(0);
        let port = negotiated
            .endpoint
            .udp_port
            .ok_or(Error::Invalid("missing negotiated media UDP port"))?;
        if port == 0 {
            return Err(Error::Invalid("missing media UDP port"));
        }
        let socket = negotiated.socket;
        set_receive_buffer(&socket, NATIVE_RECEIVE_BUFFER)?;
        // Wakes left from before this session.
        if let Some((receive, _)) = waker() {
            while receive.recv(&mut [0; 64]).is_ok() {}
        }
        let peer = SocketAddr::new(allocated_ip, port);
        // The session worker handles queued keyboard/mouse input between
        // socket reads; an idle wait lasts at most this long (was 5 ms). Input
        // and decoded pictures end it early (`wake_worker`); it still bounds
        // the worker's other timers (the MCP bridge's 10 ms audio ticks).
        socket.set_read_timeout(Some(Duration::from_millis(1)))?;
        socket.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut rng = rand::rngs::OsRng;
        let mut iv = [rng.next_u32() & 0x0fff_ffff, rng.next_u32()];
        if iv == [0; 2] {
            iv[1] = 1;
        }
        let sender = Sender::new(
            *negotiated.local_keys.key,
            negotiated.local_keys.salt,
            negotiated.local_keys.spi,
            0,
            iv,
        )?;
        let receiver = Receiver::new(
            *negotiated.peer_keys.key,
            negotiated.peer_keys.salt,
            negotiated.peer_keys.spi,
        )?
        .with_transport_header(transport_header);
        Ok(Self {
            socket,
            peer,
            sender,
            receiver,
            activation: Activation::default(),
            dropped: 0,
            transport_header,
            session_priority,
            last_received: Instant::now(),
        })
    }
    pub fn dropped_datagrams(&self) -> u64 {
        self.dropped
    }
    /// Time since the peer was last heard from.
    pub fn silent_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last_received)
    }
    pub fn send_plaintext(&mut self, plaintext: &[u8]) -> Result<()> {
        let packet = if self.transport_header {
            let header = DataHeader::decode(plaintext)?;
            let transport =
                crate::transport_protocol::transport_header(header, self.session_priority, true)?;
            self.sender
                .encrypt_with_transport_header(plaintext, transport)?
        } else {
            self.sender.encrypt(plaintext)?
        };
        let sent = match self.socket.send_to(&packet, self.peer) {
            Ok(sent) => sent,
            Err(error) if network_down(&error) => {
                counters::add(&counters::NETWORK_DOWN);
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        if sent != packet.len() {
            return Err(Error::Invalid("partial media datagram write"));
        }
        counters::add(&counters::SENT);
        counters::SENT_BYTES.fetch_add(sent as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
    pub fn send(&mut self, header: DataHeader, body: &[u8]) -> Result<()> {
        let plaintext = Zeroizing::new(MediaPacket::encode(header, body)?);
        self.send_plaintext(&plaintext)
    }
    /// Return the next valid datagram, or None when none is waiting. Bad
    /// datagrams are counted and skipped, so they do not end a drain early.
    pub fn receive(&mut self) -> Result<Option<Packet>> {
        for _ in 0..MAX_DROPPED_PER_RECEIVE {
            match self.receive_one()? {
                Received::Packet(packet) => return Ok(Some(packet)),
                Received::Dropped => continue,
                Received::Idle => return Ok(None),
            }
        }
        Ok(None)
    }
    /// Wait up to the socket's read timeout (1 ms) for a datagram; false when
    /// none came or the worker was woken (`wake_worker`).
    fn readable(&self) -> bool {
        use std::os::fd::AsRawFd;
        let Some((wake, _)) = waker() else { return true };
        let mut fds = [
            PollFd { fd: self.socket.as_raw_fd(), events: POLLIN, revents: 0 },
            PollFd { fd: wake.as_raw_fd(), events: POLLIN, revents: 0 },
        ];
        let ready = unsafe { poll(fds.as_mut_ptr(), 2, 1) };
        if ready < 0 {
            // EINTR and the like: let the blocking read decide.
            return true;
        }
        if fds[1].revents != 0 {
            while wake.recv(&mut [0; 64]).is_ok() {}
        }
        fds[0].revents != 0
    }
    fn receive_one(&mut self) -> Result<Received> {
        if !self.readable() {
            return Ok(Received::Idle);
        }
        // One extra byte detects over-limit datagrams instead of authenticating a truncation.
        let mut buffer = [0; 1601];
        let length = match self.socket.recv_from(&mut buffer) {
            Ok((length, source)) => {
                if source.ip() != self.peer.ip() {
                    counters::add(&counters::FOREIGN);
                    return Ok(Received::Dropped);
                }
                if source.port() != self.peer.port() {
                    counters::add(&counters::OTHER_PORT);
                }
                counters::add(&counters::RECEIVED);
                counters::RECEIVED_BYTES.fetch_add(length as u64, std::sync::atomic::Ordering::Relaxed);
                length
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(Received::Idle);
            }
            Err(e) if network_down(&e) => return Ok(Received::Idle),
            Err(e) => return Err(e.into()),
        };
        // Bad datagrams do not terminate an established session. The connected
        // socket filters peer addresses; GCM verifies provenance before delivery.
        let plaintext = match self.receiver.decrypt(&buffer[..length]) {
            Ok(plaintext) => plaintext,
            Err(Error::Crypto | Error::Invalid(_) | Error::Limit | Error::Truncated) => {
                self.dropped = self.dropped.saturating_add(1);
                counters::add(&counters::REJECTED);
                return Ok(Received::Dropped);
            }
            Err(error) => return Err(error),
        };
        let packet = match MediaPacket::parse(&plaintext) {
            Ok(packet) => packet,
            Err(Error::Invalid(_) | Error::Limit | Error::Truncated) => {
                self.dropped = self.dropped.saturating_add(1);
                counters::add(&counters::REJECTED);
                return Ok(Received::Dropped);
            }
            Err(error) => return Err(error),
        };
        self.last_received = Instant::now();
        // NO_ECN_SUPPORT clears native master+0x15a7 (L3 ECN), already off
        // here. It does not clear +0x15a8, the transport-word support bit.
        Ok(Received::Packet(Packet {
            header: packet.header,
            body: packet.body.to_vec(),
        }))
    }
    /// Initial channel-nine control exchange, using native bounded backoff.
    pub fn activate(&mut self) -> Result<()> {
        self.activate_cancellable(|| false)
    }
    /// Check cancellation between bounded socket reads, including long retries.
    pub fn activate_cancellable(&mut self, cancelled: impl Fn() -> bool) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(65);
        while self.activation.state() == State::Waiting && Instant::now() < deadline {
            if cancelled() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "media activation cancelled",
                )
                .into());
            }
            let invite = self.activation.invite()?;
            let timeout = self.activation.timeout();
            self.send_plaintext(&invite)?;
            let retry = Instant::now() + timeout;
            while Instant::now() < retry {
                if cancelled() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "media activation cancelled",
                    )
                    .into());
                }
                let packet = match self.receive() {
                    Ok(Some(p)) => p,
                    Ok(None) => continue,
                    Err(Error::Crypto) => continue,
                    Err(e) => return Err(e),
                };
                if packet.header.bytes[0] != CONTROL_CHANNEL || packet.header.bytes[1] & 8 == 0 {
                    continue;
                }
                if let Some(reply) = self.activation.receive(packet.header)? {
                    self.send_plaintext(&reply)?;
                }
                if self.activation.state() == State::Active {
                    // Native process_rx sends NO_ECN_SUPPORT while handling
                    // the first received packet (official debug log: just
                    // before "received peer data manager INVITE_OK").
                    let no_ecn = self
                        .activation
                        .packet(crate::transport_protocol::Control::NoEcnSupport, 0)?;
                    self.send_plaintext(&no_ecn)?;
                    return Ok(());
                }
                if self.activation.state() == State::Closed {
                    return Err(Error::Invalid("peer closed media activation"));
                }
            }
            if self.activation.exhausted() {
                break;
            }
        }
        Err(Error::Invalid("media activation timed out"))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn network_down_sends_are_lost_datagrams() {
        // ENETDOWN, ENETUNREACH, EADDRNOTAVAIL, ENOBUFS, EHOSTDOWN, EHOSTUNREACH.
        for code in [50, 51, 49, 55, 64, 65] {
            assert!(super::network_down(&std::io::Error::from_raw_os_error(
                code
            )));
        }
        // ECONNREFUSED, EACCES and EBADF stay errors.
        for code in [61, 13, 9] {
            assert!(!super::network_down(&std::io::Error::from_raw_os_error(
                code
            )));
        }
    }
}
