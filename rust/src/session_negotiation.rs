//! Authenticated signaling INVITE/INVITE_OK/ACK exchange for H.264 and KMP.
use crate::session_tls::StreamSocket;
use crate::{
    Error, Result, endpoint, media, psdp, secure_frame,
    session_probe::DesktopSignaling,
    signaling::{self, MessageType},
};
use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Official client default `pcoip.udp_port`.
pub const NATIVE_UDP_PORT: u16 = 50002;
pub struct NegotiatedMedia {
    pub display_enabled: bool,
    pub endpoint: crate::session_endpoint::GeneralAnswer,
    pub socket: UdpSocket,
    pub local_keys: psdp::Aes256Offer,
    pub peer_keys: psdp::Aes256Answer,
    pub capabilities: media::VideoInputAnswer,
}
impl DesktopSignaling {
    pub fn send_apdu(&mut self, apdu: &[u8]) -> Result<()> {
        let frame = Zeroizing::new(secure_frame::encode(apdu)?);
        self.transport.write_all(&frame)?;
        self.transport.flush()?;
        Ok(())
    }
    pub fn receive_apdu(&mut self, timeout: Duration) -> Result<Zeroizing<Vec<u8>>> {
        if timeout.is_zero() || timeout > Duration::from_secs(120) {
            return Err(Error::Invalid("invalid signaling receive timeout"));
        }
        let deadline = Instant::now() + timeout;
        let mut buffer = [0; 4096];
        loop {
            if let Some(message) = self.messages.next_message()? {
                return Ok(message);
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(Error::Invalid("signaling receive timed out"))?;
            self.transport.sock().set_read_timeout(Some(remaining))?;
            let n = self.transport.read(&mut buffer)?;
            if n == 0 {
                return Err(Error::Invalid("desktop signaling closed"));
            }
            self.messages.push(&buffer[..n])?;
        }
    }
    /// Reserves the media UDP port before offering it; keeps the bound socket and
    /// both directional key descriptions alive after capability negotiation.
    pub fn negotiate_h264_input(&mut self) -> Result<NegotiatedMedia> {
        let address = self.transport.sock().local_addr()?.ip();
        let any = match address {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        // Native default local UDP port: config `pcoip.udp_port` = "50002"
        // (Core strings 0x508588/0x508597); the captured official offer has
        // cprt=50002. Fall back to an ephemeral port if it is in use.
        let socket =
            UdpSocket::bind((any, NATIVE_UDP_PORT)).or_else(|_| UdpSocket::bind((any, 0)))?;
        #[cfg(target_os = "macos")]
        let advertisement = endpoint::native_macos_arm64(
            &crate::macos_host::endpoint_os_description()?,
            crate::macos_host::processor_count()?,
            crate::macos_host::endpoint_free_memory_mib(),
        )?;
        #[cfg(not(target_os = "macos"))]
        let advertisement = endpoint::macos_arm64("Rust PCoIP", [0, 1, 0], 1)?;
        let mut rng = rand::rngs::OsRng;
        #[cfg(target_os = "macos")]
        let mac = crate::macos_host::local_mac(address);
        #[cfg(not(target_os = "macos"))]
        let mac = [0; 6];
        let general = psdp::general(&psdp::GeneralOffer {
            endpoint_advertisement: &advertisement,
            client_ip: &address.to_string(),
            mac,
            client_pri: 0,
            connect_tag: &self.identity.signaling_tag,
            udp_port: Some(socket.local_addr()?.port()),
        })?;
        let local_keys = psdp::Aes256Offer::generate(&mut rng, self.offered_spi);
        let mut offer = Zeroizing::new(general);
        offer.extend_from_slice(&crate::session_endpoint::udp_data2_transport_capabilities(
            1200,
        )?);
        // Native version_neg_trusted (0x13d724) calls
        // tera_pri_disable_udp_key_scrambling (0x48dd8) after every valid
        // VERSION, clearing the PRI+0x379f/0x37a0 flags that gate tag-key XOR
        // masking in psdp_tera_encryption_create_offer (0x19d19c) and the
        // answer parser (0x19d640). The modern SCS flow therefore sends the
        // data key unmasked: raw 32 bytes, or wrapped with mutual auth.
        offer.extend_from_slice(
            &local_keys.encode(&mut rng, self.authentication.wrapping_key.as_deref())?,
        );
        // The official client's complete media offer (types 0–10), by user
        // decision; Sound ▸ Uncompressed Audio leaves Opus out.
        let audio = if crate::audio::uncompressed_wanted() {
            media::AudioOffer::Uncompressed
        } else {
            media::AudioOffer::Native
        };
        offer.extend_from_slice(&media::media_offer(audio)?);
        let invite = Zeroizing::new(signaling::encode_invite(&offer)?);
        self.send_apdu(&invite)?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(Error::Invalid("media negotiation timed out"))?;
            let answer = self.receive_apdu(remaining)?;
            let message = signaling::decode(&answer)?;
            match message.kind {
                MessageType::InviteOk => {
                    let endpoint = crate::session_endpoint::parse_general_answer(message.payload)?;
                    // Native selects data protocol version 2 when the answer
                    // lists pcoip_data_2 (1); the captured server answered [0, 1].
                    if (!endpoint.data_encodings.is_empty()
                        && !endpoint.data_encodings.contains(&1))
                        || (!endpoint.encapsulations.is_empty() && endpoint.encapsulations != [1])
                    {
                        return Err(Error::Invalid("unsupported negotiated data transport"));
                    }
                    let peer_keys = psdp::parse_unscrambled_aes256_answer(
                        message.payload,
                        self.authentication.wrapping_key.as_deref(),
                    )?;
                    let capabilities = media::parse_video_input_answer(message.payload)?;
                    capabilities.validate_h264_legacy_input()?;
                    let display_enabled =
                        crate::display_topology::parse_ddc_answer(message.payload)?
                            .is_some_and(|answer| answer.enabled && answer.encoding == Some(0));
                    self.send_apdu(&signaling::encode_control(MessageType::Ack, None)?)?;
                    // Native capability_neg (0x13e2ac → 0x13ead8) follows ACK with
                    // BYE cause 0x406 "SSIG negotiation complete - closing TLS
                    // connection" and waits for BYE_OK in neg_complete (0x13eb94).
                    self.send_apdu(&signaling::encode_control(
                        MessageType::Bye,
                        Some(signaling::NEGOTIATION_COMPLETE),
                    )?)?;
                    return Ok(NegotiatedMedia {
                        display_enabled,
                        endpoint,
                        socket,
                        local_keys,
                        peer_keys,
                        capabilities,
                    });
                }
                MessageType::Ping => {
                    self.send_apdu(&signaling::encode_control(MessageType::Pong, None)?)?
                }
                MessageType::Bye => {
                    self.send_apdu(&signaling::encode_control(MessageType::ByeOk, None)?)?;
                    return Err(Error::Invalid("desktop ended media negotiation"));
                }
                MessageType::NotAcceptable => {
                    return Err(Error::Invalid("desktop rejected H264/input capabilities"));
                }
                _ => return Err(Error::Invalid("unexpected media negotiation message")),
            }
        }
    }
}
