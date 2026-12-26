//! AES-256-GCM data packets. ARM64 sender evidence: Core 0x1e1f98.
//! This is the encrypted payload layer, not UDP/TCP connection establishment.
use crate::{Error, Result};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;
const MAX_PACKET: usize = 1600;

pub struct Sender {
    key: Zeroizing<[u8; 32]>,
    salt: u32,
    spi: u32,
    sequence: u32,
    iv: [u32; 2],
    exhausted: bool,
}
impl Sender {
    /// Each negotiated key must have a unique IV seed. Callers must persist this
    /// state for the session and replace the key before sequence exhaustion.
    pub fn new(key: [u8; 32], salt: u32, spi: u32, sequence: u32, iv: [u32; 2]) -> Result<Self> {
        if spi == 0 || iv == [0; 2] {
            return Err(Error::Invalid("invalid encrypted channel state"));
        }
        Ok(Self {
            key: Zeroizing::new(key),
            salt,
            spi,
            sequence,
            iv,
            exhausted: false,
        })
    }
    /// The reliable transport must choose its inner padding so payload lengths
    /// are 11..=14 modulo 16. Native AES adds only 0..3 trailer padding bytes.
    pub fn encrypt(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.encrypt_framed(payload, None)
    }
    /// Core 0x1e1f98: optional clear transport word precedes the AES header,
    /// outside both ciphertext and AAD. It adds four bytes to the datagram.
    pub fn encrypt_with_transport_header(
        &mut self,
        payload: &[u8],
        header: u32,
    ) -> Result<Vec<u8>> {
        self.encrypt_framed(payload, Some(header | 0x8000_0000))
    }
    fn encrypt_framed(&mut self, payload: &[u8], transport: Option<u32>) -> Result<Vec<u8>> {
        if self.exhausted {
            return Err(Error::Invalid("data encryption sequence exhausted"));
        }
        let padded = payload
            .len()
            .checked_add(2)
            .ok_or(Error::Limit)?
            .div_ceil(4)
            .checked_mul(4)
            .ok_or(Error::Limit)?;
        if !padded.is_multiple_of(16) {
            return Err(Error::Invalid(
                "data payload requires inner transport padding",
            ));
        }
        let prefix_length = if transport.is_some() { 4 } else { 0 };
        if padded + 32 + prefix_length > MAX_PACKET {
            return Err(Error::Limit);
        }
        let mut header = [0; 16];
        header[..4].copy_from_slice(&self.spi.to_be_bytes());
        header[4..8].copy_from_slice(&self.sequence.to_be_bytes());
        header[8..12].copy_from_slice(&self.iv[0].to_be_bytes());
        header[12..].copy_from_slice(&self.iv[1].to_be_bytes());
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&self.salt.to_be_bytes());
        nonce[4..].copy_from_slice(&header[8..]);
        let mut plain = Zeroizing::new(vec![0; padded]);
        plain[..payload.len()].copy_from_slice(payload);
        plain[padded - 2] = (padded - payload.len() - 2) as u8;
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| Error::Crypto)?;
        let encrypted = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &header[..8],
                },
            )
            .map_err(|_| Error::Crypto)?;
        let mut packet = Vec::with_capacity(prefix_length + 16 + encrypted.len());
        if let Some(word) = transport {
            packet.extend_from_slice(&word.to_be_bytes());
        }
        packet.extend_from_slice(&header);
        packet.extend_from_slice(&encrypted);
        // Native LFSR transition recovered from 0x1e1f98; IV bytes are big endian.
        let [high, low] = self.iv;
        self.iv = [
            (((u64::from(high) << 32 | u64::from(low)) >> 31) & 0x0fff_ffff) as u32,
            low.wrapping_shl(1) | ((low ^ (high >> 27)) & 1),
        ];
        if self.sequence == u32::MAX || self.iv == [0; 2] {
            self.exhausted = true;
        } else {
            self.sequence += 1;
        }
        Ok(packet)
    }
}
pub struct Receiver {
    key: Zeroizing<[u8; 32]>,
    salt: u32,
    spi: u32,
    highest: Option<u32>,
    transport_header: bool,
}
impl Receiver {
    pub fn new(key: [u8; 32], salt: u32, spi: u32) -> Result<Self> {
        if spi == 0 {
            return Err(Error::Invalid("zero receive SPI"));
        }
        Ok(Self {
            key: Zeroizing::new(key),
            salt,
            spi,
            highest: None,
            transport_header: false,
        })
    }
    /// Framing follows negotiated `pclr`, never an unauthenticated packet hint.
    pub fn with_transport_header(mut self, enabled: bool) -> Self {
        self.transport_header = enabled;
        self
    }
    /// Native receive policy (Core 0x1e2e5c): authenticate first, then accept
    /// sequence numbers within 1024 of the high watermark, including duplicates.
    /// Reliable channel sequencing must handle duplicates above this layer.
    pub fn decrypt(&mut self, packet: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if packet.len() > MAX_PACKET {
            return Err(Error::Limit);
        }
        let packet = if self.transport_header {
            packet.get(4..).ok_or(Error::Truncated)?
        } else {
            packet
        };
        if packet.len() < 48 || !packet.len().is_multiple_of(16) {
            return Err(Error::Invalid("invalid encrypted data length"));
        }
        let spi = u32::from_be_bytes(packet[..4].try_into().unwrap());
        if spi != self.spi {
            return Err(Error::Invalid("unexpected data SPI"));
        }
        let sequence = u32::from_be_bytes(packet[4..8].try_into().unwrap());
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&self.salt.to_be_bytes());
        nonce[4..].copy_from_slice(&packet[8..16]);
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| Error::Crypto)?;
        let mut plain = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &packet[16..],
                        aad: &packet[..8],
                    },
                )
                .map_err(|_| Error::Crypto)?,
        );
        let padding = usize::from(plain[plain.len() - 2]);
        let payload_end = plain
            .len()
            .checked_sub(padding + 2)
            .ok_or(Error::Invalid("invalid data padding"))?;
        if padding > 3 {
            return Err(Error::Invalid("invalid data padding"));
        }
        if let Some(highest) = self.highest
            && highest.saturating_sub(sequence) > 1024
        {
            return Err(Error::Invalid("stale data packet"));
        }
        // Native authenticates the trailer but only checks its padding count.
        // Do not impose zero-padding/next-header checks absent from that peer.
        self.highest = Some(
            self.highest
                .map_or(sequence, |highest| highest.max(sequence)),
        );
        plain.truncate(payload_end);
        Ok(plain)
    }
}
