//! Recovered subset of PCoIP session description (PSDP) fields.
//! This does not yet produce a complete offer: imaging/audio/input media need negotiation.
//! Evidence: PCoIPCore ARM64 0x19dec8, 0x19d19c, 0x19d640.
use crate::{Error, Result, crypto, tlv};
use rand::{CryptoRng, RngCore};
use zeroize::Zeroizing;
const fn tag(bytes: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*bytes)
}

pub struct GeneralOffer<'a> {
    /// Opaque endpoint advertisement recovered from the session context.
    pub endpoint_advertisement: &'a [u8],
    pub client_ip: &'a str,
    pub mac: [u8; 6],
    pub client_pri: u32,
    pub connect_tag: &'a str,
    pub udp_port: Option<u16>,
}
pub fn general(offer: &GeneralOffer<'_>) -> Result<Vec<u8>> {
    if offer.client_ip.parse::<std::net::IpAddr>().is_err() {
        return Err(Error::Invalid("invalid client IP address"));
    }
    let mut out = Vec::new();
    tlv::write(&mut out, tag(b"eadv"), offer.endpoint_advertisement)?;
    tlv::write(&mut out, tag(b"cipa"), offer.client_ip.as_bytes())?;
    tlv::write(&mut out, tag(b"cmac"), &offer.mac)?;
    tlv::write_u32(&mut out, tag(b"cpri"), offer.client_pri)?;
    tlv::write(&mut out, tag(b"ctag"), offer.connect_tag.as_bytes())?;
    if let Some(port) = offer.udp_port {
        tlv::write(&mut out, tag(b"cprt"), &port.to_be_bytes())?;
    }
    Ok(out)
}

pub struct Aes256Offer {
    pub key: Zeroizing<[u8; 32]>,
    pub salt: u32,
    pub spi: u32,
}
impl Aes256Offer {
    /// Native SCS offer (0x19d19c) masks the data key with the tag's second
    /// key, then encrypts it with the mutual-authentication wrapping key when
    /// one exists (64 bytes) or writes the masked 32 bytes raw (captured
    /// official offer to the user's server: 2key(32)).
    pub fn encode_scs<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        wrapping_key: Option<&[u8; 32]>,
        second_tag_key: &[u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let masked = Self {
            key: Zeroizing::new(std::array::from_fn(|i| self.key[i] ^ second_tag_key[i])),
            salt: self.salt,
            spi: self.spi,
        };
        masked.encode(rng, wrapping_key)
    }
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R, spi: u32) -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(key.as_mut());
        Self {
            key,
            salt: rng.next_u32(),
            spi,
        }
    }
    /// Encodes AES-256-GCM fields. With a broker session key, 2key uses the
    /// broker's 16-byte-IV envelope; the original allows a raw 32-byte key otherwise.
    pub fn encode<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        broker_key: Option<&[u8; 32]>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::new());
        tlv::write_u32(&mut out, tag(b"psec"), 2)?;
        let wrapped = if let Some(key) = broker_key {
            let mut iv = [0u8; 16];
            rng.fill_bytes(&mut iv);
            Zeroizing::new(crypto::seal_with_iv(key, &iv, self.key.as_ref())?)
        } else {
            Zeroizing::new(self.key.to_vec())
        };
        tlv::write(&mut out, tag(b"2key"), &wrapped)?;
        tlv::write_u32(&mut out, tag(b"2slt"), self.salt)?;
        tlv::write_u32(&mut out, tag(b"2spi"), self.spi)?;
        Ok(out)
    }
}

/// Sensitive answer data has no Debug implementation.
pub struct Aes256Answer {
    pub key: Zeroizing<[u8; 32]>,
    pub salt: u32,
    pub spi: u32,
}
pub fn parse_aes256_answer(bytes: &[u8], broker_key: Option<&[u8; 32]>) -> Result<Aes256Answer> {
    let mut reader = tlv::Reader::new(bytes)?;
    let (mut algorithm, mut key, mut salt, mut spi) = (None, None, None, None);
    while let Some(field) = reader.read()? {
        match field.tag {
            n if n == tag(b"psec") => {
                if algorithm.is_some() {
                    return Err(Error::Invalid("duplicate encryption algorithm"));
                }
                algorithm = Some(field.u32()?);
            }
            n if n == tag(b"2key") => {
                if key.is_some() {
                    return Err(Error::Invalid("duplicate encryption key"));
                }
                let data = match (broker_key, field.value.len()) {
                    (None, 32) => Zeroizing::new(field.value.to_vec()),
                    (Some(broker_key), 64) => crypto::open(broker_key, field.value)?,
                    (None, 64) => {
                        return Err(Error::Invalid("wrapped answer requires broker session key"));
                    }
                    (Some(_), 32) => {
                        return Err(Error::Invalid(
                            "unwrapped AES-256 key rejected when wrapping key is active",
                        ));
                    }
                    _ => return Err(Error::Invalid("unexpected AES-256 key field length")),
                };
                key = Some(Zeroizing::new(data.as_slice().try_into().map_err(
                    |_| Error::Invalid("invalid decrypted AES-256 key length"),
                )?));
            }
            n if n == tag(b"2slt") => {
                if salt.is_some() {
                    return Err(Error::Invalid("duplicate salt"));
                }
                salt = Some(field.u32()?);
            }
            n if n == tag(b"2spi") => {
                if spi.is_some() {
                    return Err(Error::Invalid("duplicate SPI"));
                }
                spi = Some(field.u32()?);
            }
            _ => {}
        }
    }
    if algorithm != Some(2) {
        return Err(Error::Invalid("AES-256-GCM not negotiated"));
    }
    Ok(Aes256Answer {
        key: key.ok_or(Error::Invalid("missing AES-256 key"))?,
        salt: salt.ok_or(Error::Invalid("missing salt"))?,
        spi: spi.ok_or(Error::Invalid("missing SPI"))?,
    })
}

/// Modern SCS flow after a valid VERSION (key scrambling disabled, see
/// session_negotiation): the answer key is not XOR-masked.
pub fn parse_unscrambled_aes256_answer(
    bytes: &[u8],
    wrapping_key: Option<&[u8; 32]>,
) -> Result<Aes256Answer> {
    let answer = parse_aes256_answer(bytes, wrapping_key)?;
    if !(256..=0x7fff_ffff).contains(&answer.spi) {
        return Err(Error::Invalid("invalid negotiated data SPI"));
    }
    Ok(answer)
}
/// Native SCS answer unmasks with the tag's first key after envelope decryption
/// while key scrambling is enabled (no VERSION exchange, e.g. legacy client).
/// Evidence: Core ARM64 0x19d640.
pub fn parse_scs_aes256_answer(
    bytes: &[u8],
    wrapping_key: Option<&[u8; 32]>,
    first_tag_key: &[u8; 32],
) -> Result<Aes256Answer> {
    let mut answer = parse_aes256_answer(bytes, wrapping_key)?;
    for (byte, mask) in answer.key.iter_mut().zip(first_tag_key) {
        *byte ^= mask;
    }
    if !(256..=0x7fff_ffff).contains(&answer.spi) {
        return Err(Error::Invalid("invalid negotiated data SPI"));
    }
    Ok(answer)
}
