//! Offline, restricted MSC select-configuration codec. No device announcement.
//! Binary evidence: agent 0x926f40/0x926790, ARM64 0x21d590.
//! Scope and local restrictions: work/local-macos/usb-redirect/offline-enumeration/README.md.
use crate::{Error, Result};

const URB_LEN: usize = 80; // 24 fixed + 16 interface + two 20-byte pipes
const CONFIG_LEN: usize = 32; // configuration + interface + two endpoint descriptors

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("checked field length"))
}

/// Represents only a generated function-0 request for one alt-0 MSC interface,
/// transparent SCSI/Bulk-Only Transport, with one bulk endpoint each direction.
/// VID/PID/device strings, policy, Plugin2, USB speed and mounting are outside it.
/// Payload-bearing objects deliberately have no Debug implementation.
pub struct MassStorageConfigurationRequest<'a> {
    request_id: u32,
    body: &'a [u8],
    configuration: &'a [u8],
}

impl<'a> MassStorageConfigurationRequest<'a> {
    pub fn request_id(&self) -> u32 {
        self.request_id
    }

    pub fn configuration_value(&self) -> u8 {
        self.configuration[5]
    }

    pub fn interface_number(&self) -> u8 {
        self.configuration[11]
    }

    pub fn configuration_descriptor(&self) -> &'a [u8] {
        self.configuration
    }

    pub fn endpoint_addresses(&self) -> [u8; 2] {
        [self.configuration[20], self.configuration[27]]
    }

    /// Bounds and exact single-interface descriptor shape are local restrictions,
    /// not a complete parser or claims about all native accepted configurations.
    pub fn decode(bytes: &'a [u8], max_descriptor: usize) -> Result<Self> {
        if bytes.len() < 24 {
            return Err(Error::Truncated);
        }
        let descriptor_len = le32(&bytes[16..20]) as usize;
        if descriptor_len > max_descriptor {
            return Err(Error::Limit);
        }
        if le32(&bytes[4..8]) != 3
            || le32(&bytes[8..12]) as usize != URB_LEN
            || le32(&bytes[12..16]) != 3
            || descriptor_len != CONFIG_LEN
            || le32(&bytes[20..24]) != 0
            || bytes.len() != 24 + URB_LEN + CONFIG_LEN
        {
            return Err(Error::Invalid("MSC select-configuration envelope"));
        }
        let body = &bytes[24..];
        if u16::from_le_bytes([body[0], body[1]]) as usize != URB_LEN
            || u16::from_le_bytes([body[2], body[3]]) != 0
            || body[4..16].iter().any(|byte| *byte != 0)
            || le32(&body[16..20]) as usize != URB_LEN
            || le32(&body[20..24]) != 0
        {
            return Err(Error::Invalid("MSC select-configuration URB"));
        }
        let configuration = &body[URB_LEN..];
        if configuration[..2] != [9, 2]
            || u16::from_le_bytes([configuration[2], configuration[3]]) as usize != CONFIG_LEN
            || configuration[4] != 1
            || configuration[5] == 0
            || configuration[9..11] != [9, 4]
            || configuration[12..17] != [0, 2, 8, 6, 0x50]
        {
            return Err(Error::Invalid("MSC configuration descriptor shape/class"));
        }
        let interface = &body[24..40];
        if u16::from_le_bytes([interface[0], interface[1]]) != 56
            || interface[2] != configuration[11]
            || interface[3] != 0
            || interface[4..8].iter().any(|byte| *byte != 0)
            || le32(&interface[8..12]) != 0
            || le32(&interface[12..16]) != 2
        {
            return Err(Error::Invalid("MSC interface request"));
        }
        let mut addresses = [0; 2];
        for (index, start) in [18, 25].into_iter().enumerate() {
            let ep = &configuration[start..start + 7];
            let address = ep[2];
            let packet = u16::from_le_bytes([ep[4], ep[5]]);
            if ep[..2] != [7, 5]
                || address & 0x70 != 0
                || address & 0xf == 0
                || ep[3] != 2
                || !matches!(packet, 8 | 16 | 32 | 64 | 512)
            {
                return Err(Error::Invalid("MSC bulk endpoint descriptor"));
            }
            addresses[index] = address;
            let pipe = &body[40 + index * 20..60 + index * 20];
            if pipe[..12].iter().any(|byte| *byte != 0)
                || pipe[16..20].iter().any(|byte| *byte != 0)
            {
                return Err(Error::Invalid("MSC unsupported pipe request fields"));
            }
        }
        if (addresses[0] ^ addresses[1]) & 0x80 == 0 {
            return Err(Error::Invalid("MSC bulk endpoint directions"));
        }
        Ok(Self {
            request_id: le32(&bytes[..4]),
            body,
            configuration,
        })
    }

    /// Serialize recovered success fields only. Handles are caller-provided
    /// opaque offline values; native allocation/lifetime is not reproduced.
    /// This does not select a device configuration, authorize it or create it.
    pub fn complete_success(
        &self,
        configuration_handle: u32,
        interface_handle: u32,
        endpoint_handles: [u32; 2],
        max_transfer: u32,
    ) -> Result<Vec<u8>> {
        if configuration_handle == 0
            || interface_handle == 0
            || endpoint_handles.contains(&0)
            || endpoint_handles[0] == endpoint_handles[1]
            || max_transfer == 0
        {
            return Err(Error::Invalid("MSC local handle/transfer policy"));
        }
        let mut bytes = Vec::with_capacity(8 + self.body.len());
        bytes.extend_from_slice(&self.request_id.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes()); // success APDU status
        bytes.extend_from_slice(self.body);
        bytes[12..16].copy_from_slice(&0u32.to_le_bytes()); // success URB status
        bytes[28..32].copy_from_slice(&configuration_handle.to_le_bytes());
        bytes[36..39].copy_from_slice(&self.configuration[14..17]);
        bytes[39] = 0;
        bytes[40..44].copy_from_slice(&interface_handle.to_le_bytes());
        for (index, start) in [18, 25].into_iter().enumerate() {
            let ep = &self.configuration[start..start + 7];
            let offset = 48 + index * 20;
            bytes[offset..offset + 2].copy_from_slice(&ep[4..6]);
            bytes[offset + 2] = ep[2];
            bytes[offset + 3] = ep[6];
            bytes[offset + 4..offset + 8].copy_from_slice(&2u32.to_le_bytes()); // bulk
            bytes[offset + 8..offset + 12].copy_from_slice(&endpoint_handles[index].to_le_bytes());
            let requested = le32(&self.body[52 + index * 20..56 + index * 20]);
            let limit = if requested == 0 {
                max_transfer
            } else {
                requested.min(max_transfer)
            };
            bytes[offset + 12..offset + 16].copy_from_slice(&limit.to_le_bytes());
            bytes[offset + 16..offset + 20].fill(0);
        }
        Ok(bytes)
    }
}
