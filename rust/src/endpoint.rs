//! Endpoint advertisement protobuf recovered from native protobuf-c descriptors.
//! Schema evidence: analysis/endpoint-protobuf-schema.json; native serializer fixtures.
use crate::{Error, Result};
fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        out.push((value as u8) | 128);
        value >>= 7;
    }
    out.push(value as u8);
}
fn number(out: &mut Vec<u8>, field: u32, value: u32) {
    varint(out, u64::from(field) << 3);
    varint(out, u64::from(value));
}
fn bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    varint(out, (u64::from(field) << 3) | 2);
    varint(out, value.len() as u64);
    out.extend_from_slice(value);
}
/// Generic fixture serializer with caller-supplied metadata.
/// macOS connection negotiation uses native_macos_arm64 instead.
pub fn macos_arm64(name: &str, version: [u32; 3], cores: u32) -> Result<Vec<u8>> {
    if name.is_empty() || name.len() > 255 || name.contains('\0') || cores == 0 || cores > 4096 {
        return Err(Error::Invalid("invalid endpoint metadata"));
    }
    let mut out = Vec::new();
    number(&mut out, 1, 1);
    number(&mut out, 2, 1);
    let mut v = Vec::new();
    for (i, value) in version.into_iter().enumerate() {
        number(&mut v, i as u32 + 1, value);
    }
    bytes(&mut out, 3, &v);
    bytes(&mut out, 12, name.as_bytes());
    let mut os = Vec::new();
    number(&mut os, 1, 4);
    number(&mut os, 4, 64);
    bytes(&mut out, 13, &os);
    let mut cpu = Vec::new();
    number(&mut cpu, 1, 3);
    number(&mut cpu, 4, 64);
    number(&mut cpu, 6, cores);
    bytes(&mut out, 14, &cpu);
    Ok(out)
}

/// Native generator at Core 0x1609a0. Dynamic OS/CPU/memory inputs are
/// supplied by macos_host; the version/build fields come from the shared profile.
#[cfg(feature = "network")]
pub fn native_macos_arm64(
    os_description: &str,
    cores: u32,
    free_memory_mib: u32,
) -> Result<Vec<u8>> {
    if os_description.is_empty()
        || os_description.len() > 255
        || os_description.contains('\0')
        || cores == 0
        || cores > 4096
    {
        return Err(Error::Invalid("invalid native endpoint metadata"));
    }
    let profile = crate::client_profile::profile();
    let mut out = Vec::new();
    number(&mut out, 1, 1);
    number(&mut out, 2, 1);
    let mut version = Vec::new();
    for (index, value) in profile["endpoint_version"]
        .as_array()
        .expect("endpoint version")
        .iter()
        .enumerate()
    {
        number(
            &mut version,
            index as u32 + 1,
            value.as_u64().expect("version number") as u32,
        );
    }
    bytes(
        &mut version,
        5,
        crate::client_profile::text("endpoint_branch").as_bytes(),
    );
    bytes(
        &mut version,
        6,
        crate::client_profile::text("endpoint_date_built").as_bytes(),
    );
    bytes(&mut out, 3, &version);
    bytes(
        &mut out,
        11,
        crate::client_profile::text("endpoint_firmware").as_bytes(),
    );
    bytes(
        &mut out,
        12,
        crate::client_profile::text("endpoint_device_name").as_bytes(),
    );
    let mut os = Vec::new();
    number(&mut os, 1, 4);
    bytes(&mut os, 2, os_description.as_bytes());
    number(&mut os, 4, 64);
    bytes(&mut out, 13, &os);
    let mut cpu = Vec::new();
    number(&mut cpu, 1, 3);
    number(&mut cpu, 4, 64);
    number(&mut cpu, 6, cores);
    bytes(&mut out, 14, &cpu);
    number(&mut out, 15, free_memory_mib);
    Ok(out)
}
