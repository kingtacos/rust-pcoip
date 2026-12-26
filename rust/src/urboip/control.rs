//! Offline USB management FCC decoder, separate from URBoIP channel-16 framing.
//!
//! Native ARM64 evidence: FCC decoder 0x1f22f0; management FSM 0x1f4948.
//! See work/local-macos/usb-redirect/offline-next/README.md for scope and evidence.
//! No transport, acknowledgement sending, device authorization or activation.
use crate::{Error, Result};

pub const CLIENT_CONTROL: u32 = 0x40;
pub const TABLE_UPDATE: u32 = 0x41;
pub const TABLE_ACK: u32 = 0x42;
pub const PING: u32 = 0x50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    ClassSubclassProtocol,
    ClassSubclass,
    Class,
    Blanket,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    Unused,
    VidPid { vendor: u16, product: u16 },
    Class { csp: [u8; 3], scope: Scope },
}

#[derive(Clone, PartialEq, Eq)]
pub struct Tables {
    allow: Vec<Rule>,
    deny: Vec<Rule>,
}

impl Tables {
    pub fn allow(&self) -> &[Rule] {
        &self.allow
    }

    pub fn deny(&self) -> &[Rule] {
        &self.deny
    }

    /// Native client treats this deny-table CSP as a storage-lockout marker,
    /// independent of scope. It is not a device identity or ordinary match.
    pub fn storage_lockout_marker(&self) -> bool {
        self.deny.iter().any(|rule| {
            matches!(
                rule,
                Rule::Class {
                    csp: [0xa0, 0xa0, 0xa0],
                    ..
                }
            )
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Message {
    ClientControl(u32),
    TableUpdate(Tables),
    TableAck,
    // Both words are retained. Reply/correlation semantics are not recovered.
    Ping { correlation: u32, word2: u32 },
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[..4].try_into().expect("checked field length"))
}

fn rule(bytes: &[u8]) -> Result<Rule> {
    match be32(bytes) {
        0 => Ok(Rule::Unused), // Native decoder discards the four unused bytes.
        1 => Ok(Rule::VidPid {
            vendor: u16::from_be_bytes([bytes[4], bytes[5]]),
            product: u16::from_be_bytes([bytes[6], bytes[7]]),
        }),
        2 => Ok(Rule::Class {
            csp: [bytes[4], bytes[5], bytes[6]],
            scope: match bytes[7] {
                0 => Scope::ClassSubclassProtocol,
                1 => Scope::ClassSubclass,
                2 => Scope::Class,
                3 => Scope::Blanket,
                _ => return Err(Error::Invalid("USB policy match scope")),
            },
        }),
        _ => Err(Error::Invalid("USB policy entry kind")),
    }
}

/// Decode a complete FCC body. Capacity comes from negotiated `usba`, not bytes.
/// Only modern equal-size allow/deny tables are supported; legacy 10/12 and its
/// shortened 172-byte variant are rejected. Native decoder's minimum is 172.
/// Exact length and scope validation are stricter local policy. The caller's
/// maximum is an allocation budget, not a recovered protocol maximum.
pub fn decode(bytes: &[u8], capacity: u16, max_entries_per_table: usize) -> Result<Message> {
    if bytes.len() < 4 {
        return Err(Error::Invalid("USB management header"));
    }
    match be32(bytes) {
        CLIENT_CONTROL if bytes.len() == 8 => Ok(Message::ClientControl(be32(&bytes[4..]))),
        TABLE_ACK if bytes.len() == 4 => Ok(Message::TableAck),
        PING if bytes.len() == 12 => Ok(Message::Ping {
            correlation: be32(&bytes[4..]),
            word2: be32(&bytes[8..]),
        }),
        TABLE_UPDATE => {
            let count = usize::from(capacity);
            if count > max_entries_per_table {
                return Err(Error::Limit);
            }
            if bytes.len() < 172 || count == 0 || bytes.len() != 4 + count * 16 {
                return Err(Error::Invalid("USB policy modern table length"));
            }
            let mut allow = Vec::with_capacity(count);
            let mut deny = Vec::with_capacity(count);
            for (index, entry) in bytes[4..].chunks_exact(8).enumerate() {
                let entry = rule(entry)?;
                if index < count {
                    allow.push(entry);
                } else {
                    deny.push(entry);
                }
            }
            Ok(Message::TableUpdate(Tables { allow, deny }))
        }
        _ => Err(Error::Invalid("USB management kind/length")),
    }
}

/// Offline policy receipt state, deliberately incapable of granting attachment.
/// Storage lockout is monotonic for this object; create a new object only for a
/// new session. Native lockout-reset ordering is still unresolved. Receipt of a
/// table is not evidence that the native activation prerequisites are satisfied.
#[derive(Default)]
pub struct PolicyInbox {
    tables: Option<Tables>,
    storage_lockout: bool,
}

impl PolicyInbox {
    pub fn tables(&self) -> Option<&Tables> {
        self.tables.as_ref()
    }

    pub fn storage_lockout(&self) -> bool {
        self.storage_lockout
    }

    /// Valid updates replace, never merge. Client control clears both tables;
    /// value 1 sets lockout, and no other value is interpreted as permission.
    /// Any decoding error invalidates the old tables but retains lockout; this
    /// conservative error behavior is our local policy, not a native FSM claim.
    pub fn receive(
        &mut self,
        bytes: &[u8],
        capacity: u16,
        max_entries_per_table: usize,
    ) -> Result<Message> {
        let message = match decode(bytes, capacity, max_entries_per_table) {
            Ok(message) => message,
            Err(error) => {
                self.tables = None;
                return Err(error);
            }
        };
        match &message {
            Message::ClientControl(value) => {
                self.tables = None;
                self.storage_lockout |= *value == 1;
            }
            Message::TableUpdate(tables) => {
                self.storage_lockout |= tables.storage_lockout_marker();
                self.tables = Some(tables.clone());
            }
            Message::TableAck | Message::Ping { .. } => {}
        }
        Ok(message)
    }
}
