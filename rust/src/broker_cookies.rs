//! Native broker session cookie map, not a browser cookie jar.
//! BrokerClient0x8b3a8 stores name/value up to the first semicolon, replacing
//! by name. Attribute scope/expiry is not interpreted. Only the owning verified
//! broker transport uses this map; redirects and endpoint changes are rejected.
use crate::{Error, Result, broker_http::MAX_HEADER_BYTES};
use std::{collections::BTreeMap, fmt::Write};
use zeroize::{Zeroize, Zeroizing};

#[derive(Default)]
pub struct BrokerCookies {
    entries: BTreeMap<String, Zeroizing<String>>,
}
impl BrokerCookies {
    /// Raw text after Set-Cookie's colon, preserving native separator behavior.
    /// The recovered parser requires colon+space and a semicolon after '='.
    pub fn set(&mut self, raw: &str) -> Result<()> {
        let Some(value) = raw.strip_prefix(' ') else {
            return Ok(());
        };
        let Some((pair, _)) = value.split_once(';') else {
            return Ok(());
        };
        let Some((name, value)) = pair.split_once('=') else {
            return Ok(());
        };
        if raw.bytes().any(|b| b < 32 || b == 127) {
            return Err(Error::Invalid("invalid broker cookie encoding"));
        }
        let previous = self.entries.get(name);
        if previous.is_none() && self.entries.len() >= 64 {
            return Err(Error::Limit);
        }
        let current: usize = self
            .entries
            .iter()
            .map(|(key, value)| key.len() + value.len() + 3)
            .sum();
        let replaced = previous.map_or(0, |v| name.len() + v.len() + 3);
        if current - replaced + name.len() + value.len() + 3 > MAX_HEADER_BYTES / 2 {
            return Err(Error::Limit);
        }
        self.entries
            .insert(name.to_owned(), Zeroizing::new(value.to_owned()));
        Ok(())
    }
    pub fn header(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::new());
        for (name, value) in &self.entries {
            if !text.is_empty() {
                text.push_str("; ");
            }
            write!(text, "{name}={}", **value).unwrap();
        }
        text
    }
}
impl Drop for BrokerCookies {
    fn drop(&mut self) {
        for (mut name, _) in std::mem::take(&mut self.entries) {
            name.zeroize();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_and_separate_broker_sessions() {
        let mut session = BrokerCookies::default();
        for index in 0..64 {
            session.set(&format!(" name{index}=value; Path=/")).unwrap();
        }
        assert!(matches!(
            session.set(" overflow=value; Path=/"),
            Err(Error::Limit)
        ));
        // Replacing an existing cookie still works at capacity.
        session.set(" name0=changed; Path=/elsewhere").unwrap();
        assert!(session.header().starts_with("name0=changed; "));
        let another = BrokerCookies::default();
        assert!(another.header().is_empty());
        let mut large = BrokerCookies::default();
        assert!(matches!(
            large.set(&format!(" name={};", "x".repeat(MAX_HEADER_BYTES / 2))),
            Err(Error::Limit)
        ));
        assert!(large.header().is_empty());
    }
}
