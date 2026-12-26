//! Validated broker URLs with the original ASCII hostname spelling retained.
//! Native URI parsing copies DNS case and IPv6 spelling to Host and TLS SNI.
use crate::{Error, Result};
use reqwest::Url;
use std::net::Ipv6Addr;

pub struct BrokerUrl {
    pub endpoint: Url,
    /// Bare hostname, without socket port or IPv6 brackets, as supplied.
    pub hostname: String,
}

impl BrokerUrl {
    pub fn parse(server: &str) -> Result<Self> {
        // The native parser recognizes this scheme case-sensitively. Restrict
        // ambiguous URL rewriting rather than send a different broker name.
        let rest = server.strip_prefix("https://").ok_or(Error::Invalid(
            "broker requires an https:// URL without embedded credentials",
        ))?;
        if server.len() > 2048 || server.bytes().any(|b| b <= 32 || b == 127) {
            return Err(Error::Invalid("invalid broker URL"));
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let hostname = if let Some(ipv6) = authority.strip_prefix('[') {
            let (hostname, suffix) = ipv6
                .split_once(']')
                .ok_or(Error::Invalid("invalid broker IPv6 address"))?;
            if !suffix.is_empty()
                && (!suffix.starts_with(':')
                    || suffix[1..].is_empty()
                    || !suffix[1..].bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(Error::Invalid("invalid broker port"));
            }
            hostname
        } else {
            let (hostname, port) = authority
                .split_once(':')
                .map_or((authority, None), |(host, port)| (host, Some(port)));
            if port.is_some_and(|port| port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(Error::Invalid("invalid broker port"));
            }
            hostname
        };
        if hostname.is_empty()
            || !hostname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
        {
            return Err(Error::Invalid("unsupported broker hostname"));
        }
        let mut endpoint = Url::parse(server).map_err(|_| Error::Invalid("invalid server URL"))?;
        if endpoint.scheme() != "https"
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.port() == Some(0)
        {
            return Err(Error::Invalid(
                "broker requires HTTPS URL without embedded credentials",
            ));
        }
        let canonical = endpoint
            .host_str()
            .ok_or(Error::Invalid("missing broker hostname"))?
            .trim_start_matches('[')
            .trim_end_matches(']');
        let same_host = match hostname.parse::<Ipv6Addr>() {
            Ok(ip) => canonical.parse::<Ipv6Addr>().ok() == Some(ip),
            Err(_) => hostname.eq_ignore_ascii_case(canonical),
        };
        if !same_host {
            // This excludes WHATWG abbreviated/hex IPv4, percent escapes and
            // IDNA transformations whose native verification remains unknown.
            return Err(Error::Invalid("unsupported broker hostname normalization"));
        }
        endpoint.set_path("/pcoip-broker/xml");
        endpoint.set_query(None);
        endpoint.set_fragment(None);
        Ok(Self {
            endpoint,
            hostname: hostname.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::BrokerUrl;

    #[test]
    fn native_hostname_spelling_and_ambiguous_inputs() {
        for (url, host) in [
            ("https://Broker.Example", "Broker.Example"),
            ("https://Broker.Example.", "Broker.Example."),
            ("https://Broker.Example:0443", "Broker.Example"),
            ("https://[2001:0DB8:0000::0001]:443", "2001:0DB8:0000::0001"),
            ("https://[2001:DB8::1]", "2001:DB8::1"),
            ("https://127.0.0.1:9443", "127.0.0.1"),
        ] {
            let parsed = BrokerUrl::parse(url).unwrap();
            assert_eq!(parsed.hostname, host);
            assert_eq!(parsed.endpoint.path(), "/pcoip-broker/xml");
        }
        for url in [
            "HTTPS://Broker.Example",
            "https://user:secret@broker.example",
            "https://bücher.example",
            "https://127.1",
            "https://0x7f000001",
            "https://%62roker.example",
            "https://broker.example:0",
            "https://broker.example:\r\n",
            "https://[::1]unexpected",
        ] {
            assert!(BrokerUrl::parse(url).is_err());
        }
    }
}
