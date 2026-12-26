//! Broker allocation to authenticated desktop signaling. Media negotiation is separate.
use crate::session_tls::StreamSocket;
use crate::{
    Error, Result,
    broker::DesktopTarget,
    mutual_auth::MutualAuthentication,
    session_handshake::{AuthenticatedSession, PendingAuthentication, SignalingStream},
    session_http::Hello,
    session_identity::JanusIdentity,
    session_tls,
};
use rand::Rng;
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

pub struct DesktopSignaling {
    pub identity: JanusIdentity,
    pub offered_spi: u32,
    pub transport: session_tls::DesktopStream,
    pub messages: SignalingStream,
    pub authentication: AuthenticatedSession,
}
/// Modern SCS targets only. Certificate pin comes exclusively from the
/// authenticated allocation tag, never from an untrusted desktop response.
/// The caller selects whether HELLO hashes its session ID for its channel type.
/// `mutual_authentication`: true only when the broker session holds a session
/// key (2.2 with encryption), the official condition for a SECURITY HELLO.
pub fn open(
    target: &DesktopTarget,
    hash_session_id: bool,
    mutual_authentication: bool,
) -> Result<DesktopSignaling> {
    // Callers apply `use-broker-address-as-target` via
    // DesktopTarget::route_via_broker before opening.
    let identity = JanusIdentity::parse(&target.connect_tag)?;
    if !identity.janus_compatible {
        return Err(Error::Invalid(
            "legacy desktop certificate path is not implemented",
        ));
    }
    let ip: IpAddr = target
        .ip_address
        .parse()
        .map_err(|_| Error::Invalid("desktop target is not a literal IP address"))?;
    let sni = if target.sni.is_empty() {
        &target.hostname
    } else {
        &target.sni
    };
    let timeout = Duration::from_secs(30);
    let mut transport = session_tls::connect(
        SocketAddr::new(ip, target.port),
        sni,
        identity.session_id,
        *identity.scramble,
        timeout,
    )?;
    let mut rng = rand::rngs::OsRng;
    let authentication = if mutual_authentication {
        Some(MutualAuthentication::generate(
            &mut rng,
            &target.connect_tag,
        )?)
    } else {
        None
    };
    let offered_spi = rng.gen_range(256..=0x7fff_ffff);
    let request = Hello {
        version: "1.0",
        session_id: identity.session_id,
        hash_session_id,
        server_thumbprint: *identity.scramble,
        // Native pcoip_client_connect 0xb020 passes one target name (the
        // broker's <sni>, punycode-converted) to tera_mgmt_sys_sess_connect;
        // it is both the TLS SNI and HELLO serverName (captured official
        // HELLO: serverName="pcoip-default-sg-sni").
        server_name: sni,
        connect_tag: &target.connect_tag,
        // Native mgmt_ssig_fsm_connect_client_create (0x13d2e8) zeroes the
        // HELLO spi. The agent adopts a non-zero HELLO spi as its own data
        // SPI ("spi_preference %u found, using for negotiation", 0x601c79 ->
        // PRI+0x3540), so sending ours would give both directions one SPI.
        spi: 0,
    };
    let (pending, hello) = PendingAuthentication::new(&request, authentication)?;
    transport.write_all(&hello)?;
    transport.flush()?;
    let mut messages = SignalingStream::default();
    let deadline = Instant::now() + timeout;
    let mut bytes = [0; 4096];
    loop {
        if let Some(message) = messages.next_message()? {
            let xml = std::str::from_utf8(&message)
                .map_err(|_| Error::Invalid("invalid VERSION encoding"))?;
            let authentication = pending.finish(xml)?;
            messages.switch_to_binary(&authentication)?;
            // Native tera_psdp_create_offer (0x19a43c) injects a VERSION
            // spi_preference into the data crypto before building the offer.
            let offered_spi = authentication.spi_preference.unwrap_or(offered_spi);
            return Ok(DesktopSignaling {
                identity,
                offered_spi,
                transport,
                messages,
                authentication,
            });
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or(Error::Invalid("desktop authentication timed out"))?;
        transport.sock().set_read_timeout(Some(remaining))?;
        let n = transport.read(&mut bytes)?;
        if n == 0 {
            return Err(Error::Invalid("desktop closed during authentication"));
        }
        messages.push(&bytes[..n])?;
    }
}
