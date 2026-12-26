use clap::{Parser, Subcommand};
use pcoip_rs::{
    broker::{self, Capabilities, ClientInfo, Version},
    signaling,
    transport::BrokerTransport,
};
use std::{
    io::{self, Read},
    path::PathBuf,
};
#[derive(Parser)]
#[command(
    name = "pcoip-rs",
    version,
    about = "Experimental native Rust PCoIP client for macOS Apple Silicon"
)]
struct Args {
    /// Save a JSON diagnostic report without certificate bodies or session secrets.
    #[arg(long, global = true)]
    report: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Internal native login application bridge; messages use private stdin/stdout pipes.
    #[command(hide = true)]
    GuiSession,
    /// Print the native compatibility profile and outstanding differences; no network.
    ClientProfile,
    /// macOS: connect to a broker resource with experimental H.264 video and input.
    Connect {
        #[arg(long)]
        server: String,
        #[arg(long)]
        resource: String,
        #[arg(long)]
        ca: Option<PathBuf>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long, default_value = "")]
        domain: String,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long, default_value = "mac-test")]
        hostname: String,
        #[arg(long, default_value = "research-client")]
        device_id: String,
    },
    /// macOS only: open the desktop window against a simulated server to test
    /// resizing, fullscreen, pointer, cursor shapes and keyboard; no network.
    OfflineDesktop {
        /// Close automatically after this many seconds.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=86400))]
        duration: Option<u64>,
    },
    /// macOS only: decode H.264, display video and exercise local input; no server connection.
    VideoTest {
        /// Optional Annex B H.264 sample; defaults to the embedded moving test clip.
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u32).range(1..=120))]
        fps: u32,
        /// Close playback automatically after this many seconds.
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
        duration: Option<u64>,
    },
    /// Run all embedded protocol checks without contacting a server.
    SelfTest,
    /// Send a hello request and report its version and authentication methods.
    Hello {
        #[arg(long)]
        server: String,
        #[arg(long)]
        ca: Option<PathBuf>,
        #[arg(long, default_value = "mac-test")]
        hostname: String,
        #[arg(long, default_value = "research-client")]
        device_id: String,
        #[arg(long,default_value="2.2",value_parser=["2.1","2.2"])]
        version: String,
    },
    /// Authenticate to an HP broker and list resources or run diagnostic connection stages.
    Resources {
        /// After allocation, test authenticated desktop TLS/VERSION; media remains separate.
        #[arg(long, requires = "allocate_resource")]
        probe_session: bool,
        /// Also negotiate H.264/KMP capabilities; remote display is still separate.
        #[arg(long, requires = "probe_session")]
        negotiate_media: bool,
        /// Test the encrypted UDP activation exchange after media negotiation.
        #[arg(long, requires = "negotiate_media")]
        activate_media: bool,
        /// macOS: experimental live video window and keyboard/mouse delivery.
        #[arg(long, requires = "negotiate_media")]
        connect_desktop: bool,
        /// Use the hashed session identity HELLO form for this channel.
        #[arg(long, requires = "probe_session")]
        hash_session_id: bool,
        /// Request allocation of this listed resource; launch requires connect-desktop.
        #[arg(long)]
        allocate_resource: Option<String>,
        #[arg(long)]
        server: String,
        #[arg(long)]
        ca: Option<PathBuf>,
        #[arg(long)]
        username: Option<String>,
        #[arg(long, default_value = "")]
        domain: String,
        /// Read one password line from stdin instead of prompting securely.
        #[arg(long)]
        password_stdin: bool,
        #[arg(long, default_value = "mac-test")]
        hostname: String,
        #[arg(long, default_value = "research-client")]
        device_id: String,
    },
    /// Print an offline hello request; does not connect to a server.
    HelloXml {
        #[arg(long, default_value = "broker.example")]
        server_hostname: String,
        #[arg(long,default_value="2.2",value_parser=["2.1","2.2"])]
        version: String,
    },
    /// Decode a binary SSIG APDU from stdin; prints type and disconnect reason.
    InspectSignaling,
}
fn info(hostname: String, device_id: String, server_hostname: String) -> ClientInfo {
    ClientInfo {
        product_name: pcoip_rs::client_profile::text("broker_product_name").into(),
        product_version: pcoip_rs::client_profile::text("broker_product_version").into(),
        platform: "macOS".into(),
        locale: "en_US".into(),
        hostname,
        serial_number: device_id,
        server_ip: String::new(),
        server_hostname,
    }
}
fn version(v: &str) -> Version {
    if v == "2.1" {
        Version::V21
    } else {
        Version::V22
    }
}
fn run(command: Command, report: &mut serde_json::Value) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Command::ClientProfile => {
            report["command"] = "client-profile".into();
            report["stage"] = "offline-client-profile".into();
            let mut profile = pcoip_rs::client_profile::profile().clone();
            profile["endpoint_fixture_hex"] = hex::encode(pcoip_rs::endpoint::native_macos_arm64(
                "27.0 FIXTURE (macOS)",
                8,
                512,
            )?)
            .into();
            println!("{}", serde_json::to_string_pretty(&profile)?);
        }
        Command::GuiSession => {
            report["command"] = "gui-session".into();
            #[cfg(target_os = "macos")]
            pcoip_rs::gui_session::run()?;
            #[cfg(not(target_os = "macos"))]
            return Err(io::Error::other("native login requires macOS").into());
        }
        Command::Connect {
            server,
            resource,
            ca,
            username,
            domain,
            password_stdin,
            hostname,
            device_id,
        } => {
            return run(
                Command::Resources {
                    allocate_resource: Some(resource),
                    probe_session: true,
                    negotiate_media: true,
                    activate_media: false,
                    connect_desktop: true,
                    hash_session_id: false,
                    server,
                    ca,
                    username,
                    domain,
                    password_stdin,
                    hostname,
                    device_id,
                },
                report,
            );
        }
        Command::OfflineDesktop { duration } => {
            report["command"] = "offline-desktop".into();
            report["scope"] = "Simulated server on this Mac; no network connection".into();
            #[cfg(target_os = "macos")]
            {
                let statistics =
                    pcoip_rs::offline_desktop::run(duration.map(std::time::Duration::from_secs))?;
                report["frames"] = statistics.frames.into();
                report["resizes"] = statistics.resizes.into();
                report["pointer_records"] = statistics.pointer_records.into();
                report["keyboard_records"] = statistics.keyboard_records.into();
                println!(
                    "Offline test desktop closed: {} frames, {} resizes, {} pointer and {} keyboard records; window {}. No network connection was made.",
                    statistics.frames,
                    statistics.resizes,
                    statistics.pointer_records,
                    statistics.keyboard_records,
                    statistics.stalls
                );
                // Quit chosen in the test desktop: the app quits too (Login.swift).
                if pcoip_rs::desktop::QUIT_REQUESTED.load(std::sync::atomic::Ordering::Relaxed) {
                    std::process::exit(OFFLINE_QUIT_STATUS);
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = duration;
                return Err(
                    io::Error::other("offline-desktop requires macOS and a native window").into(),
                );
            }
        }
        Command::VideoTest {
            file,
            fps,
            duration,
        } => {
            report["command"] = "video-test".into();
            report["scope"] =
                "Offline video playback and local input encoding; no server connection".into();
            #[cfg(target_os = "macos")]
            {
                let bytes = if let Some(path) = file {
                    let mut bytes = Vec::new();
                    std::fs::File::open(path)?
                        .take(32 * 1024 * 1024 + 1)
                        .read_to_end(&mut bytes)?;
                    bytes
                } else {
                    include_bytes!("../tests/fixtures/video/baseline-320x180.h264").to_vec()
                };
                report["stage"] = "decode-display-input".into();
                let statistics = pcoip_rs::video_test::run_for(
                    bytes,
                    fps,
                    duration.map(std::time::Duration::from_secs),
                )?;
                report["decoded_frames"] = statistics.decoded_frames.into();
                report["keyboard_records"] = statistics.keyboard_records.into();
                report["pointer_records"] = statistics.pointer_records.into();
                report["unsupported_keys"] = statistics.unsupported_keys.into();
                report["dimensions"] = serde_json::json!([statistics.width, statistics.height]);
                report["decoder"] = if statistics.hardware { "VideoToolbox" } else { "FFmpeg" }.into();
                report["decode"] = statistics.decode.summary().into();
                println!(
                    "Decoded {} frames ({}, {}); encoded {} keyboard and {} pointer records locally. No server connection was made.",
                    statistics.decoded_frames,
                    if statistics.hardware { "VideoToolbox" } else { "FFmpeg" },
                    statistics.decode.summary(),
                    statistics.keyboard_records,
                    statistics.pointer_records
                );
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = (file, fps, duration);
                return Err(
                    io::Error::other("video-test requires macOS and a native window").into(),
                );
            }
        }
        Command::SelfTest => {
            report["command"] = "self-test".into();
            let checks = std::panic::catch_unwind(executable_checks::run_self_tests)
                .map_err(|_| io::Error::other("embedded protocol self-test failed"))?;
            report["checks"] = serde_json::json!(checks);
            for name in &checks {
                println!("PASS {name}");
            }
            println!(
                "{} checks passed on {} / {}. No server connection was made.",
                checks.len(),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
        }
        Command::Hello {
            server,
            ca,
            hostname,
            device_id,
            version: v,
        } => {
            report["command"] = "hello".into();
            report["stage"] = "validate-url".into();
            let url = reqwest::Url::parse(&server)?;
            let metadata = info(
                hostname,
                device_id,
                url.host_str().unwrap_or_default().into(),
            );
            let v = version(&v);
            let cert = ca.map(std::fs::read).transpose()?;
            report["stage"] = "configure-transport".into();
            let client = BrokerTransport::new(&server, cert.as_deref())?;
            #[cfg(target_os = "macos")]
            let metadata = client.native_client_info(&metadata)?;
            let body = broker::envelope(v, &broker::hello(&metadata, v, Capabilities::default()));
            report["stage"] = "broker-hello".into();
            let response = client.post(&body)?;
            report["stage"] = "parse-hello-response".into();
            let hello = response.hello_details()?;
            report["broker_version"] = hello.version.wire().into();
            report["authentication_methods"] = serde_json::json!(hello.authentication_methods);
            report["session_certificate_count"] = hello.session_certificates.len().into();
            println!("Broker version: {}", hello.version.wire());
            println!(
                "Authentication methods: {}",
                hello
                    .authentication_methods
                    .iter()
                    .map(|m| m.escape_default().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!("Session certificates: {}", hello.session_certificates.len());
        }
        Command::Resources {
            probe_session,
            negotiate_media,
            activate_media,
            connect_desktop,
            hash_session_id,
            allocate_resource,
            server,
            ca,
            username,
            domain,
            password_stdin,
            hostname,
            device_id,
        } => {
            #[cfg(not(target_os = "macos"))]
            if connect_desktop {
                return Err(
                    io::Error::other("connect-desktop requires macOS and a native window").into(),
                );
            }
            report["command"] = if connect_desktop {
                "connect"
            } else {
                "resources"
            }
            .into();
            report["stage"] = "configure-broker".into();
            let url = reqwest::Url::parse(&server)?;
            let metadata = info(
                hostname,
                device_id,
                url.host_str().unwrap_or_default().into(),
            );
            let cert = ca.map(std::fs::read).transpose()?;
            report["stage"] = "broker-hello".into();
            let mut session = pcoip_rs::broker_session::BrokerSession::connect(
                &server,
                cert.as_deref(),
                &metadata,
            )?;
            if !session
                .hello()
                .authentication_methods
                .iter()
                .any(|m| m == "AUTHENTICATION_NOT_REQUIRED")
            {
                let username =
                    username.ok_or_else(|| io::Error::other("broker requires --username"))?;
                let password = if password_stdin {
                    let mut text = zeroize::Zeroizing::new(String::new());
                    let bytes =
                        io::BufRead::read_line(&mut io::stdin().lock().take(8193), &mut text)?;
                    if bytes > 8192 {
                        return Err(pcoip_rs::Error::Limit.into());
                    }
                    if text.ends_with('\n') {
                        text.pop();
                        if text.ends_with('\r') {
                            text.pop();
                        }
                    }
                    text
                } else {
                    zeroize::Zeroizing::new(rpassword::prompt_password("Broker password: ")?)
                };
                report["stage"] = "authenticate".into();
                session.authenticate_password(&username, &domain, &password)?;
            }
            report["stage"] = "resource-list".into();
            let resources = session.resources()?;
            report["resource_count"] = resources.len().into();
            for (index, resource) in resources.iter().enumerate() {
                println!(
                    "{}: {} ({}; {})",
                    index + 1,
                    resource.name.escape_default(),
                    resource.resource_type.escape_default(),
                    resource.id.escape_default()
                );
            }
            if let Some(resource_id) = allocate_resource {
                if !resources
                    .iter()
                    .any(|r| r.id == resource_id && r.protocols.iter().any(|p| p == "PCOIP"))
                {
                    return Err(io::Error::other(
                        "requested resource is not in the PCoIP resource list",
                    )
                    .into());
                }
                report["stage"] = "allocate-resource".into();
                let allocation_metadata = session.allocation_metadata()?;
                let allocation_request = broker::Allocation {
                    resource_id: &resource_id,
                    timezone: &allocation_metadata.timezone,
                    client_ip: &allocation_metadata.client_ip,
                    mac_address: &allocation_metadata.mac_address,
                };
                let mut attempts = 1u64;
                let allocation = if connect_desktop {
                    session.allocate_waiting(
                        &allocation_request,
                        std::time::Duration::from_secs(120),
                        |attempt| {
                            attempts = attempt;
                            if attempts > 1 {
                                report["allocation"] = "pending-retry".into();
                            }
                            report["allocation_attempts"] = attempts.into();
                            if attempts == 2 {
                                println!("Desktop is preparing; retrying allocation for up to 120 seconds.");
                            }
                        },
                    )?
                } else {
                    session.allocate(&allocation_request)?
                };
                report["allocation_attempts"] = attempts.into();
                use broker::AllocationOutcome;
                match allocation {
                    AllocationOutcome::Ready(mut target) => {
                        target.route_via_broker(&allocation_metadata.broker_ip);
                        report["allocation"] = "ready".into();
                        println!(
                            "Desktop allocation succeeded. Session handoff credentials remain private."
                        );
                        if probe_session {
                            report["stage"] = "desktop-authentication".into();
                            let mut desktop = pcoip_rs::session_probe::open(
                                &target,
                                hash_session_id,
                                session.has_session_key(),
                            )?;
                            report["desktop_authentication"] = "verified".into();
                            report["negotiated_session_version"] =
                                desktop.authentication.negotiated_version.clone().into();
                            println!("Desktop TLS and mutual authentication succeeded.");
                            if negotiate_media {
                                report["stage"] = "media-negotiation".into();
                                let media = desktop.negotiate_h264_input()?;
                                report["media_negotiation"] = "h264-kmp".into();
                                report["display_channel_enabled"] = media.display_enabled.into();
                                report["media_udp_port"] = media.socket.local_addr()?.port().into();
                                println!("H.264 and keyboard/mouse capabilities negotiated.");
                                #[cfg(target_os = "macos")]
                                if connect_desktop {
                                    report["stage"] = "remote-desktop".into();
                                    let mut statistics =
                                        pcoip_rs::live_desktop::Statistics::default();
                                    let result = pcoip_rs::live_desktop::run(
                                        desktop,
                                        media,
                                        target.ip_address.parse()?,
                                        &mut statistics,
                                    );
                                    report["stage"] = statistics.stage.into();
                                    report["media_activated"] = statistics.media_activated.into();
                                    report["input_activated"] = statistics.input_activated.into();
                                    report["decoded_frames"] = statistics.decoded_frames.into();
                                    report["decode_errors"] = statistics.decode_errors.into();
                                    report["input_records"] = statistics.input_records.into();
                                    report["unsupported_keys"] = statistics.unsupported_keys.into();
                                    report["dropped_datagrams"] =
                                        statistics.dropped_datagrams.into();
                                    report["foreign_video_packets"] =
                                        statistics.foreign_video_packets.into();
                                    result?;
                                    println!(
                                        "Remote session ended: {} decoded frames, {} input records sent.",
                                        statistics.decoded_frames, statistics.input_records
                                    );
                                    return Ok(());
                                }
                                if activate_media {
                                    report["stage"] = "media-activation".into();
                                    report["signaling_close"] =
                                        pcoip_rs::live_desktop::finish_signaling(desktop, || false)
                                            .into();
                                    let mut udp = pcoip_rs::udp_media::UdpMedia::new(
                                        media,
                                        target.ip_address.parse()?,
                                    )?;
                                    udp.activate()?;
                                    report["media_activation"] = "verified".into();
                                    println!(
                                        "Encrypted UDP media activation succeeded. This diagnostic stops before desktop display."
                                    );
                                }
                            }
                        }
                    }
                    AllocationOutcome::PendingRetry => {
                        report["allocation"] = "pending-retry".into();
                        println!(
                            "Desktop allocation is pending; the broker requested another attempt."
                        );
                    }
                    AllocationOutcome::PendingAuthentication(_) => {
                        return Err(io::Error::other(
                            "allocation requires additional authentication",
                        )
                        .into());
                    }
                    AllocationOutcome::Failed(_) => {
                        return Err(io::Error::other("broker refused desktop allocation").into());
                    }
                }
            }
            println!(
                "{} resources. Use the macOS connect command to attempt a desktop session.",
                resources.len()
            );
        }
        Command::HelloXml {
            server_hostname,
            version: v,
        } => {
            report["command"] = "hello-xml".into();
            let v = version(&v);
            let metadata = info("mac-test".into(), "research-client".into(), server_hostname);
            print!(
                "{}",
                *broker::envelope(v, &broker::hello(&metadata, v, Capabilities::default()))
            );
        }
        Command::InspectSignaling => {
            report["command"] = "inspect-signaling".into();
            let mut bytes = Vec::new();
            io::stdin()
                .take(pcoip_rs::tlv::MAX_WIRE_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            let message = signaling::decode(&bytes)?;
            println!(
                "Type: {:?}; disconnect reason: {:?}; payload: {} bytes",
                message.kind,
                message.disconnect_reason,
                message.payload.len()
            );
        }
    }
    Ok(())
}

/// Exit status of an offline test desktop closed with Quit (the app quits).
const OFFLINE_QUIT_STATUS: i32 = 3;
fn main() {
    // Opened as Rust PCoIP.app (no arguments): the app itself, hosting the
    // sign-in app (gui_session::run_app).
    #[cfg(all(feature = "network", target_os = "macos"))]
    if std::env::args_os().len() == 1
        && std::env::current_exe().is_ok_and(|exe| exe.to_string_lossy().contains(".app/Contents/MacOS/"))
    {
        if let Err(error) = pcoip_rs::gui_session::run_app() {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    let args = Args::parse();
    let started = std::time::Instant::now();
    let mut report = serde_json::json!({
        "build": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "architecture": std::env::consts::ARCH,
        "scope": "Experimental Rust client; native playback/input observed, real HP server interoperability unverified"
    });
    let result = run(args.command, &mut report);
    report["status"] = if result.is_ok() { "passed" } else { "failed" }.into();
    report["elapsed_ms"] = (started.elapsed().as_millis() as u64).into();
    if let Some(path) = args.report {
        let saved = serde_json::to_vec_pretty(&report)
            .map_err(io::Error::other)
            .and_then(|bytes| std::fs::write(path, bytes));
        if let Err(error) = saved {
            eprintln!("Could not save diagnostic report: {error}");
            std::process::exit(1);
        }
    }
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[path = "../tests/wire.rs"]
mod executable_checks;
