//! Experimental native Rust PCoIP wire components, recovered from the macOS ARM64 client.
//! Includes an experimental desktop session; full client parity remains incomplete.
pub mod broker;
pub mod broker_cookies;
#[cfg(feature = "network")]
pub mod broker_http;
pub mod broker_locale;
#[cfg(feature = "network")]
pub mod broker_url;
#[cfg(feature = "network")]
pub mod client_profile;
pub mod crypto;
pub mod data_header;
#[cfg(all(feature = "network", target_os = "macos"))]
pub mod macos_host;
pub mod psdp;
pub mod secure_frame;
pub mod session_http;
pub mod signaling;
pub mod tlv;
#[cfg(feature = "network")]
pub mod transport;
#[cfg(all(feature = "network", target_os = "macos"))]
pub mod wolf_tls;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("truncated wire data")]
    Truncated,
    #[error("wire field exceeds the configured size limit")]
    Limit,
    #[error("invalid protocol data: {0}")]
    Invalid(&'static str),
    /// A broker result or error code (an uppercase identifier, never free text).
    #[error("broker result: {0}")]
    Broker(String),
    /// Unexpected desktop reply start, sanitized to printable ASCII (≤40).
    #[error("unexpected desktop reply: {0}")]
    PeerReply(String),
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("XML parsing failed: {0}")]
    Xml(#[from] roxmltree::Error),
    #[cfg(feature = "network")]
    #[error("HTTP/TLS request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("I/O failed: {0}")]
    Io(#[from] std::io::Error),
}
pub type Result<T> = std::result::Result<T, Error>;

pub mod input;

pub mod segmentation;

pub mod certificates;

#[cfg(feature = "network")]
pub mod broker_session;

pub mod media;

pub mod mutual_auth;

pub mod session_handshake;
pub mod session_identity;
pub mod session_version;

pub mod data_crypto;

#[cfg(target_os = "macos")]
pub mod claude_drawer;
#[cfg(target_os = "macos")]
pub mod shotgrid_overlay;
#[cfg(target_os = "macos")]
pub mod desktop;
#[cfg(target_os = "macos")]
pub mod ffmpeg_video;
#[cfg(target_os = "macos")]
pub mod vt_video;
#[cfg(target_os = "macos")]
pub mod metal_view;
pub mod tic2;
pub mod video;
pub mod reprojection;
pub mod gestures;

#[cfg(target_os = "macos")]
pub mod video_test;

#[cfg(target_os = "macos")]
pub mod desktop_input;
#[cfg(target_os = "macos")]
pub mod offline_desktop;

#[cfg(feature = "network")]
pub mod session_tls;

pub mod video_transport;

#[cfg(feature = "network")]
pub mod session_probe;

pub mod display_topology;
pub mod endpoint;
pub mod session_endpoint;

#[cfg(feature = "network")]
pub mod session_negotiation;

pub mod transport_protocol;

#[cfg(feature = "network")]
pub mod udp_media;

pub mod input_transport;

#[cfg(all(feature = "network", target_os = "macos"))]
pub mod live_desktop;

#[cfg(feature = "network")]
pub mod session_runtime;

pub mod audio;
pub mod mcp_socket;
pub mod cursor;
pub mod trace;
pub mod lock_watch;
pub mod cursor_overlay;
pub mod fcc_transport;
#[cfg(all(feature = "network", target_os = "macos"))]
pub mod gui_session;
pub mod imaging;
pub mod urboip;
