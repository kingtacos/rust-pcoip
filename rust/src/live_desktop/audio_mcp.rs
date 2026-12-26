//! Audio playback, microphone capture, and MCP audio-channel bridge pump.
use crate::{Result, audio, mcp_socket, session_runtime::DataPlane};
use std::{
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

pub(super) struct AudioMcpPump {
    playback: audio::Playback,
    microphone: audio::MicSession,
    mic_datagrams: Vec<Vec<u8>>,
    mcp_rx: Option<std::fs::File>,
    mcp_gaps_reported: u64,
    mcp_busy_at: Option<Instant>,
    mcp_capture: Option<(std::fs::File, usize)>,
    mcp_bridge_mode: bool,
    mcp_return_note: &'static str,
    mcp_tx_path: Option<PathBuf>,
    mcp_tx_partial: Vec<u8>,
    mcp_tx_pos: u64,
    mcp_return_test: bool,
    mcp_return: audio::mcp_bridge::l16::Sender,
    mcp_return_index: u32,
    mcp_return_seq: u16,
    mcp_send_due: Instant,
    mcp_tx: Option<std::fs::File>,
    mcp_socket: Option<mcp_socket::BridgeSocket>,
    mcp_return_reported: Option<&'static str>,
}

impl AudioMcpPump {
    pub(super) fn new(mic_codec: audio::MicCodec) -> Self {
        let playback = audio::Playback::new(true);
        let microphone = audio::MicSession::new(mic_codec);
        // MCP bridge diagnosis: every channel-13 datagram as received (u16 LE
        // length + datagram), truncated per session, at most 8 MB.
        let mcp_capture = audio::mcp_bridge_wanted()
            .then(|| std::env::var_os("HOME"))
            .flatten()
            .and_then(|home| {
                std::fs::File::create(
                    Path::new(&home)
                        .join("Library/Application Support/Rust PCoIP/mcp-bridge-capture.bin"),
                )
                .ok()
            })
            .map(|file| (file, 0));
        let mcp_bridge_mode = audio::mcp_bridge_wanted() && mic_codec == audio::MicCodec::L16;
        let mcp_return_note = if audio::mcp_bridge_wanted() && !mcp_bridge_mode {
            " mcp_return[unavailable: mic codec Opus; turn on Uncompressed Audio]"
        } else {
            ""
        };
        let mcp_tx_path = std::env::var_os("HOME").map(|home| {
            Path::new(&home).join("Library/Application Support/Rust PCoIP/mcp-bridge-tx.txt")
        });
        // Messages already in the file (earlier sessions) are not resent.
        let mcp_tx_pos = mcp_tx_path
            .as_ref()
            .and_then(|path| std::fs::metadata(path).ok())
            .map_or(0, |meta| meta.len());
        let mcp_return_test =
            std::env::var("RUST_PCOIP_MCP_BRIDGE_RETURN_TEST").is_ok_and(|v| v == "1");
        let mcp_socket = audio::mcp_bridge_wanted()
            .then(mcp_socket::BridgeSocket::default_path)
            .flatten()
            .and_then(|path| mcp_socket::BridgeSocket::bind(&path).ok())
            .map(|mut socket| {
                // This app reads the dense coding (adpcm::dense); the return
                // path's state follows (updated below as it changes).
                socket.set_greeting(b"!caps dense\n!return off not-started\n");
                socket
            });
        Self {
            playback,
            microphone,
            mic_datagrams: Vec::new(),
            mcp_rx: None,
            mcp_gaps_reported: 0,
            mcp_busy_at: None,
            mcp_capture,
            mcp_bridge_mode,
            mcp_return_note,
            mcp_tx_path,
            mcp_tx_partial: Vec::new(),
            mcp_tx_pos,
            mcp_return_test,
            mcp_return: audio::mcp_bridge::l16::Sender::new(0),
            mcp_return_index: 0,
            mcp_return_seq: 0,
            mcp_send_due: Instant::now(),
            mcp_tx: None,
            mcp_socket,
            mcp_return_reported: None,
        }
    }

    pub(super) fn step(
        &mut self,
        plane: &mut DataPlane,
        audio_packets: &[(crate::data_header::DataHeader, Vec<u8>)],
        mic_controls: &[audio::MicControl],
    ) -> Result<()> {
        for (header, datagram) in audio_packets {
            if let Some((file, written)) = self.mcp_capture.as_mut()
                && *written + datagram.len() + 2 <= 8 << 20
                && let Ok(length) = u16::try_from(datagram.len())
            {
                let mut record = length.to_le_bytes().to_vec();
                record.extend_from_slice(datagram);
                if file.write_all(&record).is_ok() {
                    *written += record.len();
                }
            }
            self.playback.push(header, datagram);
        }

        // Frame recovery needs the return path to carry "!resend".
        let return_path_up = self.mcp_bridge_mode
            && !self.mcp_return_test
            && !audio::MIC_OFF.load(Ordering::Relaxed)
            && self.microphone.active_stream().is_some();
        self.playback.mcp.set_recovery(return_path_up);
        let return_state = if return_path_up {
            "on"
        } else if !self.mcp_bridge_mode {
            "off opus"
        } else if audio::MIC_OFF.load(Ordering::Relaxed) {
            "off mic-off"
        } else {
            "off not-started"
        };
        if self.mcp_return_reported != Some(return_state) {
            self.mcp_return_reported = Some(return_state);
            if let Some(socket) = self.mcp_socket.as_mut() {
                socket.set_greeting(format!("!caps dense\n!return {return_state}\n").as_bytes());
                socket.broadcast(format!("!return {return_state}\n").as_bytes());
            }
        }

        self.playback.mcp.poll(Instant::now());
        while let Some((from, to)) = self.playback.mcp.take_request() {
            let to = to.map_or_else(|| "-".to_string(), |to| to.to_string());
            self.mcp_return
                .push_control(format!("!resend {from} {to}\n").as_bytes());
        }

        let mut mcp_lines = Vec::new();
        while let Some(mut message) = self.playback.next_mcp_message() {
            message.push(b'\n');
            mcp_lines.push(message);
        }
        if self.playback.mcp.gaps > self.mcp_gaps_reported {
            self.mcp_gaps_reported = self.playback.mcp.gaps;
            mcp_lines.push(b"!gap\n".to_vec());
        }
        if self.playback.mcp.in_message()
            && self
                .mcp_busy_at
                .is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
        {
            self.mcp_busy_at = Some(Instant::now());
            mcp_lines.push(b"!busy\n".to_vec());
        }

        if let Some(socket) = self.mcp_socket.as_mut() {
            let mut outgoing = Vec::new();
            socket.poll(&mut outgoing);
            let mic_ready = self.microphone.active_stream().is_some()
                && !audio::MIC_OFF.load(Ordering::Relaxed);
            if self.mcp_bridge_mode && !self.mcp_return_test && mic_ready {
                for line in &outgoing {
                    audio::mcp_bridge::queue_local_line(&mut self.mcp_return, line);
                }
            }
            for line in &mcp_lines {
                socket.broadcast(line);
            }
        }

        if !mcp_lines.is_empty() && self.mcp_rx.is_none() {
            self.mcp_rx = std::env::var_os("HOME").and_then(|home| {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(
                        Path::new(&home)
                            .join("Library/Application Support/Rust PCoIP/mcp-bridge-rx.txt"),
                    )
                    .ok()
            });
        }
        if let Some(file) = self.mcp_rx.as_mut() {
            for line in &mcp_lines {
                // One write, so a reader tailing the file never sees half a line.
                let _ = file.write_all(line);
            }
        }

        for control in mic_controls {
            self.microphone.control(*control);
        }

        if self.mcp_bridge_mode {
            self.pump_mcp_return(plane)?;
        } else {
            self.microphone.poll(&mut self.mic_datagrams);
            for datagram in self.mic_datagrams.drain(..) {
                // Record volume 0 dB: the workstation's volume is
                // applied to the samples.
                plane.send_audio(&datagram, 0)?;
            }
        }
        Ok(())
    }

    fn pump_mcp_return(&mut self, plane: &mut DataPlane) -> Result<()> {
        let mic_off = audio::MIC_OFF.load(Ordering::Relaxed);
        let Some(stream) = self.microphone.active_stream().filter(|_| !mic_off) else {
            return Ok(());
        };
        self.mcp_return.set_stream(stream);
        if !self.mcp_return_test {
            if self.mcp_tx.is_none() {
                self.mcp_tx = self
                    .mcp_tx_path
                    .as_ref()
                    .and_then(|path| std::fs::File::open(path).ok());
            }
            if let Some(file) = self.mcp_tx.as_mut() {
                // Truncated by the writer: start again from the top.
                if file
                    .metadata()
                    .is_ok_and(|meta| meta.len() < self.mcp_tx_pos)
                {
                    self.mcp_tx_pos = 0;
                    self.mcp_tx_partial.clear();
                }
                let mut fresh = Vec::new();
                if file.seek(std::io::SeekFrom::Start(self.mcp_tx_pos)).is_ok()
                    && let Ok(read) = file.read_to_end(&mut fresh)
                {
                    self.mcp_tx_pos += read as u64;
                    // Whole lines only: each is one message.
                    self.mcp_tx_partial.extend_from_slice(&fresh);
                    while let Some(at) = self.mcp_tx_partial.iter().position(|&byte| byte == b'\n')
                    {
                        let line: Vec<u8> = self.mcp_tx_partial.drain(..=at).collect();
                        if line.len() > 1 {
                            audio::mcp_bridge::queue_local_line(&mut self.mcp_return, &line);
                        }
                    }
                }
            }
        }
        // Real-time pacing: at most one 10 ms packet per due tick.
        let now = Instant::now();
        // Clamp stale due time after mic inactivity so we never burst.
        if now.saturating_duration_since(self.mcp_send_due) > Duration::from_millis(50) {
            self.mcp_send_due = now;
        }
        while self.mcp_send_due <= now {
            let datagram = if self.mcp_return_test {
                let datagram = audio::mcp_bridge::l16::pattern_datagram(
                    self.mcp_return_index,
                    stream,
                    self.mcp_return_seq,
                );
                self.mcp_return_index = self
                    .mcp_return_index
                    .wrapping_add(audio::mcp_bridge::l16::SAMPLES_PER_PACKET as u32);
                self.mcp_return_seq = self.mcp_return_seq.wrapping_add(1);
                Some(datagram)
            } else {
                self.mcp_return.next_datagram()
            };
            let Some(datagram) = datagram else { break };
            plane.send_audio(&datagram, 0)?;
            self.mcp_send_due += Duration::from_millis(10);
        }
        // Don't let the due time fall far behind after an idle gap.
        if self.mcp_send_due < now {
            self.mcp_send_due = now;
        }
        Ok(())
    }

    pub(super) fn summary(&self) -> String {
        let mcp_socket_note = self
            .mcp_socket
            .as_ref()
            .map(|socket| socket.summary())
            .unwrap_or_default();
        format!(
            "{} {}{}{}{mcp_socket_note}",
            self.playback.summary(),
            self.microphone.summary(),
            self.mcp_return.summary(),
            self.mcp_return_note,
        )
    }
}
