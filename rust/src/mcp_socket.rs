//! Local socket for the MCP bridge (IDEAS.md J8), 2026-10-12.
//!
//! In bridge mode the session worker listens on
//! `~/Library/Application Support/Rust PCoIP/mcp-bridge.sock` (owner-only).
//! A client (`scripts/mcp_bridge_mac.py`) writes outgoing messages as lines
//! and receives every incoming line (messages and `!gap`) as it is
//! reassembled, without polling files. Several clients may connect; each gets
//! every incoming line. The worker drives it without blocking: `poll` once
//! per pass, `broadcast` per line. The rx/tx files stay as a fallback and a
//! log.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

/// Output buffered for a client that does not read before it is dropped.
const CLIENT_BACKLOG: usize = 8 << 20;
/// Longest incoming line kept before the client is dropped.
const LINE_LIMIT: usize = 16 << 20;

struct Client {
    stream: UnixStream,
    partial: Vec<u8>,
    out: Vec<u8>,
}

pub struct BridgeSocket {
    listener: UnixListener,
    clients: Vec<Client>,
    path: PathBuf,
    /// Sent to each client first (what this app can read: "!caps dense\n").
    greeting: Vec<u8>,
    pub accepted: u64,
    pub dropped: u64,
}

impl BridgeSocket {
    /// The usual path, if HOME is set.
    pub fn default_path() -> Option<PathBuf> {
        std::env::var_os("HOME")
            .map(|home| Path::new(&home).join("Library/Application Support/Rust PCoIP/mcp-bridge.sock"))
    }

    /// Listen at `path`, replacing a stale socket left by an earlier session.
    pub fn bind(path: &Path) -> std::io::Result<Self> {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if !meta.file_type().is_socket() {
                return Err(std::io::Error::new(ErrorKind::AlreadyExists, "not a socket"));
            }
            std::fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, clients: Vec::new(), path: path.to_owned(), greeting: Vec::new(), accepted: 0, dropped: 0 })
    }

    /// A line every new client receives first.
    pub fn set_greeting(&mut self, line: &[u8]) {
        self.greeting = line.to_vec();
    }

    /// Accept new clients, read what they sent and flush pending output.
    /// Complete incoming lines (each with its newline) go to `incoming`.
    pub fn poll(&mut self, incoming: &mut Vec<Vec<u8>>) {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if stream.set_nonblocking(true).is_ok() {
                        self.accepted += 1;
                        self.clients.push(Client { stream, partial: Vec::new(), out: self.greeting.clone() });
                    }
                }
                Err(_) => break,
            }
        }
        let mut buffer = [0u8; 1 << 16];
        let before = self.clients.len();
        self.clients.retain_mut(|client| {
            loop {
                match client.stream.read(&mut buffer) {
                    Ok(0) => return false,
                    Ok(read) => {
                        client.partial.extend_from_slice(&buffer[..read]);
                        while let Some(at) = client.partial.iter().position(|&byte| byte == b'\n') {
                            let line: Vec<u8> = client.partial.drain(..=at).collect();
                            if line.len() > 1 {
                                incoming.push(line);
                            }
                        }
                        if client.partial.len() > LINE_LIMIT {
                            return false;
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return false,
                }
            }
            flush(client)
        });
        self.dropped += (before - self.clients.len()) as u64;
    }

    /// Send one line (with its newline) to every client.
    pub fn broadcast(&mut self, line: &[u8]) {
        let before = self.clients.len();
        self.clients.retain_mut(|client| {
            client.out.extend_from_slice(line);
            flush(client) && client.out.len() <= CLIENT_BACKLOG
        });
        self.dropped += (before - self.clients.len()) as u64;
    }

    pub fn clients(&self) -> usize {
        self.clients.len()
    }

    pub fn summary(&self) -> String {
        format!(" mcp_socket[accepted={} dropped={}]", self.accepted, self.dropped)
    }
}

/// Write what the client will take; false when it is gone.
fn flush(client: &mut Client) -> bool {
    while !client.out.is_empty() {
        match client.stream.write(&client.out) {
            Ok(0) => return false,
            Ok(written) => {
                client.out.drain(..written);
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => return true,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    true
}

impl Drop for BridgeSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};

    /// Two clients: lines from either arrive whole (also split across writes),
    /// every broadcast reaches both, a closed client is dropped, the socket
    /// is owner-only and removed on drop, and a stale socket is replaced.
    #[test]
    fn clients_send_lines_and_receive_every_broadcast() {
        let dir = std::env::temp_dir().join(format!("mcp-socket-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("b.sock");
        drop(UnixListener::bind(&path).unwrap()); // a stale socket from an earlier session
        let mut socket = BridgeSocket::bind(&path).unwrap();
        socket.set_greeting(b"!caps test\n");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let mut a = UnixStream::connect(&path).unwrap();
        let b = UnixStream::connect(&path).unwrap();
        let mut incoming = Vec::new();
        a.write_all(b"first\nsec").unwrap();
        socket.poll(&mut incoming);
        a.write_all(b"ond\n\n").unwrap();
        (&b).write_all(b"from b\n").unwrap();
        for _ in 0..50 {
            socket.poll(&mut incoming);
            if incoming.len() == 3 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        incoming.sort();
        assert_eq!(incoming, vec![b"first\n".to_vec(), b"from b\n".to_vec(), b"second\n".to_vec()]);
        assert_eq!(socket.clients(), 2);
        socket.broadcast(b"msg\n");
        socket.broadcast(b"!gap\n");
        for client in [&a, &b] {
            let mut reader = BufReader::new(client);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "!caps test\n");
            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "msg\n");
            line.clear();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, "!gap\n");
        }
        drop(b);
        socket.poll(&mut incoming);
        socket.broadcast(b"again\n");
        assert_eq!((socket.clients(), socket.dropped), (1, 1));
        drop(socket);
        assert!(!path.exists());
        drop(a);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
