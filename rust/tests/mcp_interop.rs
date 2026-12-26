//! Cross-language Rust <-> Python protocol interoperability tests for the
//! PCoIP audio-channel MCP bridge (`rust/src/audio.rs` <->
//! `Houdini-Session-Tools/houdini_session_tools/pcoip_protocol.py`).
//!
//! Run from `rust/`:
//!   cargo test --locked --offline --test mcp_interop

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pcoip_rs::audio::mcp_bridge::{adpcm, l16, queue_local_line, Messages};
use pcoip_rs::audio::AudioPacket;

fn hst_root() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("HST_ROOT") {
        let p = PathBuf::from(path);
        if p.join("houdini_session_tools/pcoip_protocol.py").exists() {
            return Some(p);
        }
    }
    let sibling = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../Houdini-Session-Tools");
    if sibling.join("houdini_session_tools/pcoip_protocol.py").exists() {
        return Some(sibling);
    }
    None
}

fn python_bin(root: &PathBuf) -> PathBuf {
    let venv = root.join(".venv/bin/python");
    if venv.exists() {
        venv
    } else {
        PathBuf::from("python3")
    }
}

fn run_python(root: &PathBuf, script: &str, stdin_bytes: &[u8]) -> String {
    let mut child = Command::new(python_bin(root))
        .arg("-c")
        .arg(script)
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python for cross-language MCP interop test");
    if !stdin_bytes.is_empty() {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_bytes)
            .expect("write stdin to python");
    }
    let output = child.wait_with_output().expect("wait for python");
    assert!(
        output.status.success(),
        "python helper failed (status {:?}):\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("utf8 stdout")
}

#[test]
fn python_to_rust_sign_bit_and_dense_text_and_binary() {
    let Some(root) = hst_root() else {
        eprintln!("skipping mcp_interop: Houdini-Session-Tools checkout not found");
        return;
    };

    // Python encodes:
    //   1. A text message (base64 zlib JSON + '\n') in sign-bit mode
    //   2. A multi-frame binary message (>2.5 KB raw) in dense ADPCM mode
    //   3. A back-to-back text message in dense ADPCM mode
    let script = r#"
import base64, sys
from houdini_session_tools import pcoip_protocol as p

text_msg = p.encode_message({"id": "t1", "ok": True, "kind": "sign-text"}) + b"\n"
bin_payload = bytes((i * 37 + 11) & 0xff for i in range(2600))
dense_text = p.encode_message({"id": "t2", "ok": True, "kind": "dense-text"}) + b"\n"

# 1) Sign-bit speaker stream
f_sign, _ = p.message_frames(text_msg, sequence=0x100, binary=False)
pcm_sign, _, _ = p.pcm_for_frames(f_sign, dense=False)
pkts_sign = p.agent_packets(pcm_sign + [0, 0] * 240, per_packet=240)

# 2) Dense speaker stream with multi-frame binary + trailing text
f_bin, seq = p.message_frames(bin_payload, sequence=0x200, binary=True)
f_txt, _ = p.message_frames(dense_text, sequence=seq, binary=False)
pcm_dense, _, _ = p.pcm_for_frames(f_bin + f_txt, lead=0, preamble=p.STREAM_PREAMBLE_FRAMES, dense=True)
pkts_dense = p.agent_packets(pcm_dense + [0, 0] * 240, per_packet=240)

print("EXPECTED_SIGN=" + text_msg.strip().decode("ascii"))
print("EXPECTED_BIN=" + base64.b64encode(bin_payload).decode("ascii"))
print("EXPECTED_DENSE_TXT=" + dense_text.strip().decode("ascii"))
print("SIGN_PACKETS")
for pkt in pkts_sign:
    print(pkt.hex())
print("DENSE_PACKETS")
for pkt in pkts_dense:
    print(pkt.hex())
"#;

    let out = run_python(&root, script, &[]);
    let mut expected_sign = String::new();
    let mut expected_bin = String::new();
    let mut expected_dense_txt = String::new();
    let mut sign_pkts = Vec::new();
    let mut dense_pkts = Vec::new();
    let mut mode = "";
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("EXPECTED_SIGN=") {
            expected_sign = v.to_string();
        } else if let Some(v) = line.strip_prefix("EXPECTED_BIN=") {
            expected_bin = v.to_string();
        } else if let Some(v) = line.strip_prefix("EXPECTED_DENSE_TXT=") {
            expected_dense_txt = v.to_string();
        } else if line == "SIGN_PACKETS" {
            mode = "sign";
        } else if line == "DENSE_PACKETS" {
            mode = "dense";
        } else if !line.trim().is_empty() {
            let bytes = hex::decode(line.trim()).unwrap();
            match mode {
                "sign" => sign_pkts.push(bytes),
                "dense" => dense_pkts.push(bytes),
                _ => {}
            }
        }
    }

    // Decode sign-bit stream with Rust default Reader + Messages
    let mut reader = adpcm::Reader::default();
    let mut messages = Messages::default();
    for pkt in &sign_pkts {
        for frame in reader.push(pkt) {
            messages.push_frame(&frame);
        }
    }
    let got_sign = messages.pop().expect("sign-bit message decoded by Rust");
    assert_eq!(String::from_utf8(got_sign).unwrap(), expected_sign);
    assert!(messages.pop().is_none());

    // Decode dense stream (multi-frame binary + text) with Rust dense Reader + Messages
    let mut dense_reader = adpcm::Reader::dense();
    let mut dense_messages = Messages::default();
    for pkt in &dense_pkts {
        for frame in dense_reader.push(pkt) {
            dense_messages.push_frame(&frame);
        }
    }
    let got_bin = dense_messages
        .pop()
        .expect("dense binary message decoded by Rust");
    let got_txt = dense_messages
        .pop()
        .expect("dense text message decoded by Rust");
    assert_eq!(String::from_utf8(got_bin).unwrap(), expected_bin);
    assert_eq!(String::from_utf8(got_txt).unwrap(), expected_dense_txt);
    assert!(dense_messages.pop().is_none());
}

#[test]
fn python_to_rust_gap_resend_and_replay() {
    let Some(root) = hst_root() else {
        eprintln!("skipping mcp_interop: Houdini-Session-Tools checkout not found");
        return;
    };

    // Python creates a 4-frame binary message (seqs 500..504).
    // First stream has frames [0, 2, 3] (frame 1 missing); second stream replays frame [1].
    let script = r#"
import base64
from houdini_session_tools import pcoip_protocol as p

payload = bytes((i * 19 + 5) & 0xff for i in range(3400))
frames, _ = p.message_frames(payload, sequence=500, binary=True)
assert len(frames) == 4, len(frames)

# Stream 1: frames 0, 2, 3 (frame 1 lost on the air)
pcm1, _, _ = p.pcm_for_frames([frames[0], frames[2], frames[3]], lead=0, preamble=p.STREAM_PREAMBLE_FRAMES, dense=True)
pkts1 = p.agent_packets(pcm1 + [0, 0] * 240, per_packet=240)

# Stream 2: replayed frame 1
pcm2, _, _ = p.pcm_for_frames([frames[1]], lead=0, preamble=p.STREAM_PREAMBLE_FRAMES, dense=True)
pkts2 = p.agent_packets(pcm2 + [0, 0] * 240, per_packet=240)

print("EXPECTED=" + base64.b64encode(payload).decode("ascii"))
print("STREAM1")
for pkt in pkts1:
    print(pkt.hex())
print("STREAM2")
for pkt in pkts2:
    print(pkt.hex())
"#;

    let out = run_python(&root, script, &[]);
    let mut expected = String::new();
    let mut stream1 = Vec::new();
    let mut stream2 = Vec::new();
    let mut mode = "";
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("EXPECTED=") {
            expected = v.to_string();
        } else if line == "STREAM1" {
            mode = "s1";
        } else if line == "STREAM2" {
            mode = "s2";
        } else if !line.trim().is_empty() {
            let bytes = hex::decode(line.trim()).unwrap();
            if mode == "s1" {
                stream1.push(bytes);
            } else if mode == "s2" {
                stream2.push(bytes);
            }
        }
    }

    let t0 = Instant::now();
    let mut reader = adpcm::Reader::dense();
    let mut messages = Messages::default();
    messages.set_recovery(true);

    for pkt in &stream1 {
        for frame in reader.push(pkt) {
            messages.push_frame_at(&frame, t0);
        }
    }
    assert!(messages.pop().is_none(), "should wait for missing frame 501");
    assert_eq!(
        messages.take_request(),
        Some((501, Some(502))),
        "Rust should emit !resend 501 502"
    );

    // Feed Python's replayed frame 501
    let mut replay_reader = adpcm::Reader::dense();
    let t1 = t0 + Duration::from_millis(120);
    for pkt in &stream2 {
        for frame in replay_reader.push(pkt) {
            messages.push_frame_at(&frame, t1);
        }
    }
    let got = messages
        .pop()
        .expect("Rust should reassemble binary message after replay");
    assert_eq!(String::from_utf8(got).unwrap(), expected);
}

#[test]
fn python_to_rust_double_gap_and_restart_window() {
    let Some(root) = hst_root() else {
        eprintln!("skipping mcp_interop: Houdini-Session-Tools checkout not found");
        return;
    };

    // Python emits 6 raw wire frames for a large binary message (seqs 1000..1006),
    // plus a fresh single-frame message at seq 1000 (simulating an agent restart).
    let script = r#"
import base64
from houdini_session_tools import pcoip_protocol as p

payload = bytes((i * 13 + 3) & 0xff for i in range(5200))
frames, _ = p.message_frames(payload, sequence=1000, binary=True)
assert len(frames) == 6, len(frames)
restarted = p.encode_message({"id": "restarted", "ok": True}) + b"\n"
r_frames, _ = p.message_frames(restarted, sequence=1000, binary=False)

print("EXPECTED_BIG=" + base64.b64encode(payload).decode("ascii"))
print("EXPECTED_RESTART=" + restarted.strip().decode("ascii"))
for f in frames:
    print("FRAME=" + f.hex())
print("RESTART=" + r_frames[0].hex())
"#;

    let out = run_python(&root, script, &[]);
    let mut expected_big = String::new();
    let mut expected_restart = String::new();
    let mut parsed_frames = Vec::new();
    let mut restart_frame = None;

    for line in out.lines() {
        if let Some(v) = line.strip_prefix("EXPECTED_BIG=") {
            expected_big = v.to_string();
        } else if let Some(v) = line.strip_prefix("EXPECTED_RESTART=") {
            expected_restart = v.to_string();
        } else if let Some(v) = line.strip_prefix("FRAME=") {
            let raw = hex::decode(v).unwrap();
            let (frame, _) = adpcm::parse(&raw).expect("Rust parses Python wire frame");
            parsed_frames.push(frame);
        } else if let Some(v) = line.strip_prefix("RESTART=") {
            let raw = hex::decode(v).unwrap();
            let (frame, _) = adpcm::parse(&raw).expect("Rust parses restarted Python wire frame");
            restart_frame = Some(frame);
        }
    }
    assert_eq!(parsed_frames.len(), 6);

    let t0 = Instant::now();
    let mut messages = Messages::default();
    messages.set_recovery(true);

    // Deliver frames 0, 2, 3, 5 (missing 1 and 4)
    messages.push_frame_at(&parsed_frames[0], t0);
    messages.push_frame_at(&parsed_frames[2], t0);
    messages.push_frame_at(&parsed_frames[3], t0);
    messages.push_frame_at(&parsed_frames[5], t0);
    assert_eq!(messages.take_request(), Some((1001, Some(1002))));

    // Fill hole 1 late (near timeout): hole 2 (1004) must get a fresh hold timer + resend request
    let t1 = t0 + Duration::from_millis(2900);
    messages.push_frame_at(&parsed_frames[1], t1);
    assert_eq!(
        messages.take_request(),
        Some((1004, Some(1005))),
        "Rust should request second hole 1004 after filling 1001"
    );

    // Fill hole 2 200ms later (would have timed out if hole_since wasn't reset)
    let t2 = t1 + Duration::from_millis(200);
    messages.push_frame_at(&parsed_frames[4], t2);
    let got_big = messages.pop().expect("big message reassembled across 2 holes");
    assert_eq!(String::from_utf8(got_big).unwrap(), expected_big);

    // Simulate agent restart 6s later reusing seq 1000
    let t3 = t2 + Duration::from_secs(6);
    messages.push_frame_at(restart_frame.as_ref().unwrap(), t3);
    let got_restart = messages
        .pop()
        .expect("restarted agent reusing seq 1000 after >5s must be accepted");
    assert_eq!(String::from_utf8(got_restart).unwrap(), expected_restart);
}

#[test]
fn rust_to_python_text_binary_control_and_multiframe() {
    let Some(root) = hst_root() else {
        eprintln!("skipping mcp_interop: Houdini-Session-Tools checkout not found");
        return;
    };

    // Build 4 messages on Rust's return path (`l16::Sender`):
    //   1. Plain text command line
    //   2. Small binary command via `queue_local_line("*<base64>\n")`
    //   3. Control line (`!resend 10 12\n`)
    //   4. Multi-frame binary payload (>1.8 KB)
    use base64::Engine;
    let mut sender = l16::Sender::new(0x1234_5678);

    let text_line = b"hello-from-rust-text\n";
    let small_bin = b"{\"method\":\"bridge_ping\",\"id\":\"b1\"}";
    let large_bin: Vec<u8> = (0..1850).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
    let control_line = b"!resend 10 12\n";

    sender.push_message(text_line);
    let starred = format!(
        "*{}\n",
        base64::engine::general_purpose::STANDARD.encode(small_bin)
    );
    queue_local_line(&mut sender, starred.as_bytes());
    sender.push_binary(&large_bin);
    sender.push_control(control_line);

    let mut raw_pcm = Vec::new();
    while let Some(datagram) = sender.next_datagram() {
        let pkt = AudioPacket::parse(&datagram).expect("valid PCoIP audio datagram");
        raw_pcm.extend_from_slice(pkt.payload);
    }
    assert!(!raw_pcm.is_empty());

    // Pipe raw LE s16 mono PCM into Python's StreamReader + Assembler
    let script = r#"
import base64, sys
from houdini_session_tools import pcoip_protocol as p

pcm = sys.stdin.buffer.read()
reader = p.StreamReader()
asm = p.Assembler(reorder=True)
got = []
# Feed in irregular chunk sizes to stress framing boundaries
at = 0
for step in (37, 113, 509, 1024, 4096):
    while at < len(pcm):
        chunk = pcm[at:at + step]
        at += step
        for item in reader.push(chunk):
            got.extend(asm.push(item, 1.0))
        if at >= len(pcm) // 2 and step < 4096:
            break
got.extend(asm.poll(2.0))

assert reader.crc_failures == 0, f"crc_failures={reader.crc_failures}"
assert asm.gaps == 0, f"gaps={asm.gaps}"
for m in got:
    kind = "BIN" if isinstance(m, p.Binary) else "TXT"
    print(f"{kind}:{m.decode('ascii')}")
"#;

    let out = run_python(&root, script, &raw_pcm);
    let decoded: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();

    let expected_small_b64 = base64::engine::general_purpose::STANDARD.encode(small_bin);
    let expected_large_b64 = base64::engine::general_purpose::STANDARD.encode(&large_bin);

    // Note: push_control inserts ahead of queued START frames, so verify all 4 arrived intact.
    assert_eq!(decoded.len(), 4, "decoded={decoded:?}");
    assert!(decoded.contains(&"TXT:hello-from-rust-text"), "decoded={decoded:?}");
    assert!(decoded.contains(&"TXT:!resend 10 12"), "decoded={decoded:?}");
    assert!(
        decoded.contains(&format!("BIN:{expected_small_b64}").as_str()),
        "decoded={decoded:?}"
    );
    assert!(
        decoded.contains(&format!("BIN:{expected_large_b64}").as_str()),
        "decoded={decoded:?}"
    );
}
