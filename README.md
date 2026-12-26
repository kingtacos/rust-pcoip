# Rust PCoIP

An independent, clean-room **Rust + native macOS (AppKit / Metal / VideoToolbox)** PCoIP client for **Apple Silicon**, built to connect to unmodified HP / Teradici PCoIP brokers, security gateways, and graphics agents.

No proprietary PCoIP engine or SDK is embedded or linked. The protocol stack, TLS/mutual-authentication handshake, encrypted UDP data plane, video/audio pipelines, and desktop windowing are implemented from scratch (~41,700 lines of Rust and Swift).

> **Project status:** Used daily in production across **136+ real-server sessions** and **3.3 million hardware-decoded frames** against an unmodified HP PCoIP broker (v2.1), HP Security Gateway, and Linux Graphics Agent (v25.10.2). Windows agents, legacy auth paths, TIC2, USB redirection, bidirectional clipboard, and printing are not yet complete — see [Feature Parity](#feature-parity) below.

---

## Highlights & Improvements Over the Official macOS Client

| Area | Official macOS Client | Rust PCoIP |
| --- | --- | --- |
| **H.264 4:4:4 Decode** | Software FFmpeg on CPU (disables HW 4:4:4 on macOS) | **Hardware VideoToolbox (`444v`/`444f`)** on Apple Silicon media engine — bit-exact with FFmpeg at **~1/4 the CPU** |
| **Frame Presentation** | CPU color conversion + texture upload | **Zero-copy `IOSurface` → `CVMetalTextureCache` → Metal BT.709 shader** (`0.5–0.6 ms` draw CPU) |
| **Display Color** | Untagged or sRGB/P3 mismatch risks | **Explicit sRGB-tagged Metal layer** + stream-driven Full/Limited BT.709 range |
| **Scaling Sharpness** | Plain bilinear scaling | **Optional 5-tap Metal CAS (FidelityFX Contrast Adaptive Sharpening)** inside the fragment shader (auto-bypassed at 1:1) |
| **Presentation Latency** | WindowServer-composited vsync (~23 ms) | **Low-Latency Window Drawing** (vsync off in windows, ~14.5 ms live avg), optional auto-fullscreen, occluded-window skip |
| **Input & Event Loop** | Fixed polling | **Event-driven window & worker wakeups** (`~1.8 ms` input wait), macOS virtual keycode table, native key-repeat timing |
| **Retina Ergonomics** | Fixed native pixels or OS scaling | **Point-based Desktop Size** (`Actual Pixels`, `Medium 1.25×`, `Like the Mac 1.0×`, `Large 0.8×`) across mixed-DPI displays |
| **Bandwidth Control** | Static / manual | **Dynamic UFCC rate limiting** (Automatic hotspot / Low Data / Low Power throttling + 1 Mbit/s pause while hidden) |
| **Multi-Monitor** | Rigid display topology | **Up to 4 independent Mac windows** spatially arranged to match your Mac layout, with live cross-display window dragging |
| **Sign-In & MFA** | Manual re-entry | **Compact one-click sign-in**, built-in **RFC 6238 automatic TOTP 2FA** with replay & lockout guards, 60 s resiliency auto-reconnect |

---

## Feature Parity

### Verified in Real-Server Sessions
- **Broker & Session Setup**: HTTPS broker auth, cookie handling, RSA/AES protected broker XML, resource listing & allocation (with pending-allocation retries), V2.2 MFA dialogs + automatic TOTP, HP Security Gateway routing.
- **Security & Transport**: Source-built wolfSSL TLS 1.2/1.3 (with macOS `Security.framework` system-trust fallback), modern ECDH mutual authentication, session-bound certificate pinning, AES-encrypted UDP data plane (protocol v1 & v2), Selective ACK (`psak`), adaptive reliable-channel RTO (`40–125 ms`), and 60 s resiliency reconnect with dimmed frame hold.
- **Video**: H.264 High 4:4:4 Predictive (profile 244) and 4:2:0, BT.709 Full & Limited range, Apple Silicon VideoToolbox hardware decoding with automatic FFmpeg fallback (`Displays ▸ Hardware Video Decoding`), zero-copy Metal rendering, and live resolution/topology changes.
- **Multi-Monitor**: Up to 4 displays as standard macOS windows (`Displays ▸ Add Display`), DDC/EDID hotplug per port, spatial layout packing (`imaging::Arrangement`), cross-display mouse drags, per-display placement persistence, and `Keep This Display on Top`.
- **Keyboard & Mouse**:
  - Full macOS virtual keycode table (105 keys via `NSEvent` local monitor)
  - `Keyboard ▸ Mac Shortcuts` (`⌘` → Ctrl, `⌃` → Super, forwarding `⌘Q`/`⌘H` to the remote desktop)
  - Caps/Num Lock synchronization (`SET_KBD_LOCK`) and macOS-native key repeat timing
  - Mouse wheel speed matched to the official client, middle-click/drag, unfocused scroll/click-through, first-click activation
  - Native macOS cursor shapes with 16-entry cache and `PointerWatch` automatic recovery if the server leaves the pointer hidden
- **Window & System UX**: Chromeless window with auto-hiding title bar + press-and-hold top drag strip, live Dock tile thumbnail preview (`Displays ▸ Live Dock Icon`), live `Network` telemetry menu (RTT, bitrate, FPS, decode ms, packet loss, copyable diagnostics), and per-session JSONL telemetry (`~/Library/Logs/Rust PCoIP/sessions.jsonl`).

### Implemented (Offline / Unit-Tested; Broader Live Coverage Pending)
- **Audio Playback & Microphone** (`rust/src/audio.rs`): Opus, 16-bit L16 PCM, and ADPCM workstation playback on channel 13 + mono Opus/L16 microphone capture on host demand (`Sound ▸ Play Sound`, `Use Microphone`, `Uncompressed Audio`).
- **Automated Workstation Unlock** (`rust/src/lock_watch.rs`): Optional lock-screen detection and credential typing (`Keyboard ▸ Unlock Workstation Automatically`).

### Stand-Ins / Not Yet Implemented
- **Bidirectional Clipboard (VCHAN)**: Currently opened as a stand-in; `Keyboard ▸ Type Clipboard Text` (`⌥⌘V`) provides one-way US-layout paste-as-typing.
- **USB Redirection (URBoIP)** & **Printing**: Stand-in channels only.
- **Relative Mouse (`kmpr`)**: Absolute pointer positioning only (server-hidden cursor drags stop at window edges).
- **Additional Codecs & Targets**: TIC2 wavelet codec (partial isolated modules, not wired), Windows graphics agents, legacy client-cert/SSO auth, and broker-supplied alternate-target routing.

---

## Custom Features

Built for heavy 3D/VFX workstation workflows (e.g. SideFX Houdini) and side-by-side AI tooling on macOS:

### 1. Metal Contrast Adaptive Sharpening (CAS)
`Displays ▸ Sharpness` (`Off` / `Subtle` / `Medium` / `Strong`) runs a single-pass 5-tap FidelityFX CAS filter directly inside the Metal fragment shader (`rust/src/metal_view.rs`). On hardware-decoded frames it sharpens **luma (`Y`) only** prior to BT.709→RGB conversion, keeping chroma clean and making upscaled UI text and thin node wires crisp without the 4× pixel cost of `Actual Pixels`. Automatically bypassed when rendering 1:1.

### 2. Per-Pane Trackpad Gestures & Scroll Latency Hiding
- **Context-aware Houdini gestures** (`rust/src/gestures.rs`): Maps all 30 Houdini 21 pane types into 3D Viewports (`SceneViewer`, `ShaderViewer`), Node Graphs (`NetworkEditor`, `ApexEditor`), 2D Canvases (`ChannelEditor`, `CompositorViewer`, `IPRViewer`, `RenderGallery`, etc.), and native scrollable panes — translating MacBook trackpad two-finger pans, pinch zoom/dolly, modifier tumbles, and sideways mouse-wheel turns into native Houdini navigation.
- **Local scroll/pan prediction** (`rust/src/reprojection.rs`): Optional `Displays ▸ Hide Scroll Latency` shifts the active pane locally in the Metal shader while waiting for the server's next frame.

### 3. Embedded Ghostty (`libghostty`) AI CLI Drawer (`⌥⌘K`)
A native Metal-rendered pull-out terminal docked inside Display 1 (`rust/src/claude_drawer.rs`), which automatically shrinks the remote desktop to the remaining width so nothing is covered:
- **Multi-tab & multi-CLI**: Configured via live-reloadable `~/Library/Application Support/Rust PCoIP/drawer-config.json` (supports Claude CLI, Antigravity CLI, Codex, plain `zsh`, or any CLI with custom flags, `--continue` fallback, and accent colors).
- **Quick controls**: `⌘1`–`⌘9` tab switching, right-click any tab to switch CLIs / restart / reload or open `drawer-config.json`, `⌥⌘4` (`Shot`) interactive region screenshot capture, and amber header pulse + Dock bounce on terminal notifications.

### 4. PCoIP Audio-Channel MCP Bridge
Optional multiplexed binary/line bridge over the PCoIP audio channels (`Sound ▸ MCP Bridge`, Unix socket at `~/Library/Application Support/Rust PCoIP/mcp-bridge.sock`) with dense ADPCM coding, frame replay recovery, and L16 return path — enabling local Mac tools/MCP servers to query remote workstation sessions directly over PCoIP (~0.5–0.7 s RPC round trips, ~35 KB/s sustained bulk payloads) without needing an external network relay.

### 5. Offline Test Desktop & Self-Test Suite
Launchable via `Test ▸ Open Offline Test Desktop` (`⌘T`) or `pcoip-rs offline-desktop` (`rust/src/offline_desktop.rs`). Provides a self-contained synthetic desktop with simulated Houdini panes, draggable cross-display test windows, configurable network latency, and automated AppKit self-tests (`PCOIP_WINDOW_DEBUG=1` with `PCOIP_FULLSCREEN_CYCLE`, `PCOIP_KEY_CYCLE`, `PCOIP_DISPLAY_CYCLE`, `PCOIP_SCROLL_CYCLE`, `PCOIP_GESTURE_CYCLE`).

---

## Benchmarks

All measurements were taken on an **Apple M1 Pro** (8-core CPU, 3024×1964 Retina display, macOS). Synthetic benchmarks and live real-server telemetry are reported separately.

### 1. Hardware VideoToolbox vs. Software FFmpeg (Synthetic 3K 4:4:4, Paced at 60 fps)
3024×1898 H.264 High 4:4:4 Predictive (profile 244, BT.709, no B-frames), paced at 16 ms intervals to reflect real desktop idle/wake behavior (ms per frame, lower is better):

| Decoder | Parameter Edit | 3D Tumble | Network Pan | Keyframe (IDR) |
| --- | --- | --- | --- | --- |
| FFmpeg 6.1.5 (8 slices, CPU) | 6.6 ms | 8.2 ms | 6.9 ms | 14.4 ms |
| FFmpeg 6.1.5 (1 slice, CPU) | 7.8 ms | 10.1 ms | 8.5 ms | 43.6 ms |
| FFmpeg 6.1.5 (1 slice, CRF 8, CPU) | 7.7 ms | 11.9 ms | 7.9 ms | 49.9 ms |
| **VideoToolbox HW (any slice count)** | **4.1–4.6 ms** | **4.6–5.2 ms** | **4.5–4.8 ms** | **~10–12 ms** |

*Verification:* Per-plane checksums match FFmpeg bit-for-bit on 121/121 frames across 3K/4K Limited and Full-range 4:4:4 streams (`rust/tests/hardware_decoder.rs`).

### 2. End-to-End Window Draw & CPU Usage (`video-test`, 3K 4:4:4 @ 60 fps)

| Render Path | Stream | Decode (+ Convert) | Window Draw | CPU Time (8 s run) |
| --- | --- | --- | --- | --- |
| Before: FFmpeg + `minifb` CPU upload | 1 slice, CRF 8 | 7.8 ms | 2.3 ms | 4.8 s (**60%** of a core) |
| **After: VideoToolbox + Zero-Copy Metal** | 1 slice, CRF 8 | **6.4 ms** | **0.5 ms** | **1.1 s (14% of a core)** |

### 3. Latency Audit Impact (Live Real-Server Session Comparison)

| Metric | Before Latency Audit 3 | After Latency Audit 3 |
| --- | --- | --- |
| **Frame pickup → on-glass (`present`)** | ~23.0 ms (`metalperftrace`) | **14.5 ms avg** (windowed, vsync off) |
| **Input NSEvent → worker (`input_wait`)** | ~3.0 ms | **1.8 ms avg** (event-driven wakeup) |
| **Worker step max (`worker_step`)** | 44–90 ms | **10.9 ms max** (1.3 ms avg) |
| **First-frame VT cold start (`prewarm`)** | 86–87 ms | **7–9 ms** (prewarmed probe) |

### 4. Production Real-Server Aggregate (136 Sessions)
Aggregated from `~/Library/Logs/Rust PCoIP/sessions.jsonl` across **136 real-server sessions** (≥ 100 frames each):
- **Total frames decoded:** `3,299,501 / 3,299,501` (**100.0% hardware VideoToolbox**)
- **Median decode time:** **3.6 ms** (session averages `2.2–6.3 ms`)
- **Median GPU upload/draw CPU time:** **0.6 ms** (session averages `0.0–1.5 ms`)

---

## Architecture & Repository Layout

```text
.
├── rust/src/
│   ├── broker*.rs, psdp.rs, signaling.rs      # HTTPS broker, XML/MFA, allocation
│   ├── wolf_tls.rs, mutual_auth.rs, crypto.rs # Source-built wolfSSL TLS & ECDH auth
│   ├── udp_media.rs, data_crypto.rs,          # Encrypted UDP transport, SACK,
│   │   transport_protocol.rs, fcc_transport.rs#   FCC/UFCC/HDC reliable channels
│   ├── imaging.rs, display_topology.rs,       # Display layout, DDC/EDID, slice acks
│   │   video.rs, video_transport.rs
│   ├── vt_video.rs, ffmpeg_video.rs,          # Hardware VideoToolbox + FFmpeg fallback
│   │   metal_view.rs, reprojection.rs         #   & zero-copy Metal + CAS shader
│   ├── audio.rs, mcp_socket.rs                # Opus/L16/ADPCM audio + MCP bridge socket
│   ├── gestures.rs, input*.rs, cursor*.rs     # Per-pane gestures, KMP input, cursors
│   ├── desktop/                               # Modular macOS window/input/menu runtime
│   ├── live_desktop/                          # Session worker, AudioMcpPump, VideoWorker
│   ├── claude_drawer.rs, ghostty_shim.c       # Embedded libghostty multi-CLI drawer
│   └── offline_desktop.rs                     # Offline simulated desktop & self-tests
├── native/                                    # Swift/AppKit Sign-in helper, Settings, TOTP
└── scripts/                                   # macOS bundle builder & verification scripts
```

---

## Building & Running

### Requirements
- Apple Silicon Mac (`aarch64-apple-darwin`), **macOS 14.0+**
- Xcode Command Line Tools (`swiftc`, `clang`, `codesign`)
- Rust toolchain (the repository supports a project-local offline toolchain in `tools/cargo-local` & `tools/rustup-local` with vendored crates in `vendor/`)
- Optional: `libghostty` for the embedded terminal drawer (detected at build time via `cfg(has_ghostty)`)

### Build the macOS App Bundle
```sh
bash scripts/build-login-macos.sh bin/macos-20261010
open "bin/macos-20261010/Rust PCoIP.app"
```

### Build & Test the Rust Core Directly
Run Cargo from `rust/` so `.cargo/config.toml` environment flags are loaded:
```sh
cd rust
cargo build --locked --offline --release
cargo test --locked --offline
```

### CLI & Offline Desktop
```sh
# Launch the offline simulated desktop (no server required)
./bin/macos-20261010/pcoip-rs offline-desktop

# Run headless hardware decode / Metal shader checks
cd rust && cargo test --locked --offline --test hardware_decoder

# Experimental CLI connection (prompts for password without echo)
./bin/macos-20261010/pcoip-rs connect \
  --server https://broker.example.com \
  --resource RESOURCE_ID \
  --username USER \
  --domain DOMAIN
```

---

## Security & Privacy Notes

- **Credentials:** During pre-release development, remembered passwords and TOTP secrets are stored in an owner-only (`0600`) file at `~/Library/Application Support/Rust PCoIP/saved-passwords.json` (planned migration to macOS Keychain for the final release build).
- **Logs:** `~/Library/Logs/Rust PCoIP/sessions.jsonl` records timing, frame counts, and protocol state transitions only — passwords, connect tags, private keys, and session data keys are never logged.
- **Clean-room notice:** This project is an independent reimplementation for interoperability with unmodified PCoIP servers and is not affiliated with or endorsed by HP Inc. or Teradici.
