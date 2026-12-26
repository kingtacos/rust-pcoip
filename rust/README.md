# Apple Silicon PCoIP Rust implementation

Goal: a complete Rust replacement for the macOS PCoIP client that connects to an unmodified HP broker/server and provides video, keyboard/mouse, and the original client's wider feature set. The proprietary session engine is not used by this executable. Current continuation authority: [../HANDOFF.md](../HANDOFF.md) ("Current state (2026-10-11)") and [../SESSION_CONTEXT.md](../SESSION_CONTEXT.md).

**2026-10-11:** the MVP works on the user's own unmodified server: login/MFA, video, keyboard/mouse through an HP security gateway to a Linux agent 25.10.2. The connection gate was removed on 2026-10-10 at the user's request. Current work is window/input UX and parity; workstation sound plays (`audio.rs`: Opus, L16 and ADPCM on channel 13; the microphone goes back as Opus or L16 mono while the workstation asks for it); USB and clipboard are opened as stand-ins only. Window and input changes are exercised offline with `pcoip-rs offline-desktop`. Paragraphs below dated 2026-10-10 describe the pre-connection state.

**The port is incomplete.** One real HP desktop (the user's) has been verified; other agent versions, Windows agents and other gateways have not. Video decoding uses VideoToolbox in hardware first (`vt_video.rs`, H.264 4:4:4 and 4:2:0, pictures drawn without a CPU copy by `metal_view.rs`) and FFmpeg as the fallback (the official client's n6.1.5 dylibs, loaded at runtime); see `../work/local-macos/latency-audit-2/README.md`. An earlier native build ran the offline `video-test`: H.264 decoding, Cocoa/Metal display, and local keyboard/mouse encoding have been observed on this Mac. The original cross-built executable is preserved.

Implemented components include broker password login/resource listing/allocation; authenticated HTTPS and cookies; RSA/AES protected broker XML; SCS session identity and certificate pinning; desktop TLS 1.2/1.3; modern ECDH mutual authentication; VERSION signature validation; H.264 4:4:4/4:2:0 and KMP negotiation; encrypted UDP activation; AES media framing; cumulative ACK/reordering/retransmission components; video fragmentation/reassembly; HDC/SCP/SAR input envelopes; macOS H.264 decoding, display, and input capture. The experimental `connect` command joins these components in a live session loop. A shared network core is tested against a local peer through encrypted video reassembly and keyboard/mouse delivery. The app's `gui-session` backend shows a real desktop from the user's server (2026-10-11); `connect` itself has not been run against it.

Startup negotiates DDC, opens FCC/SCP, and sends generated EDIDs followed by hotplug; the desktop window sends one display per Mac window (up to the server's limit), arranged like the windows (`imaging::Arrangement`). Raw alpha cursor shapes, a 16-entry cache, visibility and host positions are implemented through KMP with software composition. The waiting window permits cancelling slow UDP activation. Done since 2026-10-10: several displays, the HP security gateway route through the broker address, automatic TOTP answers, reconnects. Missing or incomplete: wider channel support (clipboard, USB and printing are not implemented), legacy authentication paths, broker-supplied gateway/alternate-target routing, SSO, additional codecs (including TIC2), color/XOR/compressed cursors, and compatibility beyond the user's server. The current build is not feature complete.

## Executable

The native login application is built with `../scripts/build-login-macos.sh OUTPUT_DIRECTORY`. It creates `Rust PCoIP.app` with existing macOS PCoIP server/username/domain import, secure password entry, broker-provided V2.2 MFA dialogs, desktop selection and progress/error handling. See `../native/README.md` for its private Rust pipe bridge, read-only config sources and persistence behavior. Sign-in, MFA, desktop selection and the desktop itself work against the user's real server (2026-10-11).

Build locally with `../scripts/build-native-macos.sh`. Its default output is `../bin/macos-native/pcoip-rs`; an output directory can be supplied as the first argument. The project-local Rust installation is detected automatically. `video-test --duration 10` closes playback after ten seconds.

`target/aarch64-apple-darwin/release/pcoip-rs` is an ARM64 Mach-O executable, ad hoc signed and linked to macOS system frameworks. It is not notarized. The cross-linker's inspected minimum deployment version is macOS 11.7.1.

```sh
./pcoip-rs self-test --report self-test.json
./pcoip-rs video-test
./pcoip-rs connect --server https://YOUR-BROKER --resource RESOURCE_ID --username YOUR-USER --domain YOUR-DOMAIN --report session-report.json
./pcoip-rs resources --server https://YOUR-BROKER --username YOUR-USER --domain YOUR-DOMAIN
```

The `connect` command implements the experimental modern SCS/H.264 path; the app's `gui-session` backend is the path verified on a real server. Passwords are prompted without echo. `--ca /path/to/private-ca.pem` adds a trusted broker CA. Reports omit passwords, certificate bodies, and session keys. Allocation is available using `--allocate-resource RESOURCE_ID`.

`connect` retries explicit pending allocations for up to 120 seconds, using the same authenticated broker session. The diagnostic `resources --allocate-resource` still makes one attempt. Input is captured only after video arrives and the server activates KMP; pre-activation input is rejected instead of replayed. A 60-second input-inactive timeout detects a desktop that never enables interaction. Closing the media window cancels UDP activation; broker/TLS stages remain terminal operations. Session reports retain the last live stage, media/input activation and frame/input counts on failure.

Diagnostic stages can be added in sequence:

```sh
./pcoip-rs resources --server https://YOUR-BROKER --username YOUR-USER \
  --allocate-resource RESOURCE_ID --probe-session --negotiate-media --activate-media \
  --report session-report.json
```

This command currently tests allocation, desktop authentication, codec/input negotiation, and encrypted UDP activation. It does not display a remote desktop. Modern SCS targets are required; broker-supplied gateway/alternate-target routes and legacy client-certificate fallbacks are not implemented (the app's security-gateway route via the broker address is). The raw session ID HELLO form matches native session-bound certificate pinning; `--hash-session-id` is an explicit diagnostic override for other channel types.

## Build and verification

Build from this `rust/` directory. Choose meaningful targeted checks for changed behavior; no routine full-suite rerun is requested. Earlier test/GUI milestones below keep their original scope; exact current delivered build is recorded in the handoff.

```sh
CARGO_HOME="$PWD/../tools/cargo-local" RUSTUP_HOME="$PWD/../tools/rustup-local" ../tools/cargo-local/bin/cargo build --locked --offline --release
```

Linux cross-build: `../scripts/build-macos-arm64.sh`. Existing toolchain and SDK setup are recorded in `../scripts/setup_macos_toolchain.py`.

Tests use original ARM64 serializers/validators executed in Unicorn, independently generated cryptographic vectors, a moving H.264 clip, and real loopback TLS. `../scripts/check_desktop_session.py` independently implements a synthetic Python broker/desktop peer through authentication and media negotiation. Other checks cover broker failures, TLS pins and proof of private-key possession, codec rejection, packet ordering, and bounded reassembly. The shared production data-plane test includes input activation, exact keyboard/mouse records, reversed video fragments, and a missing prior slice. These establish component and synthetic-peer behavior, not interoperability with HP's production servers.

Decompiler evidence and fixture provenance are in `../analysis/decompilation-manifest.json`, `../analysis/endpoint-protobuf-schema.json`, and the individual fixture-generation scripts. Some reserved bytes are explicitly zeroed as Rust policy because native code leaves them unwritten; live captures have not validated them.

## macOS continuation — 2026-10-10 (history; see HANDOFF.md for current state)

Read [../HANDOFF.md](../HANDOFF.md) for the complete current state and [../SESSION_CONTEXT.md](../SESSION_CONTEXT.md) for user constraints. The latest delivered-app milestone is FCC input startup: user 4 on channel 8 precedes HDC user 0 on channel 10, and server activation still gates input. The latest synthetic private-pipe flow decoded 60 frames, activated input, transmitted zero GUI input records and cancelled on EOF within 0.488 seconds including fixture cleanup. Native GUI input and pixels were not independently observed in that run. Earlier offline display/input observations belong to older builds.

The committed official-session core establishes H.264 8BPP/BT709/4:4:4 with a live Software H264DecoderFFmpeg initialized 2560×1096; TIC2 was not negotiated. Genuine H.264 4:4:4 decoder/configuration/negotiation is next. The replacement currently advertises420 only. TIC2 configuration, frame/header, packed reader, tile control and normal-wavelet components are isolated source work, not a complete pixel decoder or live integration.

Current bundled-backend SHA256: `eabe0c0d422c867c3f736e53edb4b36781545905fa3c2070896a12178d9efac8`. Exact paths/checks are in `../analysis/local-macos-verification.json` and chat `native-progress.json`, `linux-agent-client-verification.json`, `memory-active-video-state.json`, `tic2-decoder-verification.json`. (Gate since removed; real-server interaction verified 2026-10-11 on the user's server.) Audio and clipboard remain deferred. Older component-guide milestones are archived under `../work/local-macos/context-history`.
