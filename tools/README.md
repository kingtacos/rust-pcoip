# Toolchain reconstruction

> Current local status (2026-10-10): the reconstruction instructions below describe the original portable Linux package. This Mac already has project-local cargo-local/rustup-local, analysis-venv, Ghidra12.1.4 with ARM64 decompiler, Temurin JDK25.0.4.1, and an independent wolfSSL source/build. Use [../HANDOFF.md](../HANDOFF.md) for current build/research commands. Do not reinstall or rebuild tools as a routine handoff step.

The ZIP omits installed tool binaries, SDK copies, Rust build outputs/caches, Python caches, and downloaded tool archives. It preserves all project work, original client artifacts, Ghidra projects, and Cargo dependencies. Release metadata in this directory records the exact Ghidra/JDK downloads used.

## Native Apple Silicon macOS

Install Xcode Command Line Tools (`xcode-select --install`) and a current Rust toolchain using rustup. Rust/Cargo 1.99.0 were tested here on Linux; an older compiler with the included lockfile is not verified. Run Cargo from `rust/` to load its macOS C compiler flag. The root `.cargo/config.toml` supplies vendored dependency sources. No Zig or copied macOS SDK is needed for a native Mac build.

For Python fixture/synthetic checks, create a Python 3.12 environment and install `requirements-analysis.txt`. Versions used: Unicorn 2.1.4, Capstone 5.0.9, cryptography 50.0.0. Some fixtures only need a subset. Synthetic TLS scripts need OpenSSL with `req -addext`; OpenSSL 3 is suitable. The included H.264 fixture needs no FFmpeg install for testing. Regeneration can use FFmpeg/libx264, baseline/yuv420p, `testsrc2=size=320x180:rate=30`, 60 frames, key interval 30, no B frames, AUD and repeat headers.

Ghidra used 12.1.4 with Temurin JDK 25. Download a JDK for the local OS/CPU; the saved metadata describes the original Linux x86_64 JDK. Set `JAVA_HOME` to that JDK and `GHIDRA_HOME` to the unzipped Ghidra directory. Saved projects and all selected pseudocode already exist, so installing Ghidra is optional until further reverse engineering is needed.

Ghidra release used:

`https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip`

Original Linux JDK URL is also recorded in `jdk-url.txt`:

`https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.4.1%2B1/OpenJDK25U-jdk_x64_linux_hotspot_25.0.4.1_1.tar.gz`

## Linux x86_64 cross-build

The existing scripts expect a local rustup installation in `tools/rustup`/`tools/cargo`, Zig in `tools/zig-linux-x86_64-0.13.0`, and SDK in `tools/MacOSX14.5.sdk`. Recreate those paths if using `scripts/build-macos-arm64.sh` unchanged:

```sh
mkdir -p tools
export CARGO_HOME="$PWD/tools/cargo"
export RUSTUP_HOME="$PWD/tools/rustup"
# Install rustup into these paths using the official rustup installer.
"$CARGO_HOME/bin/rustup" toolchain install stable --profile minimal --component rustfmt,clippy
"$CARGO_HOME/bin/rustup" default stable
"$CARGO_HOME/bin/rustup" target add aarch64-apple-darwin
python3 scripts/setup_macos_toolchain.py
scripts/build-macos-arm64.sh
python3 scripts/inspect_macos_binary.py
```

The setup script downloads Zig 0.13.0 from ziglang.org and the macOS 14.5 SDK release from `https://github.com/joseluisq/macosx-sdks/releases/download/14.5/`; both downloads are checked against SHA256 (Zig's expected hash is in the script; SDK against release checksum metadata). `scripts/macos-clang` wraps Zig cc, strips conflicting cc-rs target flags, passes the SDK, and supplies an SDK include fallback for libDER. The build script sets `-fcommon` and the ARM64 linker. Native Mac Cargo builds do not use this wrapper.

Structural inspection reports SDK 14.0.0 and minimum macOS 11.7.1 from Zig's emitted load command even though the copied headers/framework stubs come from SDK 14.5. These inspected values are recorded, not assumed from the command's requested deployment flag.

To recreate Ghidra/JDK on Linux, unzip the exact Ghidra release into `tools/`, extract the JDK under `tools/jdk`, and use `scripts/decompile-arm64.sh core|broker` or the explicit targeted command in `HANDOFF.md`. To re-extract the original client on Linux, 7-Zip 26.04 was used. It skips some app symlinks; preserve that extraction caveat.
