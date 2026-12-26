#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
export CARGO_HOME="$root/tools/cargo"
export RUSTUP_HOME="$root/tools/rustup"
export CC_aarch64_apple_darwin="$root/scripts/macos-clang"
export CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER="$root/scripts/macos-clang"
export CFLAGS_aarch64_apple_darwin="${CFLAGS_aarch64_apple_darwin:-} -fcommon"
export SDKROOT="$root/tools/MacOSX14.5.sdk"
"$root/tools/cargo/bin/cargo" build --locked --manifest-path "$root/rust/Cargo.toml" --release --target aarch64-apple-darwin
