#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
if [[ $(uname -s) != Darwin || $(uname -m) != arm64 ]]; then
    echo "This build requires an Apple Silicon Mac." >&2
    exit 1
fi
if [[ -x "$root/tools/cargo-local/bin/cargo" ]]; then
    export CARGO_HOME="$root/tools/cargo-local"
    export RUSTUP_HOME="$root/tools/rustup-local"
    cargo="$CARGO_HOME/bin/cargo"
else
    cargo=$(command -v cargo)
fi
if [[ ! -f "$root/tools/wolfssl-native-build/build/libwolfssl.a" ]]; then
    "$root/scripts/setup-wolfssl-macos.sh"
fi
cd "$root/rust"
"$cargo" build --locked --offline --release
output=${1:-"$root/bin/macos-native"}
# Absolute: build-native-macos.sh copies after changing into rust/.
mkdir -p "$output"
output=$(cd -- "$output" && pwd)
mkdir -p "$output"
cp target/release/pcoip-rs "$output/pcoip-rs"
codesign --verify --verbose=2 "$output/pcoip-rs"
shasum -a 256 "$output/pcoip-rs" > "$output/pcoip-rs.sha256"
echo "Native client: $output/pcoip-rs"
