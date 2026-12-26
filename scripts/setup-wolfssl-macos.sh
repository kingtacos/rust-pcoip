#!/bin/sh
# Project-local, open-source TLS dependency. Never uses the vendor client dylib.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
source_dir="$root/tools/wolfssl-native-source"
build_dir="$root/tools/wolfssl-native-build"
archive="$build_dir/wolfssl-v5.9.1-stable.tar.gz"
cmake="$build_dir/cmake-runtime/cmake/data/bin/cmake"
mkdir -p "$source_dir" "$build_dir"
if [ ! -f "$source_dir/CMakeLists.txt" ]; then
  if [ ! -f "$archive" ]; then
    curl -L --fail --output "$archive" https://codeload.github.com/wolfSSL/wolfssl/tar.gz/refs/tags/v5.9.1-stable
  fi
  actual=$(shasum -a 256 "$archive" | cut -d ' ' -f 1)
  [ "$actual" = d5ca7af48cd2d9a91d539e9baedeba55a0605a28d7ac8b01dc3d5254a13ca341 ] || { echo 'wolfSSL archive checksum mismatch' >&2; exit 1; }
  tar -xzf "$archive" --strip-components=1 -C "$source_dir"
fi
if [ ! -x "$cmake" ]; then
  if [ -x "$root/tools/analysis-venv/bin/python" ]; then
    "$root/tools/analysis-venv/bin/python" -m pip install --target "$build_dir/cmake-runtime" cmake==4.1.3
  else
    python3 -m pip install --target "$build_dir/cmake-runtime" cmake==4.1.3
  fi
fi
"$cmake" -S "$source_dir" -B "$build_dir/build" \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_OSX_DEPLOYMENT_TARGET=11.0 -DBUILD_SHARED_LIBS=OFF \
  -DWOLFSSL_EXAMPLES=no -DWOLFSSL_CRYPT_TESTS=no \
  -DWOLFSSL_OPENSSLEXTRA=yes -DWOLFSSL_TLS13=yes -DWOLFSSL_AESGCM=yes \
  -DWOLFSSL_DH=yes -DWOLFSSL_ECC=yes -DWOLFSSL_SHA224=yes \
  -DWOLFSSL_SHA384=yes -DWOLFSSL_SHA512=yes -DWOLFSSL_SNI=yes -DWOLFSSL_IP_ALT_NAME=yes \
  -DWOLFSSL_SUPPORTED_CURVES=yes -DWOLFSSL_PSK=yes -DWOLFSSL_MLKEM=no \
  -DWOLFSSL_SESSION_TICKET=no -DWOLFSSL_EXTENDED_MASTER=yes \
  -DWOLFSSL_ENC_THEN_MAC=yes -DWOLFSSL_CURVE25519=no -DWOLFSSL_ED25519=no \
  -DWOLFSSL_ASM=no \
  -DCMAKE_C_FLAGS='-DHAVE_ECC224 -DHAVE_ECC384 -DHAVE_ECC521 -DHAVE_FFDHE_3072 -DHAVE_FFDHE_4096 -DHAVE_FFDHE_6144 -DHAVE_FFDHE_8192 -DECC_MIN_KEY_SZ=224'
"$cmake" --build "$build_dir/build" --parallel 6
