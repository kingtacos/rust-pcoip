#!/bin/bash
# Self-test of automatic two-factor answers (password before the code) and
# lockout protection (SignInGuard):
# builds the real dialog and password store with native/selftest/MFASelfTest.swift
# against a temporary password file. Usage: scripts/check_mfa.sh
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
build=$(mktemp -d)
cp "$root/native/selftest/MFASelfTest.swift" "$build/main.swift"
xcrun swiftc -O -target arm64-apple-macosx11.0 "$root/native/AuthenticationDialog.swift" "$root/native/PasswordStore.swift" \
    "$root/native/TOTP.swift" "$root/native/SavedServers.swift" "$root/native/SignInGuard.swift" "$build/main.swift" -o "$build/mfa-selftest"
RUST_PCOIP_PASSWORD_FILE="$build/saved-passwords.json" "$build/mfa-selftest"
