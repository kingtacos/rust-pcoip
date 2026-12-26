#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
output=${1:-"$root/bin/macos-native"}
# Absolute: build-native-macos.sh copies after changing into rust/.
mkdir -p "$output"
output=$(cd -- "$output" && pwd)
"$root/scripts/build-native-macos.sh" "$output"
# Sign a private staging bundle: Finder/File Provider can add FinderInfo while
# the visible output bundle is being rebuilt, invalidating codesign mid-build.
staging=$(mktemp -d "${TMPDIR:-/tmp}/pcoip-login.XXXXXX")
trap 'rm -rf -- "$staging"' EXIT
app="$staging/Rust PCoIP.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$root/work/local-macos/swift-module-cache"
# The app icon, drawn by native/MakeIcon.swift at every iconset size.
xcrun swiftc -O -target arm64-apple-macosx11.0 -module-cache-path "$root/work/local-macos/swift-module-cache" \
    "$root/native/MakeIcon.swift" -o "$staging/make-icon"
"$staging/make-icon" "$staging/AppIcon.iconset"
iconutil -c icns "$staging/AppIcon.iconset" -o "$app/Contents/Resources/AppIcon.icns"
# One Dock tile (artist 2026-10-29): Rust PCoIP.app runs the Rust app itself
# (pcoip-rs with no arguments: gui_session::run_app), which starts the sign-in
# app nested in it with no Dock tile or menu bar (LSUIElement; its menu is a …
# button). The sign-in app keeps the identifier local.pcoip.rust-client, so its
# saved servers and settings stay; the app keeps the desktop's identifier
# (microphone permission).
cp "$output/pcoip-rs" "$app/Contents/MacOS/pcoip-rs"
helper="$app/Contents/Helpers/Rust PCoIP Sign-in.app"
mkdir -p "$helper/Contents/MacOS" "$helper/Contents/Resources"
cp "$app/Contents/Resources/AppIcon.icns" "$helper/Contents/Resources/AppIcon.icns"
cat > "$helper/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Rust PCoIP</string>
<key>CFBundleDisplayName</key><string>Rust PCoIP</string>
<key>CFBundleIdentifier</key><string>local.pcoip.rust-client</string>
<key>CFBundleExecutable</key><string>RustPCoIP</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.1.0</string>
<key>CFBundleVersion</key><string>5</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>LSUIElement</key><true/>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
cp "$root/native/client-profile.json" "$app/Contents/Resources/client-profile.json"
# Houdini pane map, pointer context and bridge shutdown (IDEAS.md G1/G3).
cp "$root/scripts/houdini_context.py" "$app/Contents/Resources/houdini_context.py"
cp "$root/scripts/houdini_context.py" "$helper/Contents/Resources/houdini_context.py"
mkdir -p "$app/Contents/Resources/Licenses"
cp "$root/tools/wolfssl-native-source/COPYING" "$app/Contents/Resources/Licenses/wolfSSL-COPYING"
cp "$root/tools/wolfssl-native-source/LICENSING" "$app/Contents/Resources/Licenses/wolfSSL-LICENSING"
# FFmpeg n6.1.5 (LGPL 2.1+), the decoder the official client uses, loaded at
# runtime from Contents/Frameworks. Development copies of the official client's
# dylibs; see tools/ffmpeg-hp-6.1.5/README.md before any distribution.
mkdir -p "$app/Contents/Frameworks"
for library in libavutil.58 libswscale.7 libavcodec.60; do
    cp "$root/tools/ffmpeg-hp-6.1.5/$library.dylib" "$app/Contents/Frameworks/$library.dylib"
done
cp "$root/tools/ffmpeg-hp-6.1.5/README.md" "$app/Contents/Resources/Licenses/FFmpeg-README.md"
xcrun swiftc -O -target arm64-apple-macosx11.0 \
    -module-cache-path "$root/work/local-macos/swift-module-cache" \
    "$root/native/Login.swift" "$root/native/SavedServers.swift" "$root/native/AuthenticationDialog.swift" "$root/native/PasswordStore.swift" "$root/native/TOTP.swift" "$root/native/SignInGuard.swift" "$root/native/ClaudeOverlay.swift" "$root/native/ClaudeChatView.swift" "$root/native/ClaudeSidebar.swift" "$root/native/ClaudeMarkdown.swift" "$root/native/ClaudeChatPage.swift" "$root/native/ClaudeSession.swift" "$root/native/SettingsWindow.swift" -o "$helper/Contents/MacOS/RustPCoIP"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Rust PCoIP</string>
<key>CFBundleDisplayName</key><string>Rust PCoIP</string>
<key>CFBundleIdentifier</key><string>local.pcoip.rust-client.desktop</string>
<key>CFBundleExecutable</key><string>pcoip-rs</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.1.0</string>
<key>CFBundleVersion</key><string>5</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSMicrophoneUsageDescription</key><string>The workstation can use your microphone, as with a headset plugged into it.</string>
</dict></plist>
PLIST
# Finder may add this display attribute to a generated bundle; it is not allowed
# in a code signature. Remove only that attribute from our own output bundle.
if xattr "$app" | grep -qx 'com.apple.FinderInfo'; then
    xattr -d com.apple.FinderInfo "$app"
fi
# macOS keeps privacy permissions (folder access) per designated requirement.
# A plain ad-hoc signature's requirement is a hash of the build, so every
# rebuild looked like a new app and was asked again. With a self-signed
# "Rust PCoIP Local Signing" code-signing certificate in the login keychain
# (the user's to create) the requirement is that certificate. Without one,
# by user decision until the final build, the ad-hoc requirement names only
# the identifier: permissions carry over, but anything signed with the same
# identifier could reuse them.
identity=${RUST_PCOIP_SIGNING_IDENTITY:-Rust PCoIP Local Signing}
if security find-identity -p codesigning 2>/dev/null | grep -qF "\"$identity\""; then
    codesign --force --deep --sign "$identity" "$app"
else
    # Nested libraries keep their own requirements; then the desktop app, then
    # the app itself (each sealing what it contains).
    codesign --force --deep --sign - "$app"
    codesign --force --sign - -r '=designated => identifier "local.pcoip.rust-client"' "$helper"
    codesign --force --sign - -r '=designated => identifier "local.pcoip.rust-client.desktop"' "$app"
fi
codesign --verify --deep --verbose=2 "$app"
# Replace the previous build entirely: ditto merges, and a file dropped from
# the bundle would otherwise linger and break the signature.
rm -rf "$output/Rust PCoIP.app"
ditto "$app" "$output/Rust PCoIP.app"
codesign --verify --deep --verbose=2 "$output/Rust PCoIP.app"
echo "Native login application: $output/Rust PCoIP.app"
