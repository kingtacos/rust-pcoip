#!/bin/bash
# Quitting from a desktop must quit the sign-in app (open bug 2026-10-11:
# it lingered after the session ended and ignored further quits). Builds the
# real sign-in app sources with native/selftest/QuitSelfTest.swift and a
# stand-in session engine that opens a desktop and reports "ended"/"quit".
# ENGINE_MODE: eof (exits when its input closes, like gui-session), linger
# (ignores the closed input until SIGTERM). Usage: scripts/check_quit.sh
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
# Login.swift without its @main launcher (the self-test has its own) and not final.
python3 - "$root/native/Login.swift" "$build/Login.swift" <<'PY'
import sys
source = open(sys.argv[1]).read()
start = source.index('@main\nenum Launcher {')
end = source.index('\n}\n', start) + 3
source = source[:start] + source[end:]
# Subclassed by the probe, which logs the termination steps.
open(sys.argv[2], 'w').write(source.replace('final class LoginApp', 'class LoginApp', 1))
PY
cp "$root/native/selftest/QuitSelfTest.swift" "$build/main.swift"
xcrun swiftc -O -target arm64-apple-macosx11.0 -module-cache-path "$root/work/local-macos/swift-module-cache" \
    "$build/Login.swift" "$root/native/SavedServers.swift" "$root/native/AuthenticationDialog.swift" "$root/native/PasswordStore.swift" \
    "$root/native/TOTP.swift" "$root/native/SignInGuard.swift" "$root/native/ClaudeOverlay.swift" "$root/native/ClaudeChatView.swift" \
    "$root/native/ClaudeSidebar.swift" "$root/native/ClaudeMarkdown.swift" "$root/native/ClaudeChatPage.swift" "$root/native/ClaudeSession.swift" \
    "$root/native/SettingsWindow.swift" "$build/main.swift" -o "$build/quit-selftest"
# LoginApp.engineURL, relative to the test binary.
engine="$build/Contents/Helpers/Rust PCoIP Desktop.app/Contents/MacOS"
mkdir -p "$engine"
cat > "$engine/pcoip-rs" <<'SH'
#!/bin/bash
# Stand-in gui-session: a desktop opens, the user quits it with ⌘Q.
printf '%s\n' '{"event":"opening_desktop"}'
sleep 1
printf '%s\n' '{"event":"session_result","frames":10}' '{"event":"ended","reason":"quit"}'
if [ "${ENGINE_MODE:-eof}" = linger ]; then trap '' PIPE; while :; do sleep 1; done; fi
cat > /dev/null   # waits for the sign-in app to close its input
sleep 0.5         # broker goodbye
SH
chmod +x "$engine/pcoip-rs"
status=0
for mode in ${QUIT_MODES:-eof linger}; do
    begin=$(date +%s)
    if ENGINE_MODE=$mode HOUDINI_SESSION_TOOLS=/nonexistent-session-tools RUST_PCOIP_PASSWORD_FILE="$build/passwords.json" \
        RUST_PCOIP_SUPPORT_DIR="$build/support" RUST_PCOIP_CLAUDE_PROJECTS="$build/projects" "$build/quit-selftest"; then
        echo "quit ($mode engine): ok, $(( $(date +%s) - begin )) s"
    else
        echo "quit ($mode engine): FAILED"; status=1
    fi
    pkill -f "$build/Contents/Helpers" 2>/dev/null || true
done
exit $status
