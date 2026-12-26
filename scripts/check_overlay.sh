#!/bin/bash
# Behavioural self-test of the Claude Code overlay: builds the overlay sources
# with native/selftest/OverlaySelfTest.swift and runs it against a stand-in CLI
# that replays native/selftest/overlay-replay.jsonl (a sanitized real Claude
# Code run). Usage: scripts/check_overlay.sh [OUTPUT_DIRECTORY]
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
output=${1:-$(mktemp -d)}
mkdir -p "$output"
build=$(mktemp -d)
cp "$root/native/selftest/OverlaySelfTest.swift" "$build/main.swift"
xcrun swiftc -O -target arm64-apple-macosx11.0 "$root/native/ClaudeOverlay.swift" "$root/native/ClaudeChatView.swift" "$root/native/ClaudeSidebar.swift" "$root/native/ClaudeMarkdown.swift" "$root/native/ClaudeChatPage.swift" "$root/native/ClaudeSession.swift" \
    "$build/main.swift" -o "$build/overlay-selftest"
: > "$output/claude-arguments.txt"
: > "$output/claude-stdin.jsonl"
: > "$output/claude-control.jsonl"
# The Claude app's MCP servers, as a stand-in config (never the real one).
support=$(mktemp -d)
printf '%s\n' '{"mcpServers":{"houdini_session":{"command":"/bin/echo","args":["stand-in"]}},"preferences":{}}' > "$support/claude_desktop_config.json"
# Screenshots are simulated in a folder of their own, never the Desktop.
screenshots=$(mktemp -d)
RUST_PCOIP_CLAUDE="$root/native/selftest/fake-claude.sh" \
OVERLAY_REPLAY="$root/native/selftest/overlay-replay.jsonl" \
OVERLAY_ARGS="$output/claude-arguments.txt" \
OVERLAY_STDIN="$output/claude-stdin.jsonl" \
OVERLAY_CONTROL="$output/claude-control.jsonl" \
RUST_PCOIP_CLAUDE_APP_CONFIG="$support/claude_desktop_config.json" \
RUST_PCOIP_SUPPORT_DIR="$support" \
RUST_PCOIP_SCREENSHOT_DIR="$screenshots" \
RUST_PCOIP_CLAUDE_PROJECTS="$(mktemp -d)" \
    "$build/overlay-selftest" "$output"
