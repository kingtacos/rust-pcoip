#!/usr/bin/env bash
set -eu
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
if [ -z "${JAVA_HOME:-}" ] && [ -d "$root/tools/jdk" ]; then export JAVA_HOME="$root/tools/jdk"; fi
headless="${GHIDRA_HOME:-$root/tools/ghidra_12.1.4_PUBLIC}/support/analyzeHeadless"
mkdir -p "$root/analysis/ghidra"
case "${1:-core}" in
core) binary=PCoIPCore; pattern='(?i)(pcoip_client_(connect|init|exit|disconnect)|connect_indirect|EncodingsNegotiate|H264Codec::negotiateCapabilities|TIC2Codec::negotiateCapabilities)' ;;
broker) binary=BrokerClient; pattern='(?i)(BrokerSession::(connect|authenticate|allocate|launch|initiate)|createBrokerClient|PCoIPBroker.*(serialize|parse)|BrokerClient::(connect|authenticate))' ;;
*) echo 'Usage: decompile-arm64.sh core|broker' >&2; exit 2 ;;
esac
"$headless" "$root/analysis/ghidra" "apple-silicon-${1:-core}" -process "$binary.arm64" -noanalysis -scriptPath "$root/scripts" -postScript ExportSelected.java "$root/analysis/decompiled/${1:-core}" "$pattern"
