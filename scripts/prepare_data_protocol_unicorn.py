"""Prepare an isolated Unicorn host-library copy for the sandboxed M1 replay.

The shipped host library's denied sysctl fallback reads CTR_EL0 and traps.
Use a conservative 64-byte cache stride instead. This does not patch guest
PCoIP instructions, the translator, or the original analysis environment.
"""
from pathlib import Path
import hashlib
import json
import subprocess

root = Path(__file__).resolve().parents[1]
source = root / "tools/analysis-venv/lib/python3.10/site-packages/unicorn/lib/libunicorn.2.dylib"
original = source.read_bytes()
digest = hashlib.sha256(original).hexdigest()
assert digest == "7207c8e3d7a63118fb0bca73e01816797fd51b1d8a39a4cbc7abfd562ee59c85", "unexpected host library"
offset = 0x10c78
assert original[offset:offset + 4] == bytes.fromhex("28003bd5")
patched = bytearray(original)
patched[offset:offset + 4] = bytes.fromhex("880080d2")
directory = root / "work/local-macos/data-protocol/unicorn-host"
directory.mkdir(parents=True, exist_ok=True)
target = directory / source.name
target.write_bytes(patched)
subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", str(target)], check=True)
report = {
    "original_sha256": digest,
    "patched_sha256": hashlib.sha256(patched).hexdigest(),
    "patched_signed_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
    "offset": hex(offset),
    "original": "mrs x8, ctr_el0",
    "replacement": "mov x8, #4",
    "reason": "Host sysctl cache-size query unavailable; CTR_EL0 fallback traps. Use conservative 64-byte cache stride for research replay only. No target code modified.",
}
(directory / "patch.json").write_text(json.dumps(report, indent=2) + "\n")
print("Prepared isolated host library:", target.relative_to(root))
