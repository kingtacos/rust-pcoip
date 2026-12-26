"""Audio MCP bridge probe pattern (IDEAS J8), the workstation side.

Writes the pattern that `rust/src/audio.rs` `mcp_bridge::Probe` checks: 16-bit
stereo at 48 kHz where each frame is an invertible hash (lowbias32) of its
own index plus a seed, left = low 16 bits, right = high 16 bits. Played
through the PCoIP speaker (`pw-play`) with Sound ▸ Uncompressed Audio on, the
client counts every frame that arrives bit for bit, every flipped bit and
every lost stretch (session log `pipe[...]`), and does not play it.

Self-contained (Python 3; NumPy when available, plain Python otherwise) so
it can run inside Houdini's Python:

    write_pattern(path, seconds=20)   # path: an owner-only folder, never /tmp
    play_command(path)                 # the pw-play argument list

Run directly to print the check values or write a file:

    python3 mcp_bridge_pattern.py --check
    python3 mcp_bridge_pattern.py --write pattern.wav --seconds 20
"""
import sys
import wave

try:
    import numpy as np
except ImportError:  # plain Python below
    np = None

SEED = 0x50436F49
RATE = 48000
# The probe recognizes indices below this (ten minutes).
PATTERN_FRAMES = RATE * 600
# frame(index) -> (left, right) for the cross-check with the Rust tests.
CHECK = {
    0: (17330, 3322),
    1: (-16119, 6715),
    479: (23354, 2645),
    PATTERN_FRAMES - 1: (30628, 31366),
}
MASK = 0xFFFFFFFF
# FNV-1a 64 of the first second as written (interleaved little-endian).
SECOND_DIGEST = 0x27574DC6DC153112


def fnv1a64(data):
    """FNV-1a 64 of bytes (the Rust test computes the same)."""
    digest = 0xCBF29CE484222325
    for byte in data:
        digest = ((digest ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return digest


def mix(x):
    """lowbias32 on one 32-bit value."""
    x ^= x >> 16
    x = (x * 0x7FEB352D) & MASK
    x ^= x >> 15
    x = (x * 0x846CA68B) & MASK
    return x ^ (x >> 16)


def signed(value):
    return value - 0x10000 if value & 0x8000 else value


def frame(index):
    """Pattern frame `index`: (left, right)."""
    value = mix((index + SEED) & MASK)
    return signed(value & 0xFFFF), signed(value >> 16)


def pcm_bytes(start, count, use_numpy=True):
    """Little-endian interleaved 16-bit stereo of frames start..start+count."""
    if np is not None and use_numpy:
        x = ((np.arange(start, start + count, dtype=np.uint64) + SEED) & MASK).astype(np.uint32)
        x ^= x >> np.uint32(16)
        x *= np.uint32(0x7FEB352D)
        x ^= x >> np.uint32(15)
        x *= np.uint32(0x846CA68B)
        x ^= x >> np.uint32(16)
        # Left = low half, right = high half: the value itself, little-endian.
        return x.astype("<u4").tobytes()
    out = bytearray(4 * count)
    for offset in range(count):
        out[4 * offset:4 * offset + 4] = mix((start + offset + SEED) & MASK).to_bytes(4, "little")
    return bytes(out)


def write_pattern(path, seconds=20, start=0):
    """A 16-bit stereo 48 kHz WAV of `seconds` of pattern from frame `start`."""
    count = int(seconds * RATE)
    if start < 0 or start + count > PATTERN_FRAMES:
        raise ValueError("pattern is at most ten minutes")
    with wave.open(path, "wb") as out:
        out.setnchannels(2)
        out.setsampwidth(2)
        out.setframerate(RATE)
        out.writeframes(pcm_bytes(start, count))
    return path


def play_command(path, target="pcoip-virtual-out"):
    """pw-play at unity stream volume into the PCoIP speaker."""
    return ["pw-play", "--target", target, "--volume", "1.0", path]


# Return-path (Mac -> workstation) bit-exactness pattern: an invertible 16-bit
# ramp, matching mcp_bridge::mono_sample in rust/src/audio.rs.
STRIDE = 0x9E37
STRIDE_INV = 30599   # STRIDE^-1 mod 2**16


def mono_sample(index):
    value = (index * STRIDE) & 0xffff
    return value - 65536 if value >= 32768 else value


def mono_index(sample):
    """The pattern index (mod 2**16) a recorded sample should have."""
    return ((int(sample) & 0xffff) * STRIDE_INV) & 0xffff


def check():
    """The Rust values, through both paths (NumPy only where available)."""
    for index, expected in CHECK.items():
        paths = [False] + ([True] if np is not None else [])
        for use_numpy in paths:
            raw = pcm_bytes(index, 1, use_numpy)
            got = (int.from_bytes(raw[:2], "little", signed=True), int.from_bytes(raw[2:], "little", signed=True))
            if got != expected or frame(index) != expected:
                raise SystemExit(f"frame {index} (numpy={use_numpy}): {got} != {expected}")
    if np is not None and pcm_bytes(1000, 4800) != pcm_bytes(1000, 4800, use_numpy=False):
        raise SystemExit("NumPy and plain Python differ")
    # The first second as written to the file: byte order and channel order.
    if fnv1a64(pcm_bytes(0, RATE)) != SECOND_DIGEST:
        raise SystemExit(f"first second digest {fnv1a64(pcm_bytes(0, RATE)):#x}")
    return "numpy and plain" if np is not None else "plain"


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["--check"]:
        for index in CHECK:
            print(index, frame(index))
        print("ok:", check())
    elif args[:1] == ["--write"] and len(args) >= 2:
        seconds = float(args[args.index("--seconds") + 1]) if "--seconds" in args else 20
        print(write_pattern(args[1], seconds))
    else:
        print(__doc__)
