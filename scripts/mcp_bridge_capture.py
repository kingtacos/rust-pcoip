"""Analyze an MCP bridge capture (IDEAS.md J8): the channel-13 datagrams the
Mac received in bridge mode (`mcp-bridge-capture.bin`, u16 LE length +
datagram each, written by rust/src/live_desktop.rs).

Shows the packet order around the ADPCM packets (are empty or SILENCE packets
interleaved?), the agent's encoder state headers, whether the reader finds the
frame without loss handling, and how the agent's codes compare with the codes
the encoder model predicts for the message that was played.

    python3 -I mcp_bridge_capture.py CAPTURE.bin --message '{"jsonrpc":"2.0","id":1,"method":"ping"}'
"""
import argparse, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mcp_bridge_workstation as w

ADPCM = 0x47
NAMES = {0x44: "opus-reset", 0x45: "opus", 0x46: "silence", 11: "l16-stereo", 10: "l16-mono", ADPCM: "adpcm"}


def records(path):
    data = open(path, "rb").read()
    at = 0
    while at + 2 <= len(data):
        length = struct.unpack_from("<H", data, at)[0]
        yield data[at + 2:at + 2 + length]
        at += 2 + length


def parse(datagram):
    if len(datagram) < 12:
        return None
    return {"type": datagram[1] & 0x7f, "seq": struct.unpack_from("<H", datagram, 2)[0],
            "ts": struct.unpack_from("<I", datagram, 4)[0], "payload": datagram[12:]}


def codes(payload):
    body = payload[10:]
    half = len(body) // 2
    nib = lambda b: [c for byte in b for c in (byte >> 4, byte & 0xf)]
    return nib(body[:half]), nib(body[half:])


def best_alignment(got, model):
    """Offset of `got` in `model` with the most equal codes (signs as tiebreak)."""
    best = (-1, 0)
    for offset in range(0, max(1, len(model) - len(got) + 1)):
        window = model[offset:offset + len(got)]
        same = sum(a == b for a, b in zip(got, window))
        if same > best[0]:
            best = (same, offset)
    return best[1], best[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("capture")
    ap.add_argument("--message")
    ap.add_argument("--level", type=int, default=w.CARRIER_LEVEL)
    args = ap.parse_args()
    packets = [p for p in (parse(d) for d in records(args.capture)) if p]
    print("datagrams:", len(packets))
    adpcm_at = [i for i, p in enumerate(packets) if p["type"] == ADPCM and p["payload"]]
    if not adpcm_at:
        print("no ADPCM packets"); return
    lo, hi = max(0, adpcm_at[0] - 6), min(len(packets), adpcm_at[-1] + 7)
    print("order around the ADPCM packets (index seq type payload-bytes):")
    for i in range(lo, hi):
        p = packets[i]
        print("  %6d %5d %-11s %4d" % (i, p["seq"], NAMES.get(p["type"], p["type"]), len(p["payload"])))

    adpcm = [packets[i] for i in adpcm_at]
    left, right = [], []
    reader = w.Reader()
    found = []
    for p in adpcm:
        r_state = struct.unpack_from("<hhB", p["payload"], 0)
        l_state = struct.unpack_from("<hhB", p["payload"], 5)
        l, r = codes(p["payload"])
        print("  seq %5d  state L%s R%s  codes %d+%d  first L %s" % (p["seq"], l_state, r_state, len(l), len(r), "".join("%x" % c for c in l[:24])))
        left += l; right += r
        found += reader.push(p["payload"][10:])
    print("reader without loss handling: frames=%d crc_failures=%d payloads=%r" % (reader.frames, reader.crc_failures, found))

    if args.message is None:
        return
    _, lc, rc = w.stereo_pcm((args.message + "\n").encode(), args.level)
    first = next(i for i, c in enumerate(lc) if c)   # the model's first non-silent code
    for name, got, model in (("left", left, lc), ("right", right, rc), ("left vs model right", left, rc)):
        offset, same = best_alignment(got, model)
        signs = sum((a >> 3) == (b >> 3) for a, b in zip(got, model[offset:]))
        mismatch = next((i for i, (a, b) in enumerate(zip(got, model[offset:])) if a != b), None)
        print("%-20s best offset %d (model's first non-silent code at %d): codes equal %d/%d, signs equal %d/%d, first difference at %s"
              % (name, offset, first, same, len(got), signs, len(got), mismatch))
        if mismatch is not None:
            a = max(0, mismatch - 8)
            print("   got   %s" % "".join("%x" % c for c in got[a:mismatch + 24]))
            print("   model %s" % "".join("%x" % c for c in model[offset + a:offset + mismatch + 24]))


if __name__ == "__main__":
    main()
