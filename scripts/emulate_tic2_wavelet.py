"""Replay the complete native normal inverse wavelet on synthetic coefficients.

The imported stack-guard pointer is supplied locally. No math calls are stubbed,
and no entropy decoder, pixel converter, application or network runs.
"""
from pathlib import Path
import hashlib
import json
import struct
import unicorn.arm64_const as reg
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE

root = Path(__file__).resolve().parents[1]
b = (root / 'analysis/slices/PCoIPCore.arm64').read_bytes()
u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
p = 32
for _ in range(struct.unpack_from('<I', b, 16)[0]):
    command, size = struct.unpack_from('<II', b, p)
    if command == 0x19:
        va, vs, fo, fs = struct.unpack_from('<QQQQ', b, p + 24)
        if vs:
            lo, hi = va & ~0xfff, (va + vs + 0xfff) & ~0xfff
            u.mem_map(lo, hi - lo)
            if fs:
                u.mem_write(va, b[fo:fo + fs])
    p += size
for address in range(0x5ade60, 0x5adf18, 8):
    value = struct.unpack('<Q', bytes(u.mem_read(address, 8)))[0] & 0xfffffffff
    u.mem_write(address, struct.pack('<Q', value))
stack, data, stop = 0x10000000, 0x20000000, 0x30000000
for address, size in ((stack, 0x10000), (data, 0x10000), (stop, 0x1000)):
    u.mem_map(address, size)
thread, coefficients, guard = data, data + 0x4000, data + 0x8000
u.mem_write(0x59d3a0, struct.pack('<Q', guard))
u.mem_write(guard, struct.pack('<Q', 0x13572468abcdef01))
endpoint = stop

def hook(uc, address, size, unused):
    if address == endpoint:
        uc.emu_stop()

u.hook_add(UC_HOOK_CODE, hook)
u.reg_write(reg.UC_ARM64_REG_SP, stack + 0xf000)
u.reg_write(reg.UC_ARM64_REG_X30, stop)
u.emu_start(0x33c658, stop, count=10000)
assert u.reg_read(reg.UC_ARM64_REG_PC) == stop
u.mem_write(thread + 0x50, struct.pack('<Q', coefficients))

def run(values, until=stop):
    global endpoint
    endpoint = until
    u.mem_write(coefficients, struct.pack('<4096h', *values))
    for name, value in dict(x0=0, x1=0, x2=thread, sp=stack + 0xf000, x30=stop).items():
        u.reg_write(getattr(reg, 'UC_ARM64_REG_' + name.upper()), value)
    u.emu_start(0x311ed0, until, count=1000000)
    assert u.reg_read(reg.UC_ARM64_REG_PC) == until
    return bytes(u.mem_read(coefficients, 8192))

offsets = (0x77, 0x7f, 0xf7, 0xff)
shuffled = struct.unpack('<4096h', run(list(range(4096)), 0x312080))
mapping = [[shuffled[offset * 16 + lane] for lane in range(16)] for offset in offsets]
rows = []
patterns = {
    'zero': [0] * 4096,
    'bounded_signed': [((i * 109 + 17) % 4096) - 2048 for i in range(4096)],
    'saturating_signed': [[-32768, 32767, -1, 0, 1, -24000, 24000, 777][i % 8] for i in range(4096)],
    'sparse_impulses': [2048 if i % 97 == 0 else -3072 if i % 137 == 0 else 0 for i in range(4096)],
}
for name, values in patterns.items():
    result = run(values)
    rows.append(dict(name=name, coefficients_hex=struct.pack('<4096h', *values).hex(), native_samples_hex=result.hex()))
out = root / 'rust/tests/fixtures/arm64-tic2-wavelet.json'
out.write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(), method='Original loadAVX2Constants0x33c658 and complete normal quad_ishuffle_and_idwt0x311ed0. Only imported stack-guard pointer supplied locally; no math function stubs. Synthetic packed coefficients, no entropy/pixel conversion/session. A separate identity-index replay stops at0x312080 to recover the pure coarse shuffle.', coarse_shuffle_offsets=list(offsets), coarse_shuffle_indices=mapping, cases=rows), indent=2) + '\n')
print(f'Replayed {len(rows)} native 4096-coefficient inverse-wavelet cases; saved {out}')
