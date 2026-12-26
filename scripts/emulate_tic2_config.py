"""Replay native TIC2 configuration updates; only DataTag's byte reader is stubbed.
No sockets, application startup, pixel decoding or capability advertising.
"""
from pathlib import Path
import hashlib
import json
import struct
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X30, UC_ARM64_REG_SP, UC_ARM64_REG_PC

root = Path(__file__).resolve().parents[1]
binary = root / 'analysis/slices/PCoIPCore.arm64'
b = binary.read_bytes()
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

stack, data, stop = 0x10000000, 0x20000000, 0x30000000
for address, size in ((stack, 0x10000), (data, 0x10000), (stop, 0x1000)):
    u.mem_map(address, size)
reader = stop + 0x100
config, tag, vtable, payload = data, data + 0x100, data + 0x200, data + 0x1000
u.mem_write(tag, struct.pack('<Q', vtable))
u.mem_write(vtable + 0x38, struct.pack('<Q', reader))
reads = []

def hook(uc, address, size, unused):
    if address == stop:
        uc.emu_stop()
    elif address == reader:
        assert uc.reg_read(UC_ARM64_REG_X0) == tag
        reads.append(uc.reg_read(UC_ARM64_REG_X1))
        uc.reg_write(UC_ARM64_REG_X0, payload)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))

u.hook_add(UC_HOOK_CODE, hook)
rows = []
for version, size in ((1006, 40), (1007, 32), (1008, 40)):
    previous = bytes(range(0x80, 0xa8))
    wire = bytes((i * 17 + 0xe3) & 255 for i in range(size))
    u.mem_write(config, previous)
    u.mem_write(payload, wire)
    u.reg_write(UC_ARM64_REG_SP, stack + 0xf000)
    u.reg_write(UC_ARM64_REG_X30, stop)
    for register, value in ((UC_ARM64_REG_X0, config), (UC_ARM64_REG_X1, tag), (UC_ARM64_REG_X2, version)):
        u.reg_write(register, value)
    reads.clear()
    u.emu_start(0x33c938, stop, count=10000)
    assert u.reg_read(UC_ARM64_REG_PC) == stop
    assert reads == [size]
    result = bytes(u.mem_read(config, 40))
    rows.append(dict(version=version, wire_hex=wire.hex(), previous_state_hex=previous.hex(), native_state_hex=result.hex(), read_lengths=reads.copy()))

out = root / 'rust/tests/fixtures/arm64-tic2-config.json'
out.write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(), address='0x33c938', method='Original ARM64 CODEC_CONFIG update executes. Only virtual DataTag reader returns the supplied fixed-length wire bytes; no decoder or matcher executes.', fixtures=rows), indent=2) + '\n')
print(f'Replayed {len(rows)} native versioned configuration updates; saved {out}')
