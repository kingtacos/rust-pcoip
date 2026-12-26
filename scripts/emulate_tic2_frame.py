"""Replay native TIC2 sizing and the bounded prefix/configuration branch.

No pixel decoder runs. The identity and sequential DataTag reader are stubbed;
the original prefix loads and CODEC_CONFIG update instructions execute.
"""
from pathlib import Path
import hashlib
import json
import struct
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X8, UC_ARM64_REG_X30, UC_ARM64_REG_SP, UC_ARM64_REG_PC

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

stack, data, stop = 0x10000000, 0x20000000, 0x30000000
for address, size in ((stack, 0x10000), (data, 0x80000), (stop, 0x1000)):
    u.mem_map(address, size)
# Rebase the saved chained pointer; the original initializer below fills BSS.
raw_pointer = struct.unpack('<Q', bytes(u.mem_read(0x5ade68, 8)))[0]
u.mem_write(0x5ade68, struct.pack('<Q', raw_pointer & 0xfffffffff))
geometry = data + 0x50000
decoder, frame, shared_tag, tag, vtable, payload = data, data + 0x40000, data + 0x41000, data + 0x42000, data + 0x43000, data + 0x44000
identity_reader, byte_reader = stop + 0x100, stop + 0x200
u.mem_write(shared_tag, struct.pack('<QQ', tag, 0))
u.mem_write(tag, struct.pack('<Q', vtable))
u.mem_write(vtable + 0x20, struct.pack('<Q', identity_reader))
u.mem_write(vtable + 0x38, struct.pack('<Q', byte_reader))
reads, current = [], {}

def hook(uc, address, size, unused):
    if address == stop:
        uc.emu_stop()
    elif address == identity_reader:
        uc.mem_write(uc.reg_read(UC_ARM64_REG_X8), bytes([current['slice_index']]) + b'\0' * 23)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))
    elif address == byte_reader:
        assert uc.reg_read(UC_ARM64_REG_X0) == tag
        length = uc.reg_read(UC_ARM64_REG_X1)
        offset = sum(reads)
        assert offset + length <= len(current['wire'])
        reads.append(length)
        uc.reg_write(UC_ARM64_REG_X0, payload + offset)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))
    elif address == 0x2ebc2c and current:
        # Both prefix paths converge here, before frame scheduling/tile decoding.
        uc.emu_stop()

u.hook_add(UC_HOOK_CODE, hook)

def run(address, args):
    u.reg_write(UC_ARM64_REG_SP, stack + 0xf000)
    u.reg_write(UC_ARM64_REG_X30, stop)
    for register, value in zip((UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2), args):
        u.reg_write(register, value)
    u.emu_start(address, stop, count=10000)

run(0x33c658, ())
assert u.reg_read(UC_ARM64_REG_PC) == stop
constants = bytes(u.mem_read(0x7e8540, 0x320))
assert constants[0x20:0x40] == struct.pack('<16H', *([1] * 16))
geometry_rows = []
for width, height in ((1, 1), (63, 65), (64, 64), (65, 65), (1920, 1080), (2560, 1096)):
    u.mem_write(geometry, b'\0' * 104)
    run(0x33c754, (geometry, width, height))
    assert u.reg_read(UC_ARM64_REG_PC) == stop
    geometry_rows.append(dict(width=width, height=height, native_state_hex=bytes(u.mem_read(geometry, 104)).hex()))

prefix_rows = []
for version, index, flags in ((1006, 0, 0xe0), (1007, 0, 0x20), (1008, 0, 0xa7), (1008, 0, 0x80), (1008, 1, 0x20)):
    prefix = bytes([flags]) + struct.pack('<IH', 0x89abcdef, 0x7654)
    config_bytes = bytes((i * 17 + 0xe3) & 255 for i in range(32 if version == 1007 else 40))
    previous = bytes(range(0x80, 0xa8))
    wire = prefix + config_bytes + b'\xde\xad\xbe\xef'
    current = dict(slice_index=index, wire=wire)
    reads.clear()
    u.mem_write(decoder, b'\0' * 0x35000)
    u.mem_write(decoder + 0x20, struct.pack('<Q', 2))
    u.mem_write(decoder + 0x310c0, bytes([index]))
    u.mem_write(decoder + 0x315e8, previous)
    u.mem_write(decoder + 0x34b40, struct.pack('<I', version))
    u.mem_write(frame, b'\0' * 128)
    u.mem_write(payload, wire)
    run(0x2ebb78, (decoder, frame, shared_tag))
    assert u.reg_read(UC_ARM64_REG_PC) == 0x2ebc2c
    assert reads == ([7, len(config_bytes)] if index == 0 and flags & 0x20 else [7] if index == 0 else [])
    prefix_rows.append(dict(version=version, slice_index=index, wire_hex=wire.hex(), previous_config_hex=previous.hex(), native_config_hex=bytes(u.mem_read(decoder + 0x315e8, 40)).hex(), native_frame_metadata=struct.unpack('<I', bytes(u.mem_read(frame + 0x3c, 4)))[0], native_timing_metadata=struct.unpack('<H', bytes(u.mem_read(frame + 0x3a, 2)))[0], read_lengths=reads.copy()))

out = root / 'rust/tests/fixtures/arm64-tic2-frame.json'
out.write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(), method='Original ARM64 loadAVX2Constants (0x33c658), sizing and prefix/config branch; saved chained constant pointer rebased. Only DataTag identity/reader stubbed; stopped at0x2ebc2c before scheduling/pixel decoding.', initialized_constants_hex=constants.hex(), geometry=geometry_rows, prefixes=prefix_rows), indent=2) + '\n')
print(f'Replayed {len(geometry_rows)} geometry and {len(prefix_rows)} bounded prefix cases; saved {out}')
