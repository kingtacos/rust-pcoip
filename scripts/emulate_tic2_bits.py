"""Execute bounded native TIC2 bit-read blocks with synthetic lane state.

Only original instruction regions run; no codec negotiation, pixels or sockets.
The first region reads eight bits in all lanes, the second reads three in lane0.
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
endpoint = stop

def hook(uc, address, size, unused):
    if address == endpoint:
        uc.emu_stop()

u.hook_add(UC_HOOK_CODE, hook)
u.reg_write(reg.UC_ARM64_REG_SP, stack + 0xf000)
u.reg_write(reg.UC_ARM64_REG_X30, stop)
u.emu_start(0x33c658, stop, count=10000)
assert u.reg_read(reg.UC_ARM64_REG_PC) == stop

def registers(values):
    for name, value in values.items():
        u.reg_write(getattr(reg, 'UC_ARM64_REG_' + name.upper()), value)

def vector(number, words):
    u.reg_write(getattr(reg, f'UC_ARM64_REG_Q{number}'), int.from_bytes(struct.pack('<8H', *words), 'little'))

def words_at(address):
    return list(struct.unpack('<16H', bytes(u.mem_read(address, 32))))

thread, payload, frame, tile_set = data, data + 0x4000, data + 0x8000, data + 0x9000
wire = struct.pack('<64H', *((0x2d13 + i * 0x1735) & 65535 for i in range(64)))
cache = [(0xa59b + i * 0x337) & 65535 for i in range(16)]
rows = []
for block in ('eight_all', 'three_lane0'):
    for shift in range(16):
        positions = [1 << ((shift + i * 3) % 16) for i in range(16)]
        u.mem_write(thread, b'\0' * 0x1000)
        u.mem_write(payload, wire)
        u.mem_write(thread + 0xb60, wire[:32])
        u.mem_write(thread + 0xb80, struct.pack('<16H', *positions))
        u.mem_write(thread + 0xba0, struct.pack('<16H', *cache))
        u.mem_write(thread + 0xbc0, struct.pack('<Q', payload))
        if block == 'eight_all':
            registers(dict(x0=payload, x2=thread, x8=0x4dc6c0, x9=0x4e0800, x10=0x4de800, x11=0x4dc800, x12=0x7e8560, x13=0x7e87c0, x14=0x7e8540, x15=0x7e87a0, x16=0x7e8700, x17=0x7e87e0))
            vector(0, [0x8f8f] * 8)
            vector(1, [65535] * 8)
            vector(2, [65532] * 8)
            start, endpoint = 0x2e94f4, 0x2e96d4
            output_registers = (4, 5)
            widths = [8] * 16
        else:
            registers(dict(x1=frame, x2=thread, x3=tile_set, x8=0x4dc6c0, x9=0x4e0800, x10=0x4de800, x11=0x4dc800, x12=0x5ade68, x13=0x5adf00, x14=0x5ade60, x15=0x5adef8, x16=0x5aded0, x17=0x5adf08))
            start, endpoint = 0x2e9068, 0x2e925c
            output_registers = (4,)
            widths = [3] + [0] * 15
        u.emu_start(start, endpoint, count=10000)
        assert u.reg_read(reg.UC_ARM64_REG_PC) == endpoint
        result = b''.join(u.reg_read(getattr(reg, f'UC_ARM64_REG_Q{q}')).to_bytes(16, 'little') for q in output_registers)
        if block == 'three_lane0':
            result += b'\0' * 16
        rows.append(dict(block=block, widths=widths, positions=positions, cached_words=cache, refill_hex=wire.hex(), native_values=list(struct.unpack('<16H', result)), native_positions=words_at(thread + 0xb80), native_cached_words=words_at(thread + 0xba0), native_refill_bytes=struct.unpack('<Q', bytes(u.mem_read(thread + 0xbc0, 8)))[0] - payload))
out = root / 'rust/tests/fixtures/arm64-tic2-bits.json'
out.write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(), method='Original loadAVX2Constants then unmodified bounded read-control blocks 0x2e94f4..0x2e96d4 (all16 lanes, eight bits) and 0x2e9068..0x2e925c (lane0, three bits). Synthetic pre-existing lane caches, position masks and packed refill words; original shuffle tables. No full decoder executed.', cases=rows), indent=2) + '\n')
print(f'Replayed {len(rows)} native SIMD bit-read cases; saved {out}')

# Execute the complete pure tile-control function, with every dependency real.
# The flag at decoder+0x88 is kept opaque; it gates extra change metadata.
decoder, tile = data + 0xa000, data + 0xb000
control_rows = []
for index in range(32):
    mode = index % 8
    aux = index // 8 if index < 24 else 2
    enhanced = bool(mode & 1) if index < 24 else True
    change = bool(mode & 2) if index < 24 else True
    build = bool(mode & 4) if index < 24 else True
    qset, threshold = (index * 7) % 101, 50
    control_wire = bytearray(wire)
    # All lanes initially exhausted: lane0's first packed word contains these
    # command bits, then later fields continue in its cached word.
    first = mode if aux == 0 else mode << 1 if aux == 1 else (mode << 9) | 0x157
    struct.pack_into('<H', control_wire, 0, first)
    u.mem_write(thread, b'\0' * 0x1000)
    u.mem_write(payload, bytes(control_wire))
    u.mem_write(thread + 0xb60, bytes(control_wire[:32]))
    u.mem_write(thread + 0xb80, struct.pack('<16H', *([0x8000] * 16)))
    u.mem_write(thread + 0xbc0, struct.pack('<Q', payload))
    u.mem_write(decoder, b'\0' * 0x1000)
    u.mem_write(decoder + 0x88, bytes([enhanced]))
    u.mem_write(frame, b'\0' * 0x1000)
    u.mem_write(frame + 0x502, struct.pack('<h', threshold))
    u.mem_write(tile_set, b'\0' * 0x100)
    u.mem_write(tile_set, struct.pack('<H', qset))
    u.mem_write(tile_set + 0x48, bytes([1, change, build, aux != 0, 0, 1, 0, index & 1]))
    previous_tile = bytes((i * 29 + 0x93) & 255 for i in range(0x230))
    u.mem_write(tile, previous_tile)
    registers(dict(x0=decoder, x1=frame, x2=thread, x3=tile_set, x4=tile, sp=stack + 0xf000, x30=stop))
    endpoint = stop
    u.emu_start(0x2e8c9c, stop, count=10000)
    assert u.reg_read(reg.UC_ARM64_REG_PC) == stop
    control_rows.append(dict(mode=mode, change_enabled=change, build_enabled=build, auxiliary_command=aux != 0, enhanced_update=enhanced and change, change_quantizer=qset, change_sos_threshold=threshold, retained_flag=bool(index & 1), wire_hex=bytes(control_wire).hex(), previous_tile_hex=previous_tile.hex(), native_tile_hex=bytes(u.mem_read(tile, 0x230)).hex(), native_tile_set_hex=bytes(u.mem_read(tile_set, 0x100)).hex(), native_positions=words_at(thread + 0xb80), native_cached_words=words_at(thread + 0xba0), native_refill_bytes=struct.unpack('<Q', bytes(u.mem_read(thread + 0xbc0, 8)))[0] - payload))
out = root / 'rust/tests/fixtures/arm64-tic2-control.json'
out.write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(), method='Original loadAVX2Constants and complete readTileControlInfo0x2e8c9c. Synthetic flags/frame threshold, tile state and packed bytes; initially exhausted lanes. No calls stubbed in this pure function; no entropy decoding, inverse wavelet or sockets.', cases=control_rows), indent=2) + '\n')
print(f'Replayed {len(control_rows)} complete native tile-control cases; saved {out}')
