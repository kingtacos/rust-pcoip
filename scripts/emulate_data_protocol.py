"""Bounded original ARM64 replay: SACK runs/encoder/receiver and transport header.
Only list access, mutexes, descriptor sizing and logging are intercepted.
Uses synthetic state; never reads session keys or opens a socket.
"""
from pathlib import Path
import hashlib, json, struct
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import *

root = Path(__file__).resolve().parents[1]
b = (root / 'analysis/slices/PCoIPCore.arm64').read_bytes()
u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
u.mem_map(0, 0x900000)
u.mem_write(0, b[:0x900000])
data, stack, stop = 0x20000000, 0x10000000, 0x30000000
for p in (data, stack, stop): u.mem_map(p, 0x10000)
ex = {e['name']: int(e['address'], 16) for e in json.loads(
    (root / 'analysis/PCoIPCore.arm64.exports.json').read_text())}
stub = {}
for name, a in ex.items():
    if any(s in name for s in ['tera_rtos_mutex_get', 'tera_rtos_mutex_put',
                              'mTERA_EVENT_LOG_MESSAGE', 'tera_assert',
                              'tera_desc_bufsize', 'tera_dlist_get_head',
                              'tera_dlist_get_next', 'tera_rtos_event_set']):
        stub[a] = name
nodes = []
node_offset = 16
def hook(uc, a, size, _):
    if a == stop: uc.emu_stop(); return
    if a not in stub: return
    name = stub[a]
    x = [uc.reg_read(r) for r in regs]
    ret = 0
    if 'tera_assert' in name: raise RuntimeError('native assertion at ' + hex(a))
    if 'tera_desc_bufsize' in name: uc.mem_write(x[1], struct.pack('<I', 1400))
    if 'tera_dlist_get_head' in name: ret = nodes[0] if nodes else 0
    if 'tera_dlist_get_next' in name:
        idx = nodes.index(x[1] - node_offset) + 1
        ret = nodes[idx] if idx < len(nodes) else 0
    uc.reg_write(UC_ARM64_REG_X0, ret)
    uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))
regs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
        UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7]
u.hook_add(UC_HOOK_CODE, hook)
def call(a, args):
    u.reg_write(UC_ARM64_REG_SP, stack + 0xf000)
    u.reg_write(UC_ARM64_REG_X30, stop)
    for r, x in zip(regs, args): u.reg_write(r, x)
    u.emu_start(a, stop, count=100000)
    assert u.reg_read(UC_ARM64_REG_PC) == stop
    return u.reg_read(UC_ARM64_REG_W0)

ctx, desc, bodydesc, buf, count, out = [data + x for x in (0, 0x4000, 0x4100, 0x5000, 0x7000, 0x7100)]
runfn = next(a for n, a in ex.items() if 'pcoip_data_list_reorder_get_pkt_runs' in n)
run_cases = []
for ack, sequences in [(0xffff, [1, 2, 5]), (100, [103, 104, 108]),
                       (0xfffe, [0, 1, 4]), (0, [300]), (0, list(range(2, 260))), (0, [])]:
    nodes = [data + 0x8000 + 64*i for i in range(len(sequences))]
    for n, s in zip(nodes, sequences): u.mem_write(n, struct.pack('<H', s))
    u.mem_write(desc + 0x28, struct.pack('<I', len(nodes)))
    u.mem_write(count, struct.pack('<I', 254))
    assert call(runfn, [desc, ack, 1, buf, count]) == 0
    length = struct.unpack('<I', u.mem_read(count, 4))[0]
    run_cases.append(dict(ack=ack, sequences=sequences, runs=list(u.mem_read(buf, length))))

# Original SACK encoder calls the original run builder with our list accessor.
encoder_cases = []
for ack, sequences in [(0xffff, [1, 2, 5]), (10, [11, 12]), (0, [20]),
                       (0, list(range(2, 30))), (0, [])]:
    nodes = [data + 0x8000 + 64*i for i in range(len(sequences))]
    for n, s in zip(nodes, sequences): u.mem_write(n, struct.pack('<H', s))
    for flags in (2, 6, 3, 11):
        u.mem_write(ctx, b'\0' * 0x3000)
        u.mem_write(ctx + 0x168, bytes([1, 0, 1]))
        u.mem_write(ctx + 8 * 0xb0 + 0xda8, struct.pack('<Q', data + 0x4200))
        u.mem_write(data + 0x4228, struct.pack('<I', len(nodes)))
        u.mem_write(desc + 0xe, struct.pack('<Q', bodydesc))
        u.mem_write(bodydesc, b'\0' * 64)
        u.mem_write(bodydesc + 0x1e, struct.pack('<Q', buf))
        call(0x124300, [ctx, desc, 8, ack, flags, out])
        length = struct.unpack('<I', u.mem_read(bodydesc + 8, 4))[0]
        encoder_cases.append(dict(ack=ack, sequences=sequences, flags=flags,
                                  byte3=u.mem_read(out, 1)[0], body=list(u.mem_read(buf, length))))

# Execute update_received_acks on a real native traversal, recording node flags.
receiver_cases = []
node_offset = 24
for ack, byte3, flags, body in [(0xffff, 0x21, 7, []), (0, 6, 6, [1, 2, 2, 1, 1, 1]),
                               (0, 3, 6, [1, 1, 1]), (0, 0x21, 7, []),
                               (0, 0, 6, []), (8, 0x21, 7, []),
                               (0xfffe, 4, 6, [1, 2, 1, 1])]:
    initial = 0xfffe if ack == 0xfffe else 0
    u.mem_write(ctx, b'\0' * 0x3000)
    u.mem_write(ctx + 0x16a, b'\1')
    u.mem_write(ctx + 8 * 0xa8 + 0x290, struct.pack('<Q', data + 0x4200))
    u.mem_write(ctx + 8 * 0xa8 + 0x29a, b'\x08')
    u.mem_write(ctx + 8 * 0xa8 + 0x2aa, struct.pack('<H', initial))
    u.mem_write(ctx + 8 * 0xa8 + 0x2ae, struct.pack('<H', (initial + 8) & 0xffff))
    u.mem_write(ctx + 8 * 0xb0 + 0xddc, struct.pack('<H', initial))
    nodes = [data + 0x8000 + 64*i for i in range(8)]
    for i, n in enumerate(nodes): u.mem_write(n, struct.pack('<HBBBB', (initial + i) & 0xffff, 1, 0, 0, 0))
    u.mem_write(desc, b'\0' * 64)
    u.mem_write(desc + 8, struct.pack('<I', 50 + len(body)))
    u.mem_write(desc + 0x1e, struct.pack('<Q', buf))
    u.mem_write(desc + 0x26, struct.pack('<Q', buf))
    u.mem_write(buf, b'\0' * 256)
    u.mem_write(buf + 0x25, bytes([flags]))
    u.mem_write(buf + 0x27, bytes([byte3]))
    if body: u.mem_write(buf + 0x34, bytes(body))
    call(0x127c50, [ctx, 0, 8, ack, desc])
    receiver_cases.append(dict(ack=ack, tx_initial=initial, byte3=byte3, flags=flags, body=body,
                               received=[i for i, n in enumerate(nodes) if u.mem_read(n+3, 1)[0]],
                               retransmit=[i for i, n in enumerate(nodes) if u.mem_read(n+4, 1)[0]]))

headers = []
node_offset = 16
for channel in [2, 4, 6, 7, 8, 9, 10, 11, 12, 13, 16]:
    for ecn in (0, 1):
        for control in (None, 2, 4, 0x100):
            u.mem_write(ctx, b'\0' * 0x180)
            u.mem_write(ctx + 0x16c, bytes([1, 2, 0, 0, ecn]))
            u.mem_write(desc + 0x26, struct.pack('<Q', buf))
            u.mem_write(buf + 0x24, bytes([channel]))
            u.mem_write(buf + 0x2c, struct.pack('>I', control or 0))
            value = call(0x127b0c, [ctx, desc, int(control is not None)])
            headers.append(dict(channel=channel, ecn=ecn, priority=2, control=control, header=value))

result = dict(binary_sha256=hashlib.sha256(b).hexdigest(),
              scope='Original 26.05.5 ARM64 instructions; synthetic lists/state and intercepted list access/mutex/logging/descriptor sizing. No networking.',
              runs=run_cases, encode=encoder_cases, receive=receiver_cases, transport_headers=headers)
path = root / 'rust/tests/fixtures/arm64-data-protocol.json'
path.write_text(json.dumps(result, indent=2) + '\n')
print('Native replay:', len(run_cases), 'run cases,', len(encoder_cases), 'SACK encoders,',
      len(receiver_cases), 'SACK receivers,', len(headers), 'transport headers')
