"""Replay 0x1e1f98 with/without pclr and descriptor encryption, synthetic keys.
Reuse the established EVP/socket interception harness without its old fixture
emitter. Native packet assembly runs; Python AESGCM supplies only EVP crypto.
"""
from pathlib import Path
source = Path(__file__).with_name('emulate_data_encryption.py')
exec(compile(source.read_text().split('ctx=data+0x3000;desc=')[0], str(source), 'exec'))

ctx, desc, crypto, count, buffer = [data + n for n in (0x3000, 0x1000, 0x5000, 0x6000, 0x7000)]
fixtures = []
for prefix in (False, True):
    for encrypted in (False, True):
        for payload_length in range(11, 47):
            payload = bytes(i % 256 for i in range(payload_length))
            packet_length = 34 + payload_length
            sent.clear(); cipher.clear()
            u.mem_write(ctx, b'\0' * 0x2000)
            u.mem_write(desc, b'\0' * 128)
            u.mem_write(crypto, b'\0' * 256)
            u.mem_write(desc + 4, bytes([int(encrypted)]))
            u.mem_write(desc + 0x1e, struct.pack('<Q', buffer))
            u.mem_write(buffer, b'\0' * 34 + payload)
            u.mem_write(ctx + 0x34, struct.pack('<I', 1))
            u.mem_write(ctx + 0x74, struct.pack('<I', 1))
            u.mem_write(ctx + 0x78, struct.pack('<Q', crypto))
            u.mem_write(ctx + 0x785, bytes([int(prefix)]))
            u.mem_write(crypto, b'\1')
            u.mem_write(crypto + 8, struct.pack('<I', 0x11223344))
            u.mem_write(crypto + 12, bytes(range(32)))
            u.mem_write(crypto + 0x64, struct.pack('<IIII', 0x12345678, 7, 0x1234567, 0x89abcdef))
            result = call('_tera_vgmac_copy_encrypt_and_send_desc', [ctx, desc, 0x97810000, count])
            case = dict(prefix=prefix, encrypted=encrypted, payload_length=payload_length,
                        result=result & 0xffffffff, packet=sent[0].hex() if sent else None)
            if result == 0 and encrypted:
                case['plaintext'] = cipher['plaintext'].hex()
            fixtures.append(case)

path = root / 'rust/tests/fixtures/arm64-data-protocol-crypto.json'
path.write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(),
    scope='Original ARM64 sender; synthetic keys/state. EVP AES-GCM and sendto intercepted. Descriptor encryption flag, prefix, alignment, padding and output lengths are native.',
    fixtures=fixtures), indent=2) + '\n')
print('Native crypto/framing replay:', len(fixtures), 'cases;',
      sum(f['result'] == 0 for f in fixtures), 'accepted')
