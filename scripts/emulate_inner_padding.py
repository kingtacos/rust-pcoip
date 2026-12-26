"""Execute original encrypted inner-padding basic block, not a full packet builder."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM
from unicorn.arm64_const import UC_ARM64_REG_X21,UC_ARM64_REG_X24,UC_ARM64_REG_W19,UC_ARM64_REG_PC
root=Path(__file__).resolve().parents[1]
b=(root/'analysis/slices/PCoIPCore.arm64').read_bytes()
u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
u.mem_map(0x127000,0x1000);u.mem_write(0x127000,b[0x127000:0x128000])
data=0x20000000;u.mem_map(data,0x10000)
fixtures=[]
for length in [0,1,11,12,13,15,16,27,28,29,139,140,141,142,900]:
 ctx=data;desc=data+0x1000;end=data+0x3000+length
 u.mem_write(ctx+0x168,b'\1');u.mem_write(desc,struct.pack('<III',0x80000000,0,length));u.mem_write(desc+0x16,struct.pack('<Q',end))
 u.reg_write(UC_ARM64_REG_X21,ctx);u.reg_write(UC_ARM64_REG_X24,desc)
 u.emu_start(0x127354,0x1273d8,count=100)
 assert u.reg_read(UC_ARM64_REG_PC)==0x1273d8
 padding=u.reg_read(UC_ARM64_REG_W19)
 padded=struct.unpack('<I',bytes(u.mem_read(desc+8,4)))[0]
 assert padded==length+padding
 assert struct.unpack('<Q',bytes(u.mem_read(desc+0x16,8)))[0]==end+padding
 fixtures.append(dict(body_length=length,padding=padding,padded_body_length=padded))
(root/'rust/tests/fixtures/arm64-inner-padding.json').write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original ARM64 instructions 0x127354..0x1273d8, encrypted mode with a single final descriptor; no packet builder, allocator, or network',fixtures=fixtures),indent=2)+'\n')
print('Generated',len(fixtures),'original ARM64 inner-padding basic-block fixtures')
