"""Execute original protobuf-c ARM64 serializer with a Rust-client advertisement."""
from pathlib import Path
import json,struct
exec(Path(__file__).with_name('emulate_mutual_kdf.py').read_text().split('import base64')[0])
u.mem_write(0x59d3a0,struct.pack('<Q',data+0x9000))
descs=[0x5a5308,0x5a4fc0,0x5a5120,0x5a51e8,0x5a5068]
for descriptor in descs:
 for off in [8,16,24,32,56,64,80,88]:
  raw=struct.unpack('<Q',u.mem_read(descriptor+off,8))[0]
  if raw>>48:u.mem_write(descriptor+off,struct.pack('<Q',raw&0xfffffffff))
 nf=struct.unpack('<I',u.mem_read(descriptor+48,4))[0];fp=struct.unpack('<Q',u.mem_read(descriptor+56,8))[0]
 for i in range(nf):
  for off in [0,32,40,56,64]:
   raw=struct.unpack('<Q',u.mem_read(fp+72*i+off,8))[0]
   if raw>>48:u.mem_write(fp+72*i+off,struct.pack('<Q',raw&0xfffffffff))
handled={a:n for a,n in stubs.items() if n=='_strlen'}
for a in handled:del stubs[a]
def h(uc,address,size,_):
 if address not in handled:return
 pointer=uc.reg_read(UC_ARM64_REG_X0);length=0
 while bytes(uc.mem_read(pointer+length,1))!=b'\0':length+=1
 uc.reg_write(UC_ARM64_REG_X0,length);uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
u.hook_add(UC_HOOK_CODE,h)
def msg(pointer,descriptor):u.mem_write(pointer,b'\0'*200);u.mem_write(pointer,struct.pack('<Q',descriptor))
def value(pointer,offset,v):u.mem_write(pointer+offset,struct.pack('<II',1,v))
def ptr(pointer,offset,v):u.mem_write(pointer+offset,struct.pack('<Q',v))
endpoint=data;version=data+0x1000;osmsg=data+0x2000;cpu=data+0x3000;name=data+0x4000;out=data+0x5000
msg(endpoint,0x5a5308);value(endpoint,24,1);value(endpoint,32,1);ptr(endpoint,40,version);ptr(endpoint,120,name);ptr(endpoint,128,osmsg);ptr(endpoint,136,cpu)
u.mem_write(name,b'Rust PCoIP\0');msg(version,0x5a4fc0);value(version,24,0);value(version,32,1);value(version,40,0)
msg(osmsg,0x5a5120);value(osmsg,24,4);value(osmsg,48,64)
msg(cpu,0x5a51e8);value(cpu,24,3);value(cpu,48,64);value(cpu,64,1)
name=next(n for n in ex if n=='_protobuf_c_message_pack');n=call(name,[endpoint,out]);wire=bytes(u.mem_read(out,n));print(wire.hex())
(root/'rust/tests/fixtures/arm64-endpoint.json').write_text(json.dumps(dict(name='Rust PCoIP',version=[0,1,0],cores=1,hex=wire.hex()),indent=2)+'\n')
