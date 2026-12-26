"""Generate PSDP fixtures by executing original ARM64 offer routines.
Only memory primitives and logging are stubbed; serializers execute original code.
No sockets, application startup, licensing, or authentication are emulated.
"""
from pathlib import Path
import json,struct,hashlib
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X30,UC_ARM64_REG_SP,UC_ARM64_REG_PC
root=Path(__file__).resolve().parents[1];binary=root/'analysis/slices/PCoIPCore.arm64';b=binary.read_bytes();u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);p=32;sections=[];sym=None;indirect=None
for _ in range(struct.unpack_from('<I',b,16)[0]):
 c,size=struct.unpack_from('<II',b,p)
 if c==0x19:
  va,vs,fo,fs=struct.unpack_from('<QQQQ',b,p+24)
  if vs:
   low=va&~0xfff;high=(va+vs+0xfff)&~0xfff;u.mem_map(low,high-low)
   if fs:u.mem_write(va,b[fo:fo+fs])
  n=struct.unpack_from('<I',b,p+64)[0]
  for i in range(n):
   s=p+72+80*i;name=b[s:s+16].split(b'\0')[0].decode();addr,length=struct.unpack_from('<QQ',b,s+32);flags,r1,r2=struct.unpack_from('<III',b,s+64);sections.append((name,addr,length,flags,r1,r2))
 if c==2:sym=struct.unpack_from('<IIII',b,p+8)
 if c==0xb:indirect=struct.unpack_from('<II',b,p+56)
 p+=size
names=[]
for i in range(sym[1]):
 ix=struct.unpack_from('<I',b,sym[0]+16*i)[0];start=sym[2]+ix;end=b.index(0,start);names.append(b[start:end].decode())
stubs={}
for name,addr,size,flags,r1,r2 in sections:
 if flags&255==8:
  for i in range(size//r2):
   idx=struct.unpack_from('<I',b,indirect[0]+4*(r1+i))[0]
   if idx<len(names):stubs[addr+r2*i]=names[idx]
exports=json.loads((root/'analysis/PCoIPCore.arm64.exports.json').read_text());ex={x['name']:int(x['address'],16) for x in exports}
for name,address in ex.items():
 if 'mTERA_EVENT_LOG_MESSAGE' in name or 'tera_assert' in name:stubs[address]=name
stack=0x10000000;data=0x20000000;stop=0x30000000;u.mem_map(stack,0x10000);u.mem_map(data,0x10000);u.mem_map(stop,0x1000)
seen=set()
def hook(uc,address,size,_):
 if address==stop:uc.emu_stop();return
 if address not in stubs:return
 name=stubs[address];seen.add(name);x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1);x2=uc.reg_read(UC_ARM64_REG_X2)
 if name in ['_memcpy','_memmove']:uc.mem_write(x0,bytes(uc.mem_read(x1,x2)))
 elif name=='_bzero':uc.mem_write(x0,b'\0'*x1)
 elif name=='_memset':uc.mem_write(x0,bytes([x1&255])*x2)
 elif 'mTERA_EVENT_LOG_MESSAGE' in name:uc.reg_write(UC_ARM64_REG_X0,0)
 else:raise RuntimeError('Unexpected external call '+name+' at '+hex(address))
 uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
u.hook_add(UC_HOOK_CODE,hook)
def call(name,args):
 u.reg_write(UC_ARM64_REG_SP,stack+0xf000);u.reg_write(UC_ARM64_REG_X30,stop)
 for r,arg in zip([UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3],args):u.reg_write(r,arg)
 u.emu_start(ex[name],stop,count=100000)
 if u.reg_read(UC_ARM64_REG_PC)!=stop:raise RuntimeError('Execution did not return')
 return u.reg_read(UC_ARM64_REG_X0)

handled={}
for address,name in list(stubs.items()):
 if name in ['_strlen','_strncpy']:handled[address]=name;del stubs[address]
def cstr(pointer):
 result=bytearray()
 for i in range(4096):
  value=bytes(u.mem_read(pointer+i,1))
  if value==b'\0':return bytes(result)
  result.extend(value)
 raise RuntimeError('unterminated string')
def string_hook(uc,address,size,_):
 if address not in handled:return
 name=handled[address];a=[uc.reg_read(r) for r in [UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2]]
 if name=='_strlen':ret=len(cstr(a[0]))
 else:
  value=cstr(a[1])[:a[2]];uc.mem_write(a[0],value+b'\0'*(a[2]-len(value)));ret=a[0]
 uc.reg_write(UC_ARM64_REG_X0,ret);uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
u.hook_add(UC_HOOK_CODE,string_hook)
from unicorn import UC_HOOK_MEM_INVALID
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
def badmem(uc,access,address,size,value,extra):
 pc=uc.reg_read(UC_ARM64_REG_PC);print('unmapped',hex(address),'pc',hex(pc));print([(i.mnemonic,i.op_str) for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(bytes(uc.mem_read(pc,4)),pc)]);return False
u.hook_add(UC_HOOK_MEM_INVALID,badmem)
u.mem_write(0x59d3a0,struct.pack('<Q',data+0x9000));u.mem_write(data+0x9000,struct.pack('<Q',0x123456789abcdef))

video=data+0x4000;ctx=data;buffer=data+0x1000;fixtures=[]
for codecs,flags in [([(b'H264',b'{"test":1}')],[0,0]),([(b'H264',b'{"test":1}'),(b'TIC2',b'{"test":2}')],[1,2]),([(b'H264',b'x'*512)],[255,255])]:
 u.mem_write(video,b'\0'*0x2300);u.mem_write(ctx,struct.pack('<QII',buffer,4000,0));u.mem_write(video+8,b'\1');u.mem_write(video+0x120,b'\1')
 for index,(identifier,parameters) in enumerate(codecs):
  slot=video+0x128+index*0x218;u.mem_write(slot,b'\1'+identifier);u.mem_write(slot+9,parameters);u.mem_write(slot+0x210,struct.pack('<Q',len(parameters)))
 u.mem_write(video+0x22a8,bytes(flags));call('_tera_tlv_set_tlv32',[ctx,0x6d747970,2]);call('_tera_tlv_set_tlv32',[ctx,0x6d656e62,1]);name=next(n for n in ex if 'psdp_tera_video_encodings_create' in n);call(name,[ctx,video,1]);length=struct.unpack('<I',u.mem_read(ctx+12,4))[0]
 fixtures.append(dict(codecs=[dict(identifier=identifier.hex(),parameters=parameters.hex()) for identifier,parameters in codecs],flags=flags,hex=bytes(u.mem_read(buffer,length)).hex()))
(root/'rust/tests/fixtures/arm64-video-offer.json').write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original ARM64 modern video offer encoder; supplied opaque four-byte identifiers and codec parameters. Fixture identifiers do not prove negotiated codec identifiers or valid capabilities.',fixtures=fixtures),indent=2)+'\n');print('Generated',len(fixtures),'original ARM64 modern video offer fixtures')
