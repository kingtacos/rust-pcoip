"""Generate wire fixtures by executing original ARM64 TLV/SSIG routines.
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
stack=0x10000000;data=0x20000000;stop=0x30000000;u.mem_map(stack,0x10000);u.mem_map(data,0x200000);u.mem_map(stop,0x1000)
seen=set();callbacks={stop+0x100:'allocate',stop+0x200:'send',stop+0x300:'offset',stop+0x400:'copy'};packets=[];next_buffer=data+0x10000
def hook(uc,address,size,_):
 if address==stop:uc.emu_stop();return
 if address in callbacks:
  x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1);x2=uc.reg_read(UC_ARM64_REG_X2)
  kind=callbacks[address]
  if kind=='allocate':
   global next_buffer
   next_buffer+=0x1000;uc.mem_write(x0,struct.pack('<Q',next_buffer))
  elif kind=='offset':uc.mem_write(x2,struct.pack('<Q',x0+x1))
  elif kind=='copy':uc.mem_write(x0,bytes(uc.mem_read(x1,x2)))
  elif kind=='send':packets.append(bytes(uc.mem_read(x0,x1)).hex())
  uc.reg_write(UC_ARM64_REG_X0,0);uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30));return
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

from unicorn.arm64_const import UC_ARM64_REG_X4,UC_ARM64_REG_X5,UC_ARM64_REG_X6
fixtures=[];ctx=data;source=data+0x1000;header=data+0x3000;sent=data+0x4000
for length,mtu in [(0,32),(1,32),(20,32),(21,32),(40,32),(41,32),(100,64)]:
 packets.clear();next_buffer=data+0x10000;u.mem_write(stack,b'\0'*0x10000);u.mem_write(ctx,b'\0'*256);u.mem_write(ctx,struct.pack('<I',0x494e5354));u.mem_write(ctx+0x50,b'\1')
 for offset,address in [(0x58,stop+0x100),(0x68,stop+0x200),(0x88,stop+0x300),(0xa8,stop+0x400)]:u.mem_write(ctx+offset,struct.pack('<Q',address))
 payload=bytes(i%256 for i in range(length));u.mem_write(source,payload or b'\0');user_header=b'\1\0\0\0';u.mem_write(header,user_header);u.reg_write(UC_ARM64_REG_SP,stack+0xf000);u.reg_write(UC_ARM64_REG_X30,stop)
 for register,value in zip([UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X4,UC_ARM64_REG_X5,UC_ARM64_REG_X6],[ctx,source,length,mtu,header,4,sent]):u.reg_write(register,value)
 name=next(n for n in ex if 'tera_sar_segment' in n);u.emu_start(ex[name],stop,count=100000);assert u.reg_read(UC_ARM64_REG_PC)==stop;assert u.reg_read(UC_ARM64_REG_X0)==0;assert struct.unpack('<I',u.mem_read(sent,4))[0]==length
 fixtures.append(dict(payload=payload.hex(),mtu=mtu,user_header=user_header.hex(),packets=list(packets)))
(root/'rust/tests/fixtures/arm64-sar.json').write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original ARM64 segmentation function; allocator/offset/copy/send callbacks intercepted. Stack initially zero; eighth SAR header byte is unwritten by this function and is not semantically recovered.',fixtures=fixtures),indent=2)+'\n');print('Generated',len(fixtures),'original ARM64 segmentation fixtures')
