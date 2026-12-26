"""Recover cursor callback fixtures by executing selected original ARM64 handlers.
Logging, safe memory copy and callback delivery are stubbed. No app/server runs.
Uses the handoff's Mach-O mapping approach; writes only arm64-cursor.json.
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


u.mem_write(0x59d3a0,struct.pack('<Q',data+0x9000))
u.mem_write(data+0x9000,struct.pack('<Q',0x123456789abcdef))
context=0x50000000
u.mem_map(context,0xb0000)
callback=stop+0x100
object_pointer=data+0x8000
vtable=data+0x8100
u.mem_write(object_pointer,struct.pack('<Q',vtable))
u.mem_write(vtable+0x30,struct.pack('<Q',callback))
for offset in [0xaa8c0,0xaa9b0,0xaa9d8]:
    u.mem_write(context+offset,struct.pack('<Q',object_pointer))
captures=[]
def extra_hook(uc,address,size,_):
    if address==callback:
        event=struct.unpack('<I',uc.mem_read(uc.reg_read(UC_ARM64_REG_X1),4))[0]
        payload=struct.unpack('<Q',uc.mem_read(uc.reg_read(UC_ARM64_REG_X3),8))[0]
        result={'event':event}
        if event==3:
            shape=bytes(uc.mem_read(payload,32))
            pointer=struct.unpack_from('<Q',shape,16)[0]
            length=struct.unpack_from('<I',shape,24)[0]
            result.update(format=struct.unpack_from('<I',shape)[0],hotspot=list(shape[4:6]),dimensions=list(shape[6:8]),depths=list(shape[8:10]),bitmap_hex=bytes(uc.mem_read(pointer,length)).hex())
        elif event==9:
            result['visible']=uc.mem_read(payload,1)[0]
        elif event==10:
            result['position']=list(struct.unpack('<II',uc.mem_read(payload,8)))
        captures.append(result)
        uc.reg_write(UC_ARM64_REG_X0,0)
        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
    elif address==ex.get('_pcoip_memcpy_s'):
        dest=uc.reg_read(UC_ARM64_REG_X0)
        source=uc.reg_read(UC_ARM64_REG_X2)
        length=uc.reg_read(UC_ARM64_REG_X3)
        uc.mem_write(dest,bytes(uc.mem_read(source,length)))
        uc.reg_write(UC_ARM64_REG_X0,0)
        uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
u.hook_add(UC_HOOK_CODE,extra_hook)
fixtures=[]
for address,wire in [
    (0x115860,bytes.fromhex('000a0003 00000065 0082 0000 0201 0000 112233ff 99887780')),
    (0x115a64,bytes.fromhex('000a0004 00000066 02000000')),
    (0x11638c,bytes.fromhex('000a0008 00000067 00000000')),
    (0x11658c,bytes.fromhex('000a0005 00000068 1234abcd')),
]:
    ex['cursor_handler']=address
    u.mem_write(data+0x5000,wire)
    before=len(captures)
    call('cursor_handler',[context,data+0x5000,len(wire)])
    fixtures.append({'handler':hex(address),'apdu_hex':wire.hex(),'native_callback':captures[before:]})
report={'binary_sha256':hashlib.sha256(b).hexdigest(),'scope':'Original ARM64 cursor handlers executed with logging/memory-copy and callback delivery stubbed. Not a desktop session.','fixtures':fixtures}
(root/'rust/tests/fixtures/arm64-cursor.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
