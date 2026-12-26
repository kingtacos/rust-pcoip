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
 if any(x in name for x in ['mTERA_EVENT_LOG_MESSAGE','tera_assert','tera_rtos_mutex_get','tera_rtos_mutex_put','tera_rtos_time_get']):stubs[address]=name
stack=0x10000000;data=0x20000000;stop=0x30000000;u.mem_map(stack,0x10000);u.mem_map(data,0x200000);u.mem_map(stop,0x1000)
seen=set()
def hook(uc,address,size,_):
 if address==stop:uc.emu_stop();return
 if address not in stubs:return
 name=stubs[address];seen.add(name);x0=uc.reg_read(UC_ARM64_REG_X0);x1=uc.reg_read(UC_ARM64_REG_X1);x2=uc.reg_read(UC_ARM64_REG_X2)
 if name in ['_memcpy','_memmove']:uc.mem_write(x0,bytes(uc.mem_read(x1,x2)))
 elif name=='_bzero':uc.mem_write(x0,b'\0'*x1)
 elif name=='_memset':uc.mem_write(x0,bytes([x1&255])*x2)
 elif 'tera_rtos_time_get' in name:uc.reg_write(UC_ARM64_REG_X0,0x12345678)
 elif any(x in name for x in ['mTERA_EVENT_LOG_MESSAGE','tera_rtos_mutex_get','tera_rtos_mutex_put']):uc.reg_write(UC_ARM64_REG_X0,0)
 else:raise RuntimeError('Unexpected external call '+name+' at '+hex(address))
 uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
u.hook_add(UC_HOOK_CODE,hook)
def call(name,args):
 u.reg_write(UC_ARM64_REG_SP,stack+0xf000);u.reg_write(UC_ARM64_REG_X30,stop)
 for r,arg in zip([UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3],args):u.reg_write(r,arg)
 u.emu_start(ex[name],stop,count=100000)
 if u.reg_read(UC_ARM64_REG_PC)!=stop:raise RuntimeError('Execution did not return')
 return u.reg_read(UC_ARM64_REG_X0)

fixtures=[];ctx=data;source=data+0x180000
for code,flags,unicode in [(0,0,False),(0x12345678,1,False),(0x1f600,2,True),(0xffffffff,255,True)]:
 u.mem_write(ctx,b'\0'*0xb0000);u.mem_write(ctx+0xaaab0,bytes([unicode]));u.mem_write(source,struct.pack('<IHH',code,flags,0))
 name=next(n for n in ex if 'mgmt_kmp_app_queue_kbd_updates' in n);assert call(name,[ctx,1,source])==0
 fixtures.append(dict(kind='keyboard',code=code,flags=flags,hex=bytes(u.mem_read(ctx+0x6eeec,20)).hex()))
for words,bytes_ in [([0]*5,[0,0]),([1,2,3,4,5],[6,7]),([65535,32768,0x1234,0xabcd,65535],[255,255])]:
 u.mem_write(ctx,b'\0'*0xb0000);raw=struct.pack('<iiiiHBB',*words,*bytes_);u.mem_write(source,raw)
 name=next(n for n in ex if 'mgmt_kmp_app_queue_mouse_update' in n);assert call(name,[ctx,source])==0
 fixtures.append(dict(kind='mouse',words=words,bytes=bytes_,hex=bytes(u.mem_read(ctx+0x7d958,20)).hex()))
(root/'rust/tests/fixtures/arm64-input.json').write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original ARM64 queue encoders; mutex functions stubbed successful; clock fixed at 0x12345678. Queue records only, not full transport packets.',fixtures=fixtures),indent=2)+'\n')
print('Generated',len(fixtures),'original ARM64 input fixtures')
