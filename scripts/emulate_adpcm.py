"""Run the official client's ARM64 ADPCM coder (adpcmCoderEncode/Decode) in Unicorn
on a fixed test signal; writes rust/tests/fixtures/arm64-adpcm.json for the Rust
decoder test. No app or server runs; external calls are refused.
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

# Stack protector cookie (as in the other emulation scripts).
u.mem_write(0x59d3a0,struct.pack('<Q',data+0x9000))
u.mem_write(data+0x9000,struct.pack('<Q',0x123456789abcdef))
buffers=0x60000000;u.mem_map(buffers,0x100000)
pcm_at,code_at,out_at,state_at=buffers,buffers+0x20000,buffers+0x40000,buffers+0x60000
def state_bytes(predicted,previous,index):return struct.pack('<hhB',predicted,previous,index)+b'\0'
def read_state():
 predicted,previous,index=struct.unpack('<hhB',bytes(u.mem_read(state_at,5)));return [predicted,previous,index]
# A test signal: two tones, a fast sweep and a near-full-scale burst, so the
# step index climbs, saturates and falls back.
import math
samples=[]
for i in range(1440):
 t=i/48000.0
 v=0.3*math.sin(2*math.pi*440*t)+0.2*math.sin(2*math.pi*(200+8000*t)*t)
 if 600<=i<700:v=0.95*(1 if (i//7)%2 else -1)
 samples.append(max(-32768,min(32767,int(v*32767))))
cases=[]
for start_state in [(0,0,0),(1200,1100,30)]:
 n=len(samples)
 u.mem_write(pcm_at,struct.pack('<%dh'%n,*samples))
 u.mem_write(state_at,state_bytes(*start_state))
 call('__Z16adpcmCoderEncodePKsPhmP10AdpcmState',[pcm_at,code_at,n,state_at])
 encoded=bytes(u.mem_read(code_at,n//2));after_encode=read_state()
 u.mem_write(state_at,state_bytes(*start_state))
 call('__Z16adpcmCoderDecodePKhPsmP10AdpcmState',[code_at,out_at,n,state_at])
 decoded=list(struct.unpack('<%dh'%n,bytes(u.mem_read(out_at,2*n))));after_decode=read_state()
 cases.append({'start_state':list(start_state),'input':samples,'encoded':encoded.hex(),'state_after_encode':after_encode,'decoded':decoded,'state_after_decode':after_decode})
out=root/'rust/tests/fixtures/arm64-adpcm.json'
out.write_text(json.dumps({'source':'PCoIPCore.arm64 adpcmCoderEncode 0x2586c8 / adpcmCoderDecode 0x258820, executed in Unicorn','sha256':hashlib.sha256(b).hexdigest(),'external_calls':sorted(seen),'cases':cases})+'\n')
print('wrote',out,'cases',len(cases),'external calls',sorted(seen))
for c in cases:print('start',c['start_state'],'encoded bytes',len(c['encoded'])//2,'after encode',c['state_after_encode'],'after decode',c['state_after_decode'],'max error',max(abs(a-b) for a,b in zip(c['input'],c['decoded'])))
