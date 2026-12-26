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
fixtures=[];ctx=data;buf=data+0x1000;source=data+0x4000;length=data+0x8000
for tag,value in [(0x73736967,3),(0x62796563,0x12345678),(0xffffffff,0),(0x01020304,0xffffffff)]:
 u.mem_write(ctx,struct.pack('<QII',buf,1024,0));u.mem_write(buf,b'\xff'*1024);call('_tera_tlv_set_tlv32',[ctx,tag,value]);size=struct.unpack('<I',u.mem_read(ctx+12,4))[0]
 fixtures.append(dict(kind='tlv32',tag=tag,value=value,hex=bytes(u.mem_read(buf,size)).hex()))
for size in [1,2,3,4,5,7,8,15,16,255]:
 payload=bytes(i%256 for i in range(size));u.mem_write(ctx,struct.pack('<QII',buf,1024,0));u.mem_write(buf,b'\xff'*1024);u.mem_write(source,payload);call('_tera_tlv_set_tlvraw',[ctx,0x74657374,size,source]);written=struct.unpack('<I',u.mem_read(ctx+12,4))[0]
 fixtures.append(dict(kind='tlvraw',tag=0x74657374,payload=payload.hex(),hex=bytes(u.mem_read(buf,written)).hex()))
for part in ['ack','bye_ok','ping','pong']:
 name=next(n for n in ex if 'mgmt_ssig_apdu_set_'+part in n);u.mem_write(buf,b'\xff'*1024);call(name,[buf,length]);size=struct.unpack('<I',u.mem_read(length,4))[0];fixtures.append(dict(kind='ssig',message=part,hex=bytes(u.mem_read(buf,size)).hex()))
for reason in [0,1,0x12345678,0xffffffff]:
 name=next(n for n in ex if 'mgmt_ssig_apdu_set_byeN' in n);u.mem_write(buf,b'\xff'*1024);call(name,[reason,buf,length]);size=struct.unpack('<I',u.mem_read(length,4))[0];fixtures.append(dict(kind='ssig',message='bye',reason=reason,hex=bytes(u.mem_read(buf,size)).hex()))
result=dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original arm64 machine code executed in Unicorn; only libc memory primitives and logging stubbed',stubbed_calls=sorted(seen),fixtures=fixtures)
(root/'rust/tests/fixtures/arm64-wire.json').write_text(json.dumps(result,indent=2)+'\n');print('Generated',len(fixtures),'original ARM64 wire fixtures; hooks:',sorted(seen))
