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
pri=0x50000000;spa=0x60000000;u.mem_map(pri,0x10000);u.mem_map(spa,0x1000);ctx=data;buf=data+0x1000;fixtures=[]
for port in [None,4172]:
 u.mem_write(pri,b'\0'*0x10000);u.mem_write(spa,b'\0'*0x1000);u.mem_write(buf,b'\xff'*4000);u.mem_write(ctx,struct.pack('<QII',buf,4000,0))
 eadv=bytes.fromhex('01020304');ip='192.0.2.2';mac=bytes.fromhex('001122334455');tag='test-session'
 u.mem_write(pri+0x89c,eadv);u.mem_write(pri+0xc84,struct.pack('<I',len(eadv)));u.mem_write(pri+0x348,tag.encode()+b'\0');u.mem_write(spa,mac+ip.encode()+b'\0');u.mem_write(spa+0x108,struct.pack('<I',7))
 if port is not None:u.mem_write(pri+0x3718,b'\x01');u.mem_write(pri+0x371a,struct.pack('<H',port))
 symbol=next(n for n in ex if 'psdp_tera_general_create_offer' in n);call(symbol,[ctx,pri,spa]);length=struct.unpack('<I',u.mem_read(ctx+12,4))[0]
 fixtures.append(dict(kind='general',eadv=eadv.hex(),client_ip=ip,mac=mac.hex(),priority=7,connect_tag=tag,udp_port=port,hex=bytes(u.mem_read(buf,length)).hex()))
u.mem_write(pri,b'\0'*0x10000);u.mem_write(ctx,struct.pack('<QII',buf,4000,0));u.mem_write(pri+0x3458,b'\x01');u.mem_write(pri+0x3478,b'\x01');key=bytes(range(32));salt=0x12345678;spi=0x01020304;u.mem_write(pri+0x347c,key);u.mem_write(pri+0x349c,struct.pack('<II',salt,spi));symbol=next(n for n in ex if 'psdp_tera_encryption_create_offer' in n);call(symbol,[ctx,pri]);length=struct.unpack('<I',u.mem_read(ctx+12,4))[0]
fixtures.append(dict(kind='encryption2',key=key.hex(),salt=salt,spi=spi,hex=bytes(u.mem_read(buf,length)).hex()))
# Execute the native SCS XOR branch with a raw envelope field, so the
# independently tested AES wrapper can be tested separately from key masking.
u.mem_write(pri,b'\0'*0x10000);u.mem_write(ctx,struct.pack('<QII',buf,4000,0));u.mem_write(pri+0x3458,b'\x01');u.mem_write(pri+0x3478,b'\x01')
mask=bytes(range(32,64));u.mem_write(pri+0x379f,b'\x01\x01');u.mem_write(pri+0x37c1,mask);u.mem_write(pri+0x347c,key);u.mem_write(pri+0x349c,struct.pack('<II',salt,spi));call(symbol,[ctx,pri]);length=struct.unpack('<I',u.mem_read(ctx+12,4))[0]
assert bytes(u.mem_read(pri+0x347c,32))==key
fixtures.append(dict(kind='encryption2_scs',key=key.hex(),mask=mask.hex(),salt=salt,spi=spi,hex=bytes(u.mem_read(buf,length)).hex()))
result=dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original ARM64 PSDP routines executed in Unicorn using recovered context layouts; libc memory/string primitives and logging stubbed',fixtures=fixtures)
(root/'rust/tests/fixtures/arm64-psdp.json').write_text(json.dumps(result,indent=2)+'\n');print('Generated',len(fixtures),'original ARM64 PSDP fixtures')
