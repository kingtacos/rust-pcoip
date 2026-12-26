"""Generate XML fixtures by executing original ARM64 broker message builders.
Only memory primitives, logging, and ostream insertion are stubbed; XML builders execute original code.
No sockets, application startup, licensing, or authentication are emulated.
"""
from pathlib import Path
import json,struct,hashlib
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X30,UC_ARM64_REG_SP,UC_ARM64_REG_PC
root=Path(__file__).resolve().parents[1];binary=root/'analysis/slices/BrokerClient.arm64';b=binary.read_bytes();u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);p=32;sections=[];sym=None;indirect=None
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
exports=json.loads((root/'analysis/BrokerClient.arm64.exports.json').read_text());ex={x['name']:int(x['address'],16) for x in exports}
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

output=bytearray()
def stream_hook(uc,address,size,_):
 if address==0xbaf4:
  output.extend(bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X1),uc.reg_read(UC_ARM64_REG_X2))))
  uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
u.hook_add(UC_HOOK_CODE,stream_hook)
obj=data+0x1000;stream=data+0x3000

def string(offset,value):
 encoded=value.encode(); assert len(encoded)<23
 u.mem_write(obj+offset,encoded+b'\0'*(23-len(encoded))+bytes([len(encoded)]))
def build(symbol,fields):
 output.clear(); call(symbol,[obj,stream]);return dict(**fields,xml=output.decode())
fixtures=[]
metadata=dict(product_name='Rust PCoIP',product_version='0.1.0',platform='macOS',locale='en_US',hostname='mac-test',serial_number='test-device',server_ip='192.0.2.1',server_hostname='broker.example')
for version in [(2,1,0),(2,2,0)]:
 for oauth,smartcard in [(False,False),(True,False),(False,True),(True,True)]:
  u.mem_write(obj,b'\0'*0x1000);u.mem_write(obj+8,bytes(version))
  for off,key in [(0x10,'product_name'),(0x28,'product_version'),(0x40,'platform'),(0x58,'locale'),(0x70,'hostname'),(0x88,'serial_number'),(0xa0,'server_ip'),(0xb8,'server_hostname')]:string(off,metadata[key])
  u.mem_write(obj+0xf8,bytes([oauth,smartcard]))
  symbol=next(n for n in ex if 'PCoIPBrokerHelloRequest' in n and 'buildXmlMessageBody' in n)
  fixtures.append(build(symbol,dict(kind='hello',version='.'.join(map(str,version)),oauth=oauth,smartcard=smartcard,metadata=metadata)))
u.mem_write(obj,b'\0'*0x1000);symbol=next(n for n in ex if 'PCoIPBrokerResourceListRequest' in n and 'buildXmlMessageBody' in n);fixtures.append(build(symbol,dict(kind='resources')))
for resource_id,timezone in [('', ''),('desktop-1','UTC')]:
 u.mem_write(obj,b'\0'*0x1000)
 for off,value in [(0x10,resource_id),(0x28,'PCOIP'),(0x40,timezone),(0x58,'192.0.2.2'),(0x70,'00:11:22:33:44:55')]:string(off,value)
 symbol=next(n for n in ex if 'PCoIPBrokerAllocateResourceRequest' in n and 'buildXmlMessageBody' in n)
 fixtures.append(build(symbol,dict(kind='allocate',resource_id=resource_id,timezone=timezone,client_ip='192.0.2.2',mac_address='00:11:22:33:44:55')))
result=dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original ARM64 XML builder executed in Unicorn; ostream byte insertion intercepted, request object fields supplied in recovered libc++ layouts',fixtures=fixtures)
(root/'rust/tests/fixtures/arm64-broker.json').write_text(json.dumps(result,indent=2)+'\n');print('Generated',len(fixtures),'original ARM64 broker fixtures')
