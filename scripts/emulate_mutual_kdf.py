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

import base64
from unicorn.arm64_const import UC_ARM64_REG_X4,UC_ARM64_REG_X5,UC_ARM64_REG_X6,UC_ARM64_REG_X7,UC_ARM64_REG_X8
arena=0x40000000;u.mem_map(arena,0x100000);allocation=arena;captured=[];handled={}
for address,name in list(stubs.items()):
 if name in ['__Znwm','__ZdlPv','_memset_s','_wolfSSL_EVP_sha256','_wolfSSL_PKCS5_PBKDF2_HMAC'] or 'basic_string' in name and '6appendEmc' in name:
  handled[address]=name;del stubs[address]
for name,address in ex.items():
 if 'base6412base64Decode' in name or 'computeEcdhSharedSecret' in name:handled[address]=name

def alloc(n):
 global allocation
 pointer=allocation;allocation+=(n+15)&~15;return pointer

def string(pointer):
 raw=bytes(u.mem_read(pointer,24));length=raw[23]
 if length&128:address,n,_=struct.unpack('<QQQ',raw);return bytes(u.mem_read(address,n))
 return raw[:length]

def put_string(pointer,value):
 if len(value)<23:u.mem_write(pointer,value+b'\0'*(23-len(value))+bytes([len(value)]))
 else:
  address=alloc(len(value)+1);u.mem_write(address,value+b'\0');u.mem_write(pointer,struct.pack('<QQQ',address,len(value),(1<<63)|len(value)+1))

def put_vector(pointer,value):
 address=alloc(max(1,len(value)));u.mem_write(address,value or b'\0');u.mem_write(pointer,struct.pack('<QQQ',address,address+len(value),address+len(value)))

def crypto_hook(uc,address,size,_):
 if address not in handled:return
 name=handled[address];a=[uc.reg_read(r) for r in [UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X4,UC_ARM64_REG_X5,UC_ARM64_REG_X6,UC_ARM64_REG_X7]];ret=0
 if name=='__Znwm':ret=alloc(a[0])
 elif name=='__ZdlPv':pass
 elif name=='_memset_s':uc.mem_write(a[0],bytes([a[2]&255])*a[3])
 elif '6appendEmc' in name:put_string(a[0],string(a[0])+bytes([a[2]&255])*a[1]);ret=a[0]
 elif 'base64Decode' in name:put_vector(uc.reg_read(UC_ARM64_REG_X8),base64.b64decode(string(a[0])))
 elif 'computeEcdhSharedSecret' in name:put_vector(uc.reg_read(UC_ARM64_REG_X8),shared)
 elif name=='_wolfSSL_EVP_sha256':ret=arena+0xf0000
 elif name=='_wolfSSL_PKCS5_PBKDF2_HMAC':
  password=bytes(uc.mem_read(a[0],a[1]));salt=bytes(uc.mem_read(a[2],a[3]));out=hashlib.pbkdf2_hmac('sha256',password,salt,a[4],a[6]);uc.mem_write(a[7],out);captured.append(dict(password=password.hex(),salt=salt.hex(),iterations=a[4],length=a[6],key=out.hex()));ret=1
 else:raise RuntimeError('unexpected call '+name)
 uc.reg_write(UC_ARM64_REG_X0,ret);uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
u.hook_add(UC_HOOK_CODE,crypto_hook)
fixtures=[];ctx=data;peer_salt=data+0x1000;peer_key=data+0x2000
for connect_tag,local,peer,shared in [(b'test-tag',bytes(range(16)),bytes(range(16,32)),bytes(range(32))),(b'longer-test-connect-tag',bytes([0]*16),bytes([255]*16),bytes([7]*32))]:
 u.mem_write(ctx,b'\0'*256);put_string(ctx,connect_tag);put_string(ctx+0x18,local);put_string(peer_salt,base64.b64encode(peer));put_string(peer_key,b'fixture-peer-public-key');captured.clear();name=next(n for n in ex if 'MutualAuthentication18generateSessionKey' in n);call(name,[ctx,peer_salt,peer_key]);assert len(captured)==1
 expected_salt=bytes(a^b for a,b in zip(local,peer));assert captured[0]['password']==(shared+connect_tag+expected_salt).hex();assert captured[0]['salt']==expected_salt.hex();assert captured[0]['iterations']==10000
 fixtures.append(dict(connect_tag=connect_tag.decode(),local_salt=local.hex(),peer_salt=peer.hex(),shared_secret=shared.hex(),**captured[0]))
(root/'rust/tests/fixtures/arm64-mutual-kdf.json').write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original ARM64 session-key derivation executes; ECDH shared secret and base64 decoder are stubbed; PBKDF2 hook captures native inputs and computes SHA-256 output with Python hashlib/OpenSSL. This validates KDF construction, not native ECDH.',fixtures=fixtures),indent=2)+'\n');print('Generated',len(fixtures),'original ARM64 KDF fixtures')
