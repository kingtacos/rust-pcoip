"""Validate envelope packing by executing original ARM64 AES helper with EVP calls stubbed.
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


from unicorn.arm64_const import UC_ARM64_REG_X4,UC_ARM64_REG_X8
arena=0x40000000;u.mem_map(arena,0x100000);allocation=arena;calls=[]
handled={}
for address,name in list(stubs.items()):
 if name.startswith('_wolfSSL_') or name in ['__Znwm','__ZdlPv','_memset_s']:handled[address]=name;del stubs[address]
# Mach-O symbols include their platform underscore; operator new is __Znwm.
def crypto_hook(uc,address,size,_):
 global allocation
 if address not in handled:return
 name=handled[address];regs=[UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X4];a=[uc.reg_read(r) for r in regs];ret=1
 if name=='__Znwm':ret=allocation;allocation+=(a[0]+15)&~15
 elif name=='__ZdlPv':ret=0
 elif name=='_memset_s':uc.mem_write(a[0],bytes([a[2]&255])*a[3]);ret=0
 elif name in ['_wolfSSL_EVP_CIPHER_CTX_new','_wolfSSL_EVP_aes_256_gcm']:ret=arena+0xf0000
 elif name=='_wolfSSL_EVP_EncryptInit_ex':
  if a[3]:calls.append(dict(operation='key',hex=bytes(uc.mem_read(a[3],32)).hex()))
  if a[4]:calls.append(dict(operation='iv',hex=bytes(uc.mem_read(a[4],16)).hex()))
 elif name=='_wolfSSL_EVP_CIPHER_CTX_ctrl':
  calls.append(dict(operation='ctrl',code=a[1],length=a[2]))
  if a[1]==16:uc.mem_write(a[3],bytes(range(0xa0,0xb0)))
 elif name=='_wolfSSL_EVP_CipherUpdate':uc.mem_write(a[1],bytes(range(0xc0,0xc0+a[4])));uc.mem_write(a[2],struct.pack('<I',a[4]))
 elif name=='_wolfSSL_EVP_CipherFinal':uc.mem_write(a[2],struct.pack('<I',0))
 elif name=='_wolfSSL_EVP_CIPHER_CTX_free':ret=0
 else:raise RuntimeError('Unexpected crypto call '+name)
 uc.reg_write(UC_ARM64_REG_X0,ret);uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
u.hook_add(UC_HOOK_CODE,crypto_hook)
key=bytes(range(32));iv=bytes(range(16));plain=b'example';keyptr=data+0x1000;plainptr=data+0x2000;ivptr=data+0x3000;plainvec=data+0x4000;ivvec=data+0x5000;result=data+0x6000
u.mem_write(keyptr,key);u.mem_write(plainptr,plain);u.mem_write(ivptr,iv)
u.mem_write(plainvec,struct.pack('<QQQ',plainptr,plainptr+len(plain),plainptr+len(plain)))
u.mem_write(ivvec,struct.pack('<QQQ',ivptr,ivptr+len(iv),ivptr+len(iv)))
u.reg_write(UC_ARM64_REG_X8,result)
symbol=next(n for n in ex if 'AESEngine16aes256GcmEncrypt' in n)
call(symbol,[keyptr,plainvec,ivvec])
begin,end,capacity=struct.unpack('<QQQ',u.mem_read(result,24));packed=bytes(u.mem_read(begin,end-begin));expected=iv+bytes(range(0xc0,0xc0+len(plain)))+bytes(range(0xa0,0xb0))
assert packed==expected,(packed.hex(),expected.hex())
out=dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original arm64 AES helper executed; EVP encryption, allocation, libc memory primitives stubbed. This validates packing and parameter sizes, not the AES primitive.',calls=calls,input_plaintext_hex=plain.hex(),stub_ciphertext_hex=bytes(range(0xc0,0xc0+len(plain))).hex(),stub_tag_hex=bytes(range(0xa0,0xb0)).hex(),packed_hex=packed.hex())
(root/'rust/tests/fixtures/arm64-crypto-layout.json').write_text(json.dumps(out,indent=2)+'\n');print('Original ARM64 envelope confirmed: 16-byte IV || ciphertext || 16-byte tag',calls)
