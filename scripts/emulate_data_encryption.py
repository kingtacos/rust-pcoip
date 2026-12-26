"""Generate session XML fixtures by executing original ARM64 HELLO/REJECT serializers.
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

from unicorn.arm64_const import UC_ARM64_REG_X4
import re
arena=0x40000000;u.mem_map(arena,0x100000);allocation=arena;hashed={};handled={}
for address,name in list(stubs.items()):
 if name in ['_strlen','_sprintf','_snprintf','__Znwm','__ZdlPv'] or ('basic_stringIc' in name and any(v in name for v in ['7reserveEm','6appendEPKcm','7replaceEmmPKcm'])):handled[address]=name;del stubs[address]
u.mem_write(0x59d3a0,struct.pack('<Q',data+0x9000));u.mem_write(data+0x9000,struct.pack('<Q',0x123456789abcdef));u.mem_write(0x59d2f8,struct.pack('<Q',stop+0x400));u.mem_write(0x732d00,b'\1')
for addr,ptr in [(0x732ce0,stop+0x100),(0x732ce8,stop+0x200),(0x732cf0,stop+0x300)]:u.mem_write(addr,struct.pack('<Q',ptr))
def cstr(p):
 result=bytearray()
 for i in range(8192):
  v=bytes(u.mem_read(p+i,1))
  if v==b'\0':return bytes(result)
  result.extend(v)
 raise RuntimeError('unterminated cstr')
def alloc(size):
 global allocation
 ptr=allocation;allocation+=(size+15)&~15;return ptr
def getstring(p):
 meta=bytes(u.mem_read(p,24))
 if meta[23]&128:
  address,length,capacity=struct.unpack('<QQQ',meta);return bytes(u.mem_read(address,length))
 return meta[:meta[23]]
def setstring(p,text):
 address=alloc(max(len(text)+1,4096));u.mem_write(address,text+b'\0');u.mem_write(p,struct.pack('<QQQ',address,len(text),0x8000000000000000|max(len(text)+1,4096)))
def native_hook(uc,address,size,_):
 a=[uc.reg_read(r) for r in [UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X4]];ret=a[0]
 if address==stop+0x400:pass
 elif address==stop+0x100:hashed[a[0]]=hashlib.sha256();ret=1
 elif address==stop+0x200:hashed[a[0]].update(bytes(uc.mem_read(a[1],a[2])));ret=1
 elif address==stop+0x300:uc.mem_write(a[0],hashed[a[1]].digest());ret=1
 elif address not in handled:return
 else:
  name=handled[address]
  if name=='__Znwm':ret=alloc(a[0])
  elif name=='__ZdlPv':ret=0
  elif name=='_strlen':ret=len(cstr(a[0]))
  elif '7reserveEm' in name:setstring(a[0],getstring(a[0]))
  elif '6appendEPKcm' in name:setstring(a[0],getstring(a[0])+bytes(uc.mem_read(a[1],a[2])))
  elif '7replaceEmmPKcm' in name:
   text=getstring(a[0]);setstring(a[0],text[:a[1]]+bytes(uc.mem_read(a[3],a[4]))+text[a[1]+a[2]:])
  elif name in ['_sprintf','_snprintf']:
   fmt=cstr(a[1] if name=='_sprintf' else a[2]).decode();tokens=list(re.finditer(r'%(?:[0-9]*)(?:l)?[sdux]',fmt));sp=uc.reg_read(UC_ARM64_REG_SP);args=[]
   for i,t in enumerate(tokens):
    raw=struct.unpack('<Q',uc.mem_read(sp+8*i,8))[0];args.append(cstr(raw).decode() if t.group().endswith('s') else raw)
   result=(fmt.replace('%lu','%d')%tuple(args)).encode();cap=len(result)+1 if name=='_sprintf' else a[1];uc.mem_write(a[0],result[:cap-1]+b'\0');ret=len(result)
  else:return
 uc.reg_write(UC_ARM64_REG_X0,ret);uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
u.hook_add(UC_HOOK_CODE,native_hook)

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from unicorn.arm64_const import UC_ARM64_REG_X5,UC_ARM64_REG_X6,UC_ARM64_REG_X7
extra={};cipher={};sent=[]
for address,name in list(stubs.items()):
 if name.startswith('_wolfSSL_EVP_') or name=='_sendto':extra[address]=name;del stubs[address]
for name,address in ex.items():
 if 'tera_desc_get_buffer_size' in name or 'tera_desc_copy_buffer' in name:extra[address]=name

def packet_hook(uc,address,size,_):
 if address not in extra:return
 a=[uc.reg_read(r) for r in [UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3,UC_ARM64_REG_X4,UC_ARM64_REG_X5,UC_ARM64_REG_X6,UC_ARM64_REG_X7]];name=extra[address];ret=1
 if 'tera_desc_get_buffer_size' in name:uc.mem_write(a[1],struct.pack('<I',packet_length));ret=0
 elif 'tera_desc_copy_buffer' in name:uc.mem_write(a[0],bytes(uc.mem_read(a[1],a[2])));ret=a[1]+a[2]
 elif name=='_sendto':sent.append(bytes(uc.mem_read(a[1],a[2])));ret=a[2]
 elif name=='_wolfSSL_EVP_CIPHER_CTX_new':ret=data+0x9000
 elif name=='_wolfSSL_EVP_aes_256_gcm':ret=data+0x9100
 elif name=='_wolfSSL_EVP_EncryptInit_ex':
  if a[3]:cipher['key']=bytes(uc.mem_read(a[3],32));cipher['nonce']=bytes(uc.mem_read(a[4],12))
 elif name=='_wolfSSL_EVP_CipherUpdate':
  plain=bytes(uc.mem_read(a[3],a[4]))
  if not a[1]:cipher['aad']=plain;uc.mem_write(a[2],struct.pack('<I',0))
  else:
   cipher['plaintext']=plain;packed=AESGCM(cipher['key']).encrypt(cipher['nonce'],plain,cipher['aad']);cipher['tag']=packed[-16:];uc.mem_write(a[1],packed[:-16]);uc.mem_write(a[2],struct.pack('<I',len(plain)))
 elif name=='_wolfSSL_EVP_CipherFinal':uc.mem_write(a[2],struct.pack('<I',0))
 elif name=='_wolfSSL_EVP_CIPHER_CTX_ctrl':assert a[1:3]==[16,16];uc.mem_write(a[3],cipher['tag'])
 elif name=='_wolfSSL_EVP_CIPHER_CTX_free':ret=0
 else:raise RuntimeError(name)
 uc.reg_write(UC_ARM64_REG_X0,ret);uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
u.hook_add(UC_HOOK_CODE,packet_hook)
ctx=data+0x3000;desc=data+0x1000;crypto=data+0x5000;count=data+0x6000;buffer=data+0x7000;fixtures=[]
for payload_length in [11,12,13,14,27,28,29,30,139,140,141,142]:
 payload=bytes(i%256 for i in range(payload_length));packet_length=34+len(payload);sent.clear();cipher.clear()
 u.mem_write(ctx,b'\0'*0x2000);u.mem_write(desc,b'\0'*128);u.mem_write(crypto,b'\0'*256);u.mem_write(desc+4,b'\1');u.mem_write(desc+0x1e,struct.pack('<Q',buffer));u.mem_write(buffer,b'\0'*34+payload)
 u.mem_write(ctx+0x30,struct.pack('<I',0));u.mem_write(ctx+0x34,struct.pack('<I',1));u.mem_write(ctx+0x74,struct.pack('<I',1));u.mem_write(ctx+0x78,struct.pack('<Q',crypto))
 key=bytes(range(32));salt=0x11223344;spi=0x12345678;sequence=7;iv=(0x1234567,0x89abcdef)
 u.mem_write(crypto,b'\1');u.mem_write(crypto+8,struct.pack('<I',salt));u.mem_write(crypto+12,key);u.mem_write(crypto+0x64,struct.pack('<IIII',spi,sequence,*iv))
 symbol=next(n for n in ex if n=='_tera_vgmac_copy_encrypt_and_send_desc');result=call(symbol,[ctx,desc,0,count]);assert result==0,hex(result);assert len(sent)==1
 packet=sent[0];assert packet[:16]==struct.pack('>IIII',spi,sequence,*iv)
 assert cipher['nonce']==struct.pack('>III',salt,*iv);assert cipher['aad']==packet[:8]
 decrypted=AESGCM(key).decrypt(cipher['nonce'],packet[16:],packet[:8]);assert decrypted==cipher['plaintext'];assert decrypted[:len(payload)]==payload
 fixtures.append(dict(payload=payload.hex(),key=key.hex(),salt=salt,spi=spi,sequence=sequence,iv=struct.pack('>II',*iv).hex(),nonce=cipher['nonce'].hex(),aad=cipher['aad'].hex(),plaintext=decrypted.hex(),packet=packet.hex(),next_state=list(struct.unpack('<III',u.mem_read(crypto+0x68,12)))))
(root/'rust/tests/fixtures/arm64-data-encryption.json').write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original ARM64 packet assembly executes; descriptor helpers, socket send and wolfSSL EVP AES-GCM are intercepted. Cryptography AESGCM supplies ciphertext; native padding, AAD, nonce, header and next state are captured.',fixtures=fixtures),indent=2)+'\n')
print('Generated',len(fixtures),'ARM64 encrypted data packet fixtures')
