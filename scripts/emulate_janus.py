"""Execute the original ARM64 Janus identity parser; base64/libc are intercepted."""
from pathlib import Path
import base64,json,struct
exec((Path(__file__).with_name('emulate_mutual_kdf.py')).read_text().split('import base64')[0])
from unicorn.arm64_const import UC_ARM64_REG_X4
u.mem_write(0x59d3a0,struct.pack('<Q',data+0x9000))
stubs[0x47b28]='base64'
def identity_hook(uc,address,size,_):
 if address not in stubs or stubs[address] not in ['_strlen','_strncmp','base64']:return
 name=stubs.pop(address)
 a=[uc.reg_read(r) for r in [UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2,UC_ARM64_REG_X3]]
 def cstr(pointer):
  out=bytearray()
  while True:
   v=bytes(uc.mem_read(pointer+len(out),1))
   if v==b'\0':return bytes(out)
   out.extend(v)
 if name=='_strlen':ret=len(cstr(a[0]))
 elif name=='_strncmp':ret=int(cstr(a[0])[:a[2]]!=cstr(a[1])[:a[2]])
 else:
  try:
   value=base64.b64decode(bytes(uc.mem_read(a[0],a[1])),validate=True)
   if len(value)>a[3]:raise ValueError()
   uc.mem_write(a[2],value);ret=0
  except Exception:ret=0xfffffe0b
 uc.reg_write(UC_ARM64_REG_X0,ret);uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30));stubs[address]=name
# Replace hook order: the generic hook must not process these functions.
u.hook_del(next(iter([]),0)) if False else None
# Existing generic hook looks up the same map first, so maintain a separate intercepted map.
handled={a:n for a,n in stubs.items() if n in ['_strlen','_strncmp','base64']}
for a in handled:del stubs[a]
def hook2(uc,address,size,userdata):
 if address in handled:
  stubs[address]=handled[address];identity_hook(uc,address,size,userdata);del stubs[address]
u.hook_add(UC_HOOK_CODE,hook2)
fixtures=[]
for version,flags in [('1',0x5a81),('1',0),('2',3)]:
 first=bytes(range(32))+bytes([flags&255]);second=bytes(range(32,64))+bytes([flags>>8]);sid=bytes(range(8))
 tag='SCS'+version+base64.b64encode(first).decode()+base64.b64encode(second).decode()+base64.b64encode(sid).decode()
 u.mem_write(data,tag.encode()+b'\0');u.mem_write(data+0x1000,b'\0'*64)
 name=next(n for n in ex if 'parse_janus_session_tag' in n)
 ret=call(name,[data,data+0x1000,data+0x1010,data+0x1040])&0xffffffff
 fixtures.append(dict(tag=tag,status=ret,session_id=bytes(u.mem_read(data+0x1000,8)).hex(),scramble=bytes(u.mem_read(data+0x1010,32)).hex(),flags=struct.unpack('<H',u.mem_read(data+0x1040,2))[0]))
out=root/'rust/tests/fixtures/arm64-janus.json';out.write_text(json.dumps(dict(fixtures=fixtures),indent=2)+'\n');print(out)
