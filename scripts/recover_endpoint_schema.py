"""Read protobuf-c descriptors from original Mach-O (including chained pointers)."""
from pathlib import Path
import struct,json
root=Path(__file__).resolve().parents[1];b=(root/'analysis/slices/PCoIPCore.arm64').read_bytes();p=32;segs=[]
for _ in range(struct.unpack_from('<I',b,16)[0]):
 c,n=struct.unpack_from('<II',b,p)
 if c==0x19:segs.append(struct.unpack_from('<QQQQ',b,p+24))
 p+=n
def read(a,n):
 a&=0xfffffffff
 for va,vs,fo,fs in segs:
  if va<=a and a+n<=va+fs:return b[fo+a-va:fo+a-va+n]
 raise ValueError(hex(a))
def string(a):return read(a,200).split(b'\0')[0].decode()
messages=[];enums=[]
for a in [0x5a5308,0x5a4fc0,0x5a5120,0x5a51e8,0x5a5068]:
 raw=read(a,72);name=struct.unpack_from('<Q',raw,8)[0];nf=struct.unpack_from('<I',raw,48)[0];fp=struct.unpack_from('<Q',raw,56)[0]&0xfffffffff;fields=[]
 for i in range(nf):
  raw=read(fp+72*i,72);np,ident,label,typ,qoff,off=struct.unpack_from('<QIIIII',raw);descriptor=struct.unpack_from('<Q',raw,32)[0]&0xfffffffff
  fields.append(dict(number=ident,name=string(np),label=label,type=typ,offset=off,quantifier_offset=qoff,descriptor=hex(descriptor)))
 messages.append(dict(address=hex(a),name=string(name),fields=fields))
for a in [0x5a5ea8,0x5a5f98,0x5a6150,0x5a63f8]:
 raw=read(a,64);name=struct.unpack_from('<Q',raw,8)[0];count=struct.unpack_from('<I',raw,40)[0];vp=struct.unpack_from('<Q',raw,48)[0]&0xfffffffff;values=[]
 for i in range(count):
  np,cp,value=struct.unpack('<QQi',read(vp+24*i,20));values.append(dict(name=string(np),value=value))
 enums.append(dict(address=hex(a),name=string(name),values=values))
output=root/'analysis/endpoint-protobuf-schema.json';output.write_text(json.dumps(dict(messages=messages,enums=enums),indent=2)+'\n');print(json.dumps(enums,indent=2))
