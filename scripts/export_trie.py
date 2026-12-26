"""Extract Mach-O export trie symbols from the previously extracted arm64 slices."""
import json,struct
from pathlib import Path
root=Path(__file__).resolve().parents[1]/'analysis'
for binary in ['PCoIPCore','BrokerClient','PCoIPClient']:
 b=(root/'slices'/f'{binary}.arm64').read_bytes(); p=32; export=None
 for _ in range(struct.unpack_from('<I',b,16)[0]):
  command,size=struct.unpack_from('<II',b,p)
  if command==0x80000022:export=struct.unpack_from('<II',b,p+40)
  if command==0x80000033:export=struct.unpack_from('<II',b,p+8)
  p+=size
 symbols=[]
 if export:
  data=b[export[0]:sum(export)]
  def uleb(p):
   v=shift=0
   while True:
    x=data[p];p+=1;v|=(x&127)<<shift
    if not x&128:return v,p
    shift+=7
  def walk(p,prefix):
   length,q=uleb(p);end=q+length
   if length:
    flags,a=uleb(q)
    if not flags&8:
     address,a=uleb(a);symbols.append(dict(name=prefix,address=hex(address),flags=flags))
   count=data[end];end+=1
   for _ in range(count):
    e=data.index(0,end);edge=data[end:e].decode();child,end=uleb(e+1);walk(child,prefix+edge)
  walk(0,'')
 (root/f'{binary}.arm64.exports.json').write_text(json.dumps(symbols,indent=2)+'\n')
 print(binary,len(symbols),'exports')
