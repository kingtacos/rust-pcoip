"""Inspect a cross-built Mach-O and verify its embedded CodeDirectory page hashes.
This is structural verification, not a macOS execution or Gatekeeper test.
"""
import struct,hashlib,json
from pathlib import Path
root=Path(__file__).resolve().parents[1];path=root/'rust/target/aarch64-apple-darwin/release/pcoip-rs';binary=path.read_bytes();position=32
assert struct.unpack_from('<II',binary)==(0xfeedfacf,0x100000c)
result={'architecture':'arm64','sha256':hashlib.sha256(binary).hexdigest(),'bytes':len(binary),'dylibs':[],'scope':'Mach-O structure and ad hoc signature page hashes only; macOS execution not performed'}
for _ in range(struct.unpack_from('<I',binary,16)[0]):
 command,size=struct.unpack_from('<II',binary,position)
 if command in [12,0x80000018,0x8000001f,0x80000023]:
  offset=struct.unpack_from('<I',binary,position+8)[0];result['dylibs'].append(binary[position+offset:position+size].split(b'\0')[0].decode())
 if command==0x32:
  platform,minimum,sdk=struct.unpack_from('<III',binary,position+8)
  result.update(platform=platform,minimum_macos=f'{minimum>>16}.{minimum>>8&255}.{minimum&255}',sdk=f'{sdk>>16}.{sdk>>8&255}.{sdk&255}')
 if command==0x1d:
  offset,length=struct.unpack_from('<II',binary,position+8);signature=binary[offset:offset+length];magic,blob_length,count=struct.unpack_from('>III',signature)
  assert magic==0xfade0cc0 and blob_length<=length
  directories=[]
  for index in range(count):
   kind,blob_offset=struct.unpack_from('>II',signature,12+8*index)
   if kind not in [0,0x1000,0x1001,0x1002,0x1003,0x1004,0x1005]:continue
   directory=signature[blob_offset:];magic,size,version,flags,hash_offset,identifier_offset,special_slots,code_slots,code_limit=struct.unpack_from('>9I',directory)
   assert magic==0xfade0c02 and size<=len(directory)
   hash_size,hash_type,_,page_log=struct.unpack_from('4B',directory,36);page_size=1<<page_log
   assert code_slots==(code_limit+page_size-1)//page_size
   for page in range(code_slots):
    data=binary[page*page_size:min((page+1)*page_size,code_limit)]
    digest=hashlib.sha1(data).digest() if hash_type==1 else hashlib.sha256(data).digest()
    assert directory[hash_offset+page*hash_size:hash_offset+(page+1)*hash_size]==digest[:hash_size]
   directories.append({'ad_hoc':bool(flags&2),'page_hashes_verified':code_slots,'hash_type':hash_type})
  result['code_directories']=directories
 position+=size
assert result['platform']==1 and result['code_directories']
assert all(d['ad_hoc'] for d in result['code_directories'])
assert all(name.startswith(('/usr/lib/','/System/Library/')) for name in result['dylibs'])
(root/'analysis/macos-binary-inspection.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
