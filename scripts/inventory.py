from pathlib import Path
import struct,json,plistlib,hashlib
root=Path(__file__).resolve().parents[1]; app=next((root/'extracted').rglob('PCoIPClient.app')); out=root/'analysis'; (out/'slices').mkdir(exist_ok=True)
info=plistlib.loads((app/'Contents/Info.plist').read_bytes()); print({k:info.get(k) for k in ['CFBundleShortVersionString','CFBundleVersion','CFBundleExecutable']})
records=[]
for p in app.rglob('*'):
 if not p.is_file() or p.is_symlink(): continue
 b=p.read_bytes()
 if b[:4]!=b'\xca\xfe\xba\xbe': continue
 archs=[]
 for i in range(struct.unpack_from('>I',b,4)[0]):
  cpu,sub,offset,size,align=struct.unpack_from('>IIIII',b,8+20*i); name={0x1000007:'x86_64',0x100000c:'arm64'}.get(cpu,hex(cpu)); s=b[offset:offset+size]; symbols=[]; deps=[]
  if s[:4]==b'\xcf\xfa\xed\xfe':
   n=struct.unpack_from('<I',s,16)[0]; pos=32
   for j in range(n):
    cmd,cs=struct.unpack_from('<II',s,pos)
    if cmd in [0xc,0x80000018,0x8000001f,0x80000023]:
     no=struct.unpack_from('<I',s,pos+8)[0]; deps.append(s[pos+no:pos+cs].split(b'\0')[0].decode(errors='replace'))
    if cmd==2:
     so,ns,st,sz=struct.unpack_from('<IIII',s,pos+8)
     for k in range(ns):
      ix,typ,sect,desc,value=struct.unpack_from('<IBBHQ',s,so+16*k)
      if ix and ix<sz:
       nm=s[st+ix:s.find(b'\0',st+ix,st+sz)].decode(errors='replace'); symbols.append({'name':nm,'address':hex(value),'type':typ,'section':sect})
    pos+=cs
  archs.append({'architecture':name,'bytes':size,'dependencies':deps,'symbols':len(symbols)})
  if p.name in ['PCoIPClient','PCoIPCore','BrokerClient'] or 'pcoip_vchan' in p.name:
   target=out/'slices'/f'{p.name}.{name}'; target.write_bytes(s); (out/f'{p.name}.{name}.symbols.json').write_text(json.dumps(symbols,indent=2))
 records.append({'path':str(p.relative_to(app)),'sha256':hashlib.sha256(b).hexdigest(),'architectures':archs})
(out/'inventory.json').write_text(json.dumps({'app_info':info,'binaries':records},indent=2,default=str))
print('Mach-O binaries:',len(records))
for r in records:
 if '/MacOS/' in r['path'] or 'vchan' in r['path']: print(r['path'],r['architectures'])
