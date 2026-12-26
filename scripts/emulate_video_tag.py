"""Original ARM64 data_recv tag extraction; queue primitive only is stubbed."""
from pathlib import Path
loader = (Path(__file__).parent / 'emulate_data_header.py').read_text().split('from unicorn.arm64_const import UC_ARM64_REG_X4')[0]
loader = loader.replace("elif 'mTERA_EVENT_LOG_MESSAGE' in name:", "elif 'pcoip_data_queue_get' in name:uc.mem_write(x1,struct.pack('<Q',data+0x6000));uc.reg_write(UC_ARM64_REG_X0,0)\n elif 'mTERA_EVENT_LOG_MESSAGE' in name:")
exec(compile(loader, 'video_tag_loader', 'exec'))
queue_name=next(n for n in ex if 'pcoip_data_queue_get' in n)
stubs[ex[queue_name]]=queue_name
u.mem_write(0x6a7d78,b'\1')
u.mem_write(0x6a7d70,struct.pack('<Q',data+0x8000))
fixtures=[]
for high,low,size in [(0x8023fe00,0x00808002,3),(0xff654321,0xabcdef01,1024),(0x80000000,0,1)]:
 desc=data+0x6000;u.mem_write(desc,b'\0'*0x50);u.mem_write(desc,struct.pack('<III',high,low,size));u.mem_write(desc+0x1e,struct.pack('<Q',data+0x9000))
 result=call('_tera_pcoip_data_recv',[2,data+0x100,data+0x108,data+0x110]);assert result==0
 tag=struct.unpack('<Q',bytes(u.mem_read(data+0x110,8)))[0]
 assert tag==((high & 0xffffff)<<32)|low
 fixtures.append(dict(descriptor_words=[high,low],size=size,tag_hex=f'{tag:014x}'))
(root/'rust/tests/fixtures/arm64-video-tag.json').write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original ARM64 data_recv executes descriptor extraction; data queue primitive stubbed',fixtures=fixtures),indent=2)+'\n')
print('Generated',len(fixtures),'original ARM64 video tag fixtures')
