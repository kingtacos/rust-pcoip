"""Execute original ARM64 server KMP activation handling; callback absent."""
from pathlib import Path
loader=(Path(__file__).parent/'emulate_input.py').read_text().split('fixtures=[]')[0]
exec(compile(loader,'kmp_activation_loader','exec'))
u.mem_write(0x59d3a0,struct.pack('<Q',data+0x1f0000));u.mem_write(data+0x1f0000,b'\0'*8)
ex['fixture_activate']=0x1153bc
fixtures=[]
for value in [0,1,2,255,256,0xabcdef01]:
 ctx=data+0x1000;payload=data+0x100;u.mem_write(payload,b'\0\x0a\0\0'+struct.pack('>I',value));u.mem_write(ctx+0xaaa50,b'\0'*8)
 call('fixture_activate',[ctx,payload]);active=bytes(u.mem_read(ctx+0xaa81f,1))[0]
 assert active==value&255
 fixtures.append(dict(value=value,active_byte=active))
(root/'rust/tests/fixtures/arm64-kmp-activation.json').write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original ARM64 KMP activation function, no registered application callback; logging stubbed',fixtures=fixtures),indent=2)+'\n')
print('Generated',len(fixtures),'original ARM64 KMP activation fixtures')
