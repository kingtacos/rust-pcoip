"""Execute original ARM64 monotonic timespec-to-u32-milliseconds conversion."""
from pathlib import Path
loader=(Path(__file__).parent/'emulate_input.py').read_text().split('fixtures=[]')[0]
loader=loader.replace("elif 'tera_rtos_time_get' in name:uc.reg_write(UC_ARM64_REG_X0,0x12345678)","elif name=='fixture_clock':uc.mem_write(x1,struct.pack('<qq',seconds,nanoseconds));uc.reg_write(UC_ARM64_REG_X0,0)\n elif 'tera_rtos_time_get' in name:uc.reg_write(UC_ARM64_REG_X0,0x12345678)")
exec(compile(loader,'input_timestamp_loader','exec'))
name=next(n for n in ex if 'tera_rtos_time_get' in n)
stubs.pop(ex[name]);stubs[0x1ca9f4]='fixture_clock'
fixtures=[]
for seconds,nanoseconds in [(0,999999),(1,123456789),(4294967,296000000),(4294967,297000000),(86400,999999999)]:
 result=call(name,[])
 expected=(seconds*1000+nanoseconds//1000000)&0xffffffff
 assert result==expected
 fixtures.append(dict(seconds=seconds,nanoseconds=nanoseconds,timestamp=result))
(root/'rust/tests/fixtures/arm64-input-timestamp.json').write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original ARM64 tera_rtos_time_get conversion; internal monotonic clock call stubbed with timespec',fixtures=fixtures),indent=2)+'\n')
print('Generated',len(fixtures),'original ARM64 input timestamp fixtures')
