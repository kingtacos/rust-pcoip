"""Original ARM64 HDC subchannel mapping and SCP header serialization."""
from pathlib import Path
loader=(Path(__file__).parent/'emulate_input.py').read_text().split('fixtures=[]')[0]
loader=loader.replace("elif 'tera_rtos_time_get' in name:","elif 'tera_scp_data_send' in name:captured.append(dict(subchannel=x1,payload_hex=bytes(uc.mem_read(x2,uc.reg_read(UC_ARM64_REG_X3))).hex()));uc.mem_write(uc.reg_read(UC_ARM64_REG_X4),struct.pack('<I',uc.reg_read(UC_ARM64_REG_X3)));uc.reg_write(UC_ARM64_REG_X0,0)\n elif 'tera_rtos_time_get' in name:")
exec(compile(loader,'input_transport_loader','exec'))
from unicorn.arm64_const import UC_ARM64_REG_X4
scp=next(n for n in ex if 'tera_scp_data_send' in n);stubs[ex[scp]]=scp
u.mem_write(0x5f80e8,struct.pack('<H',1000));u.mem_write(0x5f7f10,struct.pack('<Q',data+0x80000))
captured=[];fixtures=[]
for subchannel in range(7):
 payload=bytes([0,10,0,1])+b'\0'*16;u.mem_write(data+0x100,payload)
 result=call('_tera_mgmt_hdc_send',[subchannel,data+0x100,len(payload),data+0x200]);assert result==0
 assert captured[-1]['subchannel']==subchannel
 header=data+0x300;u.mem_write(header,b'\xa5'*4)
 call('_scp_protocol_header_create',[subchannel,0,header])
 fixtures.append(dict(hdc_user=subchannel,scp_user=captured[-1]['subchannel'],header_hex=bytes(u.mem_read(header,4)).hex(),reserved_initial=0xa5))
(root/'rust/tests/fixtures/arm64-input-transport.json').write_text(json.dumps(dict(binary_sha256=hashlib.sha256(b).hexdigest(),method='Original ARM64 HDC send maps user and SCP header create serializes first three bytes; SCP data send primitive stubbed, fourth byte remains caller memory',fixtures=fixtures),indent=2)+'\n')
print('Generated',len(fixtures),'original ARM64 HDC/SCP fixtures')
