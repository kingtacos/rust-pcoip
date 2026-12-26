"""Execute the original native endpoint generator with bounded synthetic host facts.

Only host APIs, memory management and logging are stubbed. The native generator,
version population and protobuf serializer execute original ARM64 instructions.
No application launch, network, credentials or real device identifiers involved.
"""
from pathlib import Path
import json, struct, hashlib
fixture_scope = __doc__.strip()
root = Path(__file__).resolve().parents[1]
setup = (root/'scripts/emulate_mutual_kdf.py').read_text().split('import base64')[0]
exec(setup.replace('root=Path(__file__).resolve().parents[1]', 'root=Path('+repr(str(root))+')'))
# Resolve chained pointers in protobuf initializer templates as the Mach-O loader does.
for section_name,section_address,section_size,flags,_,_ in sections:
    if section_name not in ['__const','__data']:continue
    for offset in range(0,section_size-7,8):
        address=section_address+offset
        raw=struct.unpack('<Q',u.mem_read(address,8))[0]
        target=raw&0xfffffffff
        if raw>>48 and 0x5a4fc0<=target<=0x5a5400:
            u.mem_write(address,struct.pack('<Q',target))
u.mem_write(0x59d3a0, struct.pack('<Q', data+0x9000))
u.mem_write(data+0x9000, struct.pack('<Q', 0x123456789abcdef))
for descriptor in [0x5a5308,0x5a4fc0,0x5a5120,0x5a51e8,0x5a5068]:
    for off in [8,16,24,32,56,64,80,88]:
        raw=struct.unpack('<Q',u.mem_read(descriptor+off,8))[0]
        if raw>>48: u.mem_write(descriptor+off,struct.pack('<Q',raw&0xfffffffff))
    n=struct.unpack('<I',u.mem_read(descriptor+48,4))[0]
    fields=struct.unpack('<Q',u.mem_read(descriptor+56,8))[0]
    for index in range(n):
        for off in [0,32,40,56,64]:
            raw=struct.unpack('<Q',u.mem_read(fields+72*index+off,8))[0]
            if raw>>48: u.mem_write(fields+72*index+off,struct.pack('<Q',raw&0xfffffffff))
u.mem_map(0x40000000,0x100000); allocation=0x40000000
handled={address:name for address,name in stubs.items() if name in ['_strlen','_strncpy','_sprintf']}
for name in ['__Z19tera_rtos_mem_allocj','__Z18tera_rtos_mem_freePv','_tera_util_get_operating_system_desc','_tera_util_number_processors','_tera_util_get_physical_memory']:
    handled[ex[name]]=name
handled[ex['__Z37tera_mgmt_pcoip_ea_dump_protobuf_blobP28sTERA_ENDPOINT_ADVERTISEMENTPKc8EventCat']]='logging-dump'
for address in handled: stubs.pop(address,None)
os_description='27.0 FIXTURE (macOS)'; cores=8; free_memory_mib=512

def ctext(pointer):
    value=bytearray()
    for index in range(512):
        byte=u.mem_read(pointer+index,1)[0]
        if byte==0:return bytes(value)
        value.append(byte)
    raise RuntimeError('unbounded synthetic string')

def extras(uc,address,size,_):
    global allocation
    if address not in handled:return
    name=handled[address]; a=[uc.reg_read(r) for r in [UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2]];ret=0
    if name=='__Z19tera_rtos_mem_allocj':
        ret=allocation;allocation+=(a[0]+15)&~15
        if allocation>=0x40100000:raise RuntimeError('allocation bound')
        uc.mem_write(ret,b'\0'*a[0])
    elif name in ['__Z18tera_rtos_mem_freePv','logging-dump']:pass
    elif name=='_strlen':ret=len(ctext(a[0]))
    elif name=='_strncpy':
        value=ctext(a[1])[:a[2]];uc.mem_write(a[0],value+b'\0'*(a[2]-len(value)));ret=a[0]
    elif name=='_sprintf':
        assert ctext(a[1])==b'SoftPCoIP CPU-ID = 0x%08x'
        value=struct.unpack('<Q',uc.mem_read(uc.reg_read(UC_ARM64_REG_SP),8))[0]
        text=f'SoftPCoIP CPU-ID = 0x{value:08x}'.encode();uc.mem_write(a[0],text+b'\0');ret=len(text)
    elif name=='_tera_util_get_operating_system_desc':
        value=os_description.encode()+b'\0';assert len(value)<=a[1];uc.mem_write(a[0],value);ret=1
    elif name=='_tera_util_number_processors':ret=cores
    elif name=='_tera_util_get_physical_memory':ret=free_memory_mib
    else:raise RuntimeError('unknown synthetic API')
    uc.reg_write(UC_ARM64_REG_X0,ret);uc.reg_write(UC_ARM64_REG_PC,uc.reg_read(UC_ARM64_REG_X30))
u.hook_add(UC_HOOK_CODE,extras)
u.mem_write(0x732ca8,b'\1');u.mem_write(0x7e88d4,struct.pack('<I',0x3a00))
output=data+0x5000
try:
    call('__Z41tera_mgmt_pcoip_ea_generate_protobuf_blobP28sTERA_ENDPOINT_ADVERTISEMENT',[output])
except Exception:
    print('Native execution stopped at',hex(u.reg_read(UC_ARM64_REG_PC)),[hex(u.reg_read(r)) for r in [UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2]],flush=True)
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    if u.reg_read(UC_ARM64_REG_PC)>=16:
        for instruction in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(bytes(u.mem_read(u.reg_read(UC_ARM64_REG_PC)-16,40)),u.reg_read(UC_ARM64_REG_PC)-16):print(instruction.address,instruction.mnemonic,instruction.op_str)
    raise
length=struct.unpack('<I',u.mem_read(output+1000,4))[0]
assert 0<length<=1000
report={'binary_sha256':hashlib.sha256(b).hexdigest(),'scope':fixture_scope, 'os_description':os_description,'cores':cores,'free_memory_mib':free_memory_mib,'hex':bytes(u.mem_read(output,length)).hex()}
path=root/'work/local-macos/client-profile/native-endpoint-fixture.json';path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(report,indent=2)+'\n')
print('Native endpoint generator fixture:',length,'bytes; synthetic host inputs only')
