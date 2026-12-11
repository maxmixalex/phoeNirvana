#!/usr/bin/env python3
"""Read the exact stock3.1 snapshot107 device configuration; execute no guest.

Only the known PN0105 CM32 layout is supported. The full original code/data
prefix must match the preserved c4adaaf... image, and selected original MMU
section descriptors must verify each device/object address used below.
"""
from pathlib import Path
import argparse,gzip,hashlib,json,struct,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from build_si3_resident import RAW_SHA,pin
SNAPSHOT_SHA='f6aac676a6bdc3e24e9489e875dd13aaeab9a0121d74241470f1842ca965c0fa'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('snapshot','summary','raw','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    assert pin(a.snapshot)['sha256']==SNAPSHOT_SHA
    raw=a.raw.read_bytes();assert hashlib.sha256(raw).hexdigest()==RAW_SHA
    summary=json.loads(a.summary.read_text());assert summary['ram_mib']==32
    with gzip.open(a.snapshot,'rb') as f:
        header=f.read(1032);assert struct.unpack_from('<II',header)==(0xcafebee0,0x504e0105)
        tag=struct.unpack('<8I',f.read(32));assert tag==(0x44494e50,1,32,2,0x10000101,2,0x8c001cc4,0)
        nand=f.read(4232);assert struct.unpack_from('<BBHB3xI',nand)==(0xec,0xa1,2112,6,65536)
        dirty=nand[49:49+2048];assert all(x in (0,1) for x in dirty) and not any(dirty[1024:])
        f.seek(sum(dirty)*0x21000,1);cpu_offset=f.tell();cpu=f.read(204)
        assert struct.unpack_from('<I',cpu,60)[0]==summary['pc']
        f.read(4);ram_bytes=struct.unpack('<I',f.read(4))[0];assert ram_bytes==32*1024*1024
        memory_offset=f.tell();f.seek(0x80000,1);ram=f.read(ram_bytes);assert len(ram)==ram_bytes
        while f.read(65536):assert f.tell()<=256*1024*1024
        unpacked=f.tell()
    assert ram[:len(raw)]==raw
    def physical(address,n):
        assert 0x10000000<=address<=0x12000000-n
        return ram[address-0x10000000:address-0x10000000+n]
    def w(address):return struct.unpack('<I',physical(address,4))[0]
    mappings={}
    def checked(address,n):
        d=w((summary['ttbr']&~0x3fff)+(address>>20)*4)
        assert d&3==2 and (address&0xfffff)+n<=0x100000
        pa=(d&0xfff00000)|(address&0xfffff);assert pa==address
        mappings[hex(address)]=dict(descriptor=d,physical=pa)
        return physical(pa,n)
    def cw(address):return struct.unpack('<I',checked(address,4))[0]
    cache=cw(0x10b01730);prefix=cw(0x10b22c94);assert cache==0x101 and prefix==0x400000
    registry=cw(0x1037b074);assert registry==0x10b22cec
    fim=cw(registry);fim_raw=checked(fim,0x48)
    handle=struct.unpack_from('<I',fim_raw)[0];device=cw(handle);device_raw=checked(device,0x90)
    lower=struct.unpack_from('<I',fim_raw,4)[0];lower_raw=checked(lower,0x3c)
    ntm,bbm=struct.unpack_from('<II',lower_raw,4)
    ntm_raw=checked(ntm,0x4c);bbm_raw=checked(bbm,0x54)
    fml_registry=cw(0x1037c6bc);assert fml_registry==0x10b22cf0
    fml=cw(fml_registry);fml_raw=checked(fml,0x28)
    disk_handle=struct.unpack_from('<I',fml_raw)[0];disk_object=cw(disk_handle)
    disk_raw=checked(disk_object,0x98)
    disk_options=list(struct.unpack_from('<3I',disk_raw,0x78))+[struct.unpack_from('<H',disk_raw,0x84)[0]]
    assert disk_options==[1000,3000,1000,32]
    options=struct.unpack_from('<4I',device_raw,0x10)
    assert options==(0x8fff1000,prefix,0,0xffffffff)
    mmio_desc=w((summary['ttbr']&~0x3fff)+(options[0]>>20)*4)
    assert mmio_desc&3==2
    mmio_pa=(mmio_desc&0xfff00000)|(options[0]&0xfffff);assert mmio_pa==0x8fff1000
    report=dict(schema='phoe-si34-original31-device-configuration/1',hardware=False,
        snapshot=pin(a.snapshot),summary=pin(a.summary),raw=pin(a.raw),extractor=pin(Path(__file__)),
        layout=dict(version='0x504e0105',cpu_offset=cpu_offset,memory_offset=memory_offset,
            sdram_offset=memory_offset+0x80000,dirty_blocks=sum(dirty),decompressed_bytes=unpacked),
        original_image_prefix_exact_match=True,old_mmu=dict(control=summary['control'],ttbr=summary['ttbr'],
            selected_RAM_mappings=mappings,controller_section_descriptor=mmio_desc,
            controller_VA=options[0],controller_PA=mmio_pa),
        board_low24=cache,reserved_prefix_bytes=prefix,device_id=struct.unpack_from('<H',device_raw,0xc)[0],
        device_options=list(options),device_fixed_config_hex=device_raw[0xc:0x28].hex(),
        disk_options=disk_options,disk_options_offsets=[0x78,0x7c,0x80,0x84],
        objects=dict(fim=dict(address=fim,hex=fim_raw.hex()),handle=handle,
            device=dict(address=device,hex=device_raw.hex()),lower=dict(address=lower,hex=lower_raw.hex()),
            ntm=dict(address=ntm,hex=ntm_raw.hex()),bbm=dict(address=bbm,hex=bbm_raw.hex())),
        disk_objects=dict(fml=dict(address=fml,hex=fml_raw.hex()),handle=disk_handle,
            disk=dict(address=disk_object,hex=disk_raw.hex())),
        limits=['Read-only observation of a historical synthetic-media model snapshot, not physical hardware.',
            'Only fixed configuration values may seed a new probe; old handles, locks, heap and MMU state are not reused.',
            'Snapshot media was synthetic native-os31-v15; compatibility with post-reinstall media must be tested separately.'])
    (a.output/'CONFIG.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(prefix_bytes=prefix,controller_VA=hex(options[0]),controller_PA=hex(mmio_pa),
        original_image_prefix_exact_match=True,output=str(a.output))))

if __name__=='__main__':main()
