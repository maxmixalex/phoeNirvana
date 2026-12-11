#!/usr/bin/env python3
"""Read original6.4 RAM/allocator bindings and run its unmodified sizing chain.

The component uses the actual original-CX controller values observed by an
ordinary document probe. Flat RAM/MMIO values do not qualify a modern boot.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from verify_cx64_original_baseline import pin,require
RAW_SHA='e8c33d0dc1e2dd50ccba548122c2a90a2eff3c176b88220222e475d9a54abbe6'
CM_SHA='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
CX19_SHA='f5eda59421c0fbdb18dedb4bdeed3285cd6afe5dd093fd3ef0c1d2c4c0b7833c'
BASE=0x10000000
RANGES=dict(RAM_MiB=(0x100faef4,0x100faf28),usable_RAM=(0x100faf50,0x100faf7c),
    MMU_initialization=(0x100fb014,0x100fb374),controller_dispatch=(0x10012698,0x100126e0),
    ASIC_dispatch=(0x10074fcc,0x10075030),allocator=(0x101b7718,0x101b7c70))
POOLS=[0x1131bc28,0x1131bc80,0x1131bcd8,0x1131bd30,0x1131bd88]


def component(raw,config,asic):
    from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
    from unicorn.arm_const import UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_R0,UC_ARM_REG_CPSR
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.mem_map(BASE,64<<20);u.mem_write(BASE,raw)
    for a in (0x8fff0000,0x900a0000):u.mem_map(a,4096)
    u.mem_write(0x8fff000c,struct.pack('<I',config));u.mem_write(0x900a0000,struct.pack('<I',asic))
    reads=[];writes=[]
    def read(uc,access,a,n,v,data):
        if a>=0x80000000:
            require(a in(0x8fff000c,0x900a0000) and n==4,'unexpected original sizing MMIO read')
            reads.append(dict(address=a,bytes=n))
    def write(uc,access,a,n,v,data):
        require((0x13ffe000-8192<=a and a+n<=0x13ffe000) or
                (0x113d13b4<=a and a+n<=0x113d13bc) or
                (a==0x113f3400 and n==4),'unexpected sizing-chain state write')
        if a<0x13ffc000:writes.append(dict(address=a,bytes=n,value=v))
    u.hook_add(UC_HOOK_MEM_READ,read);u.hook_add(UC_HOOK_MEM_WRITE,write)
    out={}
    for name,entry in [('RAM_MiB',0x100faef4),('usable_RAM_bytes',0x100faf50)]:
        u.reg_write(UC_ARM_REG_CPSR,0xd3);u.reg_write(UC_ARM_REG_SP,0x13ffe000);u.reg_write(UC_ARM_REG_LR,0x13fff000)
        u.emu_start(entry,0x13fff000,count=10000);out[name]=u.reg_read(UC_ARM_REG_R0)
    require(out==dict(RAM_MiB=64,usable_RAM_bytes=0x3ef0000),'original sizing result differs')
    require(any(x['address']==0x8fff000c for x in reads),'native sizing did not consume controller')
    out.update(actual_original_ARM_instructions=True,flat_RAM_fixture=True,MMIO_reads=reads,nonstack_writes=writes,
        synthetic_call_context=True,guest_OS_boot_executed=False,device_behavior_qualified=False)
    return out


def audit(raw_path,cm_path,cx19_path,live_result):
    raw=Path(raw_path).read_bytes();cm=Path(cm_path).read_bytes();cx=Path(cx19_path).read_bytes()
    require(hashlib.sha256(raw).hexdigest()==RAW_SHA and len(raw)==20749356,'wrong original6.4 raw')
    require(hashlib.sha256(cm).hexdigest()==CM_SHA and hashlib.sha256(cx).hexdigest()==CX19_SHA,'wrong retained comparison')
    live=json.loads(Path(live_result).read_text());require(live['passed'] and live['actual_ordinary_task_guard_passed'],'ordinary CX observations absent')
    report=live['actual_RAM_stack_report'];require(report['calculated_RAM_MiB']==64 and report['ASIC_ID']==0x101,'wrong actual CX controller')
    w=lambda b,a:struct.unpack_from('<I',b,a-BASE)[0]
    # These literal/branch bindings directly establish the chain and its ABI.
    expected={0x100126bc:0xe513cff3,0x100126dc:0x8fff0fff,0x10075000:0x900a0000,
        0x1007502c:0x202,0x100faf24:0x113f3400,0x100fb35c:BASE,
        0x10002624:0x10af7ccc,0x10002628:0x10af7cd8,
        0x10002710:0x113ca000,0x10002714:0x20ac,
        0x101b7c14:0x1131bbd8,0x1042ae90:0x114f8668}
    for a,value in expected.items():require(w(raw,a)==value,'original binding changed: '+hex(a))
    ranges=[]
    for name,(lo,hi)in RANGES.items():
        block=raw[lo-BASE:hi-BASE];samecx=block==cx[lo-BASE:hi-BASE]
        require(samecx,'CX historical sizing path differs from original: '+name)
        ranges.append(dict(name=name,start=lo,bytes=hi-lo,sha256=hashlib.sha256(block).hexdigest(),
            CX19_equal_to_original=True,CM24_equal_to_original=block==cm[lo-BASE:hi-BASE]))
    pools=[dict(address=a,original_bytes=w(raw,a),CX19_bytes=w(cx,a),CM24_bytes=w(cm,a))for a in POOLS]
    require(all(x['original_bytes']==x['CX19_bytes']for x in pools),'CX19 reduced native pools')
    return dict(schema='cx64-original64-memory-initialization-audit/1',passed=True,observer=pin(__file__),
        original6_4=pin(raw_path),CM24_comparison=pin(cm_path),CX19_readonly_comparison=pin(cx19_path),
        actual_CX_controller_observation=pin(live_result),native_sizing_component=component(raw,report['memctl_config'],report['ASIC_ID']),
        exact_bindings=[dict(address=a,value=v)for a,v in expected.items()],original_code_ranges=ranges,
        startup_chain=['1042ae90 first-free literal →1042af38 r0→10a4cfc4 Nucleus initialization',
            '10002678 stores first-free at113cc0ac; ordinary initializer task calls constructor10002630',
            '10002630 loads first-free→1002bac8→100fb014 MMU construction→100faef4 RAM MiB',
            '100faef4→10012698 ASIC-specific controller sizing;ASIC101 chooses100126b8/8fff000c',
            '1002bb08 forwards first-free to101b7718;100faf50 supplies dynamic usable RAM'],
        controller_formula='4 MiB << ((memctl_config & 7) + ((memctl_config >> 3) & 7)); cached clamp127MiB',
        actual_config=report['memctl_config'],actual_ASIC=report['ASIC_ID'],derived_RAM_end=0x14000000,
        derived_native_usable_end=0x13ef0000,allocator_first_five_pools=pools,
        original_pool_total=sum(x['original_bytes']for x in pools),CM24_pool_total=sum(x['CM24_bytes']for x in pools),
        original_allocator_large_RAM_branch=dict(instruction=0x101b7bd4,threshold_bytes=0x2100000,
            actual_usable_bytes=0x3ef0000,takes_large_branch=True),
        CX19_guest_executed=False,modern_allocator_objects_observed=False,modern_malloc_qualified=False,
        ordinary_modern_Launcher_executed=False,OS64_runtime_qualified=False,physical_execution=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in('raw','cm','cx19','live-result','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=audit(a.raw,a.cm,a.cx19,a.live_result);a.output.write_text(json.dumps(r,indent=2)+'\n')
    print(json.dumps(dict(passed=r['passed'],native=r['native_sizing_component'],pools=r['original_pool_total'])))
if __name__=='__main__':main()
