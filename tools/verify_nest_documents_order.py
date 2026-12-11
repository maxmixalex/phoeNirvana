#!/usr/bin/env python3
"""Bounded startup-order component checks, never an accepted OS endpoint.

The optional native check executes the unchanged Documents initializer on an
exact failed ordinary endpoint copy. Separate explicit ABI fixtures exercise
the compiled project hooks and ARM/Thumb traversal; their OS calls are stubs.
No model is started and no source snapshot, media, or NAND is modified.
"""
import argparse,json,struct
from pathlib import Path
from build_si34_boot_recovery import load_module,START
from si34_cm24_return import pin,RAW_SHA

BASE,TASK,STACK,STOP=0x10000000,0x114aefbc,0x1800f000,0x19000000

def fixtures(module):
    import unicorn as uc
    import unicorn.arm_const as ar
    from build_si34_nest import load_module as load_nest
    meta,blob,s=load_module(module);nm,nb,ns=load_nest(meta['nest_module']['path'])
    assert meta['nest_post_documents'] and meta['nest_after_logger_start'] and s['pnbr_walk_root']&1
    assert nm['startup_uses_logger_pause']
    cases=[]
    names=('ordinary_sequence','readonly_resource_handle','soft_battery','hard_nest',
           'acquire_failure','release_failure','pause_failure','resume_failure','repeated',
           'wrong_magic','wrong_stage','incomplete','active_recovery','active_lease',
           'foreign_task','wrong_current','wrong_execute','masked_IRQ','wrong_mode',
           'no_ready2','no_ready16','missing_log_backing','unprepared_logger',
           'early_active_file','recovery_error','first_error','missing_documents')
    for name in names:
        u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        u.mem_map(BASE,0x2000000);u.mem_map(0x18000000,0x10000);u.mem_map(STOP,4096)
        u.mem_write(START,blob);u.mem_write(nm['module_start'],nb)
        retained=bytes((i*17+3)&255 for i in range(576));u.mem_write(0x116d3dc0,retained)
        rec=s['pnbr_cm24'];lease=rec+104;report=ns['pnnest_native_cm24']
        def put(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
        def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
        put(0x1149a060,TASK);put(0x1149a068,TASK);put(TASK+12,0x5441534b);put(TASK+0x5c,0x1002f474)
        calls=[];thumb=[False];late=[False];terminal=[None];walk_return=[None];walk_abi=[False];late_lease=[0]
        def ret(cpu,value):
            cpu.reg_write(ar.UC_ARM_REG_R0,value&0xffffffff)
            cpu.reg_write(ar.UC_ARM_REG_PC,cpu.reg_read(ar.UC_ARM_REG_LR))
        def hook(cpu,pc,size,unused):
            if pc==(s['pnbr_walk_root']&~1):
                thumb[0]=bool(cpu.reg_read(ar.UC_ARM_REG_CPSR)&32)
                walk_return[0]=(cpu.reg_read(ar.UC_ARM_REG_LR),cpu.reg_read(ar.UC_ARM_REG_SP),
                    [cpu.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))for i in range(4,12)])
            if walk_return[0] and pc==walk_return[0][0]:
                assert not(cpu.reg_read(ar.UC_ARM_REG_CPSR)&32)
                assert cpu.reg_read(ar.UC_ARM_REG_SP)==walk_return[0][1]
                assert [cpu.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))for i in range(4,12)]==walk_return[0][2]
                walk_abi[0]=True
            if pc in (s['pnbr_cm24_terminal'],ns['storage_stop']):
                terminal[0]='boot'if pc==s['pnbr_cm24_terminal']else'nest';cpu.emu_stop();return
            if pc==0x10429b58:ret(cpu,TASK+4 if late[0]and name=='foreign_task'else TASK);return
            if pc==0x10493b54:calls.append('original_filesystem_init');ret(cpu,0);return
            if pc==ns['pnlog_cm24_pause']:
                calls.append('pause_logger');assert late[0] and word(rec+4)==6 and not word(lease)
                ret(cpu,-5301 if name=='pause_failure'else 0);return
            if pc==s['pnns_cm24_acquire']:
                calls.append('acquire_late'if late[0]else'acquire_recovery');ptr=cpu.reg_read(ar.UC_ARM_REG_R0)
                if late[0]:
                    assert 'pause_logger'in calls and 0x18000000<=ptr<STACK;late_lease[0]=ptr
                else:assert ptr==lease
                if late[0]and name=='acquire_failure':ret(cpu,-5203);return
                put(ptr,1);put(ptr+4,TASK)
                put(ptr+68,int(name=='early_active_file'or(late[0]and name=='readonly_resource_handle')))
                ret(cpu,0);return
            if pc==s['pnns_cm24_release']:
                calls.append('release_late'if late[0]else'release_recovery');ptr=cpu.reg_read(ar.UC_ARM_REG_R0)
                assert ptr==(late_lease[0]if late[0]else lease)
                if late[0]and name=='release_failure':ret(cpu,-5208);return
                put(ptr,0);ret(cpu,0);return
            if pc==ns['pnlog_cm24_resume']:
                calls.append('resume_logger');assert not word(late_lease[0])
                ret(cpu,-5308 if name=='resume_failure'else 0);return
            if pc==s['recover']:
                assert not(cpu.reg_read(ar.UC_ARM_REG_CPSR)&32) and cpu.reg_read(ar.UC_ARM_REG_LR)&1
                calls.append('recover');ret(cpu,-5104 if name=='recovery_error'else 1);return
            if pc==s['first']:
                assert not(cpu.reg_read(ar.UC_ARM_REG_CPSR)&32) and cpu.reg_read(ar.UC_ARM_REG_LR)&1
                calls.append('first');ret(cpu,-3024 if name=='first_error'else 1);return
            if pc==ns['run']:
                calls.append('nest')
                assert word(late_lease[0])==1 and cpu.reg_read(ar.UC_ARM_REG_R0)==late_lease[0]
                assert cpu.reg_read(ar.UC_ARM_REG_R1)==1
                rc=-6101 if name=='missing_documents'else -6102 if name=='hard_nest'else 4 if name=='soft_battery'else 0
                put(report+4,1);put(report+52,rc);ret(cpu,rc);return
            if pc==s['pnnest_cm24_startup_result']:calls.append('classify')
            if pc==0x1002e1bc:
                calls.append('original_ui_control')
                assert cpu.reg_read(ar.UC_ARM_REG_R0)==0 and cpu.reg_read(ar.UC_ARM_REG_R1)==0x123abc
                assert calls[-3:]==['resume_logger','classify','original_ui_control'] and word(rec+4)==8
                ret(cpu,0x12345678);return
        u.hook_add(uc.UC_HOOK_CODE,hook)
        def call(address,cpsr=0x13,mode=0):
            terminal[0]=None
            u.reg_write(ar.UC_ARM_REG_CPSR,cpsr);u.reg_write(ar.UC_ARM_REG_SP,STACK);u.reg_write(ar.UC_ARM_REG_LR,STOP)
            u.reg_write(ar.UC_ARM_REG_R0,mode);u.reg_write(ar.UC_ARM_REG_R1,0x123abc)
            for i in range(4,12):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),0x5a000000+i)
            u.emu_start(address,STOP,count=100000,timeout=3000000)
            if terminal[0]:return None
            assert u.reg_read(ar.UC_ARM_REG_PC)==STOP and u.reg_read(ar.UC_ARM_REG_SP)==STACK
            assert all(u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==0x5a000000+i for i in range(4,12))
            return u.reg_read(ar.UC_ARM_REG_R0)
        early=call(s['pnbr_cm24_startup'])
        assert bytes(u.mem_read(0x116d3dc0,576))==retained
        if name in ('early_active_file','recovery_error','first_error'):
            assert terminal[0] and 'nest'not in calls and 'original_ui_control'not in calls
            if name!='early_active_file':assert walk_abi[0]
        else:
            assert early==0 and thumb[0] and walk_abi[0] and word(rec+4)==5 and word(rec+92)==1 and not word(lease)
            assert calls==['original_filesystem_init','acquire_recovery','recover','first','release_recovery']
            # Explicit later-startup state fixture; not a claimed replay of
            # original resource/log/task initialization or accepted endpoint.
            late[0]=True;put(0x11458c18,18);put(0x114fb63c,0x11800100);put(0x114fb640,1)
            if name!='missing_documents':u.mem_write(0x113cf3b4,b'/documents/\0')
            changes={'wrong_magic':(rec,0),'wrong_stage':(rec+4,4),'incomplete':(rec+92,0),
                'active_recovery':(rec+8,1),'active_lease':(lease,1),
                'wrong_current':(0x1149a060,TASK+4),'wrong_execute':(0x1149a068,TASK+4),
                'no_ready2':(0x11458c18,16),'no_ready16':(0x11458c18,2),
                'missing_log_backing':(0x114fb63c,0),'unprepared_logger':(0x114fb640,0)}
            if name in changes:put(*changes[name])
            value=call(s['pnbr_cm24_nest_before_ui'],0x93 if name=='masked_IRQ'else 0x13,1 if name=='wrong_mode'else 0)
            if name in names[9:23]:
                assert terminal[0]=='boot' and 'pause_logger'not in calls and 'original_ui_control'not in calls
            elif name in ('hard_nest','acquire_failure','release_failure','pause_failure','resume_failure','missing_documents'):
                assert terminal[0]=='nest' and 'original_ui_control'not in calls
                if name in ('pause_failure','acquire_failure'):assert 'nest'not in calls
                if name in ('hard_nest','missing_documents'):assert 'release_late'not in calls
                if name=='release_failure':assert 'resume_logger'not in calls
            else:
                assert value==0x12345678 and word(rec+4)==8 and word(rec+92)==1 and not word(late_lease[0])
                assert calls[-7:]==['pause_logger','acquire_late','nest','release_late','resume_logger','classify','original_ui_control']
                if name=='repeated':
                    before=list(calls);call(s['pnbr_cm24_nest_before_ui']);assert terminal[0]=='boot' and calls==before
        cases.append(dict(name=name,passed=True,events=calls,terminal=terminal[0],
                          Thumb_traversal_executed=thumb[0],walker_return_ABI_preserved=walk_abi[0],
                          returned_ABI_preserved=not terminal[0]))
    return dict(cases=cases,passed=True,OS_and_transfer_calls_are_explicit_fixtures=True,
                compiled_pause_lease_order_executed=True,original_native_FS_executed=False,
                ARM_Thumb_interworking=True)

def return_fixtures(module):
    import unicorn as uc
    import unicorn.arm_const as ar
    from build_si34_nest import load_module as load_nest
    bm,_,_=load_module(module);nm,blob,s=load_nest(bm['nest_module']['path']);rows=[]
    cases=(('document_still_open',0,0,False,True),('normal',0,0,False,False),
           ('low_continue',4,0x13ef,False,False),('low_cancel',4,0,False,False),
           ('space_continue',-6107,0x13ef,True,False),('memory_cancel',-6108,0,True,False),
           ('hard_io',-6102,0,False,False))
    for name,result,choice,admission,document in cases:
        u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        u.mem_map(BASE,0x2000000);u.mem_map(0x18000000,0x10000);u.mem_map(STOP,4096)
        u.mem_write(nm['module_start'],blob);events=[];held=[0];stopped=[False]
        def put(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
        def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
        report=s['pnnest_native_cm24']
        def ret(cpu,value):
            cpu.reg_write(ar.UC_ARM_REG_R0,value&0xffffffff)
            cpu.reg_write(ar.UC_ARM_REG_PC,cpu.reg_read(ar.UC_ARM_REG_LR))
        def hook(cpu,pc,size,unused):
            if pc==0x1004b704:ret(cpu,int(document));return
            if pc==0x10061c3c:ret(cpu,0);return
            if pc==s['storage_stop']:stopped[0]=True;cpu.emu_stop();return
            if pc==s['pnlog_cm24_pause']:events.append('pause');ret(cpu,0);return
            if pc==s['pnns_cm24_acquire']:
                events.append('acquire');held[0]=cpu.reg_read(ar.UC_ARM_REG_R0);put(held[0],1);ret(cpu,0);return
            if pc==s['run']:
                assert cpu.reg_read(ar.UC_ARM_REG_R1)==2 and cpu.reg_read(ar.UC_ARM_REG_R0)==held[0]
                events.append('outbound');put(report+4,2);put(report+52,result);put(report+76,int(admission));ret(cpu,result);return
            if pc==s['pnns_cm24_release']:
                events.append('release');assert cpu.reg_read(ar.UC_ARM_REG_R0)==held[0];put(held[0],0);ret(cpu,0);return
            if pc==s['pnlog_cm24_resume']:events.append('resume');assert not word(held[0]);ret(cpu,0);return
            if pc==0x10041044:
                events.append('choice');assert events[-3:]==['release','resume','choice'];ret(cpu,choice);return
        u.hook_add(uc.UC_HOOK_CODE,hook)
        u.reg_write(ar.UC_ARM_REG_CPSR,0x13);u.reg_write(ar.UC_ARM_REG_SP,STACK);u.reg_write(ar.UC_ARM_REG_LR,STOP)
        u.reg_write(ar.UC_ARM_REG_R0,0);u.reg_write(ar.UC_ARM_REG_R1,3)
        for i in range(4,12):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),0x5b000000+i)
        u.emu_start(s['pnnest_native_entry'],STOP,count=100000,timeout=3000000)
        if name=='hard_io':assert stopped[0] and events==['pause','acquire','outbound']
        else:
            assert not stopped[0] and u.reg_read(ar.UC_ARM_REG_PC)==STOP and u.reg_read(ar.UC_ARM_REG_SP)==STACK
            assert all(u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==0x5b000000+i for i in range(4,12))
            rc=struct.unpack('<i',struct.pack('<I',u.reg_read(ar.UC_ARM_REG_R0)))[0]
            expected=-6103 if document else 3 if name.endswith('cancel')else 0
            assert rc==expected and word(report+48)==int(not document and not name.endswith('cancel'))
            if document:assert not events
            else:assert events[:5]==['pause','acquire','outbound','release','resume']
        rows.append(dict(name=name,passed=True,events=events,stopped=stopped[0]))
    return dict(cases=rows,passed=True,original_UI_and_storage_are_explicit_fixtures=True)

def native_initializer(run,raw_path,caller):
    from read_si34_power_endpoint_v3 import read_endpoint
    from verify_si34_namespace_primitives import Machine
    raw_pin=pin(raw_path);assert raw_pin['sha256']==RAW_SHA
    ram,sram,provenance=read_endpoint(run);summary=json.loads(run.read_text())['summary']
    # This explicitly supplied project caller supplies only an unused, separately mapped
    # test region to the existing Machine. No caller code executes here.
    m=Machine(ram,sram,summary,raw_path.read_bytes(),caller)
    before=bytes(m.u.mem_read(0x113cf3b4,256));assert not before[0]
    m.call(0x10022c1c)
    after=bytes(m.u.mem_read(0x113cf3b4,256)).split(b'\0')[0]
    assert after==b'/documents/' and not any(0x10490000<=pc<0x104f0000 for pc in m.hits)
    assert pin(raw_path)==raw_pin
    return dict(run=pin(run),original=raw_pin,provenance=provenance,caller_region=pin(caller),
                calls=m.calls,before_empty=True,after_root=after.decode(),
                original_instructions_equal=True,original_FS_calls=0,substituted_native_returns=0,
                original_snapshot_modified=False,accepted_endpoint_created=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('module','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--run',type=Path);p.add_argument('--raw',type=Path)
    p.add_argument('--namespace-elf',type=Path,help='Existing project namespace component caller, used only to initialize its bounded test region')
    a=p.parse_args();assert bool(a.run)==bool(a.raw)==bool(a.namespace_elf) and not a.output.exists()
    report=dict(schema='nest-post-documents-order-component/1',module=pin(a.module),
                tool=pin(__file__),fixtures=fixtures(a.module),return_fixtures=return_fixtures(a.module),whole_system_qualified=False,
                media_backend=False,model_started=False)
    if a.run:report['native_initializer']=native_initializer(a.run,a.raw,a.namespace_elf)
    report['passed']=True;a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),cases=len(report['fixtures']['cases']),passed=True)))

if __name__=='__main__':main()
