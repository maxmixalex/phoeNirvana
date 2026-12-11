#!/usr/bin/env python3
"""Check relocated diagnostic linkage and ARM control flow, never a whole guest.

The ARM fixtures substitute current-task/allocator primitives. They prove entry,
return, bypass and address selection only, not native OOM or pool ownership.
The prospective nine-module image exists only in host memory and is not saved.
"""
import argparse
import copy
import json
from pathlib import Path
import struct
import tempfile

import build_si34_native_oom_probe as O
import build_si34_save_publish as S
import build_si34_boot_recovery as B
import build_si34_log_progress as L
from si34_cm24_return import pin,check
from si34_save_receipt_abi import module_layout


def reject(rows,name,fn):
    try:fn()
    except (ValueError,KeyError,FileNotFoundError) as error:
        rows.append(dict(name=name,rejected=True,error=str(error)));return
    raise ValueError('unexpected acceptance: '+name)


def arm_controls(module,pages,symbols,save,layout):
    import unicorn as un
    from unicorn import arm_const as ar
    start,end=module['assigned_reservation'];rows=[]
    regs=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(13)]
    STACK,STOP,TASK=0x18010000,0x18020000,0x11802000
    malloc,wrapper,current=0x10421120,0x103292e0,0x10429b58
    for name,attempt,done,phase,returned in [
            ('phase-zero-real-return-forwarding',None,False,0,0x11803000),
            ('phase-five-real-NULL-forwarding',None,False,5,0),
            ('phase-five-reclaim-success-forwarding',None,False,5,0x11803000),
            ('first-save-bypasses-pressure',1,False,None,0x11803000),
            ('completed-one-shot-retry-bypasses-pressure',3,True,None,0x11803000),
            ('missed-trigger-refuses-before-allocation',3,False,None,None),
            ('second-attempt-reaches-ledger-allocation',2,False,None,None)]:
        u=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        mapped=set()
        def map_range(a,n):
            for p in range(a&~4095,(a+n+4095)&~4095,4096):
                if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        for a,n in [(start,end-start),(symbols['pnsp_cm24'],2140),(symbols['pnft_cm24'],384),
                    (STACK-0x10000,0x11000),(STOP,4096),(malloc,4),(wrapper,4),(current,4),
                    (0x11330390,4),(0x11486a5c,4),(0x11406e3c,4)]:map_range(a,n)
        u.mem_write(start,pages)
        def word(a,v):u.mem_write(a,struct.pack('<I',v))
        def field(type_,address,name,v):word(address+layout[type_+'.'+name+'.offset'],v)
        state=symbols['pnmp_cm24'];sp=symbols['pnsp_cm24'];ft=symbols['pnft_cm24']
        if attempt is not None:
            for key,val in [('attempt',attempt),('busy',1),('stage',4),('task',TASK)]:field('pnsp_cm24_receipt',sp,key,val)
            word(sp+layout['pnsp_cm24_receipt.logger.offset'],4)
            for key,val in [('active',1),('phase',2),('owner',TASK)]:field('pnft_cm24_state',ft,key,val)
            if done:word(state,0x504d4f50);word(state+4,8)
        word(0x11330390,0x11482568);word(0x11486a5c,81);word(0x11406e3c,0x10068288)
        u.reg_write(ar.UC_ARM_REG_CPSR,0x13);u.reg_write(ar.UC_ARM_REG_SP,STACK)
        values=[0xa5000000+i for i in range(8)]
        for r,v in zip(regs[4:12],values):u.reg_write(r,v)
        caller=symbols['__pnmp_expected_lr'] if attempt is not None else STOP
        map_range(caller,4)
        u.reg_write(ar.UC_ARM_REG_LR,caller)
        u.reg_write(regs[0],52 if attempt is not None else phase)
        if attempt is None:u.reg_write(regs[1],52)
        hits=[];terminal=[];allocation_boundary=[];minimum=[STACK]
        def hook(cpu,pc,size,_):
            minimum[0]=min(minimum[0],cpu.reg_read(ar.UC_ARM_REG_SP))
            if pc==caller:terminal.append('return');cpu.emu_stop();return
            if pc==symbols['pnmp_terminal']:terminal.append('refusal');cpu.emu_stop();return
            if pc==current:
                cpu.reg_write(regs[0],TASK);cpu.reg_write(ar.UC_ARM_REG_PC,cpu.reg_read(ar.UC_ARM_REG_LR));return
            if pc in (malloc,wrapper):
                request=cpu.reg_read(regs[0]);hits.append(dict(address=pc,request=request))
                if name=='second-attempt-reaches-ledger-allocation':
                    check(pc==malloc and request==131072,'trigger did not reach genuine ledger call boundary')
                    allocation_boundary.append(pc);cpu.emu_stop();return
                check(request==52,'selector/bypass allocation argument changed')
                cpu.reg_write(regs[0],returned);cpu.reg_write(ar.UC_ARM_REG_PC,cpu.reg_read(ar.UC_ARM_REG_LR));return
            check(start<=pc<end,'unexpected ARM control flow '+hex(pc))
        u.hook_add(un.UC_HOOK_CODE,hook)
        entry=symbols['pnmp_archive_allocate' if attempt is not None else 'pnmp_pressure_allocate']
        u.emu_start(entry,0,count=20000,timeout=1000000)
        if allocation_boundary:
            check(not terminal and len(hits)==1,'trigger crossed bounded allocation boundary')
        elif name.startswith('missed-trigger'):
            check(terminal==['refusal'] and not hits and struct.unpack('<I',u.mem_read(state+8,4))[0]==9,
                  'missed attempt did not refuse without allocation')
        else:
            check(terminal==['return'] and u.reg_read(regs[0])==returned,'allocator result not preserved')
            check(u.reg_read(ar.UC_ARM_REG_SP)==STACK and [u.reg_read(r)for r in regs[4:12]]==values,
                  'ARM ABI stack/callee-saved registers changed')
            check(u.reg_read(ar.UC_ARM_REG_CPSR)&0xff==0x13,'mode or IRQ mask changed')
            expected=malloc if phase==0 else wrapper
            check(hits==[dict(address=expected,request=52)],'wrong native entry/extra allocation')
        rows.append(dict(name=name,passed=True,entry=entry,calls=hits,
                         local_stack_highwater=STACK-minimum[0],stopped_before_ledger_call=bool(allocation_boundary)))
    return rows


def run(probe,boot,runtime,legacy_save,legacy_probe,output):
    inputs=[pin(p)for p in (probe,boot,runtime,legacy_save,legacy_probe)]
    m,blob,syms=O.load_module(probe);save_path=Path(m['save_module']['path']);save,sblob,ss=S.load_module(save_path)
    old_save,old_blob,old_ss=S.load_module(legacy_save);old_probe,_,_=O.load_module(legacy_probe)
    check(m['assigned_reservation']==[0x116d5000,0x116d7000] and m['trigger_attempt']==2,'expected second-save after-log diagnostic')
    check(old_probe['schema']=='si34-native-OOM-probe-build/3','legacy-v3 readmission control')
    pressure_sources=[]
    for name in ('cm24_oom_probe.c','cm24_oom_probe.h'):
        now=[x for x in m['sources']if Path(x['path']).name==name]
        prior=[x for x in old_probe['sources']if Path(x['path']).name==name]
        check(len(now)==len(prior)==1 and all(now[0][k]==prior[0][k]for k in ('bytes','sha256')),
              'legacy real-pressure algorithm/header changed')
        pressure_sources.append(dict(name=name,legacy=prior[0],relocated=now[0],same_content=True))
    check(len(sblob)==len(old_blob),'relocation changed Save extent')
    differences=[i for i,(a,b)in enumerate(zip(sblob,old_blob))if a!=b]
    site=syms['__pnmp_expected_lr']-4
    check(differences and all(site-S.START<=i<site-S.START+4 for i in differences),'save relocation changed more than its one BL')
    check(old_ss['pnmp_archive_allocate']==O.START and ss['pnmp_archive_allocate']==m['assigned_reservation'][0],
          'diagnostic import did not move')
    r=json.loads(runtime.read_text());image_path=Path(r['model_image']['path']);check(pin(image_path)==r['model_image'],'runtime pin')
    inputs.append(r['model_image']);before=image_path.read_bytes();image=bytearray(before)
    raw=Path(m['original']['path']).read_bytes();inputs.append(m['original'])
    old_rows={x['id']:x for x in r['native_modules']}
    log=old_rows['native-log-progress-cm24-v1'];log_path=Path(log['manifest']['path'])
    O.log_combination(probe,log_path)
    for identity in ('native-save-publication-cm24-v1','native-boot-recovery-cm24-v1'):
        row=old_rows[identity]
        for patch in row['patches']:
            a=patch['address']-O.BASE;after=bytes.fromhex(patch['after'])
            check(image[a:a+len(after)]==after,'frozen prior hook differs')
            image[a:a+len(after)]=bytes.fromhex(patch['before'])
    image[S.START-O.BASE:B.END-O.BASE]=bytes([0xa7])*(B.END-S.START)
    new_save=S.apply_save_module(image,raw,save_path,S.START,r['reserved_end'],save['return_module']['path'],probe)
    new_boot=B.apply_module(image,raw,boot,S.START+len(sblob),r['reserved_end'],save_path)
    used=L.verify_module(log,image,B.END,r['reserved_end'])
    new_probe=O.apply_oom_probe(image,raw,probe,used,r['reserved_end'],save_path)
    future=copy.deepcopy(r);future['native_modules']=[new_save if x['id']==new_save['id'] else
        new_boot if x['id']==new_boot['id'] else x for x in r['native_modules']]+[new_probe]
    future['diagnostic_only']=True;end=m['assigned_reservation'][1]
    future['used_resident_bytes']=end-r['reserved_start'];future['tail_canary']=dict(address=end,bytes=r['reserved_end']-end,value=0xa7)
    from si34_launcher_manifest import verify_runtime
    from phoeplatform.storage import verify_binding,checked
    for role in ('bound_capsule','bound_capsule_image'):
        spec=r[role];check(pin(spec['path'])==spec,'capsule pin');inputs.append(spec)
    capsule=json.loads(Path(r['bound_capsule']['path']).read_text());cblob=Path(r['bound_capsule_image']['path']).read_bytes()
    storage=verify_binding(checked(r['storage_binding'])) if 'storage_binding'in r else None
    baseline_proof=verify_runtime(r,capsule,before,cblob,storage)
    proof=verify_runtime(future,capsule,image,cblob,storage)
    check(image[L.START-O.BASE:L.END-O.BASE]==before[L.START-O.BASE:L.END-O.BASE],'production log page changed')
    rows=[]
    reject(rows,'legacy probe and log collision',lambda:O.log_combination(legacy_probe,log_path))
    reject(rows,'invalid arbitrary layout',lambda:S.oom_entry('0x116d8000'))
    reject(rows,'legacy linker interpretation of relocated ELF',lambda:O.elf_image(m['elf']['path']))
    reject(rows,'probe paired to different save',lambda:O.paired_save(probe,legacy_save))
    reject(rows,'apply before log reservation end overlaps',lambda:O.apply_oom_probe(bytearray(image),raw,probe,end,r['reserved_end'],save_path))
    def altered_row(name,transform):
        x=copy.deepcopy(future);transform(x)
        reject(rows,name,lambda:verify_runtime(x,capsule,image,cblob,storage))
    altered_row('diagnostic scope cannot be production',lambda x:x.update(diagnostic_only=False))
    altered_row('missing probe but modified save',lambda x:x['native_modules'].pop())
    altered_row('wrong probe row address',lambda x:x['native_modules'][-1].update(physical_start=O.START))
    altered_row('relocated probe cannot use conflicting legacy ID',lambda x:x['native_modules'][-1].update(id=O.ID))
    altered_row('duplicate ninth module without pair',lambda x:x['native_modules'].__setitem__(-1,copy.deepcopy(log)))
    altered_row('probe before log violates ownership order',lambda x:x['native_modules'].__setitem__(slice(-2,None),list(reversed(x['native_modules'][-2:]))))
    for label,address in [('log-page',L.START),('probe-padding',end-1),('original-wrapper',0x10329064)]:
        changed=bytearray(image);changed[address-O.BASE]^=1
        reject(rows,'changed '+label,lambda:verify_runtime(future,capsule,changed,cblob,storage))
    with tempfile.TemporaryDirectory(prefix='oom-layout-negative-',dir=output.parent)as td:
        p=Path(td)/'changed.json'
        for label,edit in [('downgraded-schema',dict(schema='si34-native-OOM-probe-build/3')),
                           ('legacy-layout',dict(diagnostic_pressure_layout='legacy')),
                           ('wrong-range',dict(assigned_reservation=[O.START,O.END])),
                           ('wrong-trigger',dict(trigger_attempt=1)),
                           ('changed-used-extent',dict(used_bytes=m['used_bytes']+4))]:
            p.write_text(json.dumps(dict(m,**edit)));reject(rows,label,lambda:O.load_module(p))
    compiler_proof=module_layout(save,True,True)
    arms=arm_controls(m,blob,syms,save,compiler_proof['actual'])
    for spec in inputs:check(pin(spec['path'])==spec,'input changed during test')
    return dict(schema='si34-after-log-OOM-host-component/1',passed=True,inputs=inputs,
        new_module=pin(probe),save=pin(save_path),boot=pin(boot),log=pin(log_path),tool=pin(__file__),
        legacy_v3_readmitted=True,legacy_and_relocated_save_pages_differ_only_at_BL=hex(site),
        baseline_production_runtime_verification=baseline_proof,nine_module_in_memory_verification=proof,
        new_tail_canary=future['tail_canary'],native_modules=9,negative_controls=rows,ARM_controls=arms,
        compiler_receipt_layout=compiler_proof,pressure_C_source_unchanged=True,pressure_sources=pressure_sources,
        ARM_allocator_and_current_task_are_explicit_fixtures=True,actual_native_NULL_observed=False,
        in_memory_image_saved=False,whole_system_guest_executed=False,NAND_opened=False,
        production_candidate_qualified=False,diagnostic_candidate_ordinary_UI_qualified=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('probe','boot','runtime','legacy-save','legacy-probe','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();check(not a.output.exists(),'output already exists')
    result=run(a.probe,a.boot,a.runtime,a.legacy_save,a.legacy_probe,a.output)
    a.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(result=pin(a.output),ARM_cases=len(result['ARM_controls']),negative_controls=len(result['negative_controls']))))

if __name__=='__main__':main()
