#!/usr/bin/env python3
"""Execute the opt-in native VFS/list recursion candidate on copied GUI RAM.

Positive cases retain actual captured TASK/owner fields and execute original
Nucleus semaphore/mutex code. Negative queue fixtures change ONLY our private
controller owner; they stop before native TCC_Suspend_Task, discard the copy,
and do not claim that a second real task ran or was resumed.
"""
import argparse
import json
from pathlib import Path
import struct
from build_si34_save_publish import load_module,START,pin,check
from verify_si2_runtime_state import Snapshot
from verify_si34_namespace_primitives import Machine,RECEIPT
from verify_si34_native_heap_probe import BASE,RAM_BYTES

FIELDS=('active owner lease vfs_mask list_mutex list_depth '+
        ' '.join('vfs_depth'+str(i) for i in range(8))+
        ' owner_passes foreign_waits fault entry index cpsr current physical_obtains physical_releases '+
        'foreign_completed last_foreign_task last_foreign_entry last_foreign_status').split()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('module','parent-result','caller-elf','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();parent_pin=pin(a.parent_result);parent=json.loads(a.parent_result.read_text())
    check(parent['model_segment_accepted'] and not parent['guest_registers_or_PC_changed'],'accepted natural GUI parent')
    snapshot=parent['paired_state']['snapshot'];check(pin(snapshot['path'])==snapshot,'snapshot unchanged')
    module,page,symbols=load_module(a.module);check('pnq_cm24' in symbols,'queue candidate required')
    raw=Path(module['original']['path']).read_bytes();patches=[x for x in module['patches'] if x['reason'].startswith('native semaphore owner recursion:')]
    check(len(patches)==4,'exact four native queue hooks required')
    expected=bytearray(raw)
    for row in patches:
        offset=row['address']-BASE;expected[offset:offset+8]=bytes.fromhex(row['after'])
    s=Snapshot(Path(snapshot['path']),{'nand':4232,'arm':204,'cpu_events':4})
    ram=b''.join(s.physical(BASE+i,65536) for i in range(0,RAM_BYTES,65536))
    s.f.seek(s.memory_offset+0x80000+RAM_BYTES);sram=s.exact(65536)+s.exact(65536);s.finish()
    def machine():
        m=Machine(ram,sram,parent['summary'],bytes(expected),a.caller_elf)
        m.u.mem_write(START,page)
        for row in patches:m.u.mem_write(row['address'],bytes.fromhex(row['after']))
        m.caller_ranges += [(x['address'],x['address']+x['bytes']) for x in module['loads'] if x['flags']==5]
        return m
    def q(m):return dict(zip(FIELDS,struct.unpack('<'+str(len(FIELDS))+'I',m.u.mem_read(symbols['pnq_cm24'],len(FIELDS)*4))))
    def call(m,name,args=()):return m.call(symbols.get(name,name),args)
    def acquire(m):
        check(call(m,'pnns_cm24_acquire',[RECEIPT])==0,'real native queued lease acquire')
        state=q(m);check(state['active']==1 and state['owner']==m.task and state['vfs_mask']==255 and
            state['list_depth']==1 and all(state['vfs_depth'+str(i)]==1 for i in range(8)),'actual outer recursion baseline')
        check(m.receipt()['list_acquired']==1 and m.word(m.word(0x11415f1c)+12)==1,'real list remains acquired')
    cases=[]
    # Outside a lease all four adapters reach the unchanged original body.
    m=machine()
    for i in range(8):
        check(call(m,0x1049aeec,[i])==0 and call(m,0x1049aed8,[i])==0,'inactive VFS exact native paths')
    check(call(m,0x104e9240)==1 and call(m,0x104e9268)==1,'inactive list exact native paths')
    check(m.state()==m.initial and not any(q(m).values()),'inactive adapters altered controller/native locks')
    row=m.result('inactive_adapters_execute_original_native_bodies');row['queue']=q(m);cases.append(row)
    # Nested native VFS/list users do not consume the retained semaphore.
    m=machine();acquire(m);held=m.state()
    for i in range(8):
        for _ in range(3):check(call(m,0x1049aeec,[i])==0,'nested native VFS obtain')
        check(q(m)['vfs_depth'+str(i)]==4,'nested VFS depth')
        for _ in range(3):check(call(m,0x1049aed8,[i])==0,'nested native VFS release')
    for _ in range(3):check(call(m,0x104e9240)==1,'nested original list entry')
    check(q(m)['list_depth']==4,'nested list depth')
    for _ in range(3):check(call(m,0x104e9268)==1,'nested original list release')
    check(call(m,0x10492718,[RECEIPT+0x200,256])==RECEIPT+0x200,'real getcwd with VFS recursion')
    check(bytes(m.u.mem_read(RECEIPT+0x200,256)).split(b'\0')[0]==b'/phoenix/syst/','actual cwd')
    check(call(m,0x104e9400,[m.receipt()['handle']])==m.receipt()['drive'],'actual REL lookup and recursive drive')
    check(call(m,0x104e95bc,[m.receipt()['drive']])==1,'actual recursive drive release')
    check(m.state()==held,'nested native calls changed physical retained locks')
    before_release=q(m);check(call(m,'pnns_cm24_release',[RECEIPT])==0,'actual full release')
    check(m.state()==m.initial,'physical locks/task state not fully restored')
    check(q(m)['vfs_mask']==0 and q(m)['active']==0 and q(m)['physical_obtains']==q(m)['physical_releases']==8,'native physical count balance')
    row=m.result('real_GUI_native_VFS_list_drive_recursion_and_release');row.update(queue_before_release=before_release,queue=q(m));cases.append(row)
    m=machine();acquire(m);check(call(m,'pnns_cm24_drop_for_teardown',[RECEIPT])==0,'queued teardown drop')
    check(m.state()==dict(m.initial,preemption=0) and m.receipt()['teardown_transferred']==1,'teardown original resources released')
    check(q(m)['vfs_mask']==q(m)['active']==0,'teardown retained namespace lock')
    row=m.result('real_GUI_native_recursion_teardown_transfer');row['queue']=q(m);cases.append(row)
    # An explicitly synthetic *module* owner mismatch selects the original
    # blocking path. No native current/execute/owner/TCB field is fabricated.
    for name,entry,args in [('list',0x104e9240,()),('VFS6',0x1049aeec,(6,)),
                            ('getcwd_before_driver',0x10492718,(RECEIPT+0x200,256))]:
        m=machine();acquire(m);m.put(symbols['pnq_cm24']+4,0x114ac9ac)
        driver_hits=m.hits.get(0x104e94ac,0)
        m.call(entry,args,expected_stop=0x1042a014)
        check(m.hits.get(0x104e94ac,0)==driver_hits,'foreign path entered drive before waiting')
        check(q(m)['foreign_waits']==1 and not q(m)['fault'],'native queue path not selected')
        row=m.result('synthetic_module_owner_mismatch_queues_'+name)
        row.update(queue=q(m),private_controller_owner_perturbation='0x114ac9ac',
            native_task_or_owner_fields_manufactured=False,second_real_task_executed=False,
            native_waiter_resumed=False,negative_component_discarded_without_resume=True)
        cases.append(row)
    for name,index in [('VFS',6),('list',8)]:
        m=machine();acquire(m);terminal=symbols['pnq_cm24_terminal']
        m.u.hook_add(m.uc.UC_HOOK_CODE,lambda u,pc,size,data:u.emu_stop() if pc==terminal else None)
        try:call(m,0x1049aed8 if index<8 else 0x104e9268,[index] if index<8 else [])
        except ValueError:pass
        check(m.u.reg_read(m.ar.UC_ARM_REG_PC)==terminal and q(m)['fault'] in (4,6),'unbalanced release not stopped')
        check(m.receipt()['release_fault']==1,'ownership fault not sticky')
        row=m.result('invalid_'+name+'_outer_release_stops_before_native_release');row['queue']=q(m);cases.append(row)
    for name,status in [('masked_SVC',0x200000d3),('IRQ_with_interrupted_TASK_pointer',0x20000092)]:
        m=machine();acquire(m);terminal=symbols['pnq_cm24_terminal'];m.summary=dict(m.summary,cpsr=status)
        # Explicit negative CPU-context fixture; not a captured IRQ execution.
        m.u.reg_write(m.ar.UC_ARM_REG_CPSR,status);m.u.reg_write(m.ar.UC_ARM_REG_SP,m.stack)
        m.u.hook_add(m.uc.UC_HOOK_CODE,lambda u,pc,size,data:u.emu_stop() if pc==terminal else None)
        try:call(m,0x1049aeec,[6])
        except ValueError:pass
        check(m.u.reg_read(m.ar.UC_ARM_REG_PC)==terminal and q(m)['fault']==1,'nonordinary context allowed owner recursion')
        row=m.result(name+'_refused_before_recursive_success');row.update(queue=q(m),synthetic_negative_CPU_context=status);cases.append(row)
    for name,entry,args in [('VFS',0x1049aed8,[6]),('list',0x104e9268,[])]:
        m=machine();acquire(m);terminal=symbols['pnq_cm24_terminal'];m.put(symbols['pnq_cm24']+4,0x114ac9ac)
        m.u.hook_add(m.uc.UC_HOOK_CODE,lambda u,pc,size,data:u.emu_stop() if pc==terminal else None)
        try:call(m,entry,args)
        except ValueError:pass
        check(m.u.reg_read(m.ar.UC_ARM_REG_PC)==terminal and q(m)['fault']==7,'foreign release could surrender outer semaphore')
        row=m.result('synthetic_foreign_'+name+'_release_stopped');row.update(queue=q(m),private_controller_owner_perturbation='0x114ac9ac');cases.append(row)
    check(pin(a.parent_result)==parent_pin and pin(snapshot['path'])==snapshot,'preserved inputs changed')
    report=dict(schema='si34-native-namespace-queue-component/1',passed=True,
        module=pin(a.module),parent_result=parent_pin,snapshot=snapshot,caller_elf=pin(a.caller_elf),
        native_patches=patches,cases=cases,source_snapshot_unchanged=True,
        OS_service_replacements=0,NAND_access=False,ordinary_UI_launch=False,
        full_foreign_wait_resume_cycle=False,whole_OS_namespace_qualification=False,tool=pin(__file__))
    with a.output.open('x') as stream:stream.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),passed=True,cases=len(cases),OS_service_replacements=0)))

if __name__=='__main__':main()
