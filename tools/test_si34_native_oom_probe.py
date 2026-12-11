#!/usr/bin/env python3
"""Exercise diagnostic ownership/free checks with real native code in copied RAM.

No allocation result or OS service is stubbed. This component does not execute
the GUI save entry, induce its 52-byte NULL, or qualify the diagnostic workflow.
"""
import argparse
import json
from pathlib import Path
import struct

from build_si34_native_oom_probe import load_module, check_native_image
from si34_cm24_return import pin,check
from si34_memory_pressure import pool_list
from report_si34_native_save import read_ram

STACK,STOP,OUT=0x24000000,0x25000000,0x24001000

def run(module_path,result_path,output):
    import unicorn as un
    from unicorn import arm_const as ar
    m,blob,syms=load_module(module_path);r=json.loads(result_path.read_text())
    check(r['model_segment_accepted'] is True and r['physical_hardware'] is False,'accepted component input required')
    pair=r['paired_state'];inputs=[pin(module_path),pin(result_path)]
    for v in pair.values():check(pin(v['path'])==v,'source pair changed');inputs.append(v)
    ram,_=read_ram(pair['snapshot']['path'],r['summary']);check_native_image(ram,m)
    u=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    u.mem_map(0x10000000,len(ram));u.mem_write(0x10000000,ram);u.mem_write(m['assigned_reservation'][0],blob)
    u.mem_map(STACK,65536);u.mem_map(STOP,4096)
    regs=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(13)];invalid=[];rows=[]
    def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
    def bad(cpu,access,address,size,value,ignored):
        invalid.append(dict(pc=cpu.reg_read(ar.UC_ARM_REG_PC),access=access,address=address,size=size));return False
    u.hook_add(un.UC_HOOK_MEM_INVALID,bad)
    hits={a:0 for a in (0x10421120,0x103292e0,0x10329064,0x10068288)}
    def count_entry(cpu,address,size,ignored):hits[address]+=1
    for address in hits:u.hook_add(un.UC_HOOK_CODE,count_entry,begin=address,end=address)
    def call(a,*args):
        sp=STACK+0xff00;u.reg_write(ar.UC_ARM_REG_CPSR,0x13);u.reg_write(ar.UC_ARM_REG_SP,sp);u.reg_write(ar.UC_ARM_REG_LR,STOP)
        for i,v in enumerate(args):u.reg_write(regs[i],v)
        values=list(range(0xacc00004,0xacc0000c))
        for rr,v in zip(regs[4:12],values):u.reg_write(rr,v)
        u.emu_start(a,STOP,count=10000000,timeout=10000000)
        check(u.reg_read(ar.UC_ARM_REG_PC)==STOP and u.reg_read(ar.UC_ARM_REG_SP)==sp,'bounded native call did not return')
        check([u.reg_read(rr) for rr in regs[4:12]]==values,'native callee-saved registers changed')
        check(u.reg_read(ar.UC_ARM_REG_CPSR)&0xff==0x13,'native call changed mode/IRQ masks')
        return u.reg_read(regs[0])
    class View:
        def physical(self,a,n):return bytes(u.mem_read(a,n))
    def inventory():
        count,head=word(0x11486a5c),word(0x11486a68);a=head;seen=set();pools=[]
        check(0<count<=81,'pool count bound')
        for _ in range(count):
            check(a not in seen,'descriptor cycle');seen.add(a);raw=bytes(u.mem_read(a,68));w=struct.unpack('<17I',raw)
            check(w[5]==0x44594e41 and word(w[0]+4)==a and word(w[1])==a,'descriptor reciprocal links')
            p=pool_list(View(),dict(address=hex(a),raw_hex=raw.hex()))
            check(p['free_list_consistent'],'native pool free list inconsistent')
            pools.append(dict(address=a,free=w[11],nodes=sorted(p['nodes'],key=lambda x:x['address'])));a=w[1]
        check(a==head,'descriptor cycle does not close')
        fixed=[]
        for d in [0x1131bbd8+i*88 for i in range(5)]+[0x1148263c]:
            raw=bytes(u.mem_read(d,88));w=struct.unpack('<22I',raw);check(w[3]==0x50415254,'PART descriptor')
            a=w[11];seen=set()
            for _ in range(w[9]):
                check(a and a not in seen and word(a+4)==d,'PART free chain');seen.add(a);a=word(a)
            check(a==0,'PART chain length');fixed.append(dict(address=d,available=w[9],allocated=w[10],nodes=sorted(seen)))
        return dict(pools=pools,fixed=fixed)
    task=call(0x10429b58);u.mem_write(syms['pnmp_cm24']+12,struct.pack('<I',task))
    before=inventory();context={};null_task_guard=None
    try:
        requests=[(52,0),(128,4),(1024,3),(8192,2),(65536,1),(131072,0),(524288,0)]
        if 'pnmp_pressure_allocate' in syms:requests.insert(1,(52,5))
        for requested,phase in requests:
            prior=dict(hits)
            pointer=(call(syms['pnmp_pressure_allocate'],phase,requested) if 'pnmp_pressure_allocate' in syms
                     else call(0x10421120,requested))
            entered={hex(a):hits[a]-prior[a] for a in hits}
            wrapper=phase==5 and m.get('final_pressure_allocator')=='original-wrapper'
            check(entered['0x10421120']==1 and entered['0x103292e0']==int(wrapper) and
                  entered['0x10329064']==int(wrapper) and entered['0x10068288']==0,
                  'compiled pressure selector did not call its declared native allocator')
            context=dict(requested=requested,pointer=pointer,phase=phase)
            check(pointer!=0,'ordinary component request genuinely returned NULL')
            u.mem_write(OUT,struct.pack('<8I',pointer,requested,0,0,0,0,0,0))
            check(call(syms['describe'],pointer,requested,OUT)==1,'compiled ownership classifier rejected native allocation')
            description=list(struct.unpack('<8I',u.mem_read(OUT,32)))
            pattern=bytes([requested%251])*requested;u.mem_write(pointer,pattern)
            check(bytes(u.mem_read(pointer,requested))==pattern,'owned native payload inaccessible')
            call(syms['release'],OUT);after=list(struct.unpack('<8I',u.mem_read(OUT,32)))
            check(after[5:]==[1,1,1] and inventory()==before,'native free did not restore all PART/DYNA nodes/counters')
            rows.append(dict(requested=requested,phase=phase,native_entry_hits=entered,
                pointer=pointer,kind=description[2],owner=description[3],extent=description[4],
                free_called=after[5],free_returned=after[6],free_verified=after[7],all_pools_restored=True))
        if not task and '__pnmp_trigger_attempt' in syms:
            # Only our imported module receipts are fixtures. Native CURRENT,
            # TASK objects, heap metadata and services remain unmodified.
            sp=syms['pnsp_cm24'];ft=syms['pnft_cm24'];state=syms['pnmp_cm24']
            u.mem_write(sp,bytes(2140));u.mem_write(ft,bytes(384));u.mem_write(state,bytes(252))
            for off,v in ((4,1),(8,1),(16,4),(0x65c,4)):u.mem_write(sp+off,struct.pack('<I',v))
            u.mem_write(ft,struct.pack('<3I',1,2,0))
            u.reg_write(ar.UC_ARM_REG_CPSR,0x13);u.reg_write(ar.UC_ARM_REG_SP,STACK+0xff00)
            u.reg_write(ar.UC_ARM_REG_LR,syms['__pnmp_expected_lr']);u.reg_write(regs[0],52)
            u.emu_start(syms['pnmp_archive_allocate'],syms['pnmp_terminal'],count=1000000,timeout=1000000)
            check(u.reg_read(ar.UC_ARM_REG_PC)==syms['pnmp_terminal'] and word(state+4)==255 and
                  word(state+8)==1 and word(state+32)==0,'NULL native current TASK must refuse before ledger allocation')
            check(inventory()==before,'context refusal changed native pools')
            null_task_guard=dict(actual_native_current=0,coordinator_receipts_are_private_fixtures=True,
                native_TASK_or_current_global_modified=False,terminal_fault=1,no_ledger_allocated=True,
                native_pools_unchanged=True)
        check(not invalid,'invalid guest access')
        for spec in inputs:check(pin(spec['path'])==spec,'input changed')
    except Exception as error:
        failure=dict(schema='si34-native-OOM-probe-component-failure/1',error=str(error),context=context,
            completed=rows,invalid=invalid,pc=u.reg_read(ar.UC_ARM_REG_PC),inputs=inputs,
            private_RAM_only=True,native_NULL_qualification=False,guest_original_inputs_unchanged=True)
        output.write_text(json.dumps(failure,indent=2)+'\n');raise
    report=dict(schema='si34-native-OOM-probe-component/1',passed=True,inputs=inputs,tool=pin(__file__),
        actual_current_task=task,cases=rows,pool_count=len(before['pools']),fixed_pool_count=len(before['fixed']),
        NULL_native_TASK_refusal=null_task_guard,
        native_malloc_and_free_executed_without_service_stubs=True,compiled_diagnostic_describe_and_release=True,
        original_source_state_unchanged=True,private_RAM_only=True,host_call_stack=True,
        GUI_entry_not_executed=True,original_52_byte_NULL_observed=False,ordinary_GUI_retry_qualified=False,
        physical_execution=False,invalid=invalid)
    output.write_text(json.dumps(report,indent=2)+'\n');return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('module','result','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();check(not a.output.exists(),'output already exists')
    r=run(a.module.resolve(),a.result.resolve(),a.output.resolve());print(json.dumps(dict(passed=r['passed'],cases=len(r['cases']),output=str(a.output))))

if __name__=='__main__':main()
