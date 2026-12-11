#!/usr/bin/env python3
"""Real native allocator exhaustion and checked-constructor OOM on copied RAM.

This does not run the document writer or access a FILE/NAND. It executes the
original allocator/free/XML constructor and the compiled checked archive-open
prefix on an observed GUI-task snapshot. No OS function return is replaced.
"""
import argparse
import json
from pathlib import Path
import struct
from build_si34_save_publish import load_module, START, pin, check
from verify_si2_runtime_state import Snapshot
from verify_si34_namespace_primitives import Machine
from verify_si34_native_heap_probe import BASE, RAM_BYTES, MemoryView, pools, fixed_pools


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('module','parent-result','caller-elf','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    parent_pin=pin(a.parent_result);parent=json.loads(a.parent_result.read_text())
    check(parent['model_segment_accepted'] and not parent['guest_registers_or_PC_changed'],'accepted ordinary GUI parent required')
    snapshot=parent['paired_state']['snapshot'];check(pin(snapshot['path'])==snapshot,'snapshot changed')
    module,page,symbols=load_module(a.module);raw=Path(module['original']['path']).read_bytes()
    s=Snapshot(Path(snapshot['path']),{'nand':4232,'arm':204,'cpu_events':4})
    ram=b''.join(s.physical(BASE+i,65536) for i in range(0,RAM_BYTES,65536))
    s.f.seek(s.memory_offset+0x80000+RAM_BYTES);sram=s.exact(65536)+s.exact(65536);s.finish()
    m=Machine(ram,sram,parent['summary'],raw,a.caller_elf)
    m.u.mem_write(START,page)
    m.caller_ranges += [(x['address'],x['address']+x['bytes']) for x in module['loads'] if x['flags']==5]
    view=MemoryView(m.u);before_dynamic,before_fixed=pools(view),fixed_pools(view)
    allocated=[];phases=[]
    for size in (524288,65536,8192,1024,128,52):
        count=0
        while count<2048:
            try:address=m.call(0x103292e0,[size])
            except ValueError:
                check(m.invalid==[dict(pc='0x100174dc',address='0x90090000',size=4)] and not m.errors,
                      'unexpected failure instead of the observed native timer boundary')
                check(pin(a.parent_result)==parent_pin and pin(snapshot['path'])==snapshot,'preserved parent changed')
                blocked=dict(schema='si34-original-native-serializer-OOM-component/1',passed=False,
                    outcome='native-UI-allocator-reached-unmodeled-MMIO',
                    module=pin(a.module),parent_result=parent_pin,snapshot=snapshot,caller_elf=pin(a.caller_elf),
                    task=m.task,request=size,completed_in_phase=count,completed_phases=phases,
                    allocated_blocks_in_discarded_copy=len(allocated),last_call=m.calls[-1],
                    instruction_errors=m.errors,invalid_accesses=m.invalid,
                    native_NULL_return_observed=False,checked_archive_constructor_reached=False,
                    private_component_discarded_without_resume=True,source_snapshot_unchanged=True,
                    actual_original_allocator_instructions_executed=True,OS_service_replacements=0,
                    timer_value_or_service_return_fabricated=False,NAND_access=False,
                    original_task_state_manufactured=False,ordinary_UI_save_proved=False,tool=pin(__file__))
                with a.output.open('x') as stream:stream.write(json.dumps(blocked,indent=2)+'\n')
                print(json.dumps(dict(report=pin(a.output),outcome=blocked['outcome'],passed=False)),flush=True)
                return
            if address==0:break
            check(BASE<address<BASE+RAM_BYTES and address not in allocated,'native allocation identity')
            allocated.append(address);count+=1
        check(count<2048,'bounded exhaustion did not reach a real allocation failure')
        phases.append(dict(request=size,successful_allocations=count,failed_by_original_allocator=True))
        print(json.dumps(phases[-1]),flush=True)
    check(m.call(0x1019ea9c)==0,'original XML constructor did not report actual native OOM')
    rp,tp=symbols['pnsp_cm24'],symbols['pnsp_serializer']
    for off,value in ((0,0x34565350),(4,1),(8,1),(16,4),(20,m.task),(0x24,1),(0x28,1)):
        m.put(rp+off,value)
    m.put(tp,1);m.u.mem_write(rp+0x45c,b'/documents/private-caller-only.pn34tmp.tns\0')
    mode=m.word(0x1005bed0)
    check(bytes(m.u.mem_read(mode,3))==b'wb\0','original writer mode differs')
    calls_before=len(m.calls);file_hits=m.hits.get(0x10020f50,0)
    check(m.call(symbols['pn34_checked_archive_open'],[rp+0x45c,mode])==0,'checked archive constructor did not return NULL')
    telemetry=list(struct.unpack('<21I',m.u.mem_read(tp,84)))
    check(telemetry[0:8]==[1,1,1,0,0,0,1,0] and not any(telemetry[8:]),'unexpected archive OOM provenance')
    check(m.hits.get(0x10020f50,0)==file_hits==0,'FILE open reached during proven allocation failure')
    checked_call=m.calls[calls_before]
    for address in reversed(allocated):m.call(0x1032905c,[address])
    after_dynamic,after_fixed=pools(view),fixed_pools(view)
    check(before_dynamic==after_dynamic,'dynamic native pools not restored')
    check(before_fixed==after_fixed,'fixed native pools not restored')
    check(m.state()==m.initial,'native task/locks changed after cleanup')
    check(pin(a.parent_result)==parent_pin and pin(snapshot['path'])==snapshot,'preserved parent changed')
    report=dict(schema='si34-original-native-serializer-OOM-component/1',passed=True,
        module=pin(a.module),parent_result=parent_pin,snapshot=snapshot,caller_elf=pin(a.caller_elf),
        task=m.task,exhaustion=phases,allocated_blocks=len(allocated),checked_archive_call=checked_call,
        serializer_telemetry_words=telemetry,original_XML_constructor_return=0,
        original_dynamic_pools=before_dynamic,final_dynamic_pools=after_dynamic,
        original_fixed_pools=before_fixed,final_fixed_pools=after_fixed,
        dynamic_pools_restored=True,fixed_pools_restored=True,native_control_state_restored=True,
        original_task_state_manufactured=False,OS_service_replacements=0,
        private_caller_filename_and_receipt_fixture=True,actual_exclusive_temp_created=False,
        native_FILE_open_executed=False,NAND_access=False,ordinary_UI_save_proved=False,
        scheduler_executed=False,source_snapshot_unchanged=True,tool=pin(__file__))
    with a.output.open('x') as stream:stream.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),passed=True,OS_service_replacements=0)))


if __name__=='__main__':main()
