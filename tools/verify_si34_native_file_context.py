#!/usr/bin/env python3
"""Observe ordinary file ABI entry requirements on an immutable idle RAM copy.

This deliberately does not manufacture a task, supply missing OS services, or
turn an idle endpoint into an application launch. Failed calls are evidence of
the context boundary, not a passed filesystem test.
"""
import argparse
import json
from pathlib import Path
import struct

from verify_si2_runtime_state import Snapshot, pin, same_pin
from verify_si34_native_heap_probe import RAW_SHA, BASE, RAM_BYTES, FORBIDDEN


def observe(args):
    import unicorn as uc
    import unicorn.arm_const as ar
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    inputs=[pin(args.raw),pin(args.snapshot),pin(args.parent_result)]
    parent=json.loads(args.parent_result.read_text())
    if inputs[0]['sha256']!=RAW_SHA or parent.get('model_segment_accepted') is not True:
        raise ValueError('requires exact CM24 and accepted captured endpoint')
    if parent.get('summary',{}).get('ram_mib')!=32 or not same_pin(
            inputs[1],parent.get('paired_state',{}).get('snapshot',{})):
        raise ValueError('requires the paired accepted CM32 snapshot')
    snapshot=Snapshot(args.snapshot,{'nand':4232,'arm':204,'cpu_events':4})
    ram=b''.join(snapshot.physical(BASE+i,65536) for i in range(0,RAM_BYTES,65536))
    snapshot.finish();raw=args.raw.read_bytes()
    tasks=[struct.unpack_from('<I',ram,a-BASE)[0] for a in (0x1149a060,0x1149a068)]
    if tasks!=[0,0]:raise ValueError('this observation only applies to the captured idle endpoint')
    cases=[]
    for name,entry,values in (
        ('errno_addr',0x1048e0e0,()),
        ('getcwd_size_zero',0x10492718,(0x20000000,0)),
        ('getcwd_256',0x10492718,(0x20000000,256)),
        ('stat_documents',0x104945f0,(0x20000000,0x20000200))):
        m=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        m.mem_map(BASE,RAM_BYTES);m.mem_write(BASE,ram)
        m.mem_map(0x20000000,65536);m.mem_map(0x21000000,4096)
        m.mem_write(0x20000000,b'/documents\0')
        m.reg_write(ar.UC_ARM_REG_CPSR,0x13)
        m.reg_write(ar.UC_ARM_REG_SP,0x2000f000);m.reg_write(ar.UC_ARM_REG_LR,0x21000000)
        for i,value in enumerate(values):m.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),value)
        trace=[];errors=[];invalid=[]
        def code(cpu,pc,size,unused):
            trace.append(hex(pc))
            if pc in FORBIDDEN:
                errors.append(FORBIDDEN[pc]);cpu.emu_stop()
            elif not BASE<=pc<pc+size<=BASE+len(raw) or bytes(cpu.mem_read(pc,size))!=raw[pc-BASE:pc-BASE+size]:
                errors.append('instruction differs from original CM24');cpu.emu_stop()
        def memory(cpu,access,address,size,value,unused):
            invalid.append(dict(access=access,address=hex(address),bytes=size,
                                pc=hex(cpu.reg_read(ar.UC_ARM_REG_PC))))
            return False
        m.hook_add(uc.UC_HOOK_CODE,code);m.hook_add(uc.UC_HOOK_MEM_INVALID,memory)
        exception=None
        try:m.emu_start(entry,0x21000000,count=100000,timeout=2000000)
        except uc.UcError as e:exception=str(e)
        completed=m.reg_read(ar.UC_ARM_REG_PC)==0x21000000
        cases.append(dict(name=name,entry=hex(entry),arguments=[hex(v) for v in values],
            completed=completed,return_r0=hex(m.reg_read(ar.UC_ARM_REG_R0)),
            final_pc=hex(m.reg_read(ar.UC_ARM_REG_PC)),exception=exception,
            original_instruction_trace=trace,instruction_errors=errors,invalid_accesses=invalid,
            task_pointers_after=[struct.unpack('<I',m.mem_read(a,4))[0] for a in (0x1149a060,0x1149a068)],
            caller_stack_restored=completed and m.reg_read(ar.UC_ARM_REG_SP)==0x2000f000))
    unchanged=inputs==[pin(args.raw),pin(args.snapshot),pin(args.parent_result)]
    boundary=cases[0]['completed'] and cases[0]['return_r0']=='0x11415cc4' and all(
        not c['completed'] and c['final_pc']=='0x10491188' and c['invalid_accesses'] for c in cases[1:])
    verified=unchanged and boundary and all(not c['instruction_errors'] and c['task_pointers_after']==tasks for c in cases)
    result=dict(schema='si34-native-file-idle-context-observation/1',harness_verified=bool(verified),
        inputs=inputs,tool=pin(__file__),unicorn_version=uc.__version__,sources_unchanged=unchanged,
        captured_current_task_pointers=tasks,cases=cases,expected_idle_boundary_observed=bool(boundary),
        OS_instructions_match_original=all(not c['instruction_errors'] for c in cases),
        original_task_state_manufactured=False,OS_service_replacements=0,
        ordinary_file_context_ready=False,native_file_read_write_verified=False,
        native_application_UI_launch_verified=False,ndless_installation_verified=False)
    (out/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(harness_verified=result['harness_verified'],ordinary_file_context_ready=False,
                          output=str(out))))
    return 0 if verified else 1


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','snapshot','parent-result','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    return observe(parser.parse_args())


if __name__=='__main__':raise SystemExit(main())
