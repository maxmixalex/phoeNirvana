#!/usr/bin/env python3
"""Read the retained keypad state; never modify a snapshot or model register."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

from elftools.elf.elffile import ELFFile
from si34_reset_run import pin
from validate_si34_usb_cable_model import check, exact
from verify_si2_runtime_state import Snapshot


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('case','output'):p.add_argument('--'+key,type=Path,required=True)
    p.add_argument('--ui',type=Path,action='append',default=[])
    a=p.parse_args();case=json.loads(a.case.read_text());exact(case['request'])
    request=json.loads(Path(case['request']['path']).read_text())
    source=Path(request['source_record']['accepted_source_root'])/'core-usb-pmu-pl022-v2'
    binary=Path(request['source_record']['to_model']['path']);exact(request['source_record']['to_model'])
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    # Compile offsets from the frozen header, then compare struct size with the
    # actual model's ELF symbol. No guessed host struct packing is accepted.
    cpp=out/'layout.cpp'
    cpp.write_text('#include <cstddef>\n#include <cstdio>\n#include "keypad.h"\nint main(){\n'
        'printf("%zu %zu %zu %zu %zu %zu %zu %zu\\n", sizeof(keypad_state), '
        'offsetof(keypad_state,kpc), offsetof(keypad_controller_state,control), '
        'offsetof(keypad_controller_state,size), offsetof(keypad_controller_state,int_active), '
        'offsetof(keypad_controller_state,int_enable), offsetof(keypad_controller_state,gpio_int_enable), '
        'offsetof(keypad_controller_state,gpio_int_active));}\n')
    command=['g++','-std=c++11','-I'+str(source),str(cpp),'-o',str(out/'layout')]
    subprocess.run(command,check=True,capture_output=True)
    offsets=list(map(int,subprocess.check_output([str(out/'layout')],text=True).split()))
    with binary.open('rb')as f:
        elf=ELFFile(f);symbols={s.name:int(s['st_size'])for s in elf.get_section_by_name('.symtab').iter_symbols()}
    check(offsets[0]==symbols['keypad']==124,'compiled keypad size differs from actual model ELF')
    names=['memctl_cx','gpio','timer','fastboot','watchdog','rtc','pmu','timer_cx','hdq1w','led','adc']
    misc=(source/'misc.c').read_text().split('bool misc_suspend(emu_snapshot *snapshot)',1)[1].split('bool misc_resume',1)[0]
    check(re.findall(r'snapshot_write\(snapshot, &(\w+), sizeof\(\1\)\)',misc)==names,'misc serialization order differs')
    memory=(source/'mem.c').read_text().split('bool memory_suspend(emu_snapshot *snapshot)',1)[1].split('bool memory_resume',1)[0]
    check('snapshot_write(snapshot, mem_and_flags, MEM_MAXSIZE)'in memory and
          memory.index('misc_suspend(snapshot)')<memory.index('keypad_suspend(snapshot)')<memory.index('usb_suspend(snapshot)'),
          'keypad serialization order differs')
    check('#define MEM_MAXSIZE (65*1024*1024)'in(source/'mem.h').read_text(),'memory blob layout differs')
    check('#define INT_KEYPAD   16'in(source/'interrupt.h').read_text(),'keypad interrupt mapping differs')
    keypad=(source/'keypad.cpp').read_text()
    check('int_set(INT_KEYPAD, (keypad.kpc.int_enable & keypad.kpc.int_active)\n'
          '                      | (keypad.kpc.gpio_int_enable & keypad.kpc.gpio_int_active));'in keypad,
          'keypad interrupt expression differs')
    exact(case['segment']);segment=json.loads(Path(case['segment']['path']).read_text())
    selected=[('original-descriptor',request['original_boundary']['snapshot'])]
    selected += [(x['observation']['phase'],x['snapshot'])for x in segment['phases']]
    summaries=[dict(result=case['segment'],summary=segment['summary'])]
    for path in a.ui:
        ui=json.loads(path.read_text());check(ui['clean_test_segment'],'unclean UI observation')
        selected.append((path.parent.name,ui['final_pair']['snapshot']))
        summaries.append(dict(result=pin(path),summary=ui['summary']))
    rows=[]
    for name,ref in selected:
        exact(ref);s=Snapshot(ref['path'],dict(nand=4232,arm=204,cpu_events=4))
        offset=s.memory_offset+65*1024*1024+sum(symbols[x]for x in names)
        s.f.seek(offset);data=s.exact(offsets[0]);s.finish();k=offsets[1]
        values=dict(zip(('control','size','int_active','int_enable','gpio_int_enable','gpio_int_active'),
            [struct.unpack_from('<I',data,k+offsets[2])[0],struct.unpack_from('<I',data,k+offsets[3])[0],
             data[k+offsets[4]],data[k+offsets[5]],struct.unpack_from('<I',data,k+offsets[6])[0],
             struct.unpack_from('<I',data,k+offsets[7])[0]]))
        rows.append(dict(name=name,snapshot=ref,serialized_offset=offset,keypad_bytes=len(data),
            keypad_SHA256=hashlib.sha256(data).hexdigest(),keypad_hex=data.hex(),fields=values,
            model_asserts_INT_KEYPAD=bool((values['int_active']&values['int_enable'])|
                (values['gpio_int_active']&values['gpio_int_enable'])),
            enabled_GPIO_pending=values['gpio_int_active']&values['gpio_int_enable']))
    report=dict(schema='si34-CPU-reset-readonly-keypad-observation/1',case=pin(a.case),
        model=request['source_record']['to_model'],source_files=[pin(source/x)for x in
            ('mem.h','mem.c','misc.c','keypad.h','keypad.cpp','interrupt.h')],
        compiler_command=command,compiler_version=subprocess.check_output(['g++','--version'],text=True).splitlines()[0],
        compiler_layout=offsets,layout_source=pin(cpp),layout_executable=pin(out/'layout'),
        ELF_misc_symbol_sizes={x:symbols[x]for x in names},observations=rows,
        actual_run_interrupts=[dict(result=x['result'],pc=x['summary']['pc'],
            IRQ_exceptions=x['summary']['exception_counts'][6],state=x['summary']['interrupt_state'])for x in summaries],
        observation_only=True,model_or_snapshot_mutated=False,physical_IRQ_behavior_proven=False,
        causal_counterfactual_performed=False,tool=pin(__file__))
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result=pin(out/'RESULT.json'),states=[dict(name=x['name'],fields=x['fields'])for x in rows])))


if __name__=='__main__':main()
