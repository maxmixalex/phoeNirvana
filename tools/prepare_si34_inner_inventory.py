#!/usr/bin/env python3
"""Prepare, never execute, the exact Standard r6 persistent-container reader.

Fresh original3.1 diagnostic initialization uses the existing native model and
readonly source NAND. The Home snapshot is a provenance input, never resumed.
This request does not qualify GUI state, a normal boot, or physical hardware.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess

ROOT=Path(__file__).resolve().parents[1]
HOME_SHA='5c8bd2d899ef4246bbc7b4d231be788f08416389434f843ad4f139ba16c525ed'
BUILD_SHA='03c24ba2c2eeb9c6e8eff9596cce366f5b560f8cee0ed3d36ec5e7fe66585662'
REVISION_SHA='f835d62e42a3a2c8c574af3584772be6e0dd094677b021f62fa26a6c1bbc38a0'
MODEL_SHA='ec55244f4a56abfab0b864c12d36474b5296e195e109a8780479fce9345d34e6'
RAW_SHA='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
ARENA=(0x11140000,0x11e00000)

def require(ok,why):
    if not ok:raise ValueError(why)

def pin(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb')as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(path),bytes=path.stat().st_size,sha256=digest)

def checked(value):
    require(pin(value['path'])==value,'input pin differs: '+value['path'])
    return Path(value['path'])

def json_file(path):return json.loads(Path(path).read_text())

def command_line(inputs,profile,run,symbols,loads):
    argv=[inputs['component_model']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--flash',inputs['NAND']['path'],'--payload',str(profile),'--entry',hex(symbols['pnr_phys_start']),
        '--max-instructions','6000000000','--max-wall-seconds','330','--stop-pc',hex(symbols['pnr_phys_stop']),
        '--stop-on-bad','--stop-on-fault','--trace-limit','64','--io-trace-limit','128','--watch-pc-limit','64',
        '--trace',str(run/'trace.jsonl'),'--summary',str(run/'summary.json'),
        '--dump','0x110e0000','0x800',str(run/'probe.ram.bin'),
        '--dump',hex(json_file(inputs['component_build']['path'])['symbols']['pnr_stats']),'80',str(run/'stats.ram.bin'),
        '--dump',hex(ARENA[0]),str(ARENA[1]-ARENA[0]),str(run/'capture.ram.bin')]
    for addr,p in loads:argv+=['--load',hex(addr),str(p)]
    resident_symbols=json_file(inputs['component_build']['path'])['symbols']
    for addr in (0x10395630,0x10395c58,0x1039577c,0x10396164,symbols['pnr_phys_deny_format'],
                 *[resident_symbols[n]for n in ('pnr_initialize','pnr_service_entry','pnr_model_transport')]):
        argv+=['--watch-pc',hex(addr)]
    return argv

def prepare(workspace,output):
    from elftools.elf.elffile import ELFFile
    base=Path(workspace).resolve(strict=True);out=Path(output).absolute()
    from si34_inner_admission import inputs_for_home,source_paths,compile_command,reconstructed_profile,source_stat
    from si34_inner_audit import fixed_environment
    inputs,build,cfg=inputs_for_home(base)
    sources=source_paths();source_pins=[pin(p)for p in sources]
    out.mkdir(parents=True,exist_ok=False)
    elf_path=out/'container-export.elf'
    command=compile_command(inputs,elf_path)
    built=subprocess.run(command,env=fixed_environment(),capture_output=True,text=True,timeout=30)
    (out/'build.log').write_text(built.stdout+built.stderr)
    require(built.returncode==0,'ARM build failed; see build.log')
    elf=ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbols={s.name:s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols()}
    require('pnr_unused_inventory'not in symbols,'unused directory implementation remained reachable')
    code=elf.get_section_by_name('.text');wrapper=out/'container-export.bin';wrapper.write_bytes(code.data())
    require(code['sh_addr']==0x11e10000 and code['sh_addr']+code['sh_size']<=0x11e20000,'code bounds differ')
    loads=[(code['sh_addr'],wrapper)]
    resident=ELFFile(io.BytesIO(checked(inputs['resident_elf']).read_bytes()))
    for i,s in enumerate(resident.iter_segments()):
        if s['p_type']=='PT_LOAD':
            require(s['p_vaddr']+s['p_memsz']<=ARENA[0] or s['p_vaddr']>=ARENA[1],
                    'resident overlaps sparse export arena')
            if not s['p_filesz']:continue
            p=out/('resident-'+str(i)+'.bin');p.write_bytes(s.data());loads.append((s['p_vaddr'],p))
    image,patches=reconstructed_profile(inputs,symbols)
    profile=out/'probe-image.bin';profile.write_bytes(image)
    run=out/'execution'
    argv=command_line(inputs,profile,run,symbols,loads)
    require(source_pins==[pin(p)for p in sources],'source changed during preparation')
    for value in inputs.values():checked(value)
    request=dict(source_NAND_stat=source_stat(inputs['NAND']['path']),schema='si34-inner-inventory-capture-request/2',inputs=inputs,sources=source_pins,
        build_command=command,probe_symbols=symbols,artifacts=[pin(p)for p in out.iterdir()if p.is_file()],
        diagnostic_RAM_patches=patches,argv=argv,
        unused_resident_shared_range=dict(lo=0x11538000,hi=0x1153c000,overlaps_export_arena=True,
            production_gateway_not_loaded=True,required_zero_entry_hits=['pnr_initialize','pnr_service_entry','pnr_model_transport']),
        environment={'PN_NAND_READONLY':'1','PN_NAND_AUDIT':str(run/'nand.jsonl'),'PN_NAND_DELTA':str(run/'nand.delta')},
        execution_environment=fixed_environment({'PN_NAND_READONLY':'1','PN_NAND_AUDIT':str(run/'nand.jsonl'),'PN_NAND_DELTA':str(run/'nand.delta')}),
        clear_environment_policy='allowlist-only-no-LD-injection-no-Python-optimization',
        execution_directory=str(run),guest_executed=False,execution_admitted=False,
        budget=dict(max_instructions=6000000000,max_wall_seconds=330,host_timeout_seconds=345,
            maximum_RSS_MiB=768,minimum_free_MiB_prepare=1400,minimum_free_MiB_execute=1200,
            minimum_free_MiB_running=1050,maximum_new_artifacts_MiB=128,NAND_copy_bytes=0,
            diagnostic_export_bytes=ARENA[1]-ARENA[0]),
        required_collection=['exact input/source/artifact pins before and after',
            'complete original native EOF and close receipts',
            'stop-PC, no fault/reset/unsupported and format-denial not called',
            'complete read-only NAND audit; zero mutation attempts and exact24B empty PNDELTA1',
            'decode all 8203 sectors and compare full native SHA256'],
        scope='Fresh original3.1 diagnostic component over the immutable Home NAND; not Home CPU continuation, GUI, power-loss, or hardware qualification',
        next_stage='strict format3 recovery on a new captured copy only; original ARM REL readonly full inventory with explicit single-task fixtures')
    (out/'REQUEST.json').write_text(json.dumps(request,indent=2)+'\n')
    return pin(out/'REQUEST.json')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--workspace',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    print(json.dumps(prepare(a.workspace,a.output)))
