#!/usr/bin/env python3
"""Exercise bounded native Nest dispatch on a fresh controller-model instance.

Creates only fixed exclusive synthetic fixtures in an isolated NAND COW delta.
Original NAND input remains read-only; protocol1 unchanged. No host file/sector
transport, no hardware, and no claim of complete unobserved code closure.
"""
from pathlib import Path
import argparse,io,json,os,struct,subprocess,time
from build_si3_resident import pin,RAW_SHA
ROOT=Path(__file__).resolve().parents[1]

from verify_si3_resident_physical_service import media_completion,completion_failures

def main():
    from elftools.elf.elffile import ELFFile
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('build','nand','model','compiler','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    b=json.loads(a.build.read_text());assert b['physical_backend'] and b['container_format']==3 and b['source']['sha256']==RAW_SHA
    for k in ('elf','profile_image','source'):assert pin(Path(b[k]['path']))==b[k]
    before=pin(a.nand);assert before['bytes']==138412032
    assert b.get('nest_gateway') is True and b['nest_layout']['static_bytes']==5128
    assert b['nest_layout']['observer_bytes']==36 and b['nest_layout']['observer_protocol']==[0x4f524e50,1,0x10396b4c,0x10396d90]
    assert len(b['nest_observer_patches'])==2
    sources=[ROOT/'src/resident/physical_nest_probe.S',ROOT/'src/resident/physical_nest_probe.c',ROOT/'src/resident/physical_probe.ld']
    headers=[ROOT/'src/resident/resident31.h',ROOT/'src/resident/resident_format3.h',ROOT/'src/stock_container/pnst_rel31_flush.h',ROOT/'src/nest/pn_nest_rel31.h',ROOT/'src/nest/pn_nest_stock31_protocol.h',ROOT/'src/nest/pn_nest.h']
    saved=out/'executed-source';saved.mkdir()
    for source in sources+headers+[Path(__file__)]:
        target=saved/source.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(source.read_bytes())
    source_pins=[pin(x) for x in sources+headers+[Path(__file__)]]
    s=b['symbols'];probe=out/'nest-probe.elf'
    command=[str(a.compiler),'-std=c11','-mcpu=arm926ej-s','-marm','-O2','-nostdlib','-ffreestanding','-fno-builtin',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror',
        *['-I'+str(ROOT/x) for x in ('src/resident','src/stock_container','src/virtual_disk')],
        '-DPN_RESIDENT_FORMAT3=1','-DPNR_PHYSICAL31=1','-DPN_RESIDENT_NEST=1',
        '-DPNR_NEST_AUTHORITY='+hex(s['pnr_nest_authority']),'-DPNR_FORMAT3_ADDRESS='+hex(s['pnr_format3']),
        '-DPNR_SERVICE_ENTRY='+hex(s['pnr_service_entry']),'-Wl,-T,'+str(sources[2]),*map(str,sources[:2]),'-o',str(probe)]
    built=subprocess.run(command,capture_output=True,text=True,timeout=30)
    (out/'build.log').write_text(built.stdout+built.stderr);assert not built.returncode,built.stderr
    loads=[];symbols={};config=None
    for label,file in [('resident',Path(b['elf']['path'])),('probe',probe)]:
        elf=ELFFile(io.BytesIO(file.read_bytes()))
        if label=='probe':symbols={x.name:x['st_value'] for x in elf.get_section_by_name('.symtab').iter_symbols()}
        for n,segment in enumerate(elf.iter_segments()):
            if segment['p_type']!='PT_LOAD' or not segment['p_filesz']:continue
            data=bytearray(segment.data());va=segment['p_vaddr']
            if label=='resident' and va<=s['pnr_configuration']<va+len(data):
                off=s['pnr_configuration']-va;old=bytes(data[off:off+56]);assert len(old)==56
                struct.pack_into('<2I',data,off+48,0x1153b000,0x11538000)
                config=dict(address=s['pnr_configuration'],before=old.hex(),after=bytes(data[off:off+56]).hex())
            path=out/f'{label}-{n}.bin';path.write_bytes(data);loads.append((va,path))
    assert config
    env=os.environ.copy()
    for key in list(env):
        if key.startswith(('PN_SI2_','PN_SI3_','PN_NAND_','PN_AUDIT_','PNR_PAGE_')):del env[key]
    env.update(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(out/'nand.jsonl'),PN_NAND_DELTA=str(out/'nand.delta'),PNR_PAGE_PROFILE=str(out/'pages.bin'))
    run=[str(a.model),'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205','--flash',str(a.nand),
        '--payload',b['profile_image']['path'],'--entry',hex(symbols['pnr_phys_start']),
        '--max-instructions','900000000','--max-wall-seconds','90','--stop-pc',hex(symbols['pnr_phys_stop']),
        '--stop-on-bad','--stop-on-fault','--trace-limit','64','--io-trace-limit','64','--watch-pc-limit','64',
        '--trace',str(out/'trace.jsonl'),'--summary',str(out/'summary.json'),
        '--dump','0x110e0800','128',str(out/'report.bin'),
        '--dump',hex(s['pnr_stats']),'80',str(out/'stats.bin'),
        '--dump',hex(s['pnr_physical31_stats']),'36',str(out/'physical-stats.bin'),
        '--dump',hex(s['pnr_physical31_flush_stats']),'16',str(out/'flush-stats.bin'),
        '--dump',hex(s['pnnest_rel31_observer']),'36',str(out/'source-observer.bin')]
    for va,path in loads:run+=['--load',hex(va),str(path)]
    for va in (s['pnr_service_entry'],s['pnr_model_transport'],0x10396060,0x10395004,0x10396164,0x10399fc8,0x1039c880,0x10395294,0x103930c8):run+=['--watch-pc',hex(va)]
    (out/'PLAN.json').write_text(json.dumps(dict(schema='si34-physical-nest-probe-plan/1',build=pin(a.build),source_pins=source_pins,
        NAND=before,model=pin(a.model),compiler=pin(a.compiler),configuration=config,command=run,compile_command=command,
        source_delete_allowed=False,lower_barrier=False,protocol=1,accepted=False,hardware=False),indent=2)+'\n')
    execution_paths=[a.build,a.model,a.compiler,probe,
        *[Path(b[k]['path']) for k in ('elf','profile_image','source')],
        *[path for _,path in loads]]
    execution_pins=[pin(x) for x in execution_paths]
    start=time.monotonic()
    with (out/'stdout').open('w') as stdout,(out/'stderr').open('w') as stderr:
        ran=subprocess.run(run,env=env,stdout=stdout,stderr=stderr,timeout=105)
    summary=json.loads((out/'summary.json').read_text());words=list(struct.unpack('<32I',(out/'report.bin').read_bytes()))
    stats=list(struct.unpack('<20I',(out/'stats.bin').read_bytes()));physical=list(struct.unpack('<9I',(out/'physical-stats.bin').read_bytes()))
    flush=list(struct.unpack('<4I',(out/'flush-stats.bin').read_bytes()))
    observer=list(struct.unpack('<9I',(out/'source-observer.bin').read_bytes()))
    counts={x['pc']:x['hits'] for x in summary['pc_watches']}
    events=[json.loads(x) for x in (out/'nand.jsonl').read_text().splitlines()]
    media=media_completion(events,(out/'nand.delta').read_bytes() if (out/'nand.delta').is_file() else b'')
    bitmap=(out/'pages.bin').read_bytes() if (out/'pages.bin').is_file() else b''
    completed=bool(summary['stop_reason']=='stop-pc' and not summary['unsupported_accesses'] and words[:2]==[0x334e5250,2] and
        stats[:4]==[0,0,0,0] and physical[:5]==[4,0,0,0,0] and physical[8]==0 and
        words[7:15]==[1,3,1,2301,2301,2301,1,4] and words[18:20]==[0,0] and words[20:27]==[1,4,1,2301,1,1,2301] and
        stats[6]==4 and stats[7]==0 and counts.get(s['pnr_model_transport'],0)==0 and
        counts.get(0x10395294,0)==counts.get(0x103930c8,0)==0 and counts.get(0x10395004,0)==1 and
        observer[0]==observer[3]==observer[4]==observer[7]==0 and observer[5]>0)
    record=dict(schema='phoe-si34-stock31-native-nest-probe/2',stage='resident-nest-file-and-tree-gateway',
        component_returned_nonzero=completed,native_workload_completed=completed,
        accepted=False,hardware=False,full_OS=False,
        source_pins=source_pins+[pin(a.build),pin(a.model),b['source']],source_files_unchanged_during_run=source_pins==[pin(x) for x in sources+headers+[Path(__file__)]],
        execution_inputs=execution_pins,execution_inputs_unchanged=execution_pins==[pin(x) for x in execution_paths],
        original_NAND=before,NAND_input_unchanged=pin(a.nand)==before,
        **media,page_profile_complete=len(bitmap)==1<<20,source_delete_allowed=False,lower_barrier=False,container_transaction_unchanged=completed,
        summary=summary,native_report=words,resident_stats_words=stats,physical_stats_words=physical,flush_stats_words=flush,
        source_observer_words=observer,derived_observer_patches=b['nest_observer_patches'],
        seconds=time.monotonic()-start,returncode=ran.returncode,configuration=config,
        known_acceptance_gap='Same-instance synthetic controller-model copy; no whole-system boot, power-loss durability, restart identity, or physical hardware claim.')
    record['execution_failure_reasons']=completion_failures(record)
    record['component_execution_passed']=not record['execution_failure_reasons']
    (out/'RESULT.json').write_text(json.dumps(record,indent=2)+'\n')
    if record['page_profile_complete']:
        (out/'PAGES.json').write_text(json.dumps(dict(schema='phoe-si34-observed-pages/1',
            interpretation='Observed actual Nest copy/conflict and storage-lease negative controls; no complete indirect/error closure',
            flag_bits=dict(execute=1,RAM_read=2,RAM_write=4,MMIO_read=8,MMIO_write=16),
            pages=[dict(va=i<<12,flags=v) for i,v in enumerate(bitmap) if v],source_result=pin(out/'RESULT.json'),bitmap=pin(out/'pages.bin')),indent=2)+'\n')
    print(json.dumps({k:record[k] for k in ('component_returned_nonzero','seconds','native_report','physical_stats_words','flush_stats_words','NAND_mutation_intents')}))
    if not record['component_execution_passed']:
        raise RuntimeError('physical component verification failed: '+', '.join(record['execution_failure_reasons']))
if __name__=='__main__':main()
