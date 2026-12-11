#!/usr/bin/env python3
"""Exercise compiled physical resident ABI on a new controller-model instance.

Ordinary existing container only, protocol1 unchanged. No host file/sector
transport, no hardware, and no claim of complete unobserved code closure.
"""
from pathlib import Path
import argparse,io,json,os,struct,subprocess,time
from build_si3_resident import pin,RAW_SHA
ROOT=Path(__file__).resolve().parents[1]

def media_completion(events,delta):
    """Bind the unique audit footer and NAND summary to the exported bytes."""
    selected=lambda kind:[x for x in events if x.get('kind')==kind]
    coverage=selected('audit-coverage');summaries=selected('summary')
    exports=selected('delta-export-complete')
    audit=(len(coverage)==1 and coverage[0].get('complete') is True and
           coverage[0].get('overflow') is False and len(summaries)==1)
    intents=selected('mutation-intent');committed=selected('mutation-committed')
    if audit:
        summary=summaries[0]
        for key,operation in (('program_attempts','program'),('erase_attempts','erase')):
            count=summary.get(key)
            audit=bool(audit and type(count) is int and count>=0 and
                       count==sum(x.get('operation')==operation for x in intents))
        audit=bool(audit and len(intents)==len(committed) and
                   all(x.get('operation') in ('program','erase') for x in intents))
    valid=False
    if len(exports)==1 and len(summaries)==1 and len(delta)>=24 and delta[:8]==b'PNDELTA1':
        page,pages,log,count=struct.unpack_from('<4I',delta,8)
        summary_count=summaries[0].get('dirty_blocks')
        export_count=exports[0].get('dirty_blocks')
        valid=((page,pages,log)==(2112,65536,6) and count<=1024 and
               type(summary_count) is int and type(export_count) is int and
               count==summary_count==export_count and
               len(delta)==24+count*(4+135168))
        if valid:
            blocks=[struct.unpack_from('<I',delta,24+i*(4+135168))[0] for i in range(count)]
            valid=all(x<1024 for x in blocks) and len(set(blocks))==count
    return dict(NAND_audit_complete=audit,NAND_delta_complete=bool(valid),
        NAND_mutation_intents=len(intents),NAND_mutation_completions=len(committed))

def completion_failures(record):
    """A native success word alone is not a successful experiment."""
    failures=[]
    for name in ('native_workload_completed','NAND_input_unchanged',
                 'source_files_unchanged_during_run','execution_inputs_unchanged',
                 'NAND_audit_complete','NAND_delta_complete','page_profile_complete'):
        if record.get(name) is not True: failures.append(name)
    if record.get('returncode') != 0: failures.append('process return code')
    summary=record.get('summary',{})
    if summary.get('stop_reason')!='stop-pc' or summary.get('unsupported_accesses')!=0:
        failures.append('native stop reason/accesses')
    if summary.get('fault_state')!={'address':0,'data_status':0,'instruction_status':0}:
        failures.append('CPU fault state')
    counts=summary.get('exception_counts',[])
    if len(counts)!=8 or any(counts): failures.append('component CPU exception')
    mutations=[record.get(k) for k in ('NAND_mutation_intents','NAND_mutation_completions')]
    if any(type(x) is not int or x<0 for x in mutations) or mutations[0]!=mutations[1]:
        failures.append('incomplete NAND mutation')
    return failures

def main():
    from elftools.elf.elffile import ELFFile
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('build','nand','model','compiler','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--fresh-txid',type=int)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    b=json.loads(a.build.read_text());assert b['physical_backend'] and b['container_format']==3 and b['source']['sha256']==RAW_SHA
    for k in ('elf','profile_image','source'):assert pin(Path(b[k]['path']))==b[k]
    before=pin(a.nand);assert before['bytes']==138412032
    if a.fresh_txid is not None:assert 0<a.fresh_txid<2**64
    sources=[ROOT/'src/resident/physical_transaction_probe.S',ROOT/'src/resident/physical_transaction_probe.c',ROOT/'src/resident/physical_probe.ld']
    headers=[ROOT/'src/resident/resident31.h',ROOT/'src/resident/resident_format3.h',ROOT/'src/stock_container/pnst_rel31_flush.h']
    saved=out/'executed-source';saved.mkdir()
    for source in sources+headers+[Path(__file__)]:
        target=saved/source.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(source.read_bytes())
    source_pins=[pin(x) for x in sources+headers+[Path(__file__)]]
    s=b['symbols'];probe=out/'transaction-probe.elf'
    command=[str(a.compiler),'-std=c11','-mcpu=arm926ej-s','-marm','-O2','-nostdlib','-ffreestanding','-fno-builtin',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror',
        *['-I'+str(ROOT/x) for x in ('src/resident','src/stock_container','src/virtual_disk')],
        '-DPN_RESIDENT_FORMAT3=1','-DPNR_PHYSICAL31=1','-DPNR_FRESH_READ='+str(int(a.fresh_txid is not None)),
        '-DPNR_EXPECTED_TXID='+str(a.fresh_txid or 0)+'ULL','-DPNR_FORMAT3_ADDRESS='+hex(s['pnr_format3']),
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
        '--dump','0x110e0800','64',str(out/'report.bin'),
        '--dump',hex(s['pnr_stats']),'80',str(out/'stats.bin'),
        '--dump',hex(s['pnr_physical31_stats']),'36',str(out/'physical-stats.bin'),
        '--dump',hex(s['pnr_physical31_flush_stats']),'16',str(out/'flush-stats.bin')]
    for va,path in loads:run+=['--load',hex(va),str(path)]
    for va in (s['pnr_service_entry'],s['pnr_model_transport'],0x10396060,0x10395004,0x10396164,0x10399fc8,0x1039c880,0x10395294,0x103930c8):run+=['--watch-pc',hex(va)]
    (out/'PLAN.json').write_text(json.dumps(dict(schema='si34-physical-resident-probe-plan/1',build=pin(a.build),source_pins=source_pins,
        NAND=before,model=pin(a.model),compiler=pin(a.compiler),configuration=config,command=run,compile_command=command,
        fresh_txid=a.fresh_txid,protocol=1,accepted=False,hardware=False),indent=2)+'\n')
    execution_paths=[a.build,a.model,a.compiler,probe,
        *[Path(b[k]['path']) for k in ('elf','profile_image','source')],
        *[path for _,path in loads]]
    execution_pins=[pin(x) for x in execution_paths]
    start=time.monotonic()
    with (out/'stdout').open('w') as stdout,(out/'stderr').open('w') as stderr:
        ran=subprocess.run(run,env=env,stdout=stdout,stderr=stderr,timeout=105)
    summary=json.loads((out/'summary.json').read_text());words=list(struct.unpack('<16I',(out/'report.bin').read_bytes()))
    stats=list(struct.unpack('<20I',(out/'stats.bin').read_bytes()));physical=list(struct.unpack('<9I',(out/'physical-stats.bin').read_bytes()))
    flush=list(struct.unpack('<4I',(out/'flush-stats.bin').read_bytes()))
    counts={x['pc']:x['hits'] for x in summary['pc_watches']}
    events=[json.loads(x) for x in (out/'nand.jsonl').read_text().splitlines()]
    media=media_completion(events,(out/'nand.delta').read_bytes() if (out/'nand.delta').is_file() else b'')
    bitmap=(out/'pages.bin').read_bytes() if (out/'pages.bin').is_file() else b''
    old=words[7]|words[8]<<32;new=words[9]|words[10]<<32
    completed=bool(summary['stop_reason']=='stop-pc' and not summary['unsupported_accesses'] and words[:2]==[0x33545250,2] and
        stats[:4]==[0,0,0,0] and physical[:5]==[4,0,0,0,0] and physical[8]==0 and words[11]==4 and words[13]==0 and
        flush[1]==0xfa7 and flush[2]&4 and flush[3]>=words[12]>0 and counts.get(s['pnr_model_transport'],0)==0 and
        counts.get(0x10395294,0)==counts.get(0x103930c8,0)==0 and counts.get(0x10395004,0)==1 and counts.get(0x10396164,0)==1 and
        (new==old==a.fresh_txid and words[5:7]==[1,0] if a.fresh_txid is not None else new==old+3 and words[5:7]==[3,3]))
    record=dict(schema='phoe-si34-stock31-native-controller-probe/1',stage='resident-fresh' if a.fresh_txid is not None else 'resident-write',
        component_returned_nonzero=completed,native_workload_completed=completed,
        accepted=False,hardware=False,full_OS=False,
        source_pins=source_pins+[pin(a.build),pin(a.model),b['source']],source_files_unchanged_during_run=source_pins==[pin(x) for x in sources+headers+[Path(__file__)]],
        execution_inputs=execution_pins,execution_inputs_unchanged=execution_pins==[pin(x) for x in execution_paths],
        original_NAND=before,NAND_input_unchanged=pin(a.nand)==before,
        **media,page_profile_complete=len(bitmap)==1<<20,transaction_before=old,transaction_after=new,
        summary=summary,native_report=words,resident_stats_words=stats,physical_stats_words=physical,flush_stats_words=flush,
        seconds=time.monotonic()-start,returncode=ran.returncode,configuration=config,
        known_acceptance_gap='Protocol1 acknowledged descriptor corruption may roll back; mirrored draft unchanged.')
    record['execution_failure_reasons']=completion_failures(record)
    record['component_execution_passed']=not record['execution_failure_reasons']
    (out/'RESULT.json').write_text(json.dumps(record,indent=2)+'\n')
    if record['page_profile_complete']:
        (out/'PAGES.json').write_text(json.dumps(dict(schema='phoe-si34-observed-pages/1',
            interpretation='Observed successful resident requests only; no complete indirect/error closure',
            flag_bits=dict(execute=1,RAM_read=2,RAM_write=4,MMIO_read=8,MMIO_write=16),
            pages=[dict(va=i<<12,flags=v) for i,v in enumerate(bitmap) if v],source_result=pin(out/'RESULT.json'),bitmap=pin(out/'pages.bin')),indent=2)+'\n')
    print(json.dumps({k:record[k] for k in ('component_returned_nonzero','seconds','native_report','physical_stats_words','flush_stats_words','NAND_mutation_intents')}))
    if not record['component_execution_passed']:
        raise RuntimeError('physical component verification failed: '+', '.join(record['execution_failure_reasons']))
if __name__=='__main__':main()
