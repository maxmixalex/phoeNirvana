#!/usr/bin/env python3
"""Observe original physical destruction after normal resident close, in a copy.

The ordinary container is read and synchronized; its virtual sector contents
are not modified by the workload. This component cannot grant UI return or
hardware qualification and leaves the source NAND read-only.
"""
import argparse
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import time

from build_si3_resident import RAW_SHA,pin
from verify_si3_resident_physical_service import media_completion,completion_failures
ROOT=Path(__file__).resolve().parents[1]


def main():
    from elftools.elf.elffile import ELFFile
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('build','nand','model','compiler','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--integrated',action='store_true',help='the built PNR_SHUTDOWN includes physical release')
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    b=json.loads(a.build.read_text())
    assert b['physical_backend'] and b['container_format']==3 and b['source']['sha256']==RAW_SHA
    for role in ('elf','profile_image','source'):assert pin(b[role]['path'])==b[role]
    before=pin(a.nand);assert before['bytes']==138412032
    sources=[ROOT/'src/resident/physical_transaction_probe.S',ROOT/'src/resident/physical_shutdown_probe.c',
             ROOT/'src/resident/physical_probe.ld']
    headers=[ROOT/'src/resident'/n for n in ('resident31.h','resident_format3.h','resident_physical31.h')]
    pinned_sources=[pin(x) for x in sources+headers+[Path(__file__)]]
    saved=out/'source';saved.mkdir()
    for x in sources+headers+[Path(__file__)]:
        (saved/x.name).write_bytes(x.read_bytes())
    s=b['symbols'];probe=out/'shutdown-probe.elf'
    command=[str(a.compiler),'-std=c11','-mcpu=arm926ej-s','-marm','-Os','-nostdlib','-ffreestanding',
        '-fno-builtin','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror',
        *['-I'+str(ROOT/x) for x in ('src/resident','src/stock_container','src/virtual_disk')],
        '-DPN_RESIDENT_FORMAT3=1','-DPNR_PHYSICAL31=1',
        '-DPNR_SERVICE_ENTRY='+hex(s['pnr_service_entry']),
        '-DPNR_IDLE_CHECK='+hex(s['pnr_runtime_consistent']),
        '-DPNR_PHYSICAL_RELEASE='+hex(s['pnr_physical31_release']),
        '-DPNR_RELEASE_IN_SHUTDOWN='+str(int(a.integrated)),
        '-Wl,--build-id=none','-Wl,-T,'+str(sources[2]),*map(str,sources[:2]),'-o',str(probe)]
    built=subprocess.run(command,text=True,capture_output=True)
    (out/'build.log').write_text(built.stdout+built.stderr);built.check_returncode()
    loads=[];symbols={};config=None
    for label,file in [('resident',Path(b['elf']['path'])),('probe',probe)]:
        elf=ELFFile(io.BytesIO(file.read_bytes()))
        if label=='probe':symbols={x.name:x['st_value'] for x in elf.get_section_by_name('.symtab').iter_symbols()}
        for index,segment in enumerate(elf.iter_segments()):
            if segment['p_type']!='PT_LOAD' or not segment['p_filesz']:continue
            data=bytearray(segment.data());va=segment['p_vaddr']
            if label=='resident' and va<=s['pnr_configuration']<va+len(data):
                off=s['pnr_configuration']-va;old=bytes(data[off:off+56]);assert len(old)==56
                struct.pack_into('<2I',data,off+48,0x1153b000,0x11538000)
                config=dict(address=s['pnr_configuration'],before=old.hex(),after=bytes(data[off:off+56]).hex())
            target=out/f'{label}-{index}.bin';target.write_bytes(data);loads.append((va,target))
    assert config
    env={k:v for k,v in os.environ.items() if not k.startswith(('PN_SI2_','PN_SI3_','PN_NAND_','PN_AUDIT_','PNR_PAGE_'))}
    env.update(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(out/'nand.jsonl'),
        PN_NAND_DELTA=str(out/'nand.delta'),PNR_PAGE_PROFILE=str(out/'pages.bin'))
    command_run=[str(a.model),'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--flash',str(a.nand),'--payload',b['profile_image']['path'],'--entry',hex(symbols['pnr_phys_start']),
        '--max-instructions','900000000','--max-wall-seconds','90','--stop-pc',hex(symbols['pnr_phys_stop']),
        '--stop-on-bad','--stop-on-fault','--trace-limit','64','--io-trace-limit','64','--watch-pc-limit','64',
        '--trace',str(out/'trace.jsonl'),'--summary',str(out/'summary.json'),
        '--dump','0x110e0800','64',str(out/'report.bin'),
        '--dump',hex(s['pnr_stats']),'80',str(out/'stats.bin'),
        '--dump',hex(s['pnr_physical31_stats']),'36',str(out/'physical-stats.bin'),
        '--dump',hex(s['pnr_physical31_release_stats']),'48',str(out/'release-stats.bin'),
        '--dump','0x11000000','0xfc000',str(out/'private.bin'),
        '--dump','0x10b22ca8','148',str(out/'driver-globals.bin')]
    for va,path in loads:command_run+=['--load',hex(va),str(path)]
    watch=[s['pnr_service_entry'],s['pnr_model_transport'],s['pnr_physical31_release'],
        0x103743e8,0x1037c6d4,0x1037b094,0x10385058,0x10387784,0x10390cc0,
        0x10395004,0x10396164,0x10395294,0x103930c8]
    for va in watch:command_run+=['--watch-pc',hex(va)]
    inputs=[a.build,a.model,a.compiler,probe,*[Path(b[x]['path']) for x in ('elf','profile_image','source')],
            *[x for _,x in loads]];input_pins=[pin(x) for x in inputs]
    (out/'PLAN.json').write_text(json.dumps(dict(schema='si34-physical-shutdown-component-plan/1',
        build=pin(a.build),source_pins=pinned_sources,NAND=before,model=pin(a.model),
        command=command_run,compile_command=command,configuration=config,
        release_in_service_shutdown=a.integrated,
        no_new_virtual_sector_data_written=True,full_OS=False,hardware=False),indent=2)+'\n')
    start=time.monotonic()
    with (out/'stdout').open('w') as stdout,(out/'stderr').open('w') as stderr:
        ran=subprocess.run(command_run,env=env,stdout=stdout,stderr=stderr,timeout=105)
    summary=json.loads((out/'summary.json').read_text())
    words=list(struct.unpack('<16I',(out/'report.bin').read_bytes()))
    stats=list(struct.unpack('<20I',(out/'stats.bin').read_bytes()))
    physical=list(struct.unpack('<9I',(out/'physical-stats.bin').read_bytes()))
    release=list(struct.unpack('<12I',(out/'release-stats.bin').read_bytes()))
    counts={x['pc']:x['hits'] for x in summary['pc_watches']}
    events=[json.loads(x) for x in (out/'nand.jsonl').read_text().splitlines()]
    media=media_completion(events,(out/'nand.delta').read_bytes() if (out/'nand.delta').exists() else b'')
    bitmap=(out/'pages.bin').read_bytes() if (out/'pages.bin').exists() else b''
    native=bool(words[:8]==[0x34545350,2,4,0,4,1,0,1] and stats[:4]==[0,0,0,0] and
        physical[:5]==[4,0,0,0,0] and physical[8]==0 and release[:2]==[1,4] and release[5:8]==[0,0,0] and
        counts.get(s['pnr_model_transport'],0)==0 and counts.get(0x10395294,0)==counts.get(0x103930c8,0)==0 and
        all(counts.get(x,0)==1 for x in (0x103743e8,0x1037c6d4,0x1037b094,0x10385058,0x10387784,0x10390cc0,0x10395004,0x10396164)))
    record=dict(schema='phoe-si34-stock31-native-controller-probe/1',stage='physical-final-release',
        component_returned_nonzero=native,native_workload_completed=native,accepted=False,
        full_OS=False,hardware=False,source_pins=pinned_sources+[pin(a.build),pin(a.model),b['source']],
        source_files_unchanged_during_run=pinned_sources==[pin(x) for x in sources+headers+[Path(__file__)]],
        execution_inputs=input_pins,execution_inputs_unchanged=input_pins==[pin(x) for x in inputs],
        original_NAND=before,NAND_input_unchanged=pin(a.nand)==before,
        **media,page_profile_complete=len(bitmap)==1<<20,summary=summary,native_report=words,
        resident_stats_words=stats,physical_stats_words=physical,release_stats_words=release,
        seconds=time.monotonic()-start,returncode=ran.returncode,configuration=config,
        complete_return_qualified=False,physical_execution_allowed=False,
        release_in_service_shutdown=a.integrated,
        no_new_virtual_sector_data_written=True)
    record['execution_failure_reasons']=completion_failures(record)
    record['component_execution_passed']=not record['execution_failure_reasons']
    (out/'RESULT.json').write_text(json.dumps(record,indent=2)+'\n')
    if record['page_profile_complete']:
        (out/'PAGES.json').write_text(json.dumps(dict(schema='phoe-si34-observed-pages/1',
            interpretation='Actual normal final-release path; not complete error or indirect closure',
            flag_bits=dict(execute=1,RAM_read=2,RAM_write=4,MMIO_read=8,MMIO_write=16),
            pages=[dict(va=i<<12,flags=v) for i,v in enumerate(bitmap) if v],
            source_result=pin(out/'RESULT.json'),bitmap=pin(out/'pages.bin')),indent=2)+'\n')
    print(json.dumps({k:record[k] for k in ('component_execution_passed','seconds','native_report',
        'physical_stats_words','release_stats_words','execution_failure_reasons')}))
    if not record['component_execution_passed']:raise RuntimeError('physical shutdown component did not qualify')


if __name__=='__main__':main()
