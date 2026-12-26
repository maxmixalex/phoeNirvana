#!/usr/bin/env python3
"""Build an explicit ordinary-GUI native allocation-pressure diagnostic.

This module has no OS hooks. An independently compiled diagnostic save module
imports its explicitly bound entry, and both manifests are required before application.
Original allocation, reclaim, logging, NULL return and free remain native.
"""
import argparse
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess

from elftools.elf.elffile import ELFFile
from build_si34_save_publish import load_module as load_save, START as SAVE_START, oom_entry
from si34_cm24_return import pin, check, sha, RAW_SHA
from si34_cm24_save_guard import branch

ROOT=Path(__file__).resolve().parents[1]
BASE,START,END=0x10000000,0x116d4000,0x116d6000
ID='native-OOM-pressure-diagnostic-cm24-v1'
AFTER_LOG_ID='native-OOM-pressure-diagnostic-cm24-v2'
NAMES=['cm24_oom_probe.c','cm24_oom_probe.h','cm24_oom_probe.ld']
GUARDS=((0x10329064,0x10329108),(0x103292e0,0x103292e4),
        (0x104210e8,0x10421160),(0x10421164,0x10421700),
        (0x103a8eec,0x103a92b8),(0x103a9404,0x103a96e4))
PRESSURE_ALLOCATORS={'low-level':0,'original-wrapper':1}
V3_GUARDS=((0x10329064,0x10329118),*GUARDS[1:],(0x10068288,0x100682b4),
           (0x10067b04,0x10067c64),(0x1004b684,0x1004b714))
ABI=dict(state_bytes=252,record_bytes=32,capacity=4096,ledger_bytes=131072,phases=6)

def elf_image(path,start=START):
    check(type(start) is int and start in (START,oom_entry('after-log')),'unsupported probe start')
    end=start+(END-START)
    elf=ELFFile(io.BytesIO(Path(path).read_bytes()))
    check(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','ARM32 LE required')
    symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    blob=bytearray(end-start);occupied=bytearray(len(blob));loads=[]
    for s in elf.iter_segments():
        if s['p_type']!='PT_LOAD' or not s['p_memsz']:continue
        va,n,f=(s[k] for k in ('p_vaddr','p_memsz','p_filesz'));offset=va-start
        check(start<=va<va+n<=end and 0<=f<=n and s['p_flags'] in (5,6),'probe load extent/permissions')
        check(not any(occupied[offset:offset+n]),'overlapping loads')
        occupied[offset:offset+n]=bytes([1])*n;blob[offset:offset+f]=s.data()
        loads.append(dict(address=va,bytes=n,file_bytes=f,flags=s['p_flags']))
    check(elf['e_entry']==symbols['pnmp_archive_allocate']==start,'bound diagnostic entry differs')
    check(start<symbols['__pnmp_end']<=end,'diagnostic exceeds two pages')
    for name in ('pnmp_archive_allocate','pnmp_original_return_observed','pnmp_before_ledger_release',
                 'pnmp_after_ledger_release','pnmp_terminal'):
        a=symbols[name];check(a%4==0 and any(x['flags']==5 and x['address']<=a<x['address']+x['bytes'] for x in loads),'observer outside RX')
    a=symbols['pnmp_cm24'];check(any(x['flags']==6 and x['address']<=a<a+ABI['state_bytes']<=x['address']+x['bytes'] for x in loads),'state outside RW')
    check(blob[a-start:a-start+ABI['state_bytes']]==bytes(ABI['state_bytes']),'diagnostic state not initially zero')
    return bytes(blob),symbols,loads

def bindings(save_manifest,font_plan,trigger_attempt=None,final_pressure_allocator=None):
    save,blob,syms=load_save(save_manifest)
    start=oom_entry(save.get('diagnostic_pressure_layout','legacy'))
    check(save.get('native_OOM_probe_required') is True and save.get('diagnostic_only') is True and
          syms.get('pnmp_archive_allocate')==start,'explicit diagnostic save required')
    elf=ELFFile(io.BytesIO(Path(save['elf']['path']).read_bytes()))
    entry=next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name=='pn34_checked_archive_open')
    lo,n=entry['st_value'],entry['st_size']
    sites=[a for a in range(lo,lo+n,4) if blob[a-SAVE_START:a-SAVE_START+4]==branch(a,start,True)]
    check(len(sites)==1,'one direct checked-archive allocation import required')
    plan=json.loads(Path(font_plan).read_text())
    check(plan['schema']=='si34-font-independent-pages/1' and plan['controls_bytes']==8192 and
          len(plan['fonts'])==74,'exact 74-pool font plan required')
    control=plan['controls_address'];check(control%4==0 and BASE<=control<control+74*68<0x12000000,'font control range')
    imports=dict(pnsp_cm24=syms['pnsp_cm24'],pnft_cm24=syms['pnft_cm24'],
        __pnmp_expected_lr=sites[0]+4,__pnmp_pnv_controls=control)
    if start!=START:imports.update(__pnmp_start=start,__pnmp_limit=start+8192)
    if trigger_attempt is not None:
        check(type(trigger_attempt) is int and trigger_attempt in (1,2),'diagnostic trigger must be first or second attempt')
        imports['__pnmp_trigger_attempt']=trigger_attempt
    if final_pressure_allocator is not None:
        check(final_pressure_allocator in PRESSURE_ALLOCATORS,'unsupported final pressure allocator')
        imports['__pnmp_final_pressure_wrapper']=PRESSURE_ALLOCATORS[final_pressure_allocator]
    return imports

def original_guards(raw,version=2):
    check(sha(raw)==RAW_SHA,'exact CM24 raw required')
    return [dict(address=lo,bytes=hi-lo,sha256=sha(raw[lo-BASE:hi-BASE])) for lo,hi in (V3_GUARDS if version>=3 else GUARDS)]

def load_module(path):
    path=Path(path).resolve(strict=True);m=json.loads(path.read_text())
    check(m['schema'] in tuple('si34-native-OOM-probe-build/'+str(v) for v in (1,2,3,4)) and m['diagnostic_only'] is True and
          m['actual_native_NULL_observed'] is False and m['ordinary_GUI_retry_qualified'] is False and
          m['physical_execution_allowed'] is False,'unsupported probe qualification')
    for spec in (m['elf'],m['pages'],m['save_module'],m['font_plan'],m['original'],*m['sources']):
        check(pin(spec['path'])==spec,'diagnostic input changed: '+spec['path'])
    version=int(m['schema'].rsplit('/',1)[1]);trigger=m.get('trigger_attempt')
    layout=m.get('diagnostic_pressure_layout','legacy');start=oom_entry(layout);end=start+8192
    check((version<4 and layout=='legacy' and 'diagnostic_pressure_layout' not in m) or
          (version==4 and layout=='after-log' and m.get('runtime_module_id')==AFTER_LOG_ID),
          'diagnostic layout/schema differs')
    allocator=m.get('final_pressure_allocator')
    check((version<3 and allocator is None) or (version>=3 and allocator in PRESSURE_ALLOCATORS),
          'diagnostic final pressure policy differs')
    check((m['schema'].endswith('/1') and trigger is None) or
          (version in (2,3,4) and type(trigger) is int and trigger in (1,2)),'diagnostic trigger schema differs')
    imported=bindings(m['save_module']['path'],m['font_plan']['path'],trigger,allocator)
    save,_,_=load_save(m['save_module']['path'])
    check(save.get('diagnostic_pressure_layout','legacy')==layout,'paired save layout differs')
    blob,symbols,loads=elf_image(m['elf']['path'],start)
    check(blob==Path(m['pages']['path']).read_bytes() and symbols==m['symbols'] and loads==m['loads'],'diagnostic ELF differs')
    check(m['imports']==imported and all(symbols[k]==v for k,v in imported.items()),'save/pressure ABI bindings differ')
    check(m['abi']==ABI and m['assigned_reservation']==[start,end] and m['module_bytes']==end-start and
          m['used_bytes']==symbols['__pnmp_end']-start,'diagnostic ABI/range')
    check(m['original_ranges']==original_guards(Path(m['original']['path']).read_bytes(),version),'original allocator guards differ')
    check(m['preserved_existing_allocator_callsite']==0x10421160 and m['patches']==[],'probe must not replace native services')
    return m,blob,symbols

def paired_save(probe_path,save_path):
    m,_,_=load_module(probe_path)
    check(m['save_module']==pin(save_path),'diagnostic/save manifest pair differs')
    return m

def module_id(module):
    return AFTER_LOG_ID if module.get('diagnostic_pressure_layout')=='after-log' else ID

def log_combination(probe_path,log_path):
    """Allow only the explicit relocated diagnostic beside an exact log module."""
    m,_,_=load_module(probe_path)
    check(m.get('diagnostic_pressure_layout')=='after-log',
          'log progress and legacy OOM diagnostic share a reservation')
    from build_si34_log_progress import load_module as load_log, END as LOG_END
    log,_,_=load_log(log_path)
    check(module_id(m) not in log['conflicts_with'] and
          m['assigned_reservation']==[LOG_END,LOG_END+8192] and m['original']==log['original'],
          'log/diagnostic placement or original source differs')
    return m

def check_native_image(image,m):
    for r in m['original_ranges']:
        o=r['address']-BASE;check(sha(image[o:o+r['bytes']])==r['sha256'],'original allocation/free body changed')

def apply_oom_probe(image,original,module_path,used_end,reserved_end,save_manifest):
    check(sha(original)==RAW_SHA and len(image)==reserved_end-BASE,'diagnostic runtime extent/source')
    m,blob,symbols=load_module(module_path);paired_save(module_path,save_manifest)
    start,end=m['assigned_reservation']
    save,page,_=load_save(save_manifest)
    check(image[SAVE_START-BASE:SAVE_START-BASE+len(page)]==page,'paired save page missing')
    check(used_end<=start<end<=reserved_end and image[used_end-BASE:end-BASE]==bytes([0xa7])*(end-used_end),'probe range/gap is not unused canary')
    check_native_image(image,m);image[start-BASE:end-BASE]=blob
    return dict(id=module_id(m),physical_start=start,bytes=end-start,manifest=pin(module_path),pages=m['pages'],
        symbols=symbols,mapping='native-common-TTBR-identity',private_mapping=False,
        diagnostic_only=True,save_module=m['save_module'],actual_native_NULL_observed=False)

def verify_oom_probe(row,image,used_end,reserved_end,save_manifest):
    check(row['id'] in (ID,AFTER_LOG_ID) and row['bytes']==END-START and
          row['mapping']=='native-common-TTBR-identity' and row['private_mapping'] is False and
          row['diagnostic_only'] is True and row['actual_native_NULL_observed'] is False,'diagnostic module metadata')
    check(pin(row['manifest']['path'])==row['manifest'],'diagnostic manifest changed')
    m,blob,symbols=load_module(row['manifest']['path']);paired_save(row['manifest']['path'],save_manifest)
    start,end=m['assigned_reservation'];check(row['physical_start']==start and row['id']==module_id(m),
                                            'diagnostic row address/identity differs')
    check(row['save_module']==m['save_module'] and row['pages']==m['pages'] and row['symbols']==symbols,'diagnostic pair/ELF metadata')
    check(used_end<=start<end<=reserved_end and image[used_end-BASE:start-BASE]==bytes([0xa7])*(start-used_end),'diagnostic preceding gap')
    check(image[start-BASE:end-BASE]==blob,'diagnostic image differs');check_native_image(image,m)
    return end

def build(compiler,out,save_manifest,font_plan,raw,trigger_attempt=1,final_pressure_allocator='original-wrapper'):
    imports=bindings(save_manifest,font_plan,trigger_attempt,final_pressure_allocator);save,_,_=load_save(save_manifest)
    layout=save.get('diagnostic_pressure_layout','legacy');start=oom_entry(layout);end=start+8192
    out.mkdir(parents=True,exist_ok=False);saved=out/'source';saved.mkdir();sources=[]
    for n in NAMES:
        q=saved/n;shutil.copyfile(ROOT/'src/save_service'/n,q);sources.append(pin(q))
    # Compile against the exact headers captured by the paired save build.
    for spec in save['sources']:
        q=Path(spec['path'])
        if q.suffix!='.h' or q.name=='cm24_oom_probe.h':continue
        target=saved/q.name;check(not target.exists(),'duplicate dependency header')
        shutil.copyfile(q,target);sources.append(pin(target))
    # Older save-module archives predate the shared guest ABI header.
    abi=saved/'pn_guest_64.h'
    if not abi.exists():
        shutil.copyfile(ROOT/'src/save_service'/abi.name,abi);sources.append(pin(abi))
    helper=saved/Path(__file__).name;shutil.copyfile(__file__,helper);sources.append(pin(helper))
    compiler=Path(shutil.which(str(compiler)) or compiler).resolve(strict=True);elf=out/'native-oom-probe.elf'
    command=[str(compiler),'-std=c11','-Os','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin',
        '-fno-stack-protector','-fno-pic','-fno-pie','-fno-lto','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
        '-fstack-usage','-Wall','-Wextra','-Werror','-nostdlib','-I'+str(saved),'-Wl,--build-id=none',
        '-Wl,-T,'+str(saved/'cm24_oom_probe.ld'),
        *['-Wl,--defsym='+k+'='+hex(v) for k,v in imports.items()],str(saved/'cm24_oom_probe.c'),'-o',str(elf)]
    r=subprocess.run(command,capture_output=True);(out/'build.stdout').write_bytes(r.stdout);(out/'build.stderr').write_bytes(r.stderr);r.check_returncode()
    blob,symbols,loads=elf_image(elf,start);binary=out/'native-oom-probe.pages.bin';binary.write_bytes(blob)
    m=dict(schema='si34-native-OOM-probe-build/'+('3' if layout=='legacy' else '4'),trigger_attempt=trigger_attempt,final_pressure_allocator=final_pressure_allocator,diagnostic_only=True,actual_native_NULL_observed=False,
        ordinary_GUI_retry_qualified=False,physical_execution_allowed=False,compiler=pin(compiler),command=command,
        sources=sources,elf=pin(elf),pages=pin(binary),symbols=symbols,loads=loads,imports=imports,
        save_module=pin(save_manifest),font_plan=pin(font_plan),original=pin(raw),original_ranges=original_guards(raw.read_bytes(),3),
        assigned_reservation=[start,end],module_bytes=len(blob),used_bytes=symbols['__pnmp_end']-start,abi=ABI,
        preserved_existing_allocator_callsite=0x10421160,patches=[],
        integration_contract='diagnostic save must pass this manifest to apply/verify_save_module; append and independently verify this module before runtime sealing')
    if layout!='legacy':m.update(diagnostic_pressure_layout=layout,runtime_module_id=AFTER_LOG_ID)
    path=out/'native-oom-probe.json';path.write_text(json.dumps(m,indent=2)+'\n');load_module(path);return path

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--compiler',type=Path,default=Path('arm-none-eabi-gcc'))
    p.add_argument('--save-module',type=Path,required=True);p.add_argument('--font-plan',type=Path,required=True)
    p.add_argument('--raw',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--trigger-attempt',type=int,choices=(1,2),default=1,
        help='2 permits an ordinary first save, then pressures the first archive allocation of attempt 2')
    p.add_argument('--final-pressure-allocator',choices=tuple(PRESSURE_ALLOCATORS),default='original-wrapper',
        help='final 52-byte pressure follows original reclaim/retry; low-level is the explicit comparison mode')
    a=p.parse_args();print(json.dumps(pin(build(a.compiler,a.output.resolve(),a.save_module.resolve(),a.font_plan.resolve(),a.raw.resolve(),a.trigger_attempt,a.final_pressure_allocator))))

if __name__=='__main__':main()
