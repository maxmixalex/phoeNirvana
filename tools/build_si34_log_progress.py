#!/usr/bin/env python3
"""Exact-CM24 log progress, optionally skipping read-verified erased pages."""
import argparse,io,json,shutil,struct,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from si34_cm24_return import pin,check,sha,RAW_SHA
from si34_cm24_save_guard import branch

ROOT=Path(__file__).resolve().parents[1]
BASE,START,END=0x10000000,0x116d4000,0x116d5000
SITE,CONTINUE,FEED=0x114fa18c,0x114fa190,0x10338ee4
ID='native-log-progress-cm24-v1'
SOURCES=('src/lifecycle/cm24_log_progress.S','src/lifecycle/cm24_log_progress.ld')
ERASE_SOURCE='src/lifecycle/cm24_log_erase.c'
ERASE,ERASE_ENTRY,ERASE_HELPER=0x114fa0e0,START+20,START+48
BACKING,PREPARED,COMMIT=0x114fb63c,0x114fb640,0x114f9ec4
ERASE_BINDING=dict(entry=ERASE,prepared=PREPARED,backing=BACKING,commit=COMMIT,
                   seek=0x10424954,read=0x10424760,write=0x10424bf4,
                   progress=FEED,page_bytes=2048,pages_per_block=64,blocks=16,
                   shared_original_state=True,final_commit_unconditional=True,
                   initial_creation_uses_original_loop=True,helper_heap_allocation=False,
                   new_static_state=False,additional_resident_bytes=0,
                   original_progress_bytes_preserved=20)
# Original bounded loop, both callers, actual feed/clock/division closure.
GUARDS=((0x114fa0e0,0x114fa48c),(0x10338ee4,0x10338f14),
        (0x100022fc,0x10002304),(0x10000ab0,0x10000b4c),(0x104f80f8,0x104f81ec))
SCOPE=dict(experimental=True,physical_execution_allowed=False,whole_system_qualified=False,
           fresh_Standard_Home_verified=False,direct_watchdog_MMIO=False,
           watchdog_CONTROL_or_INTCLR_modified=False,private_callback=False)

def skip_variant(m):
    check(m['schema'] in ('si34-native-log-progress-build/1','si34-native-log-progress-build/2'),
          'unsupported log progress schema')
    skip=m['schema']=='si34-native-log-progress-build/2'
    check(m.get('skip_erased_pages',False) is skip,'log erase variant differs')
    if skip:check(m.get('erase_binding')==ERASE_BINDING,'log erase original ABI differs')
    return skip

def expected_code():
    return (struct.pack('<I',0xe92d500f)+branch(START+4,FEED,True)+
            struct.pack('<II',0xe8bd500f,0xe3540000)+branch(START+16,CONTINUE))

def elf_data(path,skip_erased_pages=False):
    e=ELFFile(io.BytesIO(Path(path).read_bytes()))
    check(e.elfclass==32 and e.little_endian and e['e_machine']=='EM_ARM','ARM32 LE required')
    symbols={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols() if s.name}
    loads=[s for s in e.iter_segments() if s['p_type']=='PT_LOAD' and s['p_memsz']]
    check(len(loads)==1,'one stateless RX load required');s=loads[0]
    used=s['p_filesz']
    check((s['p_vaddr'],s['p_paddr'],s['p_memsz'],s['p_flags'])==(START,START,used,5) and
          (20<used<=END-START if skip_erased_pages else used==20),
          'log progress load layout differs')
    check(not any(section['sh_size'] and section['sh_flags']&1 for section in e.iter_sections()),
          'log helper must have no writable state')
    check(e['e_entry']==symbols['pnlog_progress']==START and symbols['__pnlog_progress_end']==START+20,
          'log progress symbols differ')
    check(s.data()[:20]==expected_code(),'helper is not the exact preserved-register original-feed continuation')
    if skip_erased_pages:
        check(symbols.get('pnlog_erase_entry')==ERASE_ENTRY and symbols.get('pnlog_erase_prepared')==ERASE_HELPER and
              symbols.get('__pnlog_module_end')==START+used,'log erase placement differs')
        conditional=(struct.unpack('<I',branch(ERASE_ENTRY+12,ERASE_HELPER))[0]&0x0fffffff)|0x10000000
        entry=(struct.pack('<IIII',0xe59fc010,0xe59cc000,0xe35c0000,conditional)+
               struct.pack('<I',0xe92d40f0)+branch(ERASE_ENTRY+20,ERASE+4)+struct.pack('<I',PREPARED))
        check(s.data()[20:48]==entry,'original-state dispatch or initial erase continuation differs')
    return s.data()+bytes(END-START-used),symbols

def patches(raw,skip_erased_pages=False):
    check(raw[SITE-BASE:SITE-BASE+4]==struct.pack('<I',0xe3540000),'original success CMP differs')
    check(raw[0x114fa17c-BASE:0x114fa190-BASE]==bytes.fromhex('36ff2fe1014044e2020b50e3deffff1a000054e3'),
          'fwrite return/decrement/full-page/error/success boundary differs')
    check(struct.unpack_from('<I',raw,0x114fa1a8-BASE)[0]==0x10424bf4,'original fwrite literal differs')
    result=[dict(address=SITE,before=raw[SITE-BASE:SITE-BASE+4].hex(),after=branch(SITE,START).hex(),
                 reason='successful bounded 2048-byte erase page only; preserve original LR')]
    if skip_erased_pages:
        check(raw[ERASE-BASE:ERASE-BASE+4]==struct.pack('<I',0xe92d40f0),'original erase entry differs')
        check(raw[0x114fa20c-BASE:0x114fa210-BASE]==branch(0x114fa20c,ERASE) and
              raw[0x114fa2dc-BASE:0x114fa2e0-BASE]==branch(0x114fa2dc,ERASE,True),'original erase callers differ')
        check(0x114f9ed0+8+struct.unpack_from('<I',raw,0x114f9f48-BASE)[0]==BACKING and
              0x114fa224+8+struct.unpack_from('<I',raw,0x114fa38c-BASE)[0]==BACKING and
              PREPARED==BACKING+4,'original log state binding differs')
        result.append(dict(address=ERASE,before=raw[ERASE-BASE:ERASE-BASE+4].hex(),
                           after=branch(ERASE,ERASE_ENTRY).hex(),
                           reason='prepared log disk only: skip byte-verified FF pages; keep original creation and final commit'))
    return result

def guard_ranges(skip_erased_pages=False):
    return (*GUARDS,(COMMIT,COMMIT+156),(BACKING,BACKING+12)) if skip_erased_pages else GUARDS

def original_guards(raw,skip_erased_pages=False):
    return [dict(start=lo,end=hi,sha256=sha(raw[lo-BASE:hi-BASE])) for lo,hi in guard_ranges(skip_erased_pages)]

def load_module(path):
    m=json.loads(Path(path).read_text())
    skip=skip_variant(m)
    check(all(m.get(k) is v for k,v in SCOPE.items()),
          'log progress experimental scope differs')
    for spec in (m['elf'],m['pages'],m['original'],*m['sources']):check(pin(spec['path'])==spec,'changed log progress input')
    raw=Path(m['original']['path']).read_bytes();check(sha(raw)==RAW_SHA,'exact CM24 required')
    blob,symbols=elf_data(m['elf']['path'],skip)
    check(blob==Path(m['pages']['path']).read_bytes() and symbols==m['symbols'],'log progress ELF/page binding')
    check(m['patches']==patches(raw,skip) and m['original_guards']==original_guards(raw,skip),'log progress code closure differs')
    used=symbols['__pnlog_module_end']-START if skip else 20
    check((m['module_start'],m['module_bytes'],m['used_bytes'],m['reserved_end'])==(START,END-START,used,END),
          'log progress reservation differs')
    check(m['feed_address']==FEED and m['continuation']==CONTINUE and m['entry_branch_links'] is False and
          m['extra_wrapper_stack_bytes']==24 and m['conflicts_with']==['native-OOM-pressure-diagnostic-cm24-v1'],
          'log progress ABI differs')
    return m,blob,symbols

def guard_image(image,raw,patched,skip_erased_pages=False):
    changes=patches(raw,skip_erased_pages) if patched else []
    for lo,hi in guard_ranges(skip_erased_pages):
        expected=bytearray(raw[lo-BASE:hi-BASE])
        for item in changes:
            address=item['address']
            if lo<=address<hi:expected[address-lo:address-lo+4]=bytes.fromhex(item['after'])
        check(image[lo-BASE:hi-BASE]==expected,'log progress original closure differs')

def apply_module(image,original,path,used_end,reserved_end):
    m,blob,symbols=load_module(path)
    skip=skip_variant(m)
    check(sha(original)==RAW_SHA and len(image)==reserved_end-BASE and used_end<=START<END<=reserved_end,
          'log progress placement/overlap')
    check(image[used_end-BASE:END-BASE]==bytes([0xa7])*(END-used_end),'log progress overlap/canary')
    guard_image(image,original,False,skip)
    for item in m['patches']:
        address=item['address'];image[address-BASE:address-BASE+4]=bytes.fromhex(item['after'])
    image[START-BASE:END-BASE]=blob
    row=dict(id=ID,physical_start=START,bytes=END-START,manifest=pin(path),pages=m['pages'],symbols=symbols,
             patches=m['patches'],mapping='native-common-TTBR-identity',private_mapping=False,**SCOPE)
    if skip:row['erase_binding']=ERASE_BINDING.copy()
    return row

def verify_module(row,image,used_end,reserved_end):
    check(row['id']==ID and row['physical_start']==START and row['bytes']==END-START and
          row['mapping']=='native-common-TTBR-identity' and row['private_mapping'] is False and
          all(row.get(k) is v for k,v in SCOPE.items()),'log progress runtime scope')
    check(pin(row['manifest']['path'])==row['manifest'],'log progress manifest changed')
    m,blob,symbols=load_module(row['manifest']['path'])
    check(row.get('erase_binding')==m.get('erase_binding'),'log erase runtime ABI differs')
    check(row['pages']==m['pages'] and row['symbols']==symbols and row['patches']==m['patches'],
          'log progress runtime metadata differs')
    check(len(image)==reserved_end-BASE and used_end<=START<END<=reserved_end and
          image[used_end-BASE:START-BASE]==bytes([0xa7])*(START-used_end),'log progress preceding reservation')
    check(image[START-BASE:END-BASE]==blob,'log progress runtime page differs')
    guard_image(image,Path(m['original']['path']).read_bytes(),True,skip_variant(m))
    return END

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--compiler',type=Path,default=Path('arm-none-eabi-gcc'))
    p.add_argument('--skip-erased-pages',action='store_true',
                   help='reuse original prepared log state; read each page and retain all commit/error boundaries')
    a=p.parse_args();skip=a.skip_erased_pages
    raw=a.raw.read_bytes();check(sha(raw)==RAW_SHA,'exact CM24 required');patches(raw,skip)
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);sources=[]
    for name in (*SOURCES,*((ERASE_SOURCE,) if skip else ()),'tools/build_si34_log_progress.py'):
        dst=out/'source'/name;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/name,dst);sources.append(pin(dst))
    cc=Path(shutil.which(str(a.compiler))or a.compiler).resolve(strict=True);elf=out/'log-progress.elf'
    command=[str(cc),'-mcpu=arm926ej-s','-marm','-nostdlib','-Wl,--build-id=none',
             '-Wl,-T,'+str(out/'source'/SOURCES[1]),str(out/'source'/SOURCES[0]),'-o',str(elf)]
    if skip:
        command[1:1]=['-DPN_LOG_SKIP_ERASED','-Os','-ffreestanding','-fno-builtin',
                      '-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
                      '-fstack-usage','-Wall','-Wextra','-Werror']
        command.append(str(out/'source'/ERASE_SOURCE))
    r=subprocess.run(command,capture_output=True);(out/'build.stdout').write_bytes(r.stdout);(out/'build.stderr').write_bytes(r.stderr);r.check_returncode()
    blob,symbols=elf_data(elf,skip);page=out/'log-progress.pages.bin';page.write_bytes(blob)
    used=symbols['__pnlog_module_end']-START if skip else 20
    m=dict(schema='si34-native-log-progress-build/'+('2' if skip else '1'),original=pin(a.raw),compiler=pin(cc),command=command,
           elf=pin(elf),pages=pin(page),sources=sources,symbols=symbols,patches=patches(raw,skip),original_guards=original_guards(raw,skip),
           module_start=START,module_bytes=END-START,used_bytes=used,reserved_end=END,feed_address=FEED,
           continuation=CONTINUE,entry_branch_links=False,extra_wrapper_stack_bytes=24,
           conflicts_with=['native-OOM-pressure-diagnostic-cm24-v1'],**SCOPE)
    if skip:m.update(skip_erased_pages=True,erase_binding=ERASE_BINDING)
    manifest=out/'log-progress.json';manifest.write_text(json.dumps(m,indent=2)+'\n');load_module(manifest)
    print(json.dumps(dict(manifest=pin(manifest),used_bytes=used,reserved_bytes=END-START,
                          erase_binding=m.get('erase_binding'))))

if __name__=='__main__':main()
