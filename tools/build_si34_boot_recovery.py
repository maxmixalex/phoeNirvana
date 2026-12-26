#!/usr/bin/env python3
"""Build a separately bounded CM24 startup recovery module; never run a guest.

Three exact normal-call hooks: successful POSIX startup boundary and two REL
directory status observers. This never changes authentication or installation.
An uncertain recovery outcome stops before publishing filesystem readiness;
An optional exactly paired display module can show an owned-frame error;
whole-system crash qualification remains explicitly pending.
"""
import argparse,io,json,shutil,struct,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from si34_cm24_return import pin,check,sha,RAW_SHA
from si34_cm24_save_guard import branch
from build_si34_save_publish import load_module as load_save

ROOT=Path(__file__).resolve().parents[1]
BASE,START,END=0x10000000,0x116d2000,0x116d4000
IMPORTS=('pnns_cm24_acquire','pnns_cm24_release','pnfs_cm24_sync',
         'cm24_file_owner_init','cm24_native_file_api','cm24_file_io','pnsv_recover')
SOURCES=['src/save_service/'+x for x in ('pn_boot_recover.c','pn_boot_recover.h',
 'cm24_boot_recover.c','cm24_boot_recover.h','pn_guest_64.h','cm24_boot_recover.ld',
 'pn_save_replace.h','cm24_file_io.h','cm24_namespace.h')]+['src/lifecycle/cm24_fs_sync.h']
GUARDS=((0x1002f474,0x1002f7ec),(0x10496850,0x10496998),
        (0x104cc4e0,0x104cca6c),(0x104d3110,0x104d347c),
        (0x104d2ca0,0x104d3058),(0x104d5abc,0x104d5d6c),
        (0x10493a78,0x10493af8),(0x104945f0,0x104948cc),
        (0x10338ee4,0x10338f14))
SITES=((0x1002f524,0x10493b54,'pnbr_cm24_startup'),
       (0x104cc610,0x104d3110,'pnbr_cm24_find_first_lower'),
       (0x104cc854,0x104d325c,'pnbr_cm24_find_next_lower'))
DOCUMENTS_SITE=(0x1002f6f0,0x1002e1bc,'pnbr_cm24_nest_before_ui')
DOCUMENTS_GUARDS=((0x1002eb70,0x1002ec3c),(0x1030218c,0x103021a4),
                  (0x10022c1c,0x10022c4c),(0x10022244,0x100222dc),
                  (0x100adb9c,0x100adcd8),(0x1002e1bc,0x1002e1ec))
PENDING_NOTICE_GUARDS=((0x10041648,0x10041680),(0x10061c3c,0x10061c64))

def elf_data(path):
    elf=ELFFile(io.BytesIO(Path(path).read_bytes()))
    check(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','ARM32 LE ELF')
    symbols={s.name:s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols()if s.name}
    end=symbols['__pnbr_end'];check(START<end<=END,'startup reservation bound')
    n=(end-START+4095)&~4095;blob=bytearray(n);used=bytearray(n);loads=[]
    for s in elf.iter_segments():
        if s['p_type']!='PT_LOAD' or not s['p_memsz']:continue
        a,sz,fs=(s[k]for k in ('p_vaddr','p_memsz','p_filesz'));off=a-START
        check(START<=a<a+sz<=end and 0<=fs<=sz and s['p_flags']in (5,6),'startup load extent/permission')
        check(not any(used[off:off+sz]),'overlapping startup loads');used[off:off+sz]=bytes([1])*sz
        blob[off:off+fs]=s.data();loads.append(dict(address=a,bytes=sz,file_bytes=fs,flags=s['p_flags']))
    check(elf['e_entry']==symbols['pnbr_cm24_startup'],'startup entry differs')
    hooks=['pnbr_cm24_startup','pnbr_cm24_find_first_lower','pnbr_cm24_find_next_lower','pnbr_cm24_terminal']
    if 'pnbr_cm24_nest_before_ui'in symbols:hooks.append('pnbr_cm24_nest_before_ui')
    if 'pnbr_cm24_pending_notice'in symbols:hooks.append('pnbr_cm24_pending_notice')
    for name in hooks:
        a=symbols[name];check(a%4==0 and any(x['flags']==5 and x['address']<=a<x['address']+x['bytes']for x in loads),'startup hook outside RX')
    return bytes(blob),symbols,loads

def patches(raw,symbols):
    rows=[]
    for site,callee,name in SITES+((DOCUMENTS_SITE,)if 'pnbr_cm24_nest_before_ui'in symbols else ()):
        before=branch(site,callee,True);check(raw[site-BASE:site-BASE+4]==before,'original startup/directory call changed')
        rows.append(dict(address=site,before=before.hex(),after=branch(site,symbols[name],True).hex(),reason=name))
    return rows

def retained_slot(path):
    elf=ELFFile(io.BytesIO(Path(path).read_bytes()))
    rows=elf.get_section_by_name('.symtab').get_symbol_by_name('pnbr_nest_handoff')or[]
    check(len(rows)==1 and rows[0]['st_size']==576 and rows[0]['st_value']==0x116d3dc0,
          'Boot retained handoff symbol ABI differs')
    section=elf.get_section(rows[0]['st_shndx'])
    check(section['sh_type']=='SHT_NOBITS' and section['sh_flags']==3 and
          section['sh_addr']==0x116d3dc0 and section['sh_size']==576,
          'Boot retained handoff is not exact zero-initialized owned data')
    return dict(address=0x116d3dc0,bytes=576,epoch=83,zero_initial_sha256=sha(bytes(576)))

def load_module(path):
    m=json.loads(Path(path).read_text())
    check(m['schema']=='si34-native-boot-recovery-build/1' and m['experimental']is True and
          m['physical_execution_allowed']is False and m['whole_system_qualified']is False and
          m['native_error_UI_implemented']is bool(m.get('boot_display_module')),'startup experimental scope')
    for spec in (m['elf'],m['pages'],m['original'],m['save_module'],*m['sources']):check(pin(spec['path'])==spec,'changed startup input')
    sm,_,ss=load_save(m['save_module']['path'])
    check('pnq_cm24'in ss and 'pnft_cm24'in ss,'startup requires actual native queue/temp-owner save module')
    blob,symbols,loads=elf_data(m['elf']['path']);raw=Path(m['original']['path']).read_bytes()
    pending='pnbr_cm24_pending_notice'in symbols
    check(pending==bool(m.get('pending_save_notice_implemented')),'undeclared pending-save notice')
    if pending:
        check(m.get('pending_save_strategy')=='preserve-unpublished-temporary-and-notify-v1' and
              m.get('adapter_instruction_set')=='ARM native hooks; Thumb-1 internal helpers' and
              m.get('pending_save_automatically_published')is False and
              m.get('pending_save_automatically_deleted')is False and
              blob[symbols['pnbr_pending_save_mode']-START:symbols['pnbr_pending_save_mode']-START+4]==struct.pack('<I',1),
              'pending-save preservation contract differs')
    if m.get('nest_post_documents'):
        check(m.get('walker_instruction_set')=='Thumb-1 ARM926 interworking' and
              symbols['pnbr_walk_root']&1 and 'pnbr_cm24_nest_before_ui'in symbols,
              'post-Documents hook or walker instruction-set binding differs')
        check(m.get('nest_after_logger_start')is True and m.get('recovery_before_ready_bit2')is True and
              all(x['address']+x['bytes']<=START+4096 if x['flags']==5 else x['address']==START+4096
                  for x in loads),'post-Documents ordering or RX/RW page contract differs')
        check(pin(m['walker_object']['path'])==m['walker_object'],'walker object changed')
    else:check('pnbr_cm24_nest_before_ui'not in symbols,'undeclared post-Documents hook')
    check(('pnbr_nest_handoff'in symbols)==bool(m.get('retained_handoff')),
          'Boot retained symbol/manifest declaration differs')
    check(sha(raw)==RAW_SHA and blob==Path(m['pages']['path']).read_bytes(),'startup original or ELF differs')
    check(m['symbols']==symbols and m['loads']==loads and m['patches']==patches(raw,symbols),'startup metadata differs')
    imports={n:ss[n]for n in IMPORTS}
    if m.get('boot_display_module'):
        check(pin(m['boot_display_module']['path'])==m['boot_display_module'],'startup error display pin changed')
        imports.update(display_import(m['boot_display_module']['path']))
    if m.get('nest_module'):
        from build_si34_nest import load_module as load_nest
        check(pin(m['nest_module']['path'])==m['nest_module'],'startup Nest pin changed')
        nm,_,ns=load_nest(m['nest_module']['path'])
        check(nm['save_module']==m['save_module'],'startup/Nest save pairing differs')
        if nm.get('boot_progress'):
            check(nm['boot_progress']['manifest']==m.get('boot_display_module'),
                  'startup/Nest progress display pairing differs')
        if nm.get('retained_handoff'):
            slot=retained_slot(m['elf']['path'])
            check(m.get('retained_handoff')==slot and
                  all(slot[k]==nm['retained_handoff'][k]for k in ('address','bytes','epoch')),
                  'startup/Nest retained handoff pairing differs')
        imports.update({n:ns[n] for n in ('pnnest_cm24_after_mount','pnnest_cm24_directory_event')})
        if m.get('nest_post_documents'):
            check(nm.get('startup_uses_logger_pause')is True,'startup requires acknowledged logger pause')
            imports['pnnest_cm24_startup_transfer']=ns['pnnest_cm24_startup_transfer']
        if nm.get('native_capacity_preflight'):imports['pnnest_cm24_startup_result']=ns['pnnest_cm24_startup_result']
        if pending:
            address=ns.get('pnnest_cm24_set_home_notice',0)
            check(address%4==0 and any(x['flags']==5 and x['address']<=address<x['address']+x['bytes'] for x in nm['loads']),
                  'pending-save callback setter is outside exact Nest ARM RX')
            imports['pnnest_cm24_set_home_notice']=address
    if m.get('browser_module'):
        from build_si34_browser import load_module as load_browser
        check(pin(m['browser_module']['path'])==m['browser_module'],'startup browser module changed')
        bm,_,bs=load_browser(m['browser_module']['path'])
        check(bm['save_module']==m['save_module'] and bm['nest_module']==m.get('nest_module'),
              'startup/browser save and Nest pairing differs')
        imports['pnbc_cm24_directory_event']=bs['pnbc_cm24_directory_event']
    check(('pnbc_cm24_directory_event' in symbols)==bool(m.get('browser_module')),
          'startup browser observation declaration differs')
    check(m['imports']==imports and all(symbols[n]==v for n,v in imports.items()),'startup shared ABI binding')
    check(m['module_start']==START and m['module_bytes']==len(blob) and m['reserved_end']==START+len(blob),'startup reserved extent')
    return m,blob,symbols

def display_import(path):
    from build_si34_boot_display import load_module as load_display
    dm,_,ds=load_display(path)
    check(dm.get('startup_error_display') is True and
          dm.get('error_display_contract')=='owned-frame-only-no-write-after-Home-v1' and
          dm['original']['sha256']==RAW_SHA and ds['pnna_error']%4==0,
          'exact native error display contract required')
    return {'pnna_error':ds['pnna_error']}

def display_binding(image,m):
    if not m.get('boot_display_module'):return
    from build_si34_boot_display import load_module as load_display
    dm,blob,_=load_display(m['boot_display_module']['path']);off=dm['module_start']-BASE
    check(image[off:off+len(blob)]==blob,'startup error display actual module bytes differ')

def shared_binding(image,save_path):
    sm,blob,ss=load_save(save_path);a=sm['module_start']-BASE
    check(image[a:a+len(blob)]==blob,'startup shared save module bytes differ')
    for p in sm['patches']:
        a=p['address']-BASE;after=bytes.fromhex(p['after']);check(image[a:a+len(after)]==after,'shared save hooks differ')
    return sm

def apply_module(image,original,path,used_end,reserved_end,save_path):
    m,blob,symbols=load_module(path);end=START+len(blob)
    check(sha(original)==RAW_SHA and len(image)==reserved_end-BASE and used_end<=START<end<=reserved_end,'startup placement')
    check(m['save_module']==pin(save_path),'startup/save pairing');shared_binding(image,save_path)
    check(image[used_end-BASE:end-BASE]==bytes([0xa7])*(end-used_end),'startup overlap/canary')
    for lo,hi in GUARDS:check(image[lo-BASE:hi-BASE]==original[lo-BASE:hi-BASE],'startup prerequisite code differs')
    if m.get('nest_post_documents'):
        for lo,hi in DOCUMENTS_GUARDS:check(image[lo-BASE:hi-BASE]==original[lo-BASE:hi-BASE],'Documents initializer code differs')
    if m.get('pending_save_notice_implemented'):
        for lo,hi in PENDING_NOTICE_GUARDS:check(image[lo-BASE:hi-BASE]==original[lo-BASE:hi-BASE],'pending-save native UI entry differs')
    for p in m['patches']:
        a=p['address']-BASE;before=bytes.fromhex(p['before']);check(image[a:a+len(before)]==before,'startup hook occupied')
    for p in m['patches']:
        a=p['address']-BASE;after=bytes.fromhex(p['after']);image[a:a+len(after)]=after
    image[START-BASE:end-BASE]=blob
    return dict(id='native-boot-recovery-cm24-v1',physical_start=START,bytes=len(blob),manifest=pin(path),
        pages=m['pages'],symbols=symbols,patches=m['patches'],mapping='native-common-TTBR-identity',
        private_mapping=False,whole_system_qualified=False,native_error_UI_implemented=m['native_error_UI_implemented'])

def verify_module(row,image,used_end,reserved_end,save_path):
    check(row['id']=='native-boot-recovery-cm24-v1' and row['physical_start']==START and
          row['mapping']=='native-common-TTBR-identity' and row['private_mapping']is False and
          row['whole_system_qualified']is False,'startup runtime scope')
    check(pin(row['manifest']['path'])==row['manifest'],'startup manifest changed')
    m,blob,symbols=load_module(row['manifest']['path']);end=START+len(blob)
    check(row['native_error_UI_implemented'] is m['native_error_UI_implemented'],'startup error display declaration differs')
    display_binding(image,m)
    check(m['save_module']==pin(save_path) and row['pages']==m['pages'] and row['symbols']==symbols and row['patches']==m['patches'],'startup runtime binding')
    shared_binding(image,save_path)
    check(row['bytes']==len(blob) and used_end<=START<end<=reserved_end and
          image[used_end-BASE:START-BASE]==bytes([0xa7])*(START-used_end),'startup preceding reservation')
    check(image[START-BASE:end-BASE]==blob,'startup runtime image differs')
    for p in row['patches']:
        a=p['address']-BASE;after=bytes.fromhex(p['after']);check(image[a:a+len(after)]==after,'startup call hook differs')
    return end

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('raw','save-module','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--nest-module',type=Path,help='exact source-retaining Nest module; requires matched 0x700 launcher context')
    p.add_argument('--browser-module',type=Path,help='exact bounded browser module; forwards the original lower status without changing it')
    p.add_argument('--boot-display-module',type=Path,help='exact owned-frame fatal-error display; no automatic return or storage writes')
    p.add_argument('--compiler',type=Path,default=Path('arm-none-eabi-gcc'));a=p.parse_args()
    sm,_,ss=load_save(a.save_module);raw=a.raw.read_bytes();check(sha(raw)==RAW_SHA,'exact CM24')
    check('pnq_cm24'in ss and 'pnft_cm24'in ss,'startup requires native queue and temp owner')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);saved=out/'source';saved.mkdir();sources=[]
    source_names=list(SOURCES)
    if a.nest_module:source_names+=['src/nest/pn_nest.h','src/nest/pn_nest_native_cm24.h',
                                  'src/nest/pn_nest_handoff.h','src/nest/pn_nest_retained.h']
    for n in source_names:
        target=saved/n;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/n,target);sources.append(pin(target))
    helper=saved/Path(__file__).name;shutil.copyfile(__file__,helper);sources.append(pin(helper))
    for n in ('pn_save_replace.h','cm24_file_io.h','cm24_namespace.h','cm24_fs_sync.h'):
        original=next(x for x in sm['sources']if Path(x['path']).name==n)
        current=next(x for x in sources if Path(x['path']).name==n)
        check((original['bytes'],original['sha256'])==(current['bytes'],current['sha256']),'shared struct ABI header differs: '+n)
    compiler=Path(shutil.which(str(a.compiler))or a.compiler).resolve(strict=True);elf=out/'boot-recovery.elf'
    imports={n:ss[n]for n in IMPORTS}
    if a.boot_display_module:imports.update(display_import(a.boot_display_module))
    if a.nest_module:
        from build_si34_nest import load_module as load_nest
        nm,_,ns=load_nest(a.nest_module)
        if nm.get('boot_progress'):
            check(a.boot_display_module and nm['boot_progress']['manifest']==pin(a.boot_display_module),
                  'startup/Nest progress needs the same exact display module')
        check(nm['save_module']==pin(a.save_module),'Nest/startup save pairing differs')
        imports.update({n:ns[n] for n in ('pnnest_cm24_after_mount','pnnest_cm24_directory_event')})
        check(nm.get('startup_uses_logger_pause')is True,'new startup requires acknowledged logger pause')
        imports['pnnest_cm24_startup_transfer']=ns['pnnest_cm24_startup_transfer']
        if nm.get('native_capacity_preflight'):imports['pnnest_cm24_startup_result']=ns['pnnest_cm24_startup_result']
        address=ns.get('pnnest_cm24_set_home_notice',0)
        check(address%4==0 and any(x['flags']==5 and x['address']<=address<x['address']+x['bytes'] for x in nm['loads']),
              'Nest lacks the exact ARM one-shot Home notice setter')
        imports['pnnest_cm24_set_home_notice']=address
    if a.browser_module:
        from build_si34_browser import load_module as load_browser
        bm,_,bs=load_browser(a.browser_module)
        check(a.nest_module and bm['save_module']==pin(a.save_module) and bm['nest_module']==pin(a.nest_module),
              'browser/startup dependencies differ')
        imports['pnbc_cm24_directory_event']=bs['pnbc_cm24_directory_event']
    cmd=[str(compiler),'-std=c11','-Os','-mcpu=arm926ej-s','-mthumb'if a.nest_module else'-marm','-mthumb-interwork','-ffreestanding','-fno-builtin',
         '-fno-stack-protector','-fno-pic','-fno-pie','-fno-lto','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
         '-fstack-usage','-Wall','-Wextra','-Werror','-nostdlib','-Wl,--build-id=none',
         '-I'+str(saved/'src/save_service'),'-I'+str(saved/'src/lifecycle'),
         '-Wl,-T,'+str(saved/'src/save_service/cm24_boot_recover.ld')]
    if a.nest_module:cmd+=['-DPN_NEST_RUNTIME','-I'+str(saved/'src/nest')]
    if a.boot_display_module:cmd+=['-DPN_BOOT_ERROR_DISPLAY']
    if a.browser_module:cmd+=['-DPN_BROWSER_RUNTIME']
    if a.nest_module and nm.get('native_capacity_preflight'):cmd+=['-DPN_NEST_CAPACITY']
    cmd+=['-Wl,--defsym='+n+'='+hex(v)for n,v in imports.items()]
    walker=None;walk_command=None
    if a.nest_module:
        # Portable traversal and internal adapters use Thumb-1. Exact original
        # hook entries and the Home callback are explicitly ARM in their C
        # definitions; the linker supplies ARM926 AAPCS interworking. Keep
        # the same one-page RX/two-page module and retained slot.
        walker=out/'boot-walk-thumb.o'
        walk_command=[str(compiler),'-std=c11','-Os','-mcpu=arm926ej-s','-mthumb','-mthumb-interwork',
            '-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pic','-fno-pie','-fno-lto',
            '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fstack-usage',
            '-Wall','-Wextra','-Werror','-c',str(saved/'src/save_service/pn_boot_recover.c'),'-o',str(walker)]
        run=subprocess.run(walk_command,capture_output=True)
        (out/'walker.stdout').write_bytes(run.stdout);(out/'walker.stderr').write_bytes(run.stderr);run.check_returncode()
    cmd+=[str(walker)if walker and n.endswith('/pn_boot_recover.c')else str(saved/n)
          for n in SOURCES if n.endswith('.c')]+['-o',str(elf)]
    run=subprocess.run(cmd,capture_output=True);(out/'build.stdout').write_bytes(run.stdout);(out/'build.stderr').write_bytes(run.stderr);run.check_returncode()
    blob,symbols,loads=elf_data(elf);pages=out/'boot-recovery.pages.bin';pages.write_bytes(blob)
    report=dict(schema='si34-native-boot-recovery-build/1',experimental=True,compiler=pin(compiler),command=cmd,
        elf=pin(elf),pages=pin(pages),sources=sources,original=pin(a.raw),save_module=pin(a.save_module),imports=imports,
        symbols=symbols,loads=loads,patches=patches(raw,symbols),module_start=START,module_bytes=len(blob),
        used_bytes=symbols['__pnbr_end']-START,reserved_end=START+len(blob),
        single_native_directory_iterator=True,exact_lower_EOF_required=True,documents_global_required=False,
        explicit_A_paths=True,native_path_max_canonical_bytes=253,
        original_native_watchdog_feed=True,watchdog_CONTROL_modified=False,
        uncertain_error_stops_before_ready=True,physical_execution_allowed=False,whole_system_qualified=False,
        native_error_UI_implemented=bool(a.boot_display_module))
    if a.boot_display_module:report['boot_display_module']=pin(a.boot_display_module)
    if a.browser_module:report['browser_module']=pin(a.browser_module)
    if a.nest_module:
        report['nest_module']=pin(a.nest_module)
        report.update(nest_post_documents=True,walker_instruction_set='Thumb-1 ARM926 interworking',
                      walker_object=pin(walker),walker_command=walk_command,
                      nest_after_logger_start=True,recovery_before_ready_bit2=True,
                      adapter_instruction_set='ARM native hooks; Thumb-1 internal helpers',
                      pending_save_notice_implemented=True,
                      pending_save_strategy='preserve-unpublished-temporary-and-notify-v1',
                      pending_save_automatically_published=False,pending_save_automatically_deleted=False)
        check(nm.get('retained_handoff'),'new Boot build requires retained Nest ABI')
        report['retained_handoff']=retained_slot(elf)
    manifest=out/'boot-recovery.json';manifest.write_text(json.dumps(report,indent=2)+'\n')
    load_module(manifest);print(json.dumps(dict(manifest=pin(manifest),used_bytes=report['used_bytes'],reserved_bytes=len(blob))))

if __name__=='__main__':main()
