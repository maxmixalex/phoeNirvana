#!/usr/bin/env python3
"""Build a hash-pinned ARM resident component; never a hardware installer.

The original image is patched only in an independent output buffer. Each
replacement has an explicit service boundary and before/after byte receipt.
The initial full-image buffer is a profiling input, not a resident capsule.
"""
from pathlib import Path
import argparse, hashlib, io, json, struct, subprocess, sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'host'))
from phoeplatform.storage import verify_binding,config_identity
RAW_SHA='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
BASE=0x10000000
PATCHES={
    'pnr_allocate':[0x103807f4,0x103b67f0],
    'pnr_free':[0x10380860,0x103b748c],
    'pnr_os_allocate':[0x10272ea8],
    'pnr_lock_create':[0x103b8904,0x102718f4],
    'pnr_lock_destroy':[0x103b88dc,0x10271a98],
    'pnr_lock_acquire':[0x103b8878,0x102719c4],
    'pnr_lock_release':[0x103b8850,0x1027187c],
    'pnr_lower_read':[0x10371c90],
    'pnr_lower_write':[0x10371d18],
    'pnr_lower_discard':[0x10370ebc],
    'pnr_diagnostic':[0x1037f578],
    'pnr_deny':[0x10395294,0x1037ab2c,0x1037c2c0,0x103731a4,
                0x10373f8c,0x103743e8,0x10384d68,0x10387034,0x1038b1c4],
}
def pin(p):
    p=Path(p);return {'path':str(p.resolve()),'bytes':p.stat().st_size,
                      'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
def build(history,out,raw_path=None,compiler=None,container_format=2,physical=False,storage_binding=None,platform="cm-cas",reference_cm=None,nest=False):
    from elftools.elf.elffile import ELFFile
    if nest and (platform!='cm-cas' or container_format!=3):raise ValueError('Nest original ABI is only pinned CM format3')
    if platform not in ('cm-cas','cx'):raise ValueError('unsupported original resident platform')
    if platform=='cx' and (not physical or container_format!=3 or reference_cm is None):
        raise ValueError('CX requires independent CM reference plus physical format3 selection')
    if physical and container_format!=3:raise ValueError('physical original3.1 requires format3')
    binding=verify_binding(storage_binding) if storage_binding else None
    if binding and (not physical or container_format!=3):raise ValueError('bound Standard8192 requires original physical format3')
    out=Path(out);out.mkdir(parents=True,exist_ok=False)
    generated=None
    if binding:
        generated=out/'storage_config.h'
        generated.write_text('#define PNR_STORAGE_SECTORS 8192u\n#define PNR_STORAGE_UUID '+
            ','.join('0x%02x'%x for x in bytes.fromhex(binding['storage']['uuid']))+'\n')
    if raw_path is None:
        if history is None:raise ValueError('--raw is required without --historical-root')
        raw_path=history/'cm21-work/review/nand-physical-model-r1/cm31-snapshot107-main.bin'
    raw=bytearray(raw_path.read_bytes());platform_abi=None;platform_header=None
    if platform=='cx':
        from stock31_resident_abi import recover_resident,generate
        platform_abi=recover_resident(reference_cm,raw_path)
        platform_header=out/'original-platform-selected.h';platform_header.write_text(generate(platform_abi))
    else:assert hashlib.sha256(raw).hexdigest()==RAW_SHA
    sources=[ROOT/'src/resident/resident31.c',ROOT/'src/resident/resident31_config.c',
             ROOT/'src/resident/model_transport.S',
             ROOT/'src/stock_container/stock_container.c',ROOT/'src/stock_container/rel31_file_service.c']
    if container_format not in (2,3):raise ValueError('container format must be2or3')
    if container_format==3:
        sources += [ROOT/'src/resident/resident_format3.c',
                    *[ROOT/'src/stock_container'/name for name in
                      ('pnsc_transaction.c','pnst_rel31_io.c','pnst_rel31_cycle.c')]]
    if physical:sources += [ROOT/'src/resident/resident_physical31.c',ROOT/'src/stock_container/pnst_rel31_flush.c']
    nest_headers=[]
    if nest:
        legacy=ROOT/'legacy/CM24/source/boot/compressed'
        sources += [ROOT/'src/nest'/name for name in ('pn_nest_path.c','pn_nest_rel31.c','pn_nest_stock31.c','pn_nest_capacity.c')]
        if physical:sources += [ROOT/'src/nest/pn_nest_commit31.c',ROOT/'src/nest/pn_nest_journal31.c']
        sources += [legacy/'vendor/7zip/Sha256.c',legacy/'memory.c']
        nest_headers=[ROOT/'src/nest'/name for name in ('pn_nest.h','pn_nest_utf8.h','pn_nest_rel31.h','pn_nest_stock31.h','pn_nest_stock31_protocol.h','pn_nest_capacity.h')]
        nest_headers += [ROOT/'src/nest/pn_nest_commit31.h',ROOT/'src/nest/pn_nest_journal31.h',ROOT/'src/nest/pn_nest_sha256.h']
        nest_headers += [ROOT/'src/native_app/pn_ndless_resource.h']
        nest_headers += list((legacy/'vendor/7zip').glob('*.h'))+list((legacy/'freestanding').glob('*.h'))

    linker=ROOT/'src/resident/resident31.ld';elf_path=out/'resident31.elf'
    if compiler is not None:
        compiler=Path(compiler).resolve(strict=True)
        prefix=[str(compiler)]
        compiler_identity=pin(compiler)
    else:
        if history is None:raise ValueError('--compiler is required without --historical-root')
        wrapper=history/'recovery/j3-j4-development/tools/run-native.py'
        prefix=[sys.executable,str(wrapper),
            '--work',str(history/'recovery/j4-native-rebuild/work'),'--writable',str(ROOT),
            '--writable',str(out),'--','arm-none-eabi-gcc']
        compiler_identity=dict(selector='arm-none-eabi-gcc in pinned historical wrapper',wrapper=pin(wrapper))
    version=subprocess.run(prefix+['--version'],capture_output=True,text=True,timeout=15)
    if version.returncode:raise RuntimeError('compiler version query failed: '+version.stderr)
    compiler_identity['version_stdout']=version.stdout
    compiler_identity['version_stderr']=version.stderr
    command=prefix+['-std=c11','-mcpu=arm926ej-s',
        '-marm','-Os','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-lto',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fstack-usage',
        '-Wall','-Wextra','-Werror','-nostdlib','-Wl,-T,'+str(linker),
        '-I'+str(ROOT/'src/resident'),'-I'+str(ROOT/'src/stock_container'),
        '-I'+str(ROOT/'src/virtual_disk'),
        *(['-DPN_RESIDENT_FORMAT3=1'] if container_format==3 else []),
        *(['-DPN_RESIDENT_NEST=1','-DZ7_SFX','-I'+str(legacy),'-I'+str(legacy/'freestanding')] if nest else []),
        *(['-DPNR_PHYSICAL31=1','-DPNR_OUTER_SECTORS=59008'] if physical else []),
        *(['-include',str(generated)] if generated else []),
        *(['-include',str(platform_header)] if platform_header else []),*map(str,sources),'-o',str(elf_path)]
    compile_commands=[];objects=[];build_log=[]
    compact=bool(physical and nest)
    if compact:
        # Public replacement entries and the two original REL observers keep
        # explicit ARM attributes. Only project C bodies use Thumb-1; original
        # images, assembly veneers and the pinned 7-Zip source stay unchanged.
        source_at=command.index(str(sources[0]))
        common=[x for x in command[:source_at] if x!='-nostdlib' and not x.startswith('-Wl,-T,')]
        common+=['-ffunction-sections','-fdata-sections']
        for index,source in enumerate(sources):
            obj=out/f'object-{index:02d}.o'
            thumb=source.suffix=='.c' and source.is_relative_to(ROOT/'src')
            cmd=common+(['-mthumb','-mthumb-interwork','-DPN_RESIDENT_COMPACT=1'] if thumb else [])
            cmd+=['-c',str(source),'-o',str(obj)]
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=60)
            compile_commands.append(cmd);build_log.append(result.stdout+result.stderr)
            (out/'build.log').write_text(''.join(build_log))
            if result.returncode:raise RuntimeError(result.stderr)
            objects.append(pin(obj))
        retained=set(PATCHES)|{'pnr_service_entry','pnr_initialize','pnr_runtime_reset','pnr_runtime_consistent','pnr_model_transport',
            'pnr_lower_buffer','pnr_physical31_rebuild','pnr_physical31_complete',
            'pnr_physical31_deny_format','pnnest_rel31_first_lower','pnnest_rel31_next_lower',
            'pnr3_layout','pnr_nest_layout','pnnest_rel31_observer_bytes','pnnest_rel31_observer_protocol',
            'pnr_nest_destination_queue','pnr_nest_route','pnr_nest_commit_protocol','pnr_nest_journal_bytes','pnr_nest_session_bytes',
            'pnr_nest_tree_peak_bytes','pnr_ndless_resource_protocol',
            'pnr_physical31_barrier_kind'}
        command=command[:source_at]+['-Wl,--gc-sections']+['-Wl,--undefined='+n for n in sorted(retained)]+[
            x['path'] for x in objects]+['-lgcc','-o',str(elf_path)]
    completed=subprocess.run(command,capture_output=True,text=True,timeout=60)
    build_log.append(completed.stdout+completed.stderr);(out/'build.log').write_text(''.join(build_log))
    if completed.returncode:raise RuntimeError(completed.stderr)
    elf=ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    if binding:
        address=symbols['pnr_configuration']+24
        actual=next(segment.data()[address-segment['p_vaddr']:address-segment['p_vaddr']+24]
            for segment in elf.iter_segments() if segment['p_type']=='PT_LOAD' and
            segment['p_vaddr']<=address and address+24<=segment['p_vaddr']+segment['p_filesz'])
        if actual!=config_identity(binding):raise ValueError('compiled resident storage identity differs')
    format3_layout=None
    if container_format==3:
        address=symbols['pnr3_layout']
        for segment in elf.iter_segments():
            if segment['p_type']=='PT_LOAD' and segment['p_vaddr']<=address and address+24<=segment['p_vaddr']+segment['p_filesz']:
                offset=address-segment['p_vaddr']
                format3_layout=dict(zip(('service_bytes','transaction_offset','last_txid_offset','generation_offset','state_offset','last_core_error_offset'),struct.unpack('<6I',segment.data()[offset:offset+24])))
                break
        if format3_layout is None:raise RuntimeError('format3 inspection layout missing')
    selected_patches={target:list(addresses) for target,addresses in PATCHES.items()}
    if physical:
        for target in ('pnr_lower_read','pnr_lower_write','pnr_lower_discard'):selected_patches.pop(target)
        selected_patches['pnr_deny']=[0x10395294]
        selected_patches['pnr_physical31_deny_format']=[0x103930c8]
    if platform_abi:
        expected={name:row['cm_entries']for name,row in platform_abi['replacements'].items()}
        if selected_patches!=expected:raise ValueError('CM replacement contract changed; CX must be independently rederived')
        selected_patches={name:row['cx_entries']for name,row in platform_abi['replacements'].items()}
    nest_observer_patches=[]
    if nest:
        from nest_rel31_observer_patch import observer_patches,apply_observers
        nest_observer_patches=observer_patches(bytes(raw),symbols)
    patches=[]
    for target,addresses in selected_patches.items():
        if symbols[target]&3:raise ValueError('original replacement entry must remain ARM: '+target)
        for address in addresses:
            offset=address-BASE;before=bytes(raw[offset:offset+8]);after=struct.pack('<II',0xe51ff004,symbols[target])
            raw[offset:offset+8]=after
            patches.append(dict(address=address,target=target,target_address=symbols[target],
                                before=before.hex(),after=after.hex()))
    if nest:
        apply_observers(raw,nest_observer_patches)
        patches+=nest_observer_patches
    profile=out/'profile-image.bin';profile.write_bytes(raw)
    report=dict(schema='phoe-si3-resident-build/2',hardware=False,physical_execution_allowed=False,
        source=pin(raw_path),elf=pin(elf_path),profile_image=pin(profile),command=command,
        compact_project_code=compact,compile_commands=compile_commands,objects=objects,
        compiler=compiler_identity,container_format=container_format,
        nest_gateway=bool(nest),native_root_authority='disabled until trusted preguest capture' if nest else None,
        physical_backend=physical,outer_sectors=59008 if physical else 32768,
        lower_barrier_qualified=False if physical else None,
        logical_transport_reachable=not physical,
        device_regions=[dict(va=va,pa=va,bytes=n,permissions='rw',kind='device')
                        for va,n in ((0x81000000,0x1000000),(0x8fff1000,4096),(0x900a0000,4096))] if physical else [],
        durable_txid_source='format3 committed journal last_txid+1' if container_format==3 else None,
        symbols=symbols,patches=patches,format3_layout=format3_layout,
        configuration_layout=dict(schema='phoe-si3-resident-config/2',bytes=56,
            request_ptr_offset=48,payload_ptr_offset=52,request_bytes=40,payload_bytes=8192),
        source_files=[pin(p) for p in sources+nest_headers+[linker,ROOT/'src/resident/resident31.h',
                      ROOT/'src/resident/resident_init31_platform.h',ROOT/'src/resident/resident_stock31_platform.h',
                      ROOT/'src/stock_container/rel31_file_service.h',ROOT/'src/stock_container/stock_container.h',
                      ROOT/'src/virtual_disk/pnvb_block.h',Path(__file__)]+
                      ([ROOT/'src/resident/resident_format3.h',*[ROOT/'src/stock_container'/name for name in
                        ('pnsc_transaction.h','pnst_rel31_io.h','pnst_rel31_cycle.h')]] if container_format==3 else [])+
                      ([ROOT/'src/resident/resident_physical31.h',ROOT/'src/stock_container/pnst_rel31_flush.h'] if physical else [])],
        mapping=dict(code_lo=0x11e00000,code_hi=symbols['__pnr_code_end'],
                     private_lo=0x11000000,private_hi=0x11100000,
                     data_hi=symbols['__pnr_private_end'],stack_lo=0x110fc000,stack_hi=0x11100000,
                     shared_lo=0x11538000,shared_hi=0x1153c000),
        interpretation='Full original image only for access profiling. No omitted-page closure or CM physical layout claim.')
    if nest:
        report['nest_observer_patches']=nest_observer_patches
        report['source_files'].append(pin(ROOT/'tools/nest_rel31_observer_patch.py'))
        address=symbols['pnr_nest_layout']
        for segment in elf.iter_segments():
            if segment['p_type']=='PT_LOAD' and segment['p_vaddr']<=address and address+20<=segment['p_vaddr']+segment['p_filesz']:
                offset=address-segment['p_vaddr'];layout=struct.unpack('<5I',segment.data()[offset:offset+20]);break
        else:raise ValueError('Nest memory layout absent')
        report['nest_layout']=dict(zip(('authority_bytes','source_context_bytes','destination_context_bytes','source_request_bytes','destination_request_bytes'),layout))
        def elf_words(name,count):
            address=symbols[name]
            for segment in elf.iter_segments():
                if segment['p_type']=='PT_LOAD' and segment['p_vaddr']<=address and address+count*4<=segment['p_vaddr']+segment['p_filesz']:
                    offset=address-segment['p_vaddr']
                    return list(struct.unpack('<'+str(count)+'I',segment.data()[offset:offset+count*4]))
            raise ValueError('Nest observer identity absent from resident ELF')
        observer_bytes=elf_words('pnnest_rel31_observer_bytes',1)[0]
        if elf_words('pnr_nest_destination_queue',1)!=[2]:
            raise ValueError('Nest destination must use the paired fixed-route policy')
        report['nest_routes']={'policy':2,'state':symbols['pnr_nest_route'],
            'new_source':'Documents/phoeNirvana/nest','new_target':'captured host Documents',
            'legacy_pending_route_retained':True,'legacy_fresh_items_target_host_documents':True}
        if physical:
            if elf_words('pnr_nest_commit_protocol',1)!=[3]:
                raise ValueError('Nest publication commit protocol differs')
            report['nest_published_commit']=dict(protocol=3,
                entry=symbols['pnnest_stock31_commit_file'],
                receipt=symbols['pnr_nest_commit_receipt'],receipt_bytes=64,
                journal=symbols['pnr_nest_journal'],journal_bytes=elf_words('pnr_nest_journal_bytes',1)[0],
                session_bytes=elf_words('pnr_nest_session_bytes',1)[0],
                tree_peak_heap_bytes=elf_words('pnr_nest_tree_peak_bytes',1)[0],
                tree_heap_lifetime='allocated before intent; released after successful finish or benign cancellation',
                recovery_volume_barrier=dict(entry=symbols['pnnest_commit31_volume'],
                    original_helper=0x10399f98,commit_mask=0,
                    original_context_lock_acquired_and_released=True,
                    public_file_flush_still_requires_writer_flag4=True,
                    grants_source_delete_authority=False,whole_system_qualified=False),
                target_descriptor_retained_through_readback_and_commit=True,
                same_volume_anchor='retained format3 container descriptor',
                lower_completion='qualified REL volume commit then original controller/NAND completion',
                source_delete_policy='uninterrupted exact namespace lease and all native journal barriers only',whole_system_qualified=False)
        observer_protocol=elf_words('pnnest_rel31_observer_protocol',4)
        if observer_bytes!=36 or observer_protocol!=[0x4f524e50,1,0x10396b4c,0x10396d90]:
            raise ValueError('Nest observer ABI mismatch')
        durability_bytes=(64+report['nest_published_commit']['journal_bytes']+
                          report['nest_published_commit']['session_bytes']) if physical else 0
        report['nest_layout'].update(authority=symbols['pnr_nest_authority'],static_bytes=sum(layout[:3])+observer_bytes+durability_bytes,
            observer_address=symbols['pnnest_rel31_observer'],observer_bytes=observer_bytes,
            observer_protocol=observer_protocol,existing_shared_payload_bytes=8192,extra_threads=0,
            destination_root_policy='fixed-captured-routes-v2')
    if platform_abi:
        report.update(platform='cx',platform_abi=platform_abi,generated_platform_header=pin(platform_header),
                      resident_execution_qualified=False,OS64_runtime_qualified=False)
        report['source_files'] += [pin(ROOT/'tools'/name)for name in
                                  ('stock31_abi.py','stock31_physical_abi.py','stock31_resident_abi.py')]
    if binding:
        report.update(storage_binding=binding['manifest'],storage_identity=binding['storage'],
                      generated_storage_config=pin(generated),compiled_storage_identity_hex=actual.hex())
        report['source_files'].append(pin(ROOT/'host/phoeplatform/storage.py'))
        if verify_binding(storage_binding)!=binding:raise ValueError('storage binding changed during compile')
    captured=out/'source';captured.mkdir()
    report['captured_sources']=[]
    for original in report['source_files']:
        path=Path(original['path']);target=captured/path.relative_to(ROOT)
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(path.read_bytes())
        saved=pin(target)
        if any(saved[k]!=original[k] for k in ('bytes','sha256')):
            raise ValueError('Source changed while capturing build: '+str(path))
        report['captured_sources'].append(dict(original=original,saved=saved))
    (out/'BUILD.json').write_text(json.dumps(report,indent=2)+'\n');return report
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--historical-root',type=Path)
    ap.add_argument('--compiler',type=Path,
        help='explicit ARM compiler executable or pinned wrapper; overrides historical launcher')
    ap.add_argument('--raw',type=Path)
    ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--container-format',type=int,choices=(2,3),default=2)
    ap.add_argument('--physical',action='store_true',help='original3.1 physical stack for model qualification; requires format3')
    ap.add_argument('--nest',action='store_true',help='bounded source-retaining Nest services; trusted preguest roots required')
    ap.add_argument('--target',choices=('cm-cas','cx'),default='cm-cas')
    ap.add_argument('--reference-cm31',type=Path,help='exact independent CM source required for CX ABI derivation')
    ap.add_argument('--storage-binding',type=Path,help='exact new Standard8192 offline fixture only')
    a=ap.parse_args()
    if a.historical_root:sys.path.insert(0,str(a.historical_root/'recovery/review-python-deps'))
    r=build(a.historical_root,a.output,a.raw,a.compiler,a.container_format,a.physical,a.storage_binding,a.target,a.reference_cm31,a.nest)
    print(json.dumps({k:r[k] for k in ('elf','mapping')}))
if __name__=='__main__':main()
