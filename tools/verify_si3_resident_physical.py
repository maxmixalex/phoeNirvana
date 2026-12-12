#!/usr/bin/env python3
"""Run original3.1 NTM on the existing single-CPU calculator controller model.

Fresh synthetic reset, original firmware component, actual ARM bounded heap.
This does not boot an OS, share a live controller with OS6.4, or prove durable
physical hardware operation. The model never writes its NAND input file.
"""
from pathlib import Path
import argparse, hashlib, io, json, os, struct, subprocess, sys, time
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from build_si3_resident import RAW_SHA,pin

def validate_instruction_budget(stage,large_inventory,instructions,archived_inventory=False,full_inventory=False):
    if (large_inventory or archived_inventory or full_inventory) and stage!='inventory':
        raise ValueError('large read budget is inventory-only')
    if sum(map(bool,(large_inventory,archived_inventory,full_inventory)))>1:raise ValueError('select one explicit inventory budget')
    limit=(14000000000 if full_inventory else 12000000000 if archived_inventory else 8000000000 if large_inventory else 6000000000)if stage=='inventory' else \
        600000000 if stage in ('cycle','write','fresh-read','write-direct','write-complete','write-flush')else 300000000
    if type(instructions)is not int or not 1<=instructions<=limit:raise ValueError('native instruction budget exceeded')
    return limit

def validate_inventory_wall(stage,seconds,archived_inventory=False,full_inventory=False):
    maximum=(600 if full_inventory else 480 if archived_inventory else 360) if stage=='inventory' else 360
    if type(seconds)is not int or not 120<=seconds<=maximum:
        raise ValueError('native inventory wall budget exceeded')
    if stage!='inventory' and seconds!=120:raise ValueError('extended wall is inventory-only')
    return maximum

def main():
    from elftools.elf.elffile import ELFFile
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','build','compiler','model','nand','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--stage',choices=['ntm','lower','fim','fml','vbf','rel','inventory','cycle','write','fresh-read','write-direct','write-complete','write-flush'],default='ntm')
    p.add_argument('--profile-pages',action='store_true',help='requires separately built observational native model')
    p.add_argument('--qualified-file-flush',action='store_true',help='write-flush uses production native policy admission wrapper')
    p.add_argument('--nest-publication',action='store_true',
        help='write-flush/fresh-read only: original directory publication then qualified same-volume commit, or independent readback')
    p.add_argument('--nest-journal',action='store_true',help='publication probe uses the native immutable session journal')
    p.add_argument('--nest-journal-cleanup',action='store_true',help='journal probe also removes its synthetic source, commits phase4 and cleans its records')
    p.add_argument('--nest-journal-recover',action='store_true',help='isolated component action: fresh-mount pending phase3, fully compare current objects, commit NEW authorization, then clean; fresh-read checks every authorization slot absent')
    p.add_argument('--resident-journal-core',action='store_true',help='call exact pinned resident journal exports, preserving their ARM/Thumb addresses, instead of compiling a separate journal core')
    p.add_argument('--nest-recovery-cut-after-authorize',action='store_true',help='stop isolated recovery after new authorization commit, with current source and target still open and source untouched; requires separate fresh-mount verification')
    p.add_argument('--nest-readonly-anchor',action='store_true',help='recovery component opens the existing anchor readonly and never writes it; preflight barrier precedes authorization/deletion')
    p.add_argument('--nest-volume-barrier',action='store_true',help='use the separately guarded original full-volume commit for the readonly anchor, not public writer flush')
    p.add_argument('--resident-commit-core',action='store_true',help='bind exact resident physical/commit exports and state instead of separately compiling those project implementations')
    p.add_argument('--nest-cleanup-cut-before-final',action='store_true',help='stop at actual post-barrier boundary with only completed phase4 retained; separate fresh mount must recover it')
    p.add_argument('--nest-completed-recover',action='store_true',help='fresh explicit metadata-only recovery with source truly absent and full published target compared')
    p.add_argument('--expected-prior-authorizations',type=int,default=0,help='exact known contiguous authorization slots in the pinned recovery input, 0..15; never an automatic permission')
    p.add_argument('--expected-manifest',type=Path,help='exact independent expected inventory; no missing entry filtering')
    p.add_argument('--observe-outer-capacity',action='store_true',
        help='inventory only: original mounted REL capacity query before/after readonly file hashing')
    p.add_argument('--device-config',type=Path,
        help='pinned snapshot107 CONFIG.json; required before lower/BBM mounting')
    p.add_argument('--max-instructions',type=int,default=1000000)
    p.add_argument('--inventory-large-read-budget',action='store_true',
        help='explicit inventory-only ceiling8B for the measured67.2MB staged+old-container workload; default ceiling remains6B')
    p.add_argument('--inventory-archived-read-budget',action='store_true',
        help='explicit inventory-only ceiling12B/480s for the measured91.7MB retained-backup media; default6B and large8B remain unchanged')
    p.add_argument('--inventory-full-read-budget',action='store_true',
        help='explicit inventory-only ceiling14B/600s for the observed116.3MB r11f file inventory; no write-stage budget change')
    p.add_argument('--inventory-wall-seconds',type=int,default=120,
        help='bounded inventory timeout120..360 seconds, or480 only with explicit archived-read budget')
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    build=json.loads(a.build.read_text());raw=a.raw.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==RAW_SHA==build['source']['sha256']
    assert pin(Path(build['elf']['path']))['sha256']==build['elf']['sha256']
    assert pin(Path(build['profile_image']['path']))['sha256']==build['profile_image']['sha256']
    validate_inventory_wall(a.stage,a.inventory_wall_seconds,a.inventory_archived_read_budget,a.inventory_full_read_budget)
    assert not a.qualified_file_flush or a.stage=='write-flush'
    assert not a.nest_publication or a.stage in ('write-flush','fresh-read')
    assert not(a.nest_publication and a.stage=='write-flush')or a.qualified_file_flush
    assert not a.nest_journal or a.nest_publication
    assert not a.nest_journal_cleanup or a.nest_journal
    assert not a.nest_journal_recover or a.nest_journal_cleanup
    assert not a.resident_journal_core or a.nest_journal
    assert 0<=a.expected_prior_authorizations<16
    assert not a.expected_prior_authorizations or(a.nest_journal_recover and a.stage=='write-flush')
    assert not a.nest_recovery_cut_after_authorize or(a.nest_journal_recover and a.stage=='write-flush'and not a.expected_prior_authorizations)
    assert not a.nest_readonly_anchor or(a.nest_journal_recover and a.stage=='write-flush')
    assert not a.nest_volume_barrier or a.nest_readonly_anchor
    assert not a.resident_commit_core or a.nest_publication
    assert not(a.nest_cleanup_cut_before_final or a.nest_completed_recover)or(a.nest_volume_barrier and a.resident_journal_core)
    cleanup_done=a.nest_journal_cleanup and not a.nest_recovery_cut_after_authorize
    journal_exports={name:build['symbols']['pnnj31_'+name]for name in ('bind','begin','phase','adopt','finish')}if a.resident_journal_core else {}
    completed_protocol=not a.resident_journal_core or 'pnnj31_inspect_completed'in build['symbols']
    if a.nest_completed_recover:journal_exports['inspect_completed']=build['symbols']['pnnj31_inspect_completed']
    assert not(a.nest_cleanup_cut_before_final or a.nest_completed_recover)or completed_protocol
    assert all(0x11e00000<=pc<0x11e10000 for pc in journal_exports.values())
    assert not a.observe_outer_capacity or a.stage=='inventory'
    validate_instruction_budget(a.stage,a.inventory_large_read_budget,a.max_instructions,a.inventory_archived_read_budget,a.inventory_full_read_budget)
    original=pin(a.nand);assert original['bytes']==138412032
    cfg=None;prefix=0
    if a.device_config:
        cfg=json.loads(a.device_config.read_text())
        assert cfg['schema']=='phoe-si34-original31-device-configuration/1'
        assert cfg['original_image_prefix_exact_match'] and cfg['raw']['sha256']==RAW_SHA
        assert cfg['snapshot']['sha256']=='f6aac676a6bdc3e24e9489e875dd13aaeab9a0121d74241470f1842ca965c0fa'
        assert cfg['device_options']==[0x8fff1000,0x400000,0,0xffffffff]
        prefix=cfg['reserved_prefix_bytes'];assert prefix==0x400000
    assert a.stage=='ntm' or cfg is not None,'Original-volume lower requires verified original3.1 options'
    image=bytearray(Path(build['profile_image']['path']).read_bytes());restorations=[]
    for pc in (0x10384d68,0x10387034,0x1038b1c4,0x1037ab2c,0x1037c2c0,0x10373f8c,
               0x103731a4,0x10371c90,0x10371d18,0x10370ebc,0x103743e8):
        offset=pc-0x10000000;before=bytes(image[offset:offset+8]);after=raw[offset:offset+8]
        if before!=after:
            image[offset:offset+8]=after
            restorations.append(dict(address=pc,before=before.hex(),after=after.hex()))
        else:assert build['physical_backend'],'logical profiling replacement unexpectedly absent'
    profile=out/'probe-image.bin';profile.write_bytes(image)
    loads=[]
    elf=ELFFile(io.BytesIO(Path(build['elf']['path']).read_bytes()))
    for n,s in enumerate(elf.iter_segments()):
        if s['p_type']=='PT_LOAD' and s['p_filesz']:
            b=out/f'resident-segment-{n}.bin';b.write_bytes(s.data());loads.append((s['p_vaddr'],b))
    probe=out/'physical-probe.elf'
    source=ROOT/'src/resident'/('physical_service_probe.S' if a.stage in ('cycle','write','fresh-read','write-direct','write-complete','write-flush') else 'physical_probe.S')
    stage={'ntm':0,'lower':1,'fim':2,'fml':3,'vbf':4,'rel':5,'inventory':6,'cycle':7,'write':8,'fresh-read':9,'write-direct':10,'write-complete':11,'write-flush':12}[a.stage]
    target=0x10387034 if stage==0 else 0x10384d68 if stage==1 else 0x1037ab2c
    disk_options=[0,0,0,0]
    if stage>=3:
        assert cfg and cfg['disk_options']==[1000,3000,1000,32]
        disk_options=cfg['disk_options']
    extra_sources=[ROOT/'src/resident/physical_inventory.c'] if stage==6 else [ROOT/'src/resident/resident_physical31.c'] if stage>=7 else []
    if stage>=8:extra_sources.append(ROOT/'src/resident'/('physical_flush_probe.c' if stage==12 else 'physical_file_probe.c'))
    if a.nest_publication:
        extra_sources[-1]=ROOT/'src/resident'/('physical_nest_journal_probe.c' if a.nest_journal else 'physical_nest_publish_probe.c')
        extra_sources += [ROOT/'src/nest/pn_nest_commit31.c',ROOT/'src/stock_container/pnst_rel31_flush.c',
            ROOT/'legacy/CM24/source/boot/compressed/memory.c']
        if a.nest_journal and not a.resident_journal_core:extra_sources += [ROOT/'src/nest/pn_nest_journal31.c',ROOT/'src/nest/pn_nest_path.c',ROOT/'legacy/CM24/source/boot/compressed/vendor/7zip/Sha256.c']
    commit_exports={}
    if a.resident_commit_core:
        extra_sources=[x for x in extra_sources if x.name not in ('resident_physical31.c','pn_nest_commit31.c')]
        commit_names=('pnr_physical31_setup','pnr_physical31_complete','pnr_physical31_sync',
            'pnr_physical31_flush_file','pnr_physical31_rebuild','pnr_physical31_release',
            'pnr_physical31_deny_format','pnr_physical31_stats','pnr_physical31_flush_stats',
            'pnr_physical31_release_stats','pnr_physical31_last_controller','pnr_physical31_last_nand',
            'pnr_physical31_barrier_kind','pnnest_commit31_file','pnnest_commit31_volume')
        commit_exports={name:build['symbols'][name]for name in commit_names}
    linker=ROOT/'src/resident'/('physical_service_probe.ld' if stage>=7 else 'physical_probe.ld')
    source_paths=[source,linker,*extra_sources,Path(__file__)]
    if a.observe_outer_capacity:source_paths += [ROOT/'src/resident/physical_capacity.h',ROOT/'tools/si34_outer_capacity.py']
    if stage>=7:source_paths += [ROOT/'src/resident/resident_physical31.h',ROOT/'src/resident/resident31.h',
        ROOT/'src/stock_container/stock_container.h',ROOT/'src/virtual_disk/pnvb_block.h']
    if a.nest_publication:source_paths += [ROOT/'src/nest/pn_nest_commit31.h',ROOT/'src/nest/pn_nest.h',
        ROOT/'src/resident/resident_stock31_platform.h',ROOT/'src/stock_container/pnst_rel31_flush.h',
        ROOT/'src/stock_container/pnst_rel31_io.h']
    if a.nest_journal:source_paths += [ROOT/'src/nest'/name for name in
        ('pn_nest_journal31.h','pn_nest_stock31.h','pn_nest_stock31_protocol.h','pn_nest_sha256.h','pn_nest_utf8.h')]
    source_pins=[pin(x) for x in source_paths]
    saved_source=out/'executed-source';saved_source.mkdir()
    for path in source_paths:
        saved_target=saved_source/path.relative_to(ROOT);saved_target.parent.mkdir(parents=True,exist_ok=True)
        saved_target.write_bytes(path.read_bytes())
    compile_cmd=[str(a.compiler.resolve()),'-mcpu=arm926ej-s','-marm','-nostdlib','-O2',
        '-std=c11','-ffreestanding','-fno-builtin','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
        '-I'+str(ROOT/'src/resident'),'-I'+str(ROOT/'src/stock_container'),
        '-I'+str(ROOT/'src/virtual_disk'),
        *(['-DZ7_SFX','-I'+str(ROOT/'legacy/CM24/source/boot/compressed'),
           '-I'+str(ROOT/'legacy/CM24/source/boot/compressed/freestanding'),
           '-DPNR_NEST_CLEANUP='+str(int(a.nest_journal_cleanup)),
           '-DPNR_NEST_RECOVER='+str(int(a.nest_journal_recover)),
           '-DPNR_RESIDENT_JOURNAL='+str(int(a.resident_journal_core)),
           '-DPNR_RECOVER_CUT='+str(int(a.nest_recovery_cut_after_authorize)),
           '-DPNR_NEST_READONLY_ANCHOR='+str(int(a.nest_readonly_anchor)),
           '-DPNR_NEST_VOLUME_BARRIER='+str(int(a.nest_volume_barrier)),
           '-DPNR_CLEANUP_CUT='+str(int(a.nest_cleanup_cut_before_final)),
           '-DPNR_COMPLETED_RECOVER='+str(int(a.nest_completed_recover)),
           '-DPNR_RESIDENT_COMMIT='+str(int(a.resident_commit_core))]if a.nest_journal else []),
        *(['-DPNR_COMMIT_FILE='+hex(build['symbols']['pnnest_commit31_file']),
           '-DPNR_COMMIT_VOLUME='+hex(build['symbols']['pnnest_commit31_volume'])]if a.resident_commit_core else []),
        *['-DPNR_JOURNAL_'+name.upper()+'='+hex(pc)for name,pc in journal_exports.items()],
        *['-Wl,--defsym,'+name+'='+hex(pc)for name,pc in commit_exports.items()],
        '-Wl,--defsym,pnr_stats='+hex(build['symbols']['pnr_stats']),
        '-Wl,--defsym,pnr_runtime_consistent='+hex(build['symbols']['pnr_runtime_consistent']),
        '-DPNR_RESET='+hex(build['symbols']['pnr_runtime_reset']),'-DPNR_PHYSICAL_ENTRY='+hex(target),
        '-DPNR_PREFIX_BYTES='+hex(prefix),
        '-DPNR_SECOND_ARG='+hex(0 if stage>=2 else 0x110e0200),'-DPNR_STAGE='+str(stage),
        '-DPNR_QUALIFIED_FLUSH='+str(int(a.qualified_file_flush)),
        *(['-DPNR_OBSERVE_OUTER_CAPACITY']if a.observe_outer_capacity else []),
        *['-DPNR_DISK_OPT'+n+'='+str(v) for n,v in zip(('78','7C','80','84'),disk_options)],
        '-Wl,-T,'+str(linker),str(source),*[str(x) for x in extra_sources],'-o',str(probe)]
    built=subprocess.run(compile_cmd,capture_output=True,text=True,timeout=30)
    (out/'build.log').write_text(built.stdout+built.stderr);assert built.returncode==0,built.stderr
    pe=ELFFile(io.BytesIO(probe.read_bytes()))
    symbols={s.name:s['st_value'] for s in pe.get_section_by_name('.symtab').iter_symbols()}
    text=pe.get_section_by_name('.text');wrapper=out/'physical-probe.bin';wrapper.write_bytes(text.data())
    loads.append((text['sh_addr'],wrapper))
    # BBM_create may request a format after a failed mount. Return false and
    # latch the denial using ARM code; the original formatter is never entered.
    address=0x103930c8;offset=address-0x10000000
    before=bytes(image[offset:offset+8]);after=struct.pack('<II',0xe51ff004,symbols['pnr_phys_deny_format'])
    image[offset:offset+8]=after;profile.write_bytes(image)
    restorations.append(dict(address=address,before=before.hex(),after=after.hex(),reason='BBM format denied'))
    env=os.environ.copy()
    for k in list(env):
        if k.startswith(('PN_SI2_','PN_SI3_','PN_NAND_','PN_AUDIT_')):del env[k]
    env.update(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(out/'nand.jsonl'),PN_NAND_DELTA=str(out/'nand.delta'))
    if a.profile_pages:env['PNR_PAGE_PROFILE']=str(out/'pages.bin')
    cmd=[str(a.model.resolve()),'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--flash',str(a.nand.resolve()),'--payload',str(profile),'--entry',hex(symbols['pnr_phys_start']),
        '--max-instructions',str(a.max_instructions),'--max-wall-seconds',str(a.inventory_wall_seconds if stage==6 else 40 if stage>=7 else 20),
        '--stop-pc',hex(symbols['pnr_nest_cleanup_cut']if a.nest_cleanup_cut_before_final else symbols['pnr_phys_stop']),'--stop-on-bad','--stop-on-fault',
        '--trace-limit','64','--io-trace-limit','128','--watch-pc-limit',str(64 if stage==12 else 8),
        '--trace',str(out/'trace.jsonl'),'--summary',str(out/'summary.json'),
        '--dump','0x110e0000','0x800',str(out/'probe.ram.bin'),
        '--dump','0x110e2000','8192',str(out/'file.ram.bin'),
        '--dump',hex(build['symbols']['pnr_stats']),'80',str(out/'stats.ram.bin'),
        '--dump','0x11000000','0xc5000',str(out/'private.ram.bin')]
    if stage==6:cmd+=['--dump','0x11100000',str(32+512*304),str(out/'inventory.ram.bin')]
    if a.observe_outer_capacity:
        cmd+=['--dump','0x11133000','64',str(out/'outer-capacity.ram.bin')]
        for addr in (0x10395410,0x10395614,0x1039ce98,0x103ab834):cmd+=['--watch-pc',hex(addr)]
    if stage>=7:cmd+=['--dump',hex(symbols['pnr_physical31_stats']),'36',str(out/'physical-stats.ram.bin')]
    if stage==11:
        for name in ('controller','nand'):
            cmd+=['--dump',hex(symbols['pnr_physical31_last_'+name]),'4',str(out/('last-'+name+'.ram.bin'))]
    if a.nest_publication:
        cmd+=['--dump',hex(symbols['pnr_nest_publish_receipt']),'64',str(out/'publication-commit.ram.bin')]
        for address in (0x103963dc,symbols['pnnest_commit31_file'],symbols['pnr_nest_publication_done']):
            cmd+=['--watch-pc',hex(address&~1)]
    for addr,f in loads:cmd+=['--load',hex(addr),str(f)]
    for addr in [0x10387034,0x10388b08,0x10387660,0x103898e8,0x10384d68,0x10390930,
                 0x10381688,0x1038fdf4,0x102ddeb4,0x1037ab2c,0x1037c2c0,0x10373f8c,
                 0x10394e78,0x10394f60,0x10395630,0x1039577c,0x10396164]:cmd+=['--watch-pc',hex(addr)]
    for name in ['pnr_lock_create','pnr_lock_acquire','pnr_lock_release','pnr_lock_destroy']:
        cmd+=['--watch-pc',hex(build['symbols'][name])]
    if stage==12:
        for address in (0x10396060,0x10396158,0x10399f98,0x10399fc8,0x1039c880,0x10399ff8,0x10395004):
            cmd+=['--watch-pc',hex(address&~1)]
    t=time.monotonic()
    with (out/'model.stdout').open('w') as stdout,(out/'model.stderr').open('w') as stderr:
        ran=subprocess.run(cmd,env=env,stdout=stdout,stderr=stderr,timeout=a.inventory_wall_seconds+15 if stage==6 else 55 if stage>=7 else 35)
    elapsed=time.monotonic()-t
    summary=json.loads((out/'summary.json').read_text()) if (out/'summary.json').exists() else None
    ram=(out/'probe.ram.bin').read_bytes() if (out/'probe.ram.bin').exists() else b''
    words=list(struct.unpack('<8I',ram[0x300:0x320])) if len(ram)>=0x320 else None
    details=list(struct.unpack('<12I',ram[0x320:0x350])) if len(ram)>=0x350 else None
    stats=list(struct.unpack('<20I',(out/'stats.ram.bin').read_bytes())) if (out/'stats.ram.bin').exists() else None
    events=[json.loads(s) for s in (out/'nand.jsonl').read_text().splitlines()] if (out/'nand.jsonl').exists() else []
    changed=sum(e.get('kind')=='mutation-intent' for e in events)
    completed=bool(words and words[0]==0x33594850 and words[1]==3 and words[2]==words[3]==words[7]==0 and words[4] and
        stats and stats[3]==0 and
        summary and summary['stop_reason']=='stop-pc' and not summary['unsupported_accesses'])
    ordinary_file=None
    native_geometry=None
    inventory=None
    if stage>=5:
        manifest=a.expected_manifest or ROOT/'evidence/si2-resource-intervention/cm20-single-r1/plan/fixture/baseline-manifest.json'
        native_geometry=dict(VBF_bytes=details[3],sector_bytes=2048,
            FX_geometry_sectors=struct.unpack_from('<I',ram,0x354 if stage>=7 else 0x544)[0])
        native_geometry['bounded']=bool(details[3] and not details[3]%2048 and
            0<native_geometry['FX_geometry_sectors']<=details[3]//2048)
        completed=completed and native_geometry['bounded']
    if stage in (5,7):
        expected=next(x for x in json.loads(manifest.read_text()) if x['path'].endswith('\\themes.csv'))
        data=(out/'file.ram.bin').read_bytes()[:191]
        ordinary_file=dict(path=expected['path'],expected_bytes=expected['bytes'],expected_sha256=expected['sha256'],
            actual_sha256=hashlib.sha256(data).hexdigest(),baseline_manifest=pin(manifest),
            native_open=details[8],native_file_bytes=details[9],native_read_bytes=details[10],native_close=details[11])
        ordinary_file['matches']=bool(details[8]<0x80000000 and details[9:]==[191,191,0] and
            ordinary_file['actual_sha256']==expected['sha256'])
        completed=completed and ordinary_file['matches']
        if stage==7:
            both=(out/'file.ram.bin').read_bytes()
            first=hashlib.sha256(both[:191]).hexdigest();second=hashlib.sha256(both[4096:4096+191]).hexdigest()
            ps=list(struct.unpack('<9I',(out/'physical-stats.ram.bin').read_bytes()))
            statuses=list(struct.unpack_from('<3I',ram,0x358))
            ordinary_file['cycle']=dict(first_sha256=first,second_sha256=second,
                native_unmount_VBF_cycle_remount=statuses,physical_stats_words=ps,
                verified=first==second==expected['sha256'] and statuses==[0,0,0] and ps[0]==1 and ps[1]==0 and ps[7:]==[1,0])
            completed=completed and ordinary_file['cycle']['verified']
    if stage>=8:
        expected=bytes(((i*73+0x31)^(i>>3))&255 for i in range(8192))
        observed=(out/'file.ram.bin').read_bytes();status=list(struct.unpack_from('<4I',ram,0x600))
        ordinary_file=dict(path='A:\\documents\\nest\\publication proof\\published.bin'if a.nest_journal else
            'A:\\nest-commit-proof\\published.bin'if a.nest_publication else'A:\\si34-physical-canary.bin',bytes=8192,
            same_instance_readback=stage not in (10,12)or a.nest_publication,write_close_unmount_only=stage==10,
            native_report=status,expected_sha256=hashlib.sha256(expected).hexdigest(),
            actual_sha256=hashlib.sha256(observed).hexdigest(),matches=status==[2,0,0,8192] and observed==expected,
            physical_stats_words=list(struct.unpack('<9I',(out/'physical-stats.ram.bin').read_bytes())))
        completed=completed and ordinary_file['matches']
        if stage==11:
            sampled={name:struct.unpack('<I',(out/('last-'+name+'.ram.bin')).read_bytes())[0] for name in ('controller','nand')}
            ordinary_file['native_completion_samples']=sampled
            completed=completed and (sampled['controller']&0x20)!=0 and (sampled['nand']&0xc1)==0x40
        if stage==12:
            trace=[json.loads(x) for x in (out/'trace.jsonl').read_text().splitlines()]
            watched=[x for x in trace if x.get('kind')=='pc-watch']
            entry=[x for x in watched if x['pc']==0x10396060]
            returned=[x for x in watched if x['pc']==0x10396158]
            window=[x for x in watched if len(entry)==len(returned)==1 and entry[0]['step']<x['step']<returned[0]['step']]
            at=lambda pc:[x for x in window if x['pc']==pc]
            helper,flags,commit,result=map(at,(0x10399f98,0x10399fc8,0x1039c880,0x10399ff8))
            close_count=sum(x['hits'] for x in summary['pc_watches'] if x['pc']==0x10396164)
            unmount_count=sum(x['hits'] for x in summary['pc_watches'] if x['pc']==0x10395004)
            samples=list(struct.unpack_from('<2I',ram,0x610))
            qualified=bool(len(entry)==len(returned)==len(helper)==len(flags)==len(commit)==len(result)==1 and
                helper[0]['registers'][1]==0x20 and flags[0]['registers'][3]==0xfa7 and
                result[0]['registers'][0]==returned[0]['registers'][0]==0 and close_count==(1 if a.nest_publication else 0)and unmount_count==0 and
                samples[0]&0x20 and samples[1]&0xc1==0x40)
            if a.nest_journal:
                expected_commits=1 if a.nest_recovery_cut_after_authorize else 2 if a.nest_volume_barrier else 3 if a.nest_journal_recover else 5 if a.nest_journal_cleanup else 3
                expected_closes=(5 if a.nest_recovery_cut_after_authorize else 14+2*a.expected_prior_authorizations if a.nest_journal_recover else 16 if a.nest_journal_cleanup else 9)+int(a.nest_readonly_anchor)
                if completed_protocol and cleanup_done:
                    expected_closes+=4;expected_commits+=int(not a.nest_volume_barrier)
                if a.nest_completed_recover:expected_closes-=11;expected_commits-=1
                if a.nest_cleanup_cut_before_final:expected_closes-=1
                windows=[]
                for begin,end in zip(entry,returned):
                    w=[x for x in watched if begin['step']<x['step']<end['step']]
                    wh,wf,wc,wr=([x for x in w if x['pc']==pc]for pc in (0x10399f98,0x10399fc8,0x1039c880,0x10399ff8))
                    ok=(len(wh)==len(wf)==len(wc)==len(wr)==1 and wh[0]['registers'][1]==0x20 and
                        wf[0]['registers'][3]==0xfa7 and wr[0]['registers'][0]==end['registers'][0]==0)
                    windows.append(dict(qualified=ok,entry=begin,returned=end,observations=w))
                qualified=(len(entry)==len(returned)==expected_commits and all(x['qualified']for x in windows)and
                    close_count==expected_closes and unmount_count==0 and
                    samples[0]&0x20 and samples[1]&0xc1==0x40)
            volume_windows=[]
            if a.nest_volume_barrier:
                full=[x for x in watched if x['pc']==0x10399f98 and x['registers'][1]==0]
                for index,begin in enumerate(full):
                    ends=[x for x in watched if x['pc']==0x10399ff8 and x['step']>begin['step']]
                    end=ends[0]if ends else None
                    w=[x for x in watched if end and begin['step']<x['step']<end['step']]
                    wf=[x for x in w if x['pc']==0x10399fc8];wc=[x for x in w if x['pc']==0x1039c880]
                    ok=bool(end and end['registers'][0]==0 and len(wf)==len(wc)==1 and wf[0]['registers'][3]==0xfa7)
                    volume_windows.append(dict(qualified=ok,entry=begin,returned=end,observations=w))
                expected_full=1 if a.nest_recovery_cut_after_authorize else 3 if completed_protocol else 2
                if a.nest_cleanup_cut_before_final:expected_full-=1
                qualified=qualified and len(full)==expected_full and all(x['qualified']for x in volume_windows)
            ordinary_file['file_flush_control']=dict(qualified_native_path=qualified,fd_left_open=True,REL_left_mounted=True,
                native_helper_flags=flags[0]['registers'][3] if len(flags)==1 else None,
                helper_mask=helper[0]['registers'][1] if len(helper)==1 else None,
                commit_count=len(commit),close_count=close_count,unmount_count=unmount_count,
                controller_NAND_samples=samples,public_flush_instructions=returned[0]['step']-entry[0]['step'] if len(entry)==len(returned)==1 else None,
                observations=entry+window+returned,fresh_read_required=True)
            if a.nest_journal:ordinary_file['file_flush_control'].update(journal_commit_windows=windows,full_volume_commit_windows=volume_windows,
                readonly_anchor_no_write=a.nest_readonly_anchor,resident_commit_exports=commit_exports,
                commit_count=len(windows)+len(volume_windows),fd_left_open=False,anchor_and_target_descriptors_left_open=True)
            completed=completed and qualified
        if a.nest_publication:
            receipt=list(struct.unpack('<16I',(out/'publication-commit.ram.bin').read_bytes()))
            ordinary_file['directory_publication']=dict(commit_receipt=receipt,
                writer_left_published_and_anchor_descriptors_open=stage==12,
                immutable_phase_record_path='A:\\.pnnest-commit-published',immutable_phase_record_bytes=128,
                phase_record_exact_independent_readback=status==[2,0,0,8192],
                actual_written_phase_descriptor_drives_volume_commit=stage==12 and receipt[0]==2 and not a.nest_volume_barrier,
                separate_readonly_volume_barrier=a.nest_volume_barrier,
                original_close_after_publication=False if stage==12 else None,
                fresh_instance=stage==9,source_directory_absent_checked=stage==9 and status==[2,0,0,8192],
                source_delete_allowed=False)
            if stage==12:completed=completed and receipt[0]==2 and receipt[1]==83 and receipt[2]!=receipt[3]and receipt[-1]==0
            else:completed=completed and changed==0
            if a.nest_journal:
                state=list(struct.unpack_from('<5I',ram,0x620))
                expected_phase=0 if cleanup_done else 3
                completed=completed and state[0]==expected_phase and state[1]==(stage==12 and not cleanup_done)and state[2]==state[3]
                ordinary_file['directory_publication'].update(immutable_phase_record_path=None,
                    immutable_phase_record_bytes=544,phase_records=4 if cleanup_done else 3,
                    journal_state=state,phase_record_exact_independent_readback=ordinary_file['matches'],
                    writer_left_published_and_anchor_descriptors_open=False,
                    original_close_after_publication=stage==12,
                    synthetic_source_removed=cleanup_done and stage==12 and not a.nest_completed_recover and status==[2,0,0,8192],
                    current_source_absence_checked=cleanup_done and (stage==9 or a.nest_completed_recover) and status==[2,0,0,8192],
                    cleanup_durable=cleanup_done and stage==9 and changed==0 and status==[2,0,0,8192],
                    fresh_mount_requires_explicit_recovery=not cleanup_done and stage==9)
                if a.nest_journal_recover:
                    recovery=list(struct.unpack_from('<3I',ram,0x634))
                    expected_mask=(1<<(a.expected_prior_authorizations+1))-1
                    recovered=(recovery==([expected_mask,0,4 if a.nest_completed_recover else 3]if stage==12 else[16,0,0]))
                    ordinary_file['directory_publication'].update(new_explicit_recovery_action=True,
                        recovery_report=recovery,recovery_report_valid=recovered,
                        full_current_source_and_target_compared=stage==12 and not a.nest_completed_recover and
                            (status==[2,0,0,8192]or(status[0]==3 and status[1]in(24,25,26,27,38,39,40,41,43))),
                        full_target_compared_with_completed_record=stage==12 and a.nest_completed_recover and status==[2,0,0,8192],
                        prior_chain_alone_granted_authority=False,
                        UI_user_consent_executed=False,all_authorization_slots_absent=stage==9 and recovered)
                    completed=completed and recovered
    if stage==6 and (out/'inventory.ram.bin').exists():
        data=(out/'inventory.ram.bin').read_bytes();header=list(struct.unpack_from('<8I',data))
        rows=[]
        for i in range(min(header[2],512)):
            row=data[32+304*i:32+304*(i+1)]
            path=row[:256].split(b'\0',1)[0].decode('utf-8')
            size,attr=struct.unpack_from('<II',row,256)
            item=dict(path=path,bytes=size,attr=attr)
            if not attr&16:item['sha256']=row[264:296].hex()
            rows.append(item)
        rows.sort(key=lambda x:x['path'])
        expected=json.loads(manifest.read_text())
        matches=rows==expected
        inventory=dict(header=header,baseline_manifest=pin(manifest),entries=len(rows),
            native_complete=header[0]==0x33564e49 and header[1]==2,
            exact_matches_baseline=matches,diagnostic_arena=dict(base=0x11100000,bytes=0x32400,
                part_of_resident_memory_budget=False),read_buffer_bytes=8192)
        (out/'inventory-native.json').write_text(json.dumps(rows,indent=2)+'\n')
        completed=completed and inventory['native_complete'] and matches
    report=dict(schema='phoe-si34-stock31-native-controller-probe/1',stage=a.stage,
        inventory_large_read_budget=a.inventory_large_read_budget,
        inventory_archived_read_budget=a.inventory_archived_read_budget,
        inventory_full_read_budget=a.inventory_full_read_budget,
        qualified_file_flush_wrapper=a.qualified_file_flush,
        nest_directory_publication_probe=a.nest_publication,
        native_session_journal_probe=a.nest_journal,native_session_journal_cleanup=a.nest_journal_cleanup,
        native_session_journal_recovery=a.nest_journal_recover,
        recovery_interrupted_after_new_authorization=a.nest_recovery_cut_after_authorize,
        recovery_interrupted_before_completed_marker_cleanup=a.nest_cleanup_cut_before_final,
        completed_metadata_only_recovery=a.nest_completed_recover,
        expected_prior_authorizations=a.expected_prior_authorizations,
        resident_journal_core_exports=journal_exports,
        resident_journal_core_elf=build['elf']if a.resident_journal_core else None,
        component_returned_nonzero=completed,hardware=False,full_OS=False,resident_integration=False,
        source_pins=source_pins+[pin(a.build),pin(a.model),pin(a.raw)],
        source_files_unchanged_during_run=source_pins==[pin(x) for x in source_paths],
        original_NAND=original,NAND_input_unchanged=pin(a.nand)==original,
        private_RAM_restorations=restorations,compile_command=compile_cmd,command=cmd,
        probe_elf=pin(probe),probe_symbols=symbols,seconds=elapsed,returncode=ran.returncode,
        summary=summary,probe_report_words=words,probe_detail_words=details,ordinary_file=ordinary_file,
        native_geometry=native_geometry,
        inventory=inventory,
        resident_stats_words=stats,NAND_mutation_intents=changed,
        NAND_audit_complete=any(e.get('kind')=='audit-coverage' and e.get('complete') for e in events),
        device_config=pin(a.device_config) if a.device_config else None,
        initial_device_configuration='Original helper0x10370de4 on fresh zero BSS with original setter0x1036f694; '
            f'reserved prefix{prefix} bytes. Runtime pointers are newly allocated.',
        scope='Original3.1 component and original MMIO instructions on one existing native calculator model CPU. '
            'No logical transport, file, allocator, board or controller read is implemented by host callbacks. '
            'Only a successful component return is claimed; no power loss or hardware equivalence.')
    if a.observe_outer_capacity:
        from si34_outer_capacity import decode,qualify
        try:
            capacity=qualify(decode((out/'outer-capacity.ram.bin').read_bytes(),native_geometry['FX_geometry_sectors']),report)
            capacity['record']=pin(out/'outer-capacity.ram.bin')
        except (ValueError,TypeError,KeyError,OSError)as error:
            capacity=dict(readonly_original_ARM_query_verified=False,error=str(error))
        report['outer_capacity']=capacity
        if report['inventory'] is not None:report['inventory']['diagnostic_arena']['bytes']=0x33040
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    if a.profile_pages:
        flags=(out/'pages.bin').read_bytes();assert len(flags)==1<<20
        rows=[dict(va=i<<12,flags=v) for i,v in enumerate(flags) if v]
        (out/'PAGES.json').write_text(json.dumps(dict(schema='phoe-si34-observed-pages/1',
            interpretation='Observed instruction/RAM-read/RAM-write/MMIO pages only; not full reachable closure',
            flag_bits=dict(execute=1,RAM_read=2,RAM_write=4,MMIO_read=8,MMIO_write=16),pages=rows,
            source_result=pin(out/'RESULT.json'),bitmap=pin(out/'pages.bin')),indent=2)+'\n')
    print(json.dumps(dict(component_returned_nonzero=completed,report_words=words,
        stop_reason=summary.get('stop_reason') if summary else None,seconds=elapsed,
        NAND_mutation_intents=changed,NAND_input_unchanged=report['NAND_input_unchanged'])))
    assert report['NAND_input_unchanged']

if __name__=='__main__':main()
