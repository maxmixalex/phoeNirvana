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

def validate_instruction_budget(stage,large_inventory,instructions,archived_inventory=False):
    if (large_inventory or archived_inventory) and stage!='inventory':
        raise ValueError('large read budget is inventory-only')
    if large_inventory and archived_inventory:raise ValueError('select one explicit inventory budget')
    limit=(12000000000 if archived_inventory else 8000000000 if large_inventory else 6000000000)if stage=='inventory' else \
        600000000 if stage in ('cycle','write','fresh-read','write-direct','write-complete','write-flush')else 300000000
    if type(instructions)is not int or not 1<=instructions<=limit:raise ValueError('native instruction budget exceeded')
    return limit

def validate_inventory_wall(stage,seconds,archived_inventory=False):
    maximum=480 if archived_inventory and stage=='inventory' else 360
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
    p.add_argument('--inventory-wall-seconds',type=int,default=120,
        help='bounded inventory timeout120..360 seconds, or480 only with explicit archived-read budget')
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    build=json.loads(a.build.read_text());raw=a.raw.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==RAW_SHA==build['source']['sha256']
    assert pin(Path(build['elf']['path']))['sha256']==build['elf']['sha256']
    assert pin(Path(build['profile_image']['path']))['sha256']==build['profile_image']['sha256']
    validate_inventory_wall(a.stage,a.inventory_wall_seconds,a.inventory_archived_read_budget)
    assert not a.qualified_file_flush or a.stage=='write-flush'
    assert not a.observe_outer_capacity or a.stage=='inventory'
    validate_instruction_budget(a.stage,a.inventory_large_read_budget,a.max_instructions,a.inventory_archived_read_budget)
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
        assert before!=after;image[offset:offset+8]=after
        restorations.append(dict(address=pc,before=before.hex(),after=after.hex()))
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
    linker=ROOT/'src/resident'/('physical_service_probe.ld' if stage>=7 else 'physical_probe.ld')
    source_paths=[source,linker,*extra_sources,Path(__file__)]
    if a.observe_outer_capacity:source_paths += [ROOT/'src/resident/physical_capacity.h',ROOT/'tools/si34_outer_capacity.py']
    if stage>=7:source_paths += [ROOT/'src/resident/resident_physical31.h',ROOT/'src/resident/resident31.h',
        ROOT/'src/stock_container/stock_container.h',ROOT/'src/virtual_disk/pnvb_block.h']
    source_pins=[pin(x) for x in source_paths]
    saved_source=out/'executed-source';saved_source.mkdir()
    for path in source_paths:
        saved_target=saved_source/path.relative_to(ROOT);saved_target.parent.mkdir(parents=True,exist_ok=True)
        saved_target.write_bytes(path.read_bytes())
    compile_cmd=[str(a.compiler.resolve()),'-mcpu=arm926ej-s','-marm','-nostdlib','-O2',
        '-std=c11','-ffreestanding','-fno-builtin','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
        '-I'+str(ROOT/'src/resident'),'-I'+str(ROOT/'src/stock_container'),
        '-I'+str(ROOT/'src/virtual_disk'),
        '-Wl,--defsym,pnr_stats='+hex(build['symbols']['pnr_stats']),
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
        '--stop-pc',hex(symbols['pnr_phys_stop']),'--stop-on-bad','--stop-on-fault',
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
    for addr,f in loads:cmd+=['--load',hex(addr),str(f)]
    for addr in [0x10387034,0x10388b08,0x10387660,0x103898e8,0x10384d68,0x10390930,
                 0x10381688,0x1038fdf4,0x102ddeb4,0x1037ab2c,0x1037c2c0,0x10373f8c,
                 0x10394e78,0x10394f60,0x10395630,0x1039577c,0x10396164]:cmd+=['--watch-pc',hex(addr)]
    for name in ['pnr_lock_create','pnr_lock_acquire','pnr_lock_release','pnr_lock_destroy']:
        cmd+=['--watch-pc',hex(build['symbols'][name])]
    if stage==12:
        for address in (0x10396060,0x10396158,0x10399f98,0x10399fc8,0x1039c880,0x10399ff8,0x10395004):
            cmd+=['--watch-pc',hex(address)]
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
        ordinary_file=dict(path='A:\\si34-physical-canary.bin',bytes=8192,
            same_instance_readback=stage not in (10,12),write_close_unmount_only=stage==10,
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
                result[0]['registers'][0]==returned[0]['registers'][0]==0 and close_count==unmount_count==0 and
                samples[0]&0x20 and samples[1]&0xc1==0x40)
            ordinary_file['file_flush_control']=dict(qualified_native_path=qualified,fd_left_open=True,REL_left_mounted=True,
                native_helper_flags=flags[0]['registers'][3] if len(flags)==1 else None,
                helper_mask=helper[0]['registers'][1] if len(helper)==1 else None,
                commit_count=len(commit),close_count=close_count,unmount_count=unmount_count,
                controller_NAND_samples=samples,public_flush_instructions=returned[0]['step']-entry[0]['step'] if len(entry)==len(returned)==1 else None,
                observations=entry+window+returned,fresh_read_required=True)
            completed=completed and qualified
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
        qualified_file_flush_wrapper=a.qualified_file_flush,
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
