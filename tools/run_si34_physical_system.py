#!/usr/bin/env python3
"""One CPU, original ARM file/FFX/NTM, no host storage RPC; offline files only.

Inputs are read-only. Exported media is a separate model child. A successful
segment is not application, outside-file, hardware or SI-3/4 acceptance.
"""
import argparse,gzip,json,os,shutil,stat,struct,subprocess,time
from pathlib import Path
from build_si3_runtime import device_regions
from run_si3_resident_system import pin,same_content
from si3_runtime_evidence import inspect_resident
ROOT=Path(__file__).resolve().parents[1]
RAW_BYTES=138412032
BLOCK_BYTES=135168
WATCHES=[0x10495670,0x104956b8,0x10495708,0x10495744,0x10495764,
 0x1002eae8,0x1002eb00,0x1002eb18,0x10a0db30,0x10371c90,0x10371d18,
 0x10394f60,0x10395004,0x10396060]

def regular_pin(path):
    path=Path(path).resolve(strict=True)
    if not stat.S_ISREG(path.stat().st_mode):raise ValueError('offline regular files only')
    return pin(path)

def validate_backend(build,runtime,binary):
    if (build.get('schema')!='si3-one-cpu-resident-model/1' or
        build.get('physical_backend') is not True or build.get('cpu_instances')!=1 or
        build.get('host_storage_transport_compiled') is not False or
        any(build.get(k) is not False for k in ('host_file_implementation',
            'host_heap_implementation','host_lock_implementation')) or
        not same_content(binary,build.get('binary'))):
        raise ValueError('requires pinned model without host storage transport')
    if not build.get('mutation_owner_guard',{}).get('initial_media_byte_comparison'):
        raise ValueError('missing initial media and mutation ownership observations')
    if (runtime.get('schema')!='si3-native-resident-runtime/1' or
        runtime.get('physical_backend') is not True or runtime.get('cpu_instances')!=1 or
        runtime.get('no_physical_storage_backend') is not False or
        runtime.get('physical_admission_version')!=2 or
        runtime.get('all_resident_physical_pages_within_32MiB') is not True or
        runtime.get('outer_sectors')!=59008 or runtime.get('sector_bytes')!=2048):
        raise ValueError('requires physical CM32 original3.1 resident runtime')
    device_regions(runtime)
    if 'pnr_physical31_stats' not in runtime.get('service_symbols',{}):
        raise ValueError('physical statistics symbol not pinned')

def physical_media_proof(events,trace,private_ttbr):
    failures=[]
    def select(rows,kind):return [x for x in rows if x.get('kind')==kind]
    initial=select(trace,'si34-initial-physical-media')
    owners=select(trace,'si34-physical-mutation-owner')
    intents=select(events,'mutation-intent');committed=select(events,'mutation-committed')
    footers=select(events,'audit-coverage');summaries=select(events,'summary')
    exports=select(events,'delta-export-complete')
    if len(initial)!=1 or initial[0].get('exact_input_bytes') is not True:
        failures.append('snapshot-overlaid NAND differs from exact input')
    if len(footers)!=1 or footers[0].get('complete') is not True or footers[0].get('overflow') is not False:
        failures.append('missing complete NAND audit')
    if len(summaries)!=1 or len(exports)!=1:failures.append('missing NAND summary or delta completion')
    if len(owners)!=len(intents) or len(intents)!=len(committed):
        failures.append('ownership/intent/completion count mismatch')
    for intent,completion in zip(intents,committed):
        offset,size=intent.get('raw_offset'),intent.get('bytes')
        if (type(offset) is not int or type(size) is not int or size<=0 or
            offset<2048*2112 or offset>RAW_BYTES-size):
            failures.append('mutation intent touches reserved prefix or invalid raw range');break
        if (type(intent.get('seq')) is not int or completion.get('seq')!=intent['seq']+1 or
            completion.get('pc_raw')!=intent.get('pc_raw') or completion.get('row')!=intent.get('row') or
            (intent.get('operation')=='program' and completion.get('column')!=intent.get('column'))):
            failures.append('mutation completion does not match its exact preceding intent');break
    for owner,intent in zip(owners,intents):
        cpsr=owner.get('cpsr',0)
        if (owner.get('allowed') is not True or owner.get('ttbr')!=private_ttbr or
            cpsr&0xc0!=0xc0 or cpsr&31==16 or owner.get('pc_raw')!=intent.get('pc_raw') or
            intent.get('write_enabled') is not True):
            failures.append('mutation not owned by exclusive resident call');break
    summary=summaries[0] if len(summaries)==1 else {}
    if summary.get('program_attempts',-1)+summary.get('erase_attempts',-1)!=len(intents):
        failures.append('mutation summary differs from detailed operations')
    if exports and exports[0].get('dirty_blocks')!=summary.get('dirty_blocks'):
        failures.append('delta/NAND summary mismatch')
    return dict(schema='si34-physical-media-observation/1',passed=not failures,failures=failures,
        mutation_owners=len(owners),mutation_intents=len(intents),mutation_completions=len(committed),
        summary=summary,delta_completion=exports[0] if len(exports)==1 else None,
        hardware_isolation_proven=False,electrical_power_loss_proven=False,
        outside_file_integrity_proven=False)

def materialize_delta(base,delta,destination,expected_blocks):
    if destination.exists():raise FileExistsError(destination)
    before=regular_pin(base)
    if before['bytes']!=RAW_BYTES:raise ValueError('unexpected NAND size')
    data=delta.read_bytes()
    if len(data)<24 or data[:8]!=b'PNDELTA1':raise ValueError('invalid delta header')
    page,pages,log,count=struct.unpack_from('<4I',data,8)
    if (page,pages,log)!=(2112,65536,6) or not 0<=count<=1024 or count!=expected_blocks:
        raise ValueError('delta geometry or completion differs')
    if len(data)!=24+count*(4+BLOCK_BYTES):raise ValueError('delta length differs')
    blocks={};offset=24
    for _ in range(count):
        block=struct.unpack_from('<I',data,offset)[0];offset+=4
        if block>=1024 or block in blocks:raise ValueError('invalid/duplicate delta block')
        blocks[block]=data[offset:offset+BLOCK_BYTES];offset+=BLOCK_BYTES
    main_changed=0;oob_changed=0;changed_pages=[];changed_blocks=[]
    with Path(base).open('rb') as source,destination.open('xb') as target:
        for block in range(1024):
            old=source.read(BLOCK_BYTES)
            if len(old)!=BLOCK_BYTES:raise ValueError('truncated base')
            new=blocks.get(block,old)
            if new!=old:
                changed_blocks.append(block)
                for i in range(64):
                    a,b=old[i*2112:(i+1)*2112],new[i*2112:(i+1)*2112]
                    if a!=b:
                        changed_pages.append(block*64+i)
                        main_changed+=sum(x!=y for x,y in zip(a[:2048],b[:2048]))
                        oob_changed+=sum(x!=y for x,y in zip(a[2048:],b[2048:]))
            target.write(new)
        if source.read(1):raise ValueError('trailing base')
        target.flush();os.fsync(target.fileno())
    if regular_pin(base)!=before or base.stat().st_ino==destination.stat().st_ino:
        raise ValueError('input changed or output aliases input')
    destination.chmod(0o444)
    return dict(base=before,child=regular_pin(destination),delta=regular_pin(delta),
        exported_blocks=sorted(blocks),changed_blocks=changed_blocks,changed_pages=changed_pages,
        changed_main_bytes=main_changed,changed_OOB_bytes=oob_changed,
        original_4MiB_data_prefix_unchanged=not any(p<2048 for p in changed_pages),source_unchanged=True)

def execution_failures(report):
    failures=[]
    if report.get('schema')!='si34-physical-resident-system-run/1':failures.append('wrong report schema')
    if report.get('returncode')!=0:failures.append('model process did not exit zero')
    summary=report.get('summary') or {}
    if summary.get('stop_reason')!='guest-time-limit' or summary.get('unsupported_accesses')!=0:
        failures.append('model did not reach clean bounded guest-time endpoint')
    fault=summary.get('fault_state')
    if not isinstance(fault,dict) or any(fault.get(k)!=0 for k in ('address','data_status','instruction_status')):
        failures.append('CPU fault state nonzero or absent')
    for flag in ('inputs_unchanged','invocation_unchanged','physical_backend_verified'):
        if report.get(flag) is not True:failures.append(flag+' is not verified')
    for section in ('physical_media','resident_checks'):
        result=report.get(section) or {}
        if result.get('passed') is not True:failures.extend(result.get('failures') or [section+' absent'])
    materialized=report.get('materialized_media') or {}
    if materialized.get('source_unchanged') is not True or report.get('delta_error'):
        failures.append('independent media child not verified')
    if materialized.get('original_4MiB_data_prefix_unchanged') is not True:
        failures.append('original reserved prefix changed')
    return failures

def verify_resume(manifest,current):
    prior=json.loads(manifest.read_text())
    if prior.get('model_segment_accepted') is not True or execution_failures(prior):
        raise ValueError('prior physical segment was not accepted')
    invocation_path=manifest.parent/'invocation.json'
    if not same_content(regular_pin(invocation_path),prior.get('invocation')):
        raise ValueError('prior invocation changed')
    invocation=json.loads(invocation_path.read_text())
    if invocation.get('schema')!='si34-physical-resident-invocation/1':
        raise ValueError('prior invocation schema differs')
    for name in ('binary','model_build','runtime','boot1','fixed_time'):
        old,new=invocation['input_roles'].get(name),current.get(name)
        if name=='fixed_time' and old is new is None:continue
        if not same_content(new,old):raise ValueError('resume build/input differs: '+name)
    paired=prior.get('paired_state') or {}
    for name in ('snapshot','nand'):
        expected=paired.get(name)
        if not same_content(current[name],expected) or not any(
            same_content(expected,x) for x in prior.get('artifacts',[])):
            raise ValueError('resume exact snapshot/NAND pair differs: '+name)
    ram={}
    for name in ('module.ram.bin','resident.ram.bin'):
        matches=[x for x in prior.get('artifacts',[]) if Path(x.get('path','')).name==name]
        if len(matches)!=1:raise ValueError('ambiguous prior RAM proof: '+name)
        ram[name]=matches[0]
    return dict(manifest=regular_pin(manifest),invocation=regular_pin(invocation_path),
        endpoint_chain=dict(resident_checks=prior['resident_checks'],ram_pins=ram))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('binary','model-build','runtime','snapshot','nand','boot1','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    for name in ('fixed-time','runtime-image','resume-manifest'):
        parser.add_argument('--'+name,type=Path)
    parser.add_argument('--guest-seconds',type=int,default=30)
    parser.add_argument('--wall-seconds',type=int,default=180)
    parser.add_argument('--max-instructions',type=int,default=12000000000)
    for name in ('save-state','resume','sparse-host-flags','usb-descriptors'):
        parser.add_argument('--'+name,action='store_true')
    for name in ('key','touch','usb-dir'):parser.add_argument('--'+name,action='append',default=[])
    for name in ('frame-at-us','sample-at-us'):parser.add_argument('--'+name,action='append',type=int,default=[])
    parser.add_argument('--watch-pc',action='append',type=lambda s:int(s,0),default=[])
    parser.add_argument('--watch-pc-limit',type=int,default=4)
    for name in ('usb-send','usb-get'):parser.add_argument('--'+name,action='append',nargs=2,default=[])
    parser.add_argument('--usb-after-us',type=int,default=1000000)
    args=parser.parse_args()
    if not 1<=args.watch_pc_limit<=4096 or not 1<=args.guest_seconds<=86400:
        raise ValueError('invalid observation/time bounds')
    if not 1<=args.wall_seconds<=3600 or args.max_instructions<1:raise ValueError('invalid execution bounds')
    if any(pc<0 or pc>0xffffffff or pc&1 for pc in args.watch_pc):raise ValueError('invalid instruction observation')
    out=args.output.resolve()
    if out.exists():raise FileExistsError(out)
    runtime=json.loads(args.runtime.read_text());build=json.loads(args.model_build.read_text())
    role_paths={name:getattr(args,name) for name in
        ('binary','model_build','runtime','snapshot','nand','boot1','fixed_time')}
    role_paths.update(runner=Path(__file__),inspector=ROOT/'tools/si3_runtime_evidence.py',
        private_inspector=ROOT/'tools/si34_resident_state.py')
    roles={name:regular_pin(path) if path else None for name,path in role_paths.items()}
    validate_backend(build,runtime,roles['binary'])
    if roles['nand']['bytes']!=RAW_BYTES:raise ValueError('unexpected input geometry')
    image=None;pair=None
    if args.resume:
        if args.runtime_image:raise ValueError('resume must not reload resident RAM')
        pair=verify_resume(args.resume_manifest or args.snapshot.parent/'result.json',roles)
    else:
        image=args.runtime_image or Path(runtime['model_image']['path']);roles['model_image']=regular_pin(image)
        if not same_content(roles['model_image'],runtime['model_image']):raise ValueError('runtime image differs')
    inputs=[x for x in roles.values() if x]+[regular_pin(local) for local,_ in args.usb_send]
    out.mkdir(parents=True,exist_ok=False);symbols=runtime['symbols']
    env={k:v for k,v in os.environ.items() if not k.startswith('PN_') and k!='LD_PRELOAD'}
    env.update(PN_NAND_READONLY='1',PN_AUDIT_SNAPSHOT_FLASH=str(args.nand.resolve()),
        PN_AUDIT_SNAPSHOT_BOOT1=str(args.boot1.resolve()),PN_NAND_AUDIT=str(out/'nand.jsonl'),
        PN_NAND_DELTA=str(out/'nand.delta'),PN_NAND_AUDIT_MAX_SITES='65536',
        PN_SI3_PRIVATE_TTBR=hex(runtime['private_ttbr']),PN_SI3_GATE_PC=hex(symbols['pnsg_enter']),
        PN_SI3_OUTER_PC=hex(symbols['pnsi_resident_transfer']),
        PN_SI34_FORBID_RPC_PC=hex(runtime['service_symbols']['pnr_model_transport']))
    if args.fixed_time:env['LD_PRELOAD']=str(args.fixed_time.resolve())
    if args.sparse_host_flags:env['PN_HISTORY_SPARSE_FLAGS']='1'
    argv=[str(args.binary.resolve()),'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--snapshot-in',str(args.snapshot.resolve()),'--max-guest-us',str(args.guest_seconds*1000000),
        '--max-wall-seconds',str(args.wall_seconds),'--max-instructions',str(args.max_instructions),
        '--stop-on-bad','--stop-on-fault','--no-instruction-tail','--trace-limit','0','--io-trace-limit','0',
        '--watch-pc-limit',str(args.watch_pc_limit),'--trace',str(out/'trace.jsonl'),
        '--summary',str(out/'summary.json'),'--frame',str(out/'final.ppm'),'--frame-dir',str(out),
        '--dump','0x11538000','0x4000',str(out/'module.ram.bin'),
        '--dump','0x114cc7d8','0x200',str(out/'mounts.ram.bin'),
        '--dump',hex(runtime['reserved_start']),hex(runtime['reserved_end']-runtime['reserved_start']),
        str(out/'resident.ram.bin')]
    if image:argv+=['--payload',str(image.resolve())]
    for us in sorted(set(args.frame_at_us+[min(2,args.guest_seconds)*1000000,
        min(10,args.guest_seconds)*1000000,args.guest_seconds*1000000])):
        if not 0<=us<=args.guest_seconds*1000000:raise ValueError('frame outside segment')
        argv+=['--frame-at-us',str(us)]
    if args.sample_at_us:
        argv+=['--sample-dir',str(out)]
        for us in sorted(set(args.sample_at_us)):
            if not 0<=us<=args.guest_seconds*1000000:raise ValueError('sample outside segment')
            argv+=['--sample-at-us',str(us)]
    for pc in dict.fromkeys(WATCHES+args.watch_pc):argv+=['--watch-pc',hex(pc)]
    for value in args.key:argv+=['--key-at-us',*value.split(',')]
    for value in args.touch:argv+=['--touch-at-us',*value.split(',')]
    if args.usb_dir or args.usb_descriptors or args.usb_send or args.usb_get:
        argv+=['--usb-after-us',str(args.usb_after_us),'--usb-protocol','nnse']
        for name in args.usb_dir:argv+=['--usb-list',name]
        for local,remote in args.usb_send:argv+=['--send-file',str(Path(local).resolve()),remote]
        for remote,name in args.usb_get:
            if Path(name).name!=name or not name.startswith('download-'):
                raise ValueError('download requires a single download- filename')
            argv+=['--get-file',remote,str(out/name)]
        if args.usb_descriptors:argv+=['--usb-descriptors']
    if args.save_state:argv+=['--snapshot-out',str(out/'final.snp')]
    invocation_path=out/'invocation.json'
    invocation_path.write_text(json.dumps(dict(schema='si34-physical-resident-invocation/1',
        argv=argv,input_roles=roles,inputs=inputs,
        environment={k:v for k,v in env.items() if k.startswith('PN_') or k=='LD_PRELOAD'},
        resume_without_payload=args.resume,verified_resume_pair=pair,
        host_storage_process=False,physical_hardware_execution=False),indent=2)+'\n')
    invocation=regular_pin(invocation_path);started=time.monotonic();resources=[]
    with (out/'model.log').open('w') as logfile:
        process=subprocess.Popen(argv,stdout=logfile,stderr=subprocess.STDOUT,env=env)
        while process.poll() is None:
            try:
                lines=Path('/proc/%d/status'%process.pid).read_text().splitlines()
                resources.append(dict(seconds=time.monotonic()-started,
                    **{x.split(':')[0]:int(x.split()[1]) for x in lines if x.startswith(('VmRSS:','VmHWM:'))}))
            except FileNotFoundError:pass
            if time.monotonic()-started>args.wall_seconds+15:process.terminate();break
            time.sleep(.25)
        try:returncode=process.wait(timeout=3)
        except subprocess.TimeoutExpired:process.kill();returncode=process.wait()
    events=[json.loads(line) for line in (out/'nand.jsonl').read_text().splitlines()] if (out/'nand.jsonl').exists() else []
    trace=[json.loads(line) for line in (out/'trace.jsonl').read_text().splitlines()] if (out/'trace.jsonl').exists() else []
    summary=json.loads((out/'summary.json').read_text()) if (out/'summary.json').exists() else {}
    media=physical_media_proof(events,trace,runtime['private_ttbr'])
    materialized=None;delta_error=None
    try:
        materialized=materialize_delta(args.nand,out/'nand.delta',out/'media.after.raw',
            media['delta_completion']['dirty_blocks'])
    except (OSError,ValueError,KeyError,TypeError,struct.error) as error:delta_error=str(error)
    commands=media['summary'].get('commands',{})
    storage_requests=sum(commands.get(key,0) for key in ('00','30','10','d0'))
    checks=inspect_resident(runtime,out,summary,trace,
        prior=pair['endpoint_chain'] if pair else None,storage_requests=storage_requests,physical_evidence=media)
    report=dict(schema='si34-physical-resident-system-run/1',returncode=returncode,
        invocation=invocation,invocation_unchanged=regular_pin(invocation_path)==invocation,
        inputs_unchanged=all(regular_pin(x['path'])==x for x in inputs),
        seconds=time.monotonic()-started,peak_RSS_KiB=max((x.get('VmRSS',0) for x in resources),default=0),
        resources=resources,summary=summary,resident_checks=checks,physical_media=media,
        materialized_media=materialized,delta_error=delta_error,physical_backend_verified=True,
        model_build=roles['model_build'],backend=dict(cpu_instances=1,host_file_service=False,
            host_heap_service=False,host_lock_service=False,host_storage_RPC=False,
            original_ARM_FlashFX_NTM=True,lower_media='calculator NAND controller model'),
        resume_without_payload=args.resume,complete_system_acceptance=False,
        physical_hardware_execution=False,outside_file_inventory_acceptance=False,
        transaction_protocol=runtime.get('transaction_protocol'),known_acceptance_gap=runtime.get('known_acceptance_gap'))
    report['artifacts']=[regular_pin(p) for p in sorted(out.iterdir()) if p.is_file() and
        (p.suffix in ('.snp','.ppm','.bin','.raw','.delta') or p.name.startswith('download-'))]
    report['paired_state']=dict(snapshot=regular_pin(out/'final.snp'),nand=materialized['child']) \
        if args.save_state and (out/'final.snp').is_file() and materialized else None
    report['execution_failure_reasons']=execution_failures(report)
    report['model_segment_accepted']=not report['execution_failure_reasons']
    for path in out.glob('*.jsonl'):
        with path.open('rb') as source,path.with_suffix(path.suffix+'.gz').open('xb') as target:
            with gzip.GzipFile(fileobj=target,mode='wb',mtime=0,filename='') as compressed:
                shutil.copyfileobj(source,compressed,65536)
        path.unlink()
    (out/'result.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({key:report[key] for key in ('returncode','seconds','peak_RSS_KiB',
        'inputs_unchanged','model_segment_accepted','execution_failure_reasons')}))
    if not report['model_segment_accepted']:raise SystemExit(1)

if __name__=='__main__':main()
