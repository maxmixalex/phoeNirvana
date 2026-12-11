#!/usr/bin/env python3
"""Run CM OS and original file service on one CPU; host models lower logical media.

The raw input is an offline model artifact; this tool has no device transport.
All snapshot NAND mutations remain in the interpreter's private mapping.
"""
import argparse,gzip,hashlib,json,os,shutil,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'host'))
from phoedisk import VirtualDisk
from si3_runtime_evidence import inspect_resident
WATCHES=[0x10495670,0x104956b8,0x10495708,0x10495744,0x10495764,
         0x1002eae8,0x1002eb00,0x1002eb18,0x10a0db30]
def pin(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1<<20),b''):h.update(b)
    return dict(path=str(p.resolve()),bytes=p.stat().st_size,sha256=h.hexdigest())
def same_content(actual,expected):
    """Compare content identities without forbidding a verified relocation."""
    return (isinstance(actual,dict) and isinstance(expected,dict) and
        type(actual.get('bytes')) is int and actual['bytes']>=0 and
        isinstance(actual.get('sha256'),str) and len(actual['sha256'])==64 and
        all(actual[k]==expected.get(k) for k in ('bytes','sha256')))

def valid_volume_state(state):
    """Validate the full state emitted by this 2048-byte model disk backend."""
    if not isinstance(state,dict):return False
    required={'uuid','generation','stored_sectors','semantic_sha256',
        'sector_bytes','sectors','capacity_bytes','base_sha256'}
    if not required.issubset(state):return False
    def hex_string(value,length):
        return isinstance(value,str) and len(value)==length and \
            all(c in '0123456789abcdef' for c in value)
    if not hex_string(state['uuid'],32) or state['uuid']=='0'*32:return False
    if not hex_string(state['semantic_sha256'],64):return False
    if state['base_sha256'] is not None and not hex_string(state['base_sha256'],64):return False
    for field in ('generation','stored_sectors','sector_bytes','sectors','capacity_bytes'):
        if type(state[field]) is not int:return False
    return (0<=state['generation']<=0xffffffff and state['sector_bytes']==2048 and
        0<state['sectors']<=0xffffffff and 0<=state['stored_sectors']<=state['sectors'] and
        state['capacity_bytes']==state['sectors']*state['sector_bytes'])

def verify_resume(manifest,current):
    """Require bound input/output roles, not a match anywhere in a pin list.

    Historical v1 captures remain evidence and can use their archived runner.
    They are deliberately not silently promoted to a v2 resume certificate.
    """
    prior=json.loads(manifest.read_text())
    if prior.get('schema')!='si3-resident-os-model-run/1':
        raise ValueError('resume requires a v2 capture; v1 evidence is not a bound pair')
    failures=execution_failures(prior)
    if failures or prior.get('model_segment_accepted') is not True:
        raise ValueError('resume rejected: '+ '; '.join(failures or ['prior segment not accepted']))
    invocation_path=manifest.parent/'invocation.json'
    if not same_content(pin(invocation_path),prior.get('invocation')):
        raise ValueError('resume invocation differs from captured invocation')
    invocation=json.loads(invocation_path.read_text())
    if invocation.get('schema')!='si3-resident-os-invocation/1':
        raise ValueError('resume invocation schema is not bound v2')
    roles=invocation.get('input_roles',{})
    for role in ('binary','runtime','nand','boot1','fixed_time'):
        new=current.get(role);old=roles.get(role)
        if role=='fixed_time' and new is None and old is None and role in roles:
            continue
        if not same_content(new,old):
            raise ValueError('resume '+role+' differs from captured role')
        if not any(same_content(old,p) for p in invocation.get('inputs',[])):
            raise ValueError('resume '+role+' role absent from captured inputs')
    paired=prior.get('paired_state') or {}
    for role in ('snapshot','volume'):
        expected=paired.get(role)
        if not same_content(current[role],expected):
            raise ValueError('resume '+role+' differs from paired output role')
        if not any(same_content(expected,p) for p in prior.get('artifacts',[])):
            raise ValueError('resume '+role+' role absent from captured outputs')
    if paired.get('storage_after')!=prior['storage']['after']:
        raise ValueError('resume paired volume state differs from storage result')
    ram_pins={}
    for name in ('module.ram.bin','resident.ram.bin'):
        matching=[p for p in prior.get('artifacts',[]) if Path(p.get('path','')).name==name]
        if len(matching)!=1:raise ValueError('resume lacks an unambiguous resident RAM pin: '+name)
        ram_pins[name]=matching[0]
    return dict(manifest=pin(manifest),invocation=pin(invocation_path),
        snapshot=current['snapshot'],volume=current['volume'],
        expected_state=prior['storage']['after'],
        endpoint_chain=dict(resident_checks=prior['resident_checks'],ram_pins=ram_pins))

def execution_failures(report):
    """Qualify a bounded model segment, never the application's UI behavior.

    The harness can exit zero after stop-on-fault. Process status alone is
    therefore insufficient both for accepting a run and resuming its state.
    Diagnostic stop-PC captures are evidence, not completed runnable segments.
    """
    failures=[]
    for field in ('returncode','server_returncode'):
        if report.get(field)!=0: failures.append(field+' is not zero')
    summary=report.get('summary') or {}
    if summary.get('stop_reason')!='guest-time-limit':
        failures.append('model stop: '+str(summary.get('stop_reason')))
    if summary.get('unsupported_accesses')!=0:
        failures.append('unsupported model access or missing count')
    fault=summary.get('fault_state')
    if not isinstance(fault,dict) or any(fault.get(k)!=0 for k in
            ('address','data_status','instruction_status')):
        failures.append('CPU fault state is nonzero or missing')
    storage=report.get('storage')
    if not isinstance(storage,dict): failures.append('missing storage report')
    elif any(storage.get(k) for k in ('error','state_error','close_error')):
        failures.append('failed or ambiguous storage session')
    if report.get('nand_audit_complete') is not True:
        failures.append('missing complete NAND audit')
    if report.get('nand_mutation_intents')!=0:
        failures.append('stock NAND mutation intent or missing count')
    if report.get('inputs_unchanged') is not True:
        failures.append('input changed or not verified')
    if report.get('schema')=='si3-resident-os-model-run/1':
        if report.get('invocation_unchanged') is not True:
            failures.append('invocation changed or not verified')
        if isinstance(storage,dict):
            if storage.get('schema')!='si2-model-disk-server/1':
                failures.append('unknown storage report schema')
            if any(k not in storage for k in ('error','state_error','close_error')):
                failures.append('missing explicit storage error fields')
            if storage.get('completion')!='transport_closed' or \
                    storage.get('failed_write_may_have_committed') is not False:
                failures.append('storage did not close with an unambiguous result')
            if type(storage.get('requests')) is not int or \
                    type(storage.get('acknowledgements_written')) is not int or \
                    storage.get('requests',-1)<0 or \
                    storage.get('requests')!=storage.get('acknowledgements_written'):
                failures.append('storage request/acknowledgement count mismatch')
            before=storage.get('before');after=storage.get('after')
            if not valid_volume_state(before) or not valid_volume_state(after):
                failures.append('missing or invalid volume identity/generation/content state')
            elif any(before[k]!=after[k] for k in
                    ('uuid','sector_bytes','sectors','capacity_bytes','base_sha256')) or \
                    after['generation']<before['generation']:
                failures.append('volume identity/geometry changed or generation went backwards')
    if report.get('resident_checks',{}).get('passed') is not True:
        failures.extend(report.get('resident_checks',{}).get('failures') or ['missing resident endpoint proof'])
    return failures
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ['binary','runtime','snapshot','nand','boot1','volume','output']:
        ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--fixed-time',type=Path)
    ap.add_argument('--runtime-image',type=Path,
        help='relocated fresh-boot image; must match runtime metadata exactly')
    ap.add_argument('--guest-seconds',type=int,default=20)
    ap.add_argument('--wall-seconds',type=int,default=180)
    ap.add_argument('--save-state',action='store_true')
    ap.add_argument('--sparse-host-flags',action='store_true')
    ap.add_argument('--resume',action='store_true',
        help='continue an existing snapshot of this exact runtime without reloading its RAM image')
    ap.add_argument('--resume-manifest',type=Path,
        help='successful prior run result (defaults to the snapshot directory/result.json)')
    ap.add_argument('--key',action='append',default=[],help='microseconds,row,column,state')
    ap.add_argument('--touch',action='append',default=[],help='microseconds,x,y,contact,down')
    ap.add_argument('--frame-at-us',action='append',type=int,default=[])
    ap.add_argument('--sample-at-us',action='append',type=int,default=[],
        help='passive RAM/frame/snapshot observation at a guest microsecond')
    ap.add_argument('--watch-pc',action='append',type=lambda s:int(s,0),default=[])
    ap.add_argument('--watch-pc-limit',type=int,default=4)
    ap.add_argument('--usb-dir',action='append',default=[])
    ap.add_argument('--usb-send',action='append',nargs=2,default=[],metavar=('LOCAL','REMOTE'))
    ap.add_argument('--usb-get',action='append',nargs=2,default=[],metavar=('REMOTE','OUTPUT_NAME'))
    ap.add_argument('--usb-mkdir',action='append',default=[])
    ap.add_argument('--usb-after-us',type=int,default=1000000)
    ap.add_argument('--usb-descriptors',action='store_true')
    a=ap.parse_args();out=a.output.resolve()
    if not 1<=a.watch_pc_limit<=4096:raise ValueError('watch PC limit must be1..4096')
    if any(pc<0 or pc>0xffffffff or pc&1 for pc in a.watch_pc):
        raise ValueError('watch PC must be an aligned32-bit instruction address')
    if out.exists():raise FileExistsError(out)
    if a.resume and a.runtime_image:raise ValueError('--runtime-image is only for a fresh boot')
    runtime=json.loads(a.runtime.read_text());symbols=runtime['symbols']
    assert runtime['schema']=='si3-native-resident-runtime/1' and runtime['cpu_instances']==1
    assert runtime['all_resident_physical_pages_within_32MiB'] is True
    role_paths={name:getattr(a,name) for name in ('binary','runtime','snapshot','nand','boot1','volume')}
    role_paths.update(fixed_time=a.fixed_time,
        runner=Path(__file__).resolve(),server=ROOT/'tools/si2_disk_server.py',
        disk_package=ROOT/'host/phoedisk/__init__.py',
        disk_backend=ROOT/'host/phoedisk/store.py',resident_inspector=ROOT/'tools/si3_runtime_evidence.py',
        private_inspector=ROOT/'tools/si34_resident_state.py')
    image_path=None
    if not a.resume:
        image_path=a.runtime_image or Path(runtime['model_image']['path'])
        if not same_content(pin(image_path),runtime['model_image']):
            raise ValueError('fresh-boot model image differs from runtime metadata')
        role_paths['model_image']=image_path
    input_roles={name:pin(p) if p is not None else None for name,p in role_paths.items()}
    pair=None
    if a.resume:
        manifest=a.resume_manifest or a.snapshot.parent/'result.json'
        pair=verify_resume(manifest,input_roles)
    out.mkdir(parents=True,exist_ok=False)
    source_lock=VirtualDisk(a.volume,readonly=True)
    try:
        source_before=pin(a.volume)
        if not same_content(source_before,input_roles['volume']):
            raise ValueError('source volume changed before acquiring its read lock')
        with a.volume.open('rb') as source,(out/'disk.img').open('xb') as dest:
            shutil.copyfileobj(source,dest,65536)
        assert pin(a.volume)==source_before
    finally:source_lock.close()
    db=VirtualDisk(out/'disk.img');disk=db.state();db.close()
    assert disk['sectors']==runtime['outer_sectors']
    if pair:assert disk==pair['expected_state'], 'copied volume identity/generation/content mismatch'
    server_argv=[sys.executable,str(ROOT/'tools/si2_disk_server.py'),'--volume',str(out/'disk.img'),
        '--uuid',disk['uuid'],'--report',str(out/'disk-result.json')]
    env={k:v for k,v in os.environ.items() if not k.startswith('PN_') and k!='LD_PRELOAD'}
    env.update(PN_NAND_READONLY='1',PN_AUDIT_SNAPSHOT_FLASH=str(a.nand.resolve()),
        PN_AUDIT_SNAPSHOT_BOOT1=str(a.boot1.resolve()),PN_NAND_AUDIT=str(out/'nand.jsonl'),
        PN_SI3_RPC_PC=hex(runtime['service_symbols']['pnr_model_transport']),
        PN_SI3_PRIVATE_TTBR=hex(runtime['private_ttbr']),
        PN_SI3_LOWER_BUFFER=hex(runtime['service_symbols']['pnr_lower_buffer']),
        PN_SI3_GATE_PC=hex(symbols['pnsg_enter']),PN_SI3_OUTER_PC=hex(symbols['pnsi_resident_transfer']))
    env['PN_SI3_EXPECT_GENERATION']=str(disk['generation'])
    if a.resume:
        # Existing native bindings may issue WRITE/SYNC as the first request.
        # Pin the expected generation from this locked, independently copied
        # volume; do not fabricate a guest reopen or reset transport identity.
        env['PN_SI3_EXPECT_GENERATION']=str(disk['generation'])
    if a.fixed_time:env['LD_PRELOAD']=str(a.fixed_time.resolve())
    if a.sparse_host_flags:env['PN_HISTORY_SPARSE_FLAGS']='1'
    inputs=[p for p in input_roles.values() if p is not None]
    inputs += [pin(Path(local)) for local,remote in a.usb_send]
    argv=[str(a.binary.resolve()),'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--snapshot-in',str(a.snapshot.resolve()),
        '--max-guest-us',str(a.guest_seconds*1000000),'--max-wall-seconds',str(a.wall_seconds),
        '--max-instructions','8000000000','--stop-on-bad','--stop-on-fault','--no-instruction-tail',
        '--trace-limit','0','--io-trace-limit','0','--watch-pc-limit',str(a.watch_pc_limit),
        '--trace',str(out/'trace.jsonl'),'--summary',str(out/'summary.json'),
        '--frame',str(out/'final.ppm'),'--frame-dir',str(out),
        '--dump','0x11538000','0x4000',str(out/'module.ram.bin'),
        '--dump','0x114cc7d8','0x200',str(out/'mounts.ram.bin'),
        '--dump',hex(runtime['reserved_start']),hex(runtime['reserved_end']-runtime['reserved_start']),str(out/'resident.ram.bin')]
    if not a.resume:argv+=['--payload',str(image_path.resolve())]
    frame_times=set(a.frame_at_us+[min(2,a.guest_seconds)*1000000,
        min(5,a.guest_seconds)*1000000,a.guest_seconds*1000000])
    for us in sorted(frame_times):
        assert 0<=us<=a.guest_seconds*1000000
        argv+=['--frame-at-us',str(us)]
    if a.sample_at_us:
        argv+=['--sample-dir',str(out)]
        for us in sorted(set(a.sample_at_us)):
            assert 0<=us<=a.guest_seconds*1000000
            argv+=['--sample-at-us',str(us)]
    for pc in dict.fromkeys(WATCHES+a.watch_pc):argv+=['--watch-pc',hex(pc)]
    for key in a.key:argv+=['--key-at-us',*key.split(',')]
    for touch in a.touch:argv+=['--touch-at-us',*touch.split(',')]
    if a.usb_dir or a.usb_descriptors or a.usb_send or a.usb_get or a.usb_mkdir:
        argv+=['--usb-after-us',str(a.usb_after_us),'--usb-protocol','nnse']
        for directory in a.usb_dir:argv+=['--usb-list',directory]
        for local,remote in a.usb_send:argv+=['--send-file',str(Path(local).resolve()),remote]
        for remote,name in a.usb_get:
            assert Path(name).name==name and name not in ('','.','..'), 'download name must be a single filename'
            assert name.startswith('download-'), 'download names must use the download- prefix'
            assert not (out/name).exists()
            argv+=['--get-file',remote,str(out/name)]
        for directory in a.usb_mkdir:argv+=['--mkdir',directory]
        if a.usb_descriptors:argv+=['--usb-descriptors']
    if a.save_state:argv+=['--snapshot-out',str(out/'final.snp')]
    (out/'invocation.json').write_text(json.dumps(dict(schema='si3-resident-os-invocation/1',
        argv=argv,server=server_argv,input_roles=input_roles,
        environment={k:v for k,v in env.items() if k.startswith('PN_') or k=='LD_PRELOAD'},
        inputs=inputs,resume_without_payload=a.resume,verified_resume_pair=pair,
        stock_NAND_private_mapping=True,physical_execution=False),indent=2)+'\n')
    invocation_pin=pin(out/'invocation.json')
    resources=[];t=time.monotonic();rc=None;server_rc=None
    with (out/'server.log').open('w') as slog,(out/'model.log').open('w') as log:
        server=subprocess.Popen(server_argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=slog)
        try:
            descriptors=(server.stdout.fileno(),server.stdin.fileno())
            env.update(PN_SI3_RPC_READ_FD=str(descriptors[0]),PN_SI3_RPC_WRITE_FD=str(descriptors[1]))
            p=subprocess.Popen(argv,stdout=log,stderr=subprocess.STDOUT,env=env,pass_fds=descriptors)
            server.stdout.close();server.stdin.close()
            while p.poll() is None:
                try:
                    s=Path('/proc/%d/status'%p.pid).read_text().splitlines()
                    resources.append(dict(seconds=time.monotonic()-t,**{x.split(':')[0]:int(x.split()[1]) for x in s if x.startswith(('VmRSS:','VmHWM:'))}))
                except FileNotFoundError:pass
                if time.monotonic()-t>a.wall_seconds+15:p.terminate();break
                time.sleep(.25)
            try:rc=p.wait(timeout=3)
            except subprocess.TimeoutExpired:p.kill();rc=p.wait()
            try:server_rc=server.wait(timeout=4)
            except subprocess.TimeoutExpired:server.terminate();server_rc=server.wait(timeout=3)
        finally:
            if server.poll() is None:server.terminate();server.wait(timeout=3)
    events=[]
    if (out/'nand.jsonl').exists():
        with (out/'nand.jsonl').open() as f:
            for line in f:
                event=json.loads(line)
                if event.get('kind') in ('summary','audit-coverage','mutation-intent','mutation-committed'):events.append(event)
    summary=json.loads((out/'summary.json').read_text()) if (out/'summary.json').exists() else None
    dr=json.loads((out/'disk-result.json').read_text()) if (out/'disk-result.json').exists() else None
    trace=[]
    if (out/'trace.jsonl').exists():
        with (out/'trace.jsonl').open() as f:
            for line in f:
                v=json.loads(line)
                if v.get('kind') in ('pc-watch','si3-lower-storage-error','si3-gateway-return'):trace.append(v)
    report=dict(schema='si3-resident-os-model-run/1',returncode=rc,server_returncode=server_rc,
        invocation=invocation_pin,invocation_unchanged=pin(out/'invocation.json')==invocation_pin,
        seconds=time.monotonic()-t,peak_RSS_KiB=max((x.get('VmRSS',0) for x in resources),default=0),
        resources=resources,summary=summary,storage=dr,mount_observations=trace,
        nand_mutation_intents=sum(e.get('kind')=='mutation-intent' for e in events),
        nand_audit_complete=any(e.get('kind')=='audit-coverage' and e.get('complete') for e in events),
        inputs_unchanged=all(pin(Path(i['path']))==i for i in inputs),
        artifacts=[pin(p) for p in sorted(out.iterdir()) if p.is_file() and
            (p.suffix in ('.snp','.ppm','.bin') or p.name=='disk.img' or p.name.startswith('download-') or
             (p.name.startswith('sample-') and p.suffix=='.json'))],
        resume_without_payload=a.resume,
        complete_system_acceptance=False,physical_execution=False)
    report['paired_state']=dict(snapshot=pin(out/'final.snp'),volume=pin(out/'disk.img'),
        storage_after=dr.get('after') if isinstance(dr,dict) else None) \
        if a.save_state and (out/'final.snp').is_file() else None
    report['resident_checks']=inspect_resident(runtime,out,summary or {},trace,
        prior=pair['endpoint_chain'] if pair else None,
        storage_requests=dr.get('requests') if isinstance(dr,dict) else None)
    report['backend']=dict(cpu_instances=1,host_file_service=False,host_heap_service=False,host_lock_service=False,lower_media='host logical-sector model',physical_ffx_ntm=False)
    report['execution_failure_reasons']=execution_failures(report)
    report['model_segment_accepted']=not report['execution_failure_reasons']
    for p in out.glob('*.jsonl'):
        with p.open('rb') as src,(p.with_suffix(p.suffix+'.gz')).open('xb') as dst:
            with gzip.GzipFile(fileobj=dst,mode='wb',mtime=0,filename='') as g:shutil.copyfileobj(src,g,65536)
        p.unlink()
    (out/'result.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ['returncode','server_returncode','seconds','peak_RSS_KiB','nand_mutation_intents','nand_audit_complete','inputs_unchanged','model_segment_accepted','execution_failure_reasons']}))
    if not report['model_segment_accepted']:raise SystemExit(1)
if __name__=='__main__':main()
