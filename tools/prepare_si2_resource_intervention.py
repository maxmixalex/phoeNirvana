#!/usr/bin/env python3
"""Prepare or explicitly execute an isolated OS6.4 resource-only COW intervention.

plan validates/freeze inputs only. create/verify are separately coordinated
native component runs. export creates a new flat child image only after both.
"""
from pathlib import Path
import argparse,contextlib,hashlib,importlib.util,json,os,runpy,shutil,sqlite3,struct,sys,time,traceback,zipfile
import si2_resource_intervention_workload as workload
ROOT=Path(__file__).resolve().parents[1]
FIXTURE=ROOT/'evidence/si2-resource-intervention/fixture'
BASELINE_SHA='f9b4fe65913e31c65377baabff13c22845bf17f66aaae25575fa0e048ad71347'
RAW_SHA='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
SEED_BYTES=138412032

def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def write_new(path,value):
    with Path(path).open('x') as f:json.dump(value,f,indent=2);f.write('\n')

def validate_pnrs(path):
    path=Path(path)
    if sha(path)!=workload.PNRS_SHA:raise ValueError('PNRS SHA256 mismatch')
    with path.open('rb') as f:header=f.read(1024)
    magic,version,header_bytes,payload_bytes,flags,digest=struct.unpack_from('<8sIIII32s',header)
    raw=workload.TARGETS['A:\\phoe-os.tcc2']
    if (magic,version,header_bytes,payload_bytes,flags,digest.hex())!=(b'PNRS\r\n\x1a\n',1,1024,raw['bytes'],0,raw['sha256']):
        raise ValueError('PNRS header mismatch')
    if any(header[56:]) or path.stat().st_size!=1024+payload_bytes:raise ValueError('PNRS reserved bytes or length')
    with zipfile.ZipFile(path) as z:
        if len([x for x in z.infolist()if x.filename=='embedresources.zip'])!=1:raise ValueError('ambiguous resource member')
    targets=[]
    for name,expected in workload.TARGETS.items():
        h=hashlib.sha256();size=0
        with workload.target_stream(path,name) as f:
            while chunk:=f.read(workload.CHUNK):h.update(chunk);size+=len(chunk)
        if size!=expected['bytes'] or h.hexdigest()!=expected['sha256']:raise ValueError('resource identity '+name)
        targets.append(dict(path=name,**expected))
    return targets

def pin_file(path):return dict(path=str(Path(path).resolve()),bytes=Path(path).stat().st_size,sha256=sha(path))

def verify_freeze(work):
    plan=json.loads((work/'PLAN.json').read_text())
    if sha(__file__)!=sha(work/'coordinator.py') or sha(workload.__file__)!=sha(work/'workload.py'):
        raise ValueError('coordinator/workload changed after preflight; prepare a new plan')
    for record in plan['frozen_files']:
        if sha(work/record['path'])!=record['sha256']:raise ValueError('frozen source changed '+record['path'])
    for record in plan['inputs']:
        if Path(record['path']).stat().st_size!=record['bytes'] or sha(record['path'])!=record['sha256']:
            raise ValueError('pinned input changed '+record['path'])
    return plan

def plan_run(args):
    history=args.historical_root.resolve(strict=True)
    seed=args.seed.resolve(strict=True)
    pnrs=(args.pnrs or history/'recovery/j3-j4-development/inputs/fixed/resource.pnrs.tns').resolve(strict=True)
    raw=history/'cm24-work/build/runtime-r1/decoded-raw.bin'
    if seed.stat().st_size!=SEED_BYTES or sha(seed)!=workload.SEED_SHA:raise ValueError('wrong post-reinstall seed')
    if sha(raw)!=RAW_SHA:raise ValueError('wrong native component image')
    targets=validate_pnrs(pnrs)
    sourcepins=json.loads((FIXTURE/'SOURCE-PINS.json').read_text())
    for item in sourcepins['frozen_inputs']:
        if sha(FIXTURE/item['path'])!=item['sha256']:raise ValueError('fixture pin mismatch')
    if sha(FIXTURE/'probe.py')!=sourcepins['derived_probe_sha256']:raise ValueError('derived runner pin mismatch')
    if sha(FIXTURE/'baseline-manifest.json')!=BASELINE_SHA:raise ValueError('baseline manifest pin mismatch')
    baseline=json.loads((FIXTURE/'baseline-manifest.json').read_text())
    if len(baseline)!=348 or workload.validate_existing(baseline)!=list(workload.TARGETS):raise ValueError('unexpected baseline resources')
    work=args.work.resolve();work.mkdir(parents=True,exist_ok=False)
    shutil.copytree(FIXTURE,work/'fixture',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    shutil.copyfile(ROOT/'tools/si2_resource_intervention_workload.py',work/'workload.py')
    shutil.copyfile(__file__,work/'coordinator.py')
    files=[dict(path=str(p.relative_to(work)),bytes=p.stat().st_size,sha256=sha(p))for p in sorted(work.rglob('*'))if p.is_file()]
    report=dict(schema='si2-resource-only-intervention-plan/1',prepared_only=True,native_executed=False,
      executed_component_version='OS6.4',original_OS3_1_backend=False,real_hardware=False,
      history=str(history),seed=str(seed),pnrs=str(pnrs),inputs=[pin_file(p)for p in [seed,pnrs,raw]],
      frozen_files=files,targets=targets,target_total_bytes=sum(x['bytes']for x in targets),
      original_entries_to_preserve=len(baseline),baseline_file_count=sum(not(x['attr']&16)for x in baseline),
      baseline_file_bytes=sum(x['bytes']for x in baseline if not(x['attr']&16)),
      pre_read_policy='reuse frozen native hashes for identical seed; enumerate metadata now; native hash all after and fresh reopen',
      cow_max_live_pages=16384,cow_expected_MiB=[40,70],flat_export_bytes=SEED_BYTES,
      disk_free_at_prepare=shutil.disk_usage(work).free,
      estimates=dict(native_total_minutes=[7,11],basis='measured1MiB run174s plus fresh reopen113s; native writes4.74s/MiB, reads3.4-3.8s/MiB; scaled16.27MB resources, full after/fresh audits',
                     tcg_bytes=16*1024*1024,guest_scratch_bytes=4*1024*1024,
                     host_RSS_MiB_unmeasured_estimate=[128,256],trace_streamed=True),
      limits=['No physical deployment; no changes to immutable source backup',
              'Only two ordinary resource paths requested; preexisting unequal content aborts before writes',
              'Native REL/FFX metadata and allocation changes are inevitable and logged',
              'Not a proof of original incident causality or native3.1 backend',
              'Do not run create/verify/export alongside heavy model work without root coordination'])
    write_new(work/'PLAN.json',report)
    print(json.dumps(dict(prepared_only=True,work=str(work),target_total_bytes=report['target_total_bytes'],disk_free=report['disk_free_at_prepare'])))

def run_phase(args):
    work=args.work.resolve(strict=True);plan=verify_freeze(work);phase=args.mode
    cowdir=work/'cow';cow=cowdir/'private.sqlite';out=work/phase
    if phase=='create':
        if cow.exists():raise ValueError('create never reuses or overwrites an existing COW')
        if shutil.disk_usage(work).free<112*1024*1024:raise OSError('insufficient space for bounded private COW and streamed evidence')
        cowdir.mkdir(exist_ok=False)
    else:
        previous=json.loads((work/'create/RESULT.json').read_text())
        if not previous['pass'] or sha(cow)!=previous['cow_sha256_after']:raise ValueError('create checkpoint changed or failed')
    out.mkdir(exist_ok=False)
    spec=importlib.util.spec_from_file_location('workload',work/'workload.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);sys.modules['workload']=module
    sys.argv=[str(work/'fixture/probe.py'),'--historical-root',plan['history'],'--source-root',str(work/'fixture'),
              '--elf',str(work/'fixture/ffx.arm.elf'),'--directory',str(cowdir),'--phase','create'if phase=='create'else'recover',
              '--nand',plan['seed'],'--accelerate-crc','--report',str(out/'native.json')]
    # Each process has a new interpreter and an exclusive fresh native owner.
    start=time.monotonic();native={};failure=None
    try:
        with (out/'native.log').open('x') as log,contextlib.redirect_stdout(log):
            loaded=runpy.run_path(str(work/'fixture/probe.py'),run_name='frozen_native_fixture')
            cli=loaded['cli'];cli.intervention_mode=phase;cli.intervention_output=out;cli.intervention_work=work
            cli.pnrs=Path(plan['pnrs']);cli.baseline_manifest=work/'fixture/baseline-manifest.json';cli.mutation_authorized=False
            # Historical label enters the existing-volume branch; mode cannot be baseline.
            native=loaded['run']('blank-format-reopen')
        if not native['pass'] or not native.get('resource_intervention',{}).get('pass'):raise RuntimeError('native intervention failed')
        if phase=='verify' and(native['transport'].get('0x2',0)or native['transport'].get('0x3',0)):
            raise RuntimeError('read-only fresh verification mutated its COW')
    except BaseException as exc:
        failure=repr(exc)
        if 'loaded'in locals():native=loaded['run'].__globals__.get('LAST_STATE',native)
        (out/'exception.txt').write_text(traceback.format_exc())
    finally:
        sink=native.pop('trace',None)
        if sink is not None:sink.close()
        if (cowdir/'transport.jsonl.gz').exists():os.rename(cowdir/'transport.jsonl.gz',out/'transport.jsonl.gz')
        immutable=all(sha(record['path'])==record['sha256']for record in plan['inputs'])
        report=dict(schema='si2-resource-only-intervention-phase/1',phase=phase,pass_=False,
                    model_only=True,executed_component_version='OS6.4',original_OS3_1_backend=False,
                    source_inputs_unchanged=immutable,elapsed_seconds=time.monotonic()-start,error=failure,
                    native=native,cow_sha256_after=sha(cow)if cow.exists()else None,
                    cow_bytes=cow.stat().st_size if cow.exists()else 0,
                    plan_sha256=sha(work/'PLAN.json'),coordinator_sha256=sha(__file__),
                    workload_sha256=sha(work/'workload.py'))
        report['pass']=failure is None and immutable and bool(native.get('pass')) and bool(native.get('resource_intervention',{}).get('pass'))
        del report['pass_'];write_new(out/'RESULT.json',report)
        print(json.dumps(dict(phase=phase,passed=report['pass'],seconds=report['elapsed_seconds'],cow_bytes=report['cow_bytes'],error=failure)))
    if not report['pass']:raise SystemExit(1)

def export_run(args):
    work=args.work.resolve(strict=True);plan=verify_freeze(work)
    create=json.loads((work/'create/RESULT.json').read_text());verify=json.loads((work/'verify/RESULT.json').read_text())
    cow=work/'cow/private.sqlite'
    if not(create['pass']and verify['pass'])or sha(cow)!=verify['cow_sha256_after']:raise ValueError('unverified or changed COW')
    if args.flat_output is None:raise ValueError('--flat-output required for export')
    dest=args.flat_output.absolute()
    if dest.exists()or dest.is_symlink():raise FileExistsError(dest)
    if shutil.disk_usage(dest.parent).free<SEED_BYTES+32*1024*1024:raise OSError('export needs132MiB plus32MiB margin')
    sys.path.insert(0,str(work/'fixture/host'));from phoenand import VirtualNand
    before=sha(cow)
    with VirtualNand(cow,base=plan['seed'],base_sha256=workload.SEED_SHA,max_live_pages=16384)as store:
        receipt=store.export(dest)
    if sha(cow)!=before or sha(plan['seed'])!=workload.SEED_SHA:raise RuntimeError('source changed during export')
    if sha(dest)!=receipt['sha256']or dest.stat().st_size!=SEED_BYTES:raise RuntimeError('flat export receipt mismatch')
    receipt.update(schema='si2-resource-only-intervention-export/1',destination=str(dest),source_cow_sha256=before,
                   source_backup_sha256=workload.SEED_SHA,source_unchanged=True,native_namespace_after_and_fresh_reopen_verified=True,
                   only_requested_file_paths=list(workload.TARGETS),model_only=True,original_incident_causality=False,
                   create_result_sha256=sha(work/'create/RESULT.json'),verify_result_sha256=sha(work/'verify/RESULT.json'))
    write_new(work/'EXPORT.json',receipt);print(json.dumps(receipt))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=['plan','create','verify','export']);p.add_argument('--work',type=Path,required=True)
    p.add_argument('--historical-root',type=Path);p.add_argument('--seed',type=Path);p.add_argument('--pnrs',type=Path);p.add_argument('--flat-output',type=Path)
    a=p.parse_args()
    if a.mode=='plan':
        if a.historical_root is None or a.seed is None:p.error('plan requires --historical-root and --seed')
        plan_run(a)
    elif a.mode in ('create','verify'):run_phase(a)
    else:export_run(a)
if __name__=='__main__':main()
