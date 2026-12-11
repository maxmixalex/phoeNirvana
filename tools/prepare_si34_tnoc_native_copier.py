#!/usr/bin/env python3
"""Prepare a new r2 copier plan from restored r4 evidence; never execute ARM."""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
from prepare_si34_stdio_comparison import pin, smallpin, need, once

ROOT=Path(__file__).resolve().parents[1]
WORKERS={'standard':('standard-read','aabe24a2332956afb335fe7b2df593054f220e41d87cbb413f38ad7470d33205'),
         'lf':('lf-read','041411dba819cdd398c28dff3036778f4c6037181f822ce2d623284399189fa4')}
FIXED={'raw':'84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc',
       'pnrs':'d8d75feb8accbed263af3450f423205c267b300aef67387e4b18fb26755f64b8',
       'adapter':'87092f8485d8fcf2cae9120c96ebd5ced4726d2351d06346b77cfc047c543ee5',
       'standard':'d17125af89e4bfb433f65fb277c5e11207a4affc901df9025df8a849acb5b0cd'}
SOURCES=('tools/si34_tnoc_native_copier.py','tools/prepare_si34_tnoc_native_copier.py',
 'tools/si34_tnoc_native_copier_sem.py',
 'tools/run_si34_tnoc_native_copier.py','tools/si34_stdio_owned_monitor.py','tools/host_owned_model_process.py',
 'tools/host_evidence_resolver.py',
 'tools/prepare_si34_stdio_comparison.py','tools/run_si34_stdio_comparison.py','tools/si34_stdio_sem_ledger.py',
 'tools/si34_native_sem.py','tools/si34_sample_stdio_compare.py','tools/si34_sample_copy_leaf.py',
 'tools/prepare_si34_sample_copy_contract.py','tools/lean/runtime_oracles.py','tools/lean/resource_profiles.py',
 'tools/lean/sample_optional.py','host/phoedisk/store.py','host/phoedisk/__init__.py',
 'legacy/CM24/source/boot/tools/resource_payload.py')
BOUNDS=dict(worker_seconds=210,command_stop_seconds=250,command_end_seconds=270,
            RSS_bytes=768*1024**2,output_bytes=128*1024**2,free_floor=1050*1024**2)
SCOPE=dict(original_helper=True,full_copier=False,GUI=False,physical_device=False,
           full_RAM_or_NAND_copy=False,native_DYNA_free_chain=False,Standard_default_samples_unchanged=True,
           missing_source_or_IO_failure_coverage=False,SEM_coverage='file_io',
           SEM_complete_primitive_coverage=False,SEM_information_required=False)


def worker_finish(operation):
    """Host-only terminal publication; run once, then never call ARM or fclose."""
    condition=("result['generation_after']>result['generation_before']" if operation=='copy' else
      "result['generation_before']==result['generation_after'] and result['media_before']==result['media_after']")
    return '''if __name__=='__main__':
 RUN=cli.run_dir.resolve();RUN.mkdir(parents=True,exist_ok=False)
 START=time.monotonic();LAST_STATE={};before=None;source_before=None
 try:
  before=pin(RAW);source_before=pin(cli.logical_volume)
  result=run('existing-resource-volume')
 except BaseException:
  result=LAST_STATE;result['fatal_error']=traceback.format_exc()
 result['pass']=False;result['publication_errors']=[];result['logical_trace_complete']=False
 result['runtime_oracle_inputs_unchanged']=False
 def publication_error(stage):
  result['publication_errors'].append(dict(stage=stage,traceback=traceback.format_exc()))
 # Ledger close is host gzip/fsync only. It never runs native_sem.final or ARM.
 for observer in SEM_OBSERVERS:
  try:observer.close_ledger()
  except BaseException:publication_error('SEM_ledger_close')
 trace=result.pop('trace',[]);result['trace_events']=len(trace)
 try:
  with gzip.open(O/'logical-trace.jsonl.gz','wt')as f:
   for x in trace:f.write(json.dumps(x,separators=(',',':'))+'\\n')
  result['logical_trace_complete']=True
 except BaseException:publication_error('logical_trace')
 try:
  result['elapsed_seconds_total']=time.monotonic()-START
  result['ARM_instructions']=result.get('instruction_entries',0)-result.get('host_intercepts',0) if cli.count_instructions else None
  result['RAM_metrics']={'mapped_firmware_bytes':0x1600000,'mapped_work_bytes':0x400000,'guest_heap_high_water_bytes':result.get('heap',0)-0x30010000,'host_TCG_limit_bytes':16*1024*1024}
  result['model_only']=True;result['no_physical_base']=True;result['fresh_ARM_instance']=True
  result['raw_unchanged']=before is not None and pin(RAW)==before
  result['UI_resource_load_passed']=False;result['full_guest_boot_passed']=False
  result['raw']=before;result['adapter']=pin(ELF);result['script']=pin(Path(__file__))
 except BaseException:publication_error('metadata')
 result['runtime_oracle_proof']=ORACLE_PROOF
 try:
  check_proof(ORACLE_PROOF);result['runtime_oracle_inputs_unchanged']=True
 except BaseException:publication_error('oracle_identity')
 try:
  candidate=bool(not result.get('fatal_error')and not result.get('error')and not result.get('invalid')and
    not result['publication_errors']and result.get('raw_unchanged')is True and
    len(result.get('files',[]))==2 and all(x['all_bytes_equal']for x in result['files'])and
    all(x['completed']and x['ABI_preserved']and x['mode']==16 and x['error']is None for x in result.get('calls',[])))
  candidate=bool(candidate and len(result.get('native_members',[]))==4 and
    all(x['passed']for x in result['native_members'])and (__GENERATION_CONDITION__))
  if candidate:
   with zipfile.ZipFile(io.BytesIO(ORACLES['samples.zip']))as z:expected_list=z.read('copysamples')
   result['stdio_validation']=validate_leaf(result,raw,expected_list)
   result['SEM_validation']=validate_sem(result['native_SEM'],O)
  result['pass']=bool(candidate and result.get('tnoc_native_copier',{}).get('passed')is True and
    not result['leaf_forbidden_hits']and result['native_call_safe']is True and result['active_model_lock']is None)
 except BaseException:publication_error('final_validation');result['pass']=False
 result['pass']=bool(result['pass']and not result['publication_errors']and result['logical_trace_complete'])
 # RESULT is independent of all preceding checks. Preserve first fatal_error and
 # LAST_STATE's unsafe latch; publication exceptions have separate stage records.
 body=json.dumps(result,indent=2)+'\\n'
 with (O/'RESULT.json').open('x')as f:f.write(body)
 print(json.dumps({k:result.get(k)for k in ('pass','fatal_error','publication_errors','error','elapsed_seconds_total','files','transport','generation_before','generation_after','media_after','native_members')},indent=2),flush=True)
 if not result['pass']:sys.exit(1)
'''.replace('__GENERATION_CONDITION__',condition)


def configuration(inputs,workspace):
    i=Path(inputs).absolute();w=Path(workspace).absolute()
    return dict(raw=str(w/'recovery/inputs/history-entry/history/inputs/CM24.raw'),
      pnrs=str(w/'recovery/lean-inputs/resource.pnrs.tns'),adapter=str(i/'adapter.elf'),
      standard=str(w/'recovery/lean-logical-8192-r1/resources.sqlite'),lf=str(i/'r4/run/prepared/lf.sqlite'),
      r4=str(i/'r4/run'),unicorn=str(i/'unicorn/site-packages'),pyelftools=str(i/'pyelftools/site-packages'),
      standard_profile=str(i/'profiles/standard/PROFILE.json'),lf_profile=str(i/'profiles/lf/PROFILE.json'),
      restoration=str(i/'INPUTS-RESTORE.json'))


def inputs_checked(c):
    from lean.runtime_oracles import load
    for role,sha in FIXED.items():need(pin(c[role])['sha256']==sha,'exact original '+role)
    r4=Path(c['r4']);old=json.loads((r4/'prepared/PLAN.json').read_text())
    rows=[pin(c[k])for k in ('raw','pnrs','adapter','standard','lf','restoration')]
    rows += [pin(r4/n)for n in ('prepared/PLAN.json','prepared/FINAL.json','ACTUAL-REVIEW.json')]
    # Recover exact individual package bytes; do not import Unicorn at preparation.
    expected={}
    for r in old['dependencies']:
        prefix,suffix=r['path'].split('/site-packages/',1)
        p=Path(c['unicorn' if 'native-unicorn' in prefix else 'pyelftools'])/suffix
        actual=pin(p);need(actual['bytes']==r['bytes'] and actual['sha256']==r['sha256'],'exact r4 private dependency')
        expected[str(p)]=actual
    actual_paths={str(p)for key in ('unicorn','pyelftools')for p in Path(c[key]).rglob('*')if p.is_file()}
    need(actual_paths==set(expected),'unreviewed dependency file or bytecode')
    for kind,(name,sha) in WORKERS.items():
        original=r4/'prepared'/(name+'.py');need(pin(original)['sha256']==sha,'exact completed r4 worker')
        result=json.loads((r4/'prepared'/name/'RESULT.json').read_text())
        source=pin(c[kind]);old_volume=next(x for x in old['phases']if x['name']==name)['volume']
        if kind=='lf':
            final=json.loads((r4/'prepared/FINAL.json').read_text())
            leaf=next(x for x in final['phases']if x['name']=='lf-read')['volume_before']
            need(source['sha256']==leaf['sha256'] and source['bytes']==leaf['bytes'],'exact completed LF SQLite')
        rows += [pin(original),pin(r4/'prepared'/name/'RESULT.json')]
        _,_,proof=load(c['pnrs'],c[kind+'_profile'],experimental_empty_copy_list=kind=='lf')
        rows += [pin(x['path'])for x in proof['protected_inputs']]
    return list({r['path']:r for r in rows}.values()),list(expected.values())


def derive(original,c,d,dest,operation,kind):
    need(hashlib.sha256(original.encode()).hexdigest()==WORKERS[kind][1],'exact original worker bytes')
    code=original
    replacements={
      '/tmp/phoe-native-sample-ledger-20261209-r1/tools':str(d/'source/tools'),
      '/tmp/phoe-si34-native-unicorn-2.1.4-20261209-r1/site-packages':c['unicorn'],
      '/tmp/phoe-sqlite-exact-recovery-20261209-_c3c4nm5/private-pyelftools/site-packages':c['pyelftools'],
      '/tmp/phoe-sqlite-exact-recovery-20261209-_c3c4nm5/original-inputs/raw':c['raw'],
      '/tmp/phoe-sqlite-exact-recovery-20261209-_c3c4nm5/original-inputs/j4':c['raw'],
      '/tmp/phoe-host-product-review-3rtkqdpm/actual-cli/profile/PROFILE.json':c['standard_profile'],
      '/tmp/phoe-fresh-sample-candidate-lmrjz3zj/candidate/PROFILE.json':c['lf_profile']}
    for old,new in replacements.items():code=code.replace(old,new)
    code=once(code,"os.environ.get('SI2_RESOURCE_READONLY')=='1'","os.environ.get('SI2_RESOURCE_READONLY')=="+repr('0'if operation=='copy'else'1'))
    code=once(code,'from si34_sample_stdio_compare import OBSERVE,FORBIDDEN,run_leaf,validate as validate_leaf',
              'from si34_tnoc_native_copier import OBSERVE,FORBIDDEN,run_leaf,validate as validate_leaf')
    code=once(code,'from si34_stdio_sem_ledger import NativeSem,validate as validate_sem',
              'from si34_tnoc_native_copier_sem import NativeFileIOSem as NativeSem,validate_file_io as validate_sem')
    code=once(code,"     assert op not in (2,4),'readonly leaf mutation attempt'",
      "     assert op not in (2,4) or ("+repr(operation=='copy')+" and state.get('tnoc_native_copier',{}).get('copy_active') is True),'mutation outside original copier'")
    code=once(code,'   run_leaf(u,call,state,raw,expected_list,native_sem)',
      '   run_leaf(u,call,state,raw,expected_list,native_sem,'+repr(dest)+','+repr(operation)+')')
    code=once(code,"   if state['sample_stdio_comparison']['passed']is True:native_sem.final()",
                   "   if state['tnoc_native_copier']['passed']is True:native_sem.final()")
    code=once(code,"result.get('sample_stdio_comparison',{})","result.get('tnoc_native_copier',{})")
    # Preserve the exact worker execution body; replace only terminal host
    # publication. In r2c '&=' evaluated a missing generation_after even after
    # fatal_error, hiding the first exception and preventing RESULT publication.
    marker="if __name__=='__main__':\n"
    need(code.count(marker)==1,'one exact worker main boundary')
    code=code[:code.index(marker)]+worker_finish(operation)
    code=once(code,"assert time.monotonic()-START<900","assert time.monotonic()-START<200")
    # cli.create is rejected before imports and remains False; remove its dead
    # code rather than keep a misleading relocated historical j4 reference.
    start=code.index('  if cli.create:\n   old=Path(');end=code.index('\n  for seg in e.iter_segments():',start)
    code=code[:start]+code[end:]
    need('/tmp/'not in code and '/path/to/private-home/phoe-stdio-comparison-r4-'not in code,
         'no stale host input paths in derived worker')
    compile(code,'si34-tnoc-copier-r2.py','exec')
    return code,''.join(difflib.unified_diff(original.splitlines(True),code.splitlines(True),fromfile='completed-r4/'+kind,tofile='new-r2/'+operation))


def backend(d):
    return '''import os,sys
from pathlib import Path
sys.path.insert(0,HOST)
from phoedisk.store import VirtualDisk,DiskError
class LogicalBlock(VirtualDisk):
 def __init__(self,path,*,create=False,sectors=8192):
  path=Path(path).absolute();expected=Path(os.environ['TNOC_OWNED_VOLUME'])
  if create or path!=expected or path.parent!=Path(ROOT):raise DiskError('only named task-owned clone')
  if any(p.is_symlink() for p in (path,*path.parents)):raise DiskError('no symlink backing')
  if path.stat().st_nlink!=1:raise DiskError('single-link owned clone required')
  super().__init__(path,create=False,sectors=sectors,readonly=os.environ['SI2_RESOURCE_READONLY']=='1',expected_uuid=os.environ['SI2_RESOURCE_UUID'])
'''.replace('HOST',repr(str(d/'source/host'))).replace('ROOT',repr(str(d)))


def argv(c,d,name):
    kind=name.split('-')[0]
    return [str(Path(sys.executable).resolve()),'-I','-B',str(d/(name+'.py')),
      '--historical-root',str(d),'--elf',c['adapter'],'--logical-volume',str(d/(kind+'.sqlite')),
      '--resources',c['pnrs'],'--output',str(d/name),'--run-dir',str(d/(name+'-work'))]


def environment(d,kind,uuid,operation):
    return dict(PATH='/usr/bin:/bin',LANG='C.UTF-8',LC_ALL='C.UTF-8',SI2_RESOURCE_CREATE='0',
      SI2_RESOURCE_READONLY='0'if operation=='copy'else'1',SI2_RESOURCE_UUID=uuid,TNOC_OWNED_VOLUME=str(d/(kind+'.sqlite')))


def prepare(c,d):
    d=Path(d).absolute();need(not d.exists() and not d.is_symlink(),'new output only')
    need(all(not p.is_symlink()for p in d.parents),'non-symlink output parent')
    need(shutil.disk_usage(d.parent).free>=1400*1024**2,'preparation disk floor')
    protected,deps=inputs_checked(c)
    originals=[pin(ROOT/n)for n in SOURCES]
    need(pin(ROOT/'tools/si34_stdio_owned_monitor.py')['sha256']=='4075a5cb43a53e2b7e852ab97f7afbbc6c0945eb165631a05a173694cfbeec84','reviewed owned monitor')
    d.mkdir(mode=0o700)
    for name in SOURCES:
        p=d/'source'/name;p.parent.mkdir(parents=True,exist_ok=True)
        with p.open('xb')as out:out.write((ROOT/name).read_bytes())
    (d/'si2_strict_backend.py').write_text(backend(d));phases=[]
    for kind,(name,sha) in WORKERS.items():
        dest='A:/tnoc-'+secrets.token_hex(12)+'.bin';uuid=secrets.token_hex(16)
        original=(Path(c['r4'])/'prepared'/(name+'.py')).read_text()
        for op in ('copy','reopen'):
            role=kind+'-'+op;code,diff=derive(original,c,d,dest,op,kind)
            (d/(role+'.py')).write_text(code);(d/(role+'.diff')).write_text(diff)
            phases.append(dict(name=role,kind=kind,operation=op,destination=dest,uuid=uuid,
              volume=str(d/(kind+'.sqlite')),source=pin(c[kind]),worker=pin(d/(role+'.py')),diff=pin(d/(role+'.diff')),
              argv=argv(c,d,role),environment=environment(d,kind,uuid,op)))
    p=dict(schema='si34-tnoc-native-copier-plan/2',configuration=c,original_sources=originals,
      source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
      frozen_sources=[pin(x)for x in sorted((d/'source').rglob('*'))if x.is_file()],
      protected=protected,dependencies=deps,interpreter=pin(Path(sys.executable).resolve()),
      backend=pin(d/'si2_strict_backend.py'),phases=phases,bounds=BOUNDS,scope=SCOPE,execution_authorized=False,
      prior_unfrozen_draft_recovered=False,original_raw_or_media_embedded_in_sources=False)
    with (d/'PLAN.json').open('x')as out:json.dump(p,out,indent=2);out.write('\n')
    return smallpin(d/'PLAN.json')


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('inputs','workspace','output'):ap.add_argument('--'+name,type=Path,required=True)
    a=ap.parse_args();print(json.dumps(prepare(configuration(a.inputs,a.workspace),a.output)))
