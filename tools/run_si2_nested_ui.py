#!/usr/bin/env python3
"""Paired native31 nested-volume UI resume; no RAM payload reload or oracle replies."""
from pathlib import Path
import argparse,gzip,json,os,shutil,subprocess,sys,time
from si2_stock31_service import pin,write_json,ROOT
from si2_nested_contract import system_failures,validate_candidate,accepted_manifest
from si2_nested_resume import preflight_resume,make_argv,pins_unchanged
from run_si2_ui_step import compile_plan

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['config','ready','history','elf','plan','output']:p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--write-barrier',choices=['full-unmount','native-file-flush'],default='full-unmount')
 a=p.parse_args();config=json.loads(a.config.read_text());plan=json.loads(a.plan.read_text())
 ready,parent,roles=preflight_resume(config,a.ready);keys=compile_plan(plan)
 frames=plan.get('frames',[]);touch=plan.get('touch',[])
 if any(type(t)not in(int,float)or not 0<=t<plan['seconds']for t in frames):raise ValueError('frame outside execution segment')
 for event in touch:
  if not isinstance(event,list)or len(event)!=5 or not 0<=event[0]<plan['seconds']or not 0<=event[1]<=1 or not 0<=event[2]<=1 or event[3]not in(0,1)or event[4]not in(0,1):raise ValueError('touch outside bounded plan')
 wall=plan.get('wall_seconds',180)
 if type(wall)is not int or not 1<=wall<=900:raise ValueError('wall bound')
 a.wall_seconds=wall;O=a.output.resolve();O.mkdir(parents=True,exist_ok=False)
 argv=make_argv(parent,ready,O,plan['seconds'],wall,keys,frames,touch)
 rt=json.loads(Path(config['runtime']).read_text())
 env={k:v for k,v in os.environ.items()if not k.startswith('PN_')and k!='LD_PRELOAD'}
 env.update(parent['environment']);env.update(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(O/'nand.jsonl'),PN_AUDIT_SNAPSHOT_FLASH=config['nand'],PN_AUDIT_SNAPSHOT_BOOT1=config['boot1'],PN_SI2_RPC_PC=hex(rt['symbols']['pnsi_model_transfer']),PN_SI2_EXPECT_GENERATION=str(ready['logical_generation']))
 for name in ['PN_SI2_RPC_READ_FD','PN_SI2_RPC_WRITE_FD']:env.pop(name,None)
 server=[sys.executable,str(ROOT/'tools/si2_stock31_disk_server.py'),'--ready',str(a.ready.resolve()),'--history',str(a.history.resolve()),'--elf',str(a.elf.resolve()),'--output',str(O/'server'),'--report',str(O/'disk-result.json'),'--write-barrier',a.write_barrier]
 paths=[a.config,a.plan,a.ready,a.elf,Path(__file__),a.history/'cm21-work/review/nand-physical-model-r1/cm31-snapshot107-main.bin',ROOT/'host/phoedisk/store.py']
 paths += [ROOT/'tools'/name for name in ['si2_stock31_disk_server.py','si2_stock31_service.py','si2_stock31_stream.py','si2_nested_contract.py','si2_nested_resume.py','verify_si2_stock31_container.py','run_si2_ui_step.py']]
 inputs=[pin(x)for x in paths]+list(roles.values())
 frozen=O/'executed-source';frozen.mkdir()
 for item in inputs:
  source=Path(item['path'])
  if source.suffix=='.py':shutil.copyfile(source,frozen/source.name)
 write_json(frozen/'MANIFEST.json',dict(files=[x for x in inputs if Path(x['path']).suffix=='.py']))
 write_json(O/'ui-plan.json',dict(plan=plan,expanded_keys=keys,source_plan=pin(a.plan),ui_success_asserted=False))
 write_json(O/'invocation.json',dict(schema='si2-nested-resume-invocation/1',argv=argv,server=server,runtime=roles['runtime'],input_roles=roles,environment={k:v for k,v in env.items()if k.startswith('PN_')or k=='LD_PRELOAD'},inputs=inputs,resume_without_payload=True,parent_ready=pin(a.ready),verified_resume_pair=dict(snapshot=roles['snapshot'],outer=roles['outer'],oracle=roles['oracle'],logical_generation=ready['logical_generation'],runtime=roles['runtime']),physical_execution=False))
 invocation_pin=pin(O/'invocation.json');inputs.append(invocation_pin)
 start=time.monotonic();resources=[];rc=server_rc=None
 with (O/'server.log').open('x')as sl,(O/'model.log').open('x')as ml:
  s=subprocess.Popen(server,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=sl)
  try:
   fds=(s.stdout.fileno(),s.stdin.fileno());env.update(PN_SI2_RPC_READ_FD=str(fds[0]),PN_SI2_RPC_WRITE_FD=str(fds[1]))
   m=subprocess.Popen(argv,stdout=ml,stderr=subprocess.STDOUT,env=env,pass_fds=fds)
   s.stdout.close();s.stdin.close()
   while m.poll()is None:
    row=dict(seconds=time.monotonic()-start)
    for label,child in [('model',m),('server',s)]:
     try:
      lines=Path('/proc/%d/status'%child.pid).read_text().splitlines()
      row[label+'_RSS_KiB']=next(int(x.split()[1])for x in lines if x.startswith('VmRSS:'))
     except (FileNotFoundError,StopIteration):pass
    resources.append(row)
    if time.monotonic()-start>a.wall_seconds+15:m.terminate();break
    time.sleep(.25)
   try:rc=m.wait(timeout=3)
   except subprocess.TimeoutExpired:m.kill();rc=m.wait()
   # Server EOF performs full native container and outside-file verification.
   try:server_rc=s.wait(timeout=180)
   except subprocess.TimeoutExpired:s.terminate();server_rc=s.wait(timeout=3)
  finally:
   if s.poll()is None:s.terminate();s.wait(timeout=3)
 summary=json.loads((O/'summary.json').read_text())if(O/'summary.json').exists()else{}
 dr=json.loads((O/'disk-result.json').read_text())if(O/'disk-result.json').exists()else{}
 events=[]
 if(O/'nand.jsonl').exists():
  with(O/'nand.jsonl').open()as f:
   for line in f:
    e=json.loads(line)
    if e.get('kind')in('summary','audit-coverage','mutation-intent','mutation-committed'):events.append(e)
 mutation=sum(e.get('kind')=='mutation-intent'for e in events)
 audited=any(e.get('kind')=='audit-coverage'and e.get('complete')for e in events)
 unchanged=pins_unchanged(inputs)
 failures=system_failures(dict(returncode=rc,server_returncode=server_rc,summary=summary,nand_audit_complete=audited,nand_mutation_intents=mutation,inputs_unchanged=unchanged),dr)
 try:
  candidate=json.loads((O/'server/STORAGE-CANDIDATE.json').read_text())
  validate_candidate(candidate,pin(O/'disk-result.json'))
 except BaseException as e:failures.append('candidate binding rejected: '+repr(e))
 report=dict(schema='si2-complete-os-native31-container-run/1',invocation=invocation_pin,invocation_unchanged=pins_unchanged([invocation_pin]),snapshot=pin(O/'final.snp')if(O/'final.snp').exists()else None,pass_=not failures,returncode=rc,server_returncode=server_rc,seconds=time.monotonic()-start,summary=summary,storage_report=pin(O/'disk-result.json')if(O/'disk-result.json').exists()else None,counts=dr.get('counts'),nand_mutation_intents=mutation,nand_audit_complete=audited,inputs_unchanged=unchanged,failures=failures,resources=resources,peak_combined_RSS_KiB=max((r.get('model_RSS_KiB',0)+r.get('server_RSS_KiB',0)for r in resources),default=0),physical_execution=False,hotboot_residency_proven=False,artifacts=[pin(x)for x in sorted(O.iterdir())if x.is_file()and x.suffix in('.snp','.bin','.ppm')])
 report['pass']=report.pop('pass_')
 for f in O.glob('*.jsonl'):
  with f.open('rb')as a,f.with_suffix(f.suffix+'.gz').open('xb')as b:
   with gzip.GzipFile(fileobj=b,mode='wb',mtime=0,filename='')as z:shutil.copyfileobj(a,z,65536)
  f.unlink()
 write_json(O/'RESULT.json',report)
 if not failures:
  accepted=accepted_manifest(O/'server/STORAGE-CANDIDATE.json',O/'RESULT.json',O/'final.snp',Path(config['runtime']),O/'invocation.json')
  write_json(O/'READY.json',accepted)
 else:write_json(O/'QUARANTINE.json',dict(reason='Full-model acceptance failed; storage candidate is not a consumable resume state',failures=failures))
 print(json.dumps({k:v for k,v in report.items()if k not in ['summary','resources','artifacts']}))
 if failures:raise SystemExit(1)
if __name__=='__main__':main()
