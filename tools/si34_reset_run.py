#!/usr/bin/env python3
"""Prepare or execute a bounded, explicitly named offline reset segment.

Default operation writes a reviewable plan. --execute runs one model process.
Power-cycle-model then runs a second cold Boot1 segment with captured committed
NAND only; it never resumes CPU/RAM/controller state from the diagnostic snapshot.
"""
from pathlib import Path
import argparse,hashlib,json,os,signal,subprocess,time
ACTIONS=('none','continue','cpu-only','controller-only','whole-model','process-cut','power-cycle-model')
TRIGGERS=('none','step','time-us','pc','nand-before','nand-after')
ROOT=Path(__file__).resolve().parents[1]
def pin(p):
 p=Path(p).resolve();h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1<<20),b''):h.update(b)
 return {'path':str(p),'bytes':p.stat().st_size,'sha256':h.hexdigest()}
def dump(p,j):p.write_text(json.dumps(j,indent=2)+'\n')
def validate(a):
 if a.action=='none' and a.trigger!='none':raise ValueError('none action requires no trigger')
 if a.action!='none' and a.trigger=='none':raise ValueError('event action requires a trigger')
 if a.trigger in ('nand-before','nand-after') and a.value<1:raise ValueError('mutation ordinals are one-based')
 if a.trigger=='nand-before' and a.action not in ('process-cut','power-cycle-model'):
  raise ValueError('before-commit permits explicit cut actions only')
 if a.value<0 or a.occurrence<1:raise ValueError('invalid trigger value/occurrence')
 if a.guest_us<1 or a.wall_seconds<1 or a.rss_mib<64:raise ValueError('invalid execution budget')
 if a.snapshot and a.entry is None and a.payload:raise ValueError('payload replacement needs explicit entry')
 if a.payload and a.entry is None:raise ValueError('payload needs explicit entry')
def plan(a,out,action=None,trigger=None,nand=None,cold=False):
 action=a.action if action is None else action;trigger=a.trigger if trigger is None else trigger
 nand=a.nand if nand is None else nand
 roles={'binary':pin(a.binary),'boot1':pin(a.boot1),'nand':pin(nand)}
 if a.fixed_time:roles['fixed_time']=pin(a.fixed_time)
 if a.snapshot and not cold:roles['snapshot']=pin(a.snapshot)
 if a.payload and not cold:roles['payload']=pin(a.payload)
 argv=[str(a.binary),'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
  '--max-guest-us',str(a.guest_us),'--max-instructions',str(a.max_instructions),
  '--max-wall-seconds',str(a.wall_seconds),'--no-instruction-tail','--trace-limit','0',
  '--io-trace-limit','0','--watch-pc-limit','1','--stop-on-bad','--stop-on-fault','--trace',str(out/'trace.jsonl'),
  '--summary',str(out/'summary.json'),'--frame',str(out/'frame.ppm')]
 if a.snapshot and not cold:argv+=['--snapshot-in',str(a.snapshot)]
 else:argv+=['--boot1',str(a.boot1),'--flash',str(nand),'--entry','0']
 if not cold and a.payload:argv+=['--load','0x10000000',str(a.payload)]
 if not cold and a.entry is not None:argv+=['--entry',hex(a.entry)]
 for p in a.watch_pc:argv+=['--watch-pc',hex(p)]
 if not cold:
  for key in a.key:argv+=['--key-at-us',*[str(x) for x in key]]
 env={'PN_HISTORY_SPARSE_FLAGS':'1','PN_NAND_READONLY':'1',
  'PN_AUDIT_SNAPSHOT_FLASH':str(nand),'PN_AUDIT_SNAPSHOT_BOOT1':str(a.boot1),
  'PN_NAND_AUDIT':str(out/'nand.jsonl'),'PN_NAND_AUDIT_MAX_SITES':'65536',
  'PN_NAND_DELTA':str(out/'final.delta'),'PN_SI34_PHASE_DIR':str(out/'phases'),
  'PN_SI34_ACTION':action,'PN_SI34_TRIGGER':trigger,'PN_SI34_TRIGGER_VALUE':str(a.value),
  'PN_SI34_OCCURRENCE':str(a.occurrence)}
 if a.fixed_time:env['LD_PRELOAD']=str(a.fixed_time)
 return {'schema':'si34-reset-segment-plan/1','argv':argv,'environment':env,'input_roles':roles,
  'action':action,'trigger':trigger,'trigger_value':a.value,'cold_boot1_start':cold or not a.snapshot,
  'cpu_state_from_snapshot':bool(a.snapshot and not cold),'raw_payload_intervention':bool(a.payload and not cold),
  'physical_execution':False,'atomic_program_erase_model':True,'torn_electrical_programming_modeled':False,
  'guest_time_us':a.guest_us,'wall_seconds':a.wall_seconds,'rss_mib':a.rss_mib,
  'tool':pin(__file__)}
def read_json(p):return json.loads(p.read_text()) if p.exists() else None
def execute(p,out):
 out.mkdir(parents=True,exist_ok=False);(out/'phases').mkdir();dump(out/'plan.json',p)
 env={k:v for k,v in os.environ.items() if not k.startswith('PN_') and k!='LD_PRELOAD'};env.update(p['environment'])
 start=time.monotonic();peak=0;forced=None
 with (out/'console.log').open('xb') as log:
  child=subprocess.Popen(p['argv'],env=env,stdout=log,stderr=subprocess.STDOUT)
  while child.poll() is None:
   try:
    status=Path('/proc/%d/status'%child.pid).read_text().splitlines()
    rss=next((int(x.split()[1]) for x in status if x.startswith('VmRSS:')),0);peak=max(peak,rss)
   except FileNotFoundError:pass
   if peak>p['rss_mib']*1024:forced='RSS bound exceeded'
   if time.monotonic()-start>p['wall_seconds']+30:forced='external wall bound exceeded'
   if forced:
    child.terminate()
    try:child.wait(timeout=3)
    except subprocess.TimeoutExpired:child.kill();child.wait()
    break
   time.sleep(.1)
  rc=child.wait()
 after={k:pin(v['path']) for k,v in p['input_roles'].items()}
 phases=[]
 for f in sorted((out/'phases').glob('*.json')):
  j=read_json(f);raw=pin(f.parent/j['raw_file']);snp=pin(f.parent/j['snapshot_file'])
  if raw['bytes']!=138412032 or raw['bytes']!=j['raw_bytes']:raise ValueError('phase geometry differs')
  phases.append({'metadata':pin(f),'observation':j,'media':raw,'snapshot':snp})
 initial_matches=bool(phases) and phases[0]['media']['sha256']==p['input_roles']['nand']['sha256']
 event_phases=[x for x in phases if x['observation']['phase']=='before-event']
 action=p['action'];expected_cut=(action=='process-cut' and rc==-signal.SIGKILL) or (action=='power-cycle-model' and rc==86)
 summary=read_json(out/'summary.json')
 event_required=action!='none'
 action_completed=bool(event_phases) if event_required else True
 if action=='cpu-only':action_completed=action_completed and any(x['observation']['phase']=='after-cpu-only' for x in phases)
 if action=='controller-only':action_completed=action_completed and any(x['observation']['phase']=='after-controller-only' for x in phases)
 if action=='whole-model':action_completed=action_completed and any(x['observation']['phase']=='whole-model-reset-return' for x in phases)
 normal_end=bool(summary) and rc==0 and summary.get('stop_reason')=='guest-time-limit'
 faults=summary.get('fault_state') if summary else None
 execution_clean=normal_end and summary.get('unsupported_accesses')==0 and isinstance(faults,dict) and all(faults.get(k)==0 for k in ('address','data_status','instruction_status'))
 report={'schema':'si34-reset-segment-result/1','plan':pin(out/'plan.json'),'returncode':rc,'forced_stop':forced,
  'wall_seconds':time.monotonic()-start,'peak_RSS_KiB':peak,'inputs_unchanged':after==p['input_roles'],
  'initial_media_matches_requested_input':initial_matches,'phases':phases,'summary':summary,
  'expected_process_cut_observed':expected_cut,'named_action_completed':action_completed,
  'normal_guest_segment_clean':execution_clean,
  'capture_complete':bool(phases) and initial_matches and after==p['input_roles'] and not forced and action_completed and (expected_cut or normal_end),
  'interpretation':'Captured model states; guest/physical filesystem correctness requires separate semantic inventory',
  'guest_application_orderly_close_proven':False,'physical_power_loss_equivalence':False}
 dump(out/'result.json',report);return report
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 for n in ('binary','boot1','nand','output'):ap.add_argument('--'+n,type=Path,required=True)
 for n in ('snapshot','payload','fixed-time'):ap.add_argument('--'+n,type=Path)
 ap.add_argument('--entry',type=lambda s:int(s,0));ap.add_argument('--action',choices=ACTIONS,default='none')
 ap.add_argument('--trigger',choices=TRIGGERS,default='none');ap.add_argument('--value',type=lambda s:int(s,0),default=0)
 ap.add_argument('--occurrence',type=int,default=1);ap.add_argument('--guest-us',type=int,default=5000000)
 ap.add_argument('--wall-seconds',type=int,default=180);ap.add_argument('--rss-mib',type=int,default=1400)
 ap.add_argument('--max-instructions',type=int,default=2000000000);ap.add_argument('--watch-pc',type=lambda s:int(s,0),action='append',default=[])
 ap.add_argument('--key',type=int,nargs=4,action='append',default=[],metavar=('US','ROW','COL','DOWN'))
 ap.add_argument('--execute',action='store_true');a=ap.parse_args();validate(a)
 for n in ('binary','boot1','nand','snapshot','payload','fixed_time'):
  if getattr(a,n) is not None:setattr(a,n,getattr(a,n).resolve(strict=True))
 out=a.output.resolve()
 if out.exists():raise FileExistsError(out)
 segment=out/'segment-0';p=plan(a,segment)
 if not a.execute:
  out.mkdir(parents=True);dump(out/'PLAN.json',{'schema':'si34-reset-plan/1','segments':[p],
   'power_cycle_followup':'cold Boot1 with before-event captured media; no snapshot/RAM/controller resume' if a.action=='power-cycle-model' else None,
   'executed':False});print(out/'PLAN.json');return
 first=execute(p,segment);reports=[first]
 if a.action=='power-cycle-model' and first['capture_complete']:
  frozen=next(x['media']['path'] for x in first['phases'] if x['observation']['phase']=='before-event')
  cold=out/'segment-1-cold-boot1';second=execute(plan(a,cold,action='none',trigger='none',nand=Path(frozen),cold=True),cold);reports.append(second)
 dump(out/'RESULT.json',{'schema':'si34-reset-experiment/1','action':a.action,'segments':reports,
  'cold_restart_discards_CPU_RAM_controller_state':a.action=='power-cycle-model' and len(reports)==2,
  'stock_boot_success_semantically_proven':False,'physical_power_loss_equivalence':False})
 print(json.dumps({'output':str(out),'returncodes':[r['returncode'] for r in reports],
  'captures_complete':[r['capture_complete'] for r in reports],'clean_guest_segments':[r['normal_guest_segment_clean'] for r in reports]}))
if __name__=='__main__':main()

