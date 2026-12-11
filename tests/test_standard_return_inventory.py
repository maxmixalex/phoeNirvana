"""Host controls only. Never invokes a native driver, model or media copier."""
import copy,importlib.util,json,os,signal,struct,subprocess,sys,tempfile,unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import si34_standard_return_context as c
import si34_standard_return_inventory as inv
import si34_standard_outer_audit as audit
import run_standard_return_inventory as runner
import plan_standard_relaunch as relaunch
import plan_standard_return_inventory as planner

class HostControls(unittest.TestCase):
 def test_models_are_separate(self):
  self.assertNotEqual(c.EC_MODEL,c.LIVE_MODEL)
  with self.assertRaises(ValueError):inv.legacy119a((None,{}, {'report_si34_return_inventory':type('X',(),{'MODEL_SHA':c.EC_MODEL})}),None,None)
 def test_environment_excludes_injections(self):
  with patch.dict(os.environ,{'PN_NAND_READONLY':'0','PN_SI2_LOAD':'evil','LD_PRELOAD':'evil','PYTHONOPTIMIZE':'1'}):
   self.assertFalse(set(runner.environment())&{'PN_NAND_READONLY','PN_SI2_LOAD','LD_PRELOAD','PYTHONOPTIMIZE'})
   with self.assertRaises(ValueError):runner.safe_host()
 def test_output_roles_missing_extra_and_symlink(self):
  with tempfile.TemporaryDirectory()as d:
   out=Path(d);paths=inv.native_output_paths(out)
   for p in paths:p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'fixture')
   self.assertEqual(len(inv.exact_output_pins(out)),25)
   paths[0].unlink()
   with self.assertRaises(ValueError):inv.exact_output_pins(out)
   paths[0].write_bytes(b'fixture');(out/'extra').write_bytes(b'')
   with self.assertRaises(ValueError):inv.exact_output_pins(out)
   (out/'extra').unlink();paths[0].unlink();paths[0].symlink_to(paths[1])
   with self.assertRaises(ValueError):inv.exact_output_pins(out)
 def test_complete_output_pin_set(self):
  with tempfile.TemporaryDirectory()as d:
   out=Path(d)
   for p in inv.native_output_paths(out/'native')+[out/n for n in ('EXECUTION.json','driver.stdout','driver.stderr')]:
    p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'fixture')
   pins=runner.output_pins(out);self.assertEqual(len(pins),28)
   self.assertEqual(runner.exact_recorded_outputs(pins,out),pins)
   for bad in (pins[:-1],pins+[pins[0]],[pins[0]]*len(pins)):
    with self.assertRaises(ValueError):runner.exact_recorded_outputs(bad,out)
   bad=copy.deepcopy(pins);bad[-1]['sha256']='0'*64
   with self.assertRaises(ValueError):runner.exact_recorded_outputs(bad,out)
 def test_root_review_exact_scope(self):
  with tempfile.TemporaryDirectory()as d:
   p=Path(d)/'PLAN.json';p.write_text('{}');r=Path(d)/'REVIEW.json'
   data=dict(schema='si34-standard-return-inventory-root-review/1',plan=c.pin(p),approved_readonly_inventory=True,only_one_execution=True,physical_execution=False)
   r.write_text(json.dumps(data));self.assertEqual(runner.review(r,p),c.pin(r))
   for key,value in [('physical_execution',True),('only_one_execution',False),('approved_readonly_inventory',False)]:
    bad=dict(data);bad[key]=value;r.write_text(json.dumps(bad))
    with self.assertRaises(ValueError):runner.review(r,p)
   data['plan']['sha256']='0'*64;r.write_text(json.dumps(data))
   with self.assertRaises(ValueError):runner.review(r,p)
 def test_process_limits(self):
  good=dict(returncode=0,forced_stop=None,process_wall_seconds=10.,peak_process_group_RSS_KiB=1000,process_group_terminated_and_leader_reaped=True)
  runner.process_checks(good)
  for k,v in [('returncode',1),('forced_stop','space'),('process_wall_seconds',391),('peak_process_group_RSS_KiB',768*1024+1),('process_group_terminated_and_leader_reaped',False)]:
   bad=dict(good);bad[k]=v
   with self.assertRaises(ValueError):runner.process_checks(bad)
 def test_prepare_low_space_does_not_create_output(self):
  with tempfile.TemporaryDirectory()as d:
   out=Path(d)/'unused'
   with patch.object(planner.shutil,'disk_usage',lambda p:type('D',(),{'free':1399*1024**2})()),\
    patch.object(planner,'plan_value',side_effect=AssertionError('should not read or execute')):
    with self.assertRaisesRegex(ValueError,'space gate'):planner.prepare(None,None,None,out)
   self.assertFalse(out.exists())
 def test_partial_or_failed_receipt_not_completed(self):
  with tempfile.TemporaryDirectory()as d:
   out=Path(d);path=out/'RESULT.json'
   for data in [dict(schema='si34-standard-return-inventory-result/1',passed=False),
    dict(schema='si34-promoter-retry-readonly-inventory-result/1',passed=True)]:
    path.write_text(json.dumps(data))
    with self.assertRaisesRegex(ValueError,'successful final'):runner.validate_completed(path)
   path.write_text(json.dumps(dict(schema='si34-standard-return-inventory-result/1',passed=True)))
   (out/'FAILURE.json').write_text('{}')
   with self.assertRaisesRegex(ValueError,'successful final'):runner.validate_completed(path)
 def test_relaunch_UI_mutation_during_integrity_rejected(self):
  with tempfile.TemporaryDirectory()as d:
   out=Path(d);paths=[out/n for n in ('session','parent','boot','previous','review','ui','plan','inventory')]
   for p in paths:p.write_text('{}')
   paths[3].write_text(json.dumps(dict(evidence=dict(boot=c.pin(paths[2])))))
   fake=SimpleNamespace(ui_shape=lambda *a:None,review_frame=lambda *a:c.pin(paths[4]),chain=lambda *a:c.pin(paths[3]))
   ctx=(fake,{}, {'run_si2_ui_step':SimpleNamespace(compile_plan=lambda *a:None)})
   def changing(*a):paths[5].write_text('{"events":["unreviewed"]}');return {}
   with patch.object(relaunch,'context',return_value=ctx),patch.object(relaunch,'current_stock',return_value=({}, {}, {})),\
    patch.object(relaunch,'integrity',side_effect=changing):
    with self.assertRaisesRegex(ValueError,'inputs/source changed'):
     relaunch.prepare(*paths,out/'publication',out/'future')
   self.assertFalse((out/'publication').exists());self.assertFalse((out/'future').exists())

class FakeProcess:
 pid=987654321
 returncode=0
 def poll(self):return self.returncode
 def wait(self,timeout=None):return self.returncode

class MonitorControls(unittest.TestCase):
 def monitor(self,**overrides):
  with tempfile.TemporaryDirectory()as d:
   values=dict(Popen=lambda *a,**k:FakeProcess(),group_rss=lambda p:1000,
    disk=lambda p:type('D',(),{'free':2000*1024**2})(),size=lambda p:10,kill=lambda *a:None)
   values.update(overrides)
   with patch.object(runner.subprocess,'Popen',values['Popen']),patch.object(runner,'group_rss',values['group_rss']),\
    patch.object(runner.shutil,'disk_usage',values['disk']),patch.object(runner,'output_size',values['size']),\
    patch.object(runner.os,'killpg',values['kill'])as kill:
    return runner.monitor(['NOT-EXECUTED'],Path(d),{})
 def test_complete_and_reaped(self):
  calls=[];r=self.monitor(kill=lambda *a:calls.append(a))
  self.assertEqual(r['returncode'],0);self.assertIsNone(r['forced_stop']);self.assertEqual([x[1]for x in calls],[signal.SIGTERM,signal.SIGKILL])
 def test_monitor_oserror_cleans_group(self):
  calls=[]
  def fail(p):raise OSError('host stat failure')
  with self.assertRaises(OSError):self.monitor(disk=fail,kill=lambda *a:calls.append(a))
  self.assertEqual([x[1]for x in calls],[signal.SIGTERM,signal.SIGKILL])
 def test_keyboard_interrupt_cleans_group(self):
  calls=[]
  def fail(p):raise KeyboardInterrupt()
  with self.assertRaises(KeyboardInterrupt):self.monitor(group_rss=fail,kill=lambda *a:calls.append(a))
  self.assertEqual([x[1]for x in calls],[signal.SIGTERM,signal.SIGKILL])
 def test_resource_failures(self):
  for kwargs,reason in [({'group_rss':lambda p:769*1024},'process group RSS bound'),
    ({'disk':lambda p:type('D',(),{'free':1049*1024**2})()},'remaining disk bound'),
    ({'size':lambda p:129*1024**2},'output byte bound')]:
   self.assertEqual(self.monitor(**kwargs)['forced_stop'],reason)
 def test_timeout_cleanup_escalates(self):
  class Hung(FakeProcess):
   calls=0
   def wait(self,timeout=None):
    self.calls+=1
    if self.calls==1:raise subprocess.TimeoutExpired('host fake',3)
    return 0
  calls=[]
  with patch.object(runner.os,'killpg',lambda *a:calls.append(a)):runner.stop_group(Hung())
  self.assertEqual([x[1]for x in calls],[signal.SIGTERM,signal.SIGKILL])
 def test_cleanup_wait_interruption_still_kills_and_reaps(self):
  for failure in (KeyboardInterrupt('cleanup interrupted'),OSError('wait failed')):
   calls=[]
   class Interrupted(FakeProcess):
    waits=0
    def wait(self,timeout=None):
     self.waits+=1
     if self.waits==1:raise failure
     return 0
   process=Interrupted()
   with patch.object(runner.os,'killpg',lambda *a:calls.append(a)):
    with self.assertRaisesRegex(RuntimeError,'cleanup failed'):runner.stop_group(process)
   self.assertEqual([x[1]for x in calls],[signal.SIGTERM,signal.SIGKILL]);self.assertEqual(process.waits,2)
 def test_cleanup_TERM_error_still_kills_and_reaps(self):
  for failure in (KeyboardInterrupt('TERM interrupted'),PermissionError('TERM denied')):
   calls=[];process=FakeProcess();waits=[]
   def kill(pid,sig):
    calls.append((pid,sig))
    if sig==signal.SIGTERM:raise failure
   with patch.object(runner.os,'killpg',side_effect=kill),patch.object(process,'wait',side_effect=lambda timeout=None:waits.append(timeout)):
    with self.assertRaisesRegex(RuntimeError,'cleanup failed'):runner.stop_group(process)
   self.assertEqual([x[1]for x in calls],[signal.SIGTERM,signal.SIGKILL]);self.assertEqual(waits,[3,3])
 def test_cleanup_KILL_error_still_attempts_final_wait(self):
  calls=[];waits=[];process=FakeProcess()
  def kill(pid,sig):
   calls.append((pid,sig))
   if sig==signal.SIGKILL:raise PermissionError('KILL denied')
  with patch.object(runner.os,'killpg',side_effect=kill),patch.object(process,'wait',side_effect=lambda timeout=None:waits.append(timeout)):
   with self.assertRaisesRegex(RuntimeError,'cleanup failed'):runner.stop_group(process)
  self.assertEqual([x[1]for x in calls],[signal.SIGTERM,signal.SIGKILL]);self.assertEqual(waits,[3,3])
 def test_cleanup_final_wait_timeout_is_failure(self):
  calls=[];process=FakeProcess()
  with patch.object(runner.os,'killpg',lambda *a:calls.append(a)),\
   patch.object(process,'wait',side_effect=[0,subprocess.TimeoutExpired('host fake',3)])as waiting:
   with self.assertRaisesRegex(RuntimeError,'cleanup failed'):runner.stop_group(process)
  self.assertEqual([x[1]for x in calls],[signal.SIGTERM,signal.SIGKILL]);self.assertEqual(waiting.call_count,2)
 def test_failed_spawn_does_not_invent_process(self):
  def fail(*a,**k):raise OSError('fake spawn')
  calls=[]
  with self.assertRaises(OSError):self.monitor(Popen=fail,kill=lambda *a:calls.append(a))
  self.assertEqual(calls,[])
 def test_wall_clock_bound(self):
  with patch.object(runner.time,'monotonic',side_effect=[0,391,392]):
   self.assertEqual(self.monitor()['forced_stop'],'external wall bound')

@unittest.skipUnless(os.environ.get('SI34_RETURN_FIXTURES')=='1','requires pinned recovered host evidence')
class RecoveredEvidence(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.ctx=c.context();cls.recipe,_=inv.ec_profile()
  cls.native=c.WORK/inv.BASE_NATIVE;cls.reference=c.read(cls.native)
  cls.before,cls.proof=inv.baseline(cls.ctx)
 def test_real_baseline_complete(self):
  self.assertEqual(len(self.before),357);self.assertEqual(sum(not x['attr']&16 for x in self.before),70)
  self.assertFalse(self.proof['historical_baseline_equal']);self.assertFalse(self.proof['baseline_verdict_rewritten'])
 def test_original119a_still_rejects_ec552(self):
  with self.assertRaisesRegex(ValueError,'unqualified raw/model identity'):
   inv.legacy119a(self.ctx,self.native,c.checked(self.proof['baseline_endpoint']))
 def test_native_source_omission_rejected(self):
  r=copy.deepcopy(self.reference);r['source_pins'].pop()
  with self.assertRaisesRegex(ValueError,'complete original native source'):
   inv.native_artifacts(r,self.native.parent,self.reference,self.recipe)
 def test_native_model_substitution_rejected(self):
  r=copy.deepcopy(self.reference);r['source_pins'][-2]['sha256']=c.LIVE_MODEL
  with self.assertRaises(ValueError):inv.native_artifacts(r,self.native.parent,self.reference,self.recipe)
 def test_native_command_resume_injection_rejected(self):
  r=copy.deepcopy(self.reference);r['command']+=['--resume','fake.snp']
  with self.assertRaisesRegex(ValueError,'actual model command'):
   inv.native_artifacts(r,self.native.parent,self.reference,self.recipe)
 def test_native_private_restore_omission_rejected(self):
  r=copy.deepcopy(self.reference);r['private_RAM_restorations'].pop()
  with self.assertRaisesRegex(ValueError,'restoration set'):
   inv.native_artifacts(r,self.native.parent,self.reference,self.recipe)
 def test_native_summary_substitution_rejected(self):
  r=copy.deepcopy(self.reference);r['summary']['unsupported_accesses']=1
  with self.assertRaisesRegex(ValueError,'summary output'):
   inv.native_artifacts(r,self.native.parent,self.reference,self.recipe)
 def test_native_ram_substitution_rejected(self):
  r=copy.deepcopy(self.reference);r['probe_report_words'][2]=1
  with self.assertRaisesRegex(ValueError,'report RAM'):
   inv.native_artifacts(r,self.native.parent,self.reference,self.recipe)
 def test_actual_trace_and_replaced_event_negatives(self):
  self.assertTrue(inv.native_trace(self.reference,self.native.parent,self.reference)['configuration_exact'])
  original=[json.loads(x)for x in (self.native.parent/'trace.jsonl').read_text().splitlines()]
  with tempfile.TemporaryDirectory()as d:
   out=Path(d);variants=[]
   bad=copy.deepcopy(original);bad[0]['initial_state']='snapshot-resume';variants.append(bad)
   bad=copy.deepcopy(original);bad.append(dict(kind='machine-reset',step=1));variants.append(bad)
   bad=copy.deepcopy(original);bad.pop();variants.append(bad)
   bad=copy.deepcopy(original);next(x for x in bad if x['kind']=='pc-watch')['pc']=0;variants.append(bad)
   for bad in variants:
    (out/'trace.jsonl').write_text(''.join(json.dumps(x)+'\n'for x in bad))
    with self.assertRaises(ValueError):inv.native_trace(self.reference,out,self.reference)
  r=copy.deepcopy(self.reference);r['summary']['machine_resets']=1
  with self.assertRaises(ValueError):inv.native_trace(r,self.native.parent,self.reference)
 def test_strict_audit_real_and_mutation_negatives(self):
  src=self.native.parent;self.assertTrue(audit.audit(src/'nand.jsonl',src/'nand.delta')['complete'])
  original=c.read(src/'summary.json')
  rows=[json.loads(x)for x in (src/'nand.jsonl').read_text().splitlines()]
  with tempfile.TemporaryDirectory()as d:
   a=Path(d)/'audit';delta=Path(d)/'delta';delta.write_bytes((src/'nand.delta').read_bytes())
   variants=[rows[:-1],rows+[rows[-1]],rows[:2]+[dict(kind='mutation-committed')]+rows[2:],rows[:2]+[dict(kind='mutation-commit')]+rows[2:]]
   wrong=copy.deepcopy(rows);wrong[1]['seq']=2;variants.append(wrong)
   wrong=copy.deepcopy(rows);wrong[-2]['observed_hooks']=1;variants.append(wrong)
   for value in variants:
    a.write_text(''.join(json.dumps(x)+'\n'for x in value))
    with self.assertRaises(ValueError):audit.audit(a,delta)
   a.write_text((src/'nand.jsonl').read_text())
   for value in (b'',b'PNDELTA1'+struct.pack('<4I',2112,65536,6,1),(src/'nand.delta').read_bytes()+b'x'):
    delta.write_bytes(value)
    with self.assertRaises(ValueError):audit.audit(a,delta)
 def expected_rows(self):
  rows=copy.deepcopy(self.before);build=c.read(c.checked(self.ctx[1]['build']))
  refs={'A:\\documents\\payload.pncz.tns':build['paired_payload'],
   'A:\\documents\\si34-live-v2.tns':next(x for x in build['artifacts']if x['path'].endswith('/launcher-live-vfs-experimental.tns'))}
  for row in rows:
   if row['path']in refs:row.update({k:refs[row['path']][k]for k in ('bytes','sha256')})
   if row['path']=='A:\\phoe-os.pnsc':row['sha256']='a'*64
  return rows
 def test_actual_expected_replacements_and_container_change(self):
  proof,name=relaunch.compare_files(self.ctx,self.before,self.expected_rows())
  self.assertTrue(proof['all_user_and_other_outer_files_unchanged']);self.assertEqual(name,'A:\\phoe-os.previous.pnsc.tns')
 def test_user_and_backup_and_unexpected_changes_rejected(self):
  good=self.expected_rows()
  mutations=[]
  for path,key,value in [('A:\\phoe-os.previous.pnsc.tns','sha256','0'*64),('A:\\phoe-os.pnsc','bytes',16799745),
   ('A:\\documents\\payload.pncz.tns','sha256','0'*64),('A:\\documents\\si34-live-v2.tns','attr',99)]:
   bad=copy.deepcopy(good);next(x for x in bad if x['path']==path)[key]=value;mutations.append(bad)
  bad=copy.deepcopy(good);next(x for x in bad if not x['attr']&16 and x['path']not in
   ('A:\\phoe-os.pnsc','A:\\phoe-os.previous.pnsc.tns','A:\\documents\\payload.pncz.tns','A:\\documents\\si34-live-v2.tns'))['sha256']='0'*64;mutations.append(bad)
  mutations.extend([good[:-1],good+[dict(path='A:\\unexpected.bin',attr=0,bytes=0,sha256='0'*64)],good+[good[0]]])
  for bad in mutations:
   with self.assertRaises(ValueError):relaunch.compare_files(self.ctx,self.before,bad)

if __name__=='__main__':unittest.main()
