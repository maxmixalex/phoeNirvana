"""Host-only role/argument negatives for native31 paired UI continuation."""
from pathlib import Path
import copy,json,sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import test_si2_nested_contract as fixtures
import si2_nested_contract as c
import si2_nested_resume as r

class ResumeTests(unittest.TestCase):
 def setUp(self):self.f=fixtures.ContractTests();self.f.setUp()
 def tearDown(self):self.f.tearDown()
 def pair(self,explicit_wrong_nand=False):
  f=self.f;cp,rp,snap,rt,inv,report=f.pair()
  paths={name:f.file(name,name.encode())for name in ['binary','nand','boot1','fixed_time','payload']};paths['runtime']=rt
  cfg={name:str(path)for name,path in paths.items()if name!='payload'}
  invocation=json.loads(inv.read_text());invocation['inputs'] += [c.pin(p)for p in paths.values()]
  invocation['argv']=[str(paths['binary']),'--snapshot-in','old.snp','--snapshot-out',str(f.r/'final.snp'),'--max-guest-us','20','--max-wall-seconds','90','--frame-dir',str(f.r),'--payload',str(paths['payload']),'--key-at-us','1','0','0','1','--touch-at-us','1','0','0','0','0','--frame-at-us','1']
  if explicit_wrong_nand:invocation['argv']+=['--nand',str(paths['boot1'])]
  invocation['environment']={'PN_NAND_READONLY':'1','PN_AUDIT_SNAPSHOT_FLASH':str(paths['nand']),'PN_AUDIT_SNAPSHOT_BOOT1':str(paths['boot1']),'LD_PRELOAD':str(paths['fixed_time'])}
  inv.write_text(json.dumps(invocation));report['invocation']=c.pin(inv);rp.write_text(json.dumps(report))
  ready=f.save('ready',c.accepted_manifest(cp,rp,snap,rt,inv))
  return cfg,ready
 def test_accepted_pair_and_exact_roles_pass(self):
  cfg,path=self.pair();ready,inv,roles=r.preflight_resume(cfg,path)
  self.assertEqual(roles['snapshot'],ready['acceptance']['snapshot']);self.assertEqual(roles['outer'],ready['outer']);self.assertEqual(ready['logical_generation'],2)
 def test_each_changed_config_role_rejected(self):
  cfg,path=self.pair();wrong=self.f.file('wrong',b'wrong')
  for name in ['binary','runtime','nand','boot1','fixed_time']:
   x=copy.deepcopy(cfg);x[name]=str(wrong)
   with self.subTest(role=name),self.assertRaises(ValueError):r.preflight_resume(x,path)
 def test_explicit_argv_media_mismatch_rejected(self):
  cfg,path=self.pair(explicit_wrong_nand=True)
  with self.assertRaises(ValueError):r.preflight_resume(cfg,path)
 def test_output_and_snapshot_roles_not_confused_or_payload_reloaded(self):
  cfg,path=self.pair();ready,inv,roles=r.preflight_resume(cfg,path)
  out=self.f.r/'child';args=r.make_argv(inv,ready,out,5,90,[(500000,0,1,1),(590000,0,1,0)],[2],[])
  self.assertNotIn('--payload',args);self.assertNotIn('--touch-at-us',args);self.assertNotIn('--key',args)
  self.assertEqual(args[args.index('--snapshot-in')+1],roles['snapshot']['path'])
  self.assertEqual(args[args.index('--snapshot-out')+1],str(out/'final.snp'))
  self.assertEqual(args.count('--key-at-us'),2);self.assertEqual(args.count('--frame-at-us'),1)
  self.assertEqual(args[args.index('--key-at-us')+1:args.index('--key-at-us')+5],['500000','0','1','1'])
  self.assertEqual(args[args.index('--frame-dir')+1],str(out))
  self.assertEqual(args[0],roles['binary']['path'])
 def test_inputs_inside_parent_output_directory_are_not_rewritten(self):
  cfg,path=self.pair();ready,inv,roles=r.preflight_resume(cfg,path)
  inv['argv'] += ['--nand',roles['nand']['path'],'--bootrom',roles['boot1']['path']]
  args=r.make_argv(inv,ready,self.f.r/'child',2,90,[],[],[])
  for flag,role in [('--nand','nand'),('--bootrom','boot1')]:self.assertEqual(args[args.index(flag)+1],roles[role]['path'])
  self.assertEqual(args[0],roles['binary']['path'])
 def test_cold_output_rewrite_keeps_all_actual_input_roles(self):
  cfg,path=self.pair();ready,inv,roles=r.preflight_resume(cfg,path)
  inv['argv'] += ['--nand',roles['nand']['path'],'--bootrom',roles['boot1']['path']]
  args=r.rewrite_outputs(inv['argv'],self.f.r/'child')
  self.assertEqual(args[0],inv['argv'][0])
  for flag in ['--snapshot-in','--payload','--nand','--bootrom']:
   self.assertEqual(args[args.index(flag)+1],inv['argv'][inv['argv'].index(flag)+1])
 def test_prelaunch_pin_rejects_midrun_invocation_replacement_and_deletion(self):
  cfg,path=self.pair();ready,inv,roles=r.preflight_resume(cfg,path)
  p=Path(ready['acceptance']['invocation']['path']);captured=c.pin(p)
  self.assertTrue(r.pins_unchanged([captured]))
  p.write_text(json.dumps(dict(inv,argv=['changed-command'])))
  self.assertFalse(r.pins_unchanged([captured]))
  with self.assertRaises(ValueError):c.load_ready(path)
  p.unlink();self.assertFalse(r.pins_unchanged([captured]))

if __name__=='__main__':unittest.main()
