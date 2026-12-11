"""Pure host finalization and independent UI contracts; never copies full NAND."""
import copy,json,os,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from cx64_frozen_probe import c,verify_frozen
import cx64_upload_finalization as f
import finalize_cx64_probe_upload as finish
import execute_cx64_probe_ui as ui
from cx64_resume_lifecycle import audit

class FrozenAndUIContracts(unittest.TestCase):
    def test_exact_import_paths_and_bytes(self):
        specs=verify_frozen();self.assertEqual(len(specs),9)
        self.assertTrue(all('/phoe-cx-adapt/tools/' in s['path'] for s in specs))
    def test_legacy_result_not_an_independent_parent(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp=Path(tmp);fp=tmp/'independent.json';fp.write_text('{}')
            for schema in ('cx64-public-probe-result/1','cx64-controlled-cold-result/1','cx64-independent-probe-UI-result/1'):
                p=tmp/'legacy.json';p.write_text(json.dumps(dict(schema=schema,model_segment_accepted=False)))
                with self.subTest(schema=schema),self.assertRaises(ValueError):ui.parent_state(c.pin(p),fp,{})
    def test_wrong_finalization_schema_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'record.json';p.write_text(json.dumps(dict(schema='cx64-public-probe-result/1')))
            with self.assertRaises(ValueError):f.validate_record(p)
    def test_UI_shape_never_contains_USB(self):
        roles=dict(model=dict(path='/model'),boot1=dict(path='/boot1'),fixed_time=dict(path='/clock'))
        argv,env=c.shape('ui',roles,dict(snapshot=dict(path='/real-snp')),Path('/new'),1000,
            dict(keys=[[10,1,2,1],[20,1,2,0]],touches=[],frames=[30]))
        for item in ('--send-file','--get-file','--stop-after-usb','--boot1','--flash','--entry'):
            self.assertNotIn(item,argv)
        self.assertEqual(env['PN_NAND_READONLY'],'1')
    def test_actual_UI_review_required(self):
        with self.assertRaises(ValueError):c.ui_review(None,{},'ui',1000,dict(keys=[],touches=[],frames=[]))
    def test_new_UI_request_does_not_accept_old_schema(self):
        with self.assertRaises(ValueError):ui.validate_request(dict(schema='cx64-public-probe-request/1'))

@unittest.skipUnless(os.getenv('CX64_FIXTURE_ROOT'),'exact private ended-upload fixture required')
class ActualEndedUpload(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=Path(os.environ['CX64_FIXTURE_ROOT']);cls.d=cls.root/'cx64-probe-upload-request-r1/execution'
        cls.paths=[cls.d/'RESULT.json',cls.root/'CX64-PROBE-UPLOAD-r1-POSTOBSERVATION.json',
                   cls.root/'CX64-PROBE-UPLOAD-r1-RESUME-DECODER-TESTS.json']
        cls.before=[c.pin(p) for p in [*cls.paths,cls.d/'media.owned.raw',cls.d/'final.snp']]
        cls.proof=f.original(*cls.paths)
    def test_actual_ended_upload_proof_preserves_false_and_handles(self):
        p=self.proof
        self.assertEqual(p['original_acceptance'],dict(model_segment_accepted=False,paired_state=None))
        v=p['independent_observation']['stock_observation']['VFS']
        self.assertEqual((v['VFS_active_file_count'],v['REL_handles']['active_count']),(1,1))
        self.assertEqual(p['independent_observation']['decoded_audit']['commits'],14)
        self.assertEqual(p['independent_observation']['decoded_audit']['CP15_pre_effect_hooks'],66034)
        self.assertNotEqual(p['state']['original_unmaterialized_base']['sha256'],p['state']['target_sha256'])
        self.assertEqual([c.pin(x['path']) for x in self.before],self.before)
    def test_actual_prepare_and_exact_sources(self):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            q=f.prepare(*self.paths,Path(tmp)/'request')
            self.assertEqual(f.validate_request(q),q)
            for key in ('source_pins','frozen_helpers'):
                bad=copy.deepcopy(q);bad[key].pop()
                with self.subTest(key=key),self.assertRaises(ValueError):f.validate_request(bad)
            self.assertFalse(Path(q['future_output']).exists())
    def test_serialized_media_path_cannot_be_substituted(self):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            q=f.prepare(*self.paths,Path(tmp)/'request');q['proof']['state']['serialized_media_path']='/fake/new-target.raw'
            with self.assertRaises(ValueError):f.validate_request(q)
    def test_original_failure_cannot_be_relabelled_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'RESULT.json';r=json.loads(self.paths[0].read_text());r['model_segment_accepted']=True
            p.write_text(json.dumps(r))
            with self.assertRaises(ValueError):f.original(p,*self.paths[1:])
    def test_preexisting_finalizer_output_is_zero_write(self):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            q=f.prepare(*self.paths,Path(tmp)/'request');out=Path(q['future_output']);out.mkdir(parents=True)
            foreign=out/'foreign.txt';foreign.write_bytes(b'unowned existing data');before=c.pin(foreign)
            request=Path(q['output'])/'REQUEST.json';request.write_text(json.dumps(q))
            result=finish.finalize(request,q)
            self.assertEqual(result['status'],'NOT_FINALIZED');self.assertIsNone(result['failure'])
            self.assertEqual(c.pin(foreign),before);self.assertEqual(list(out.iterdir()),[foreign])
    def test_strict_lifecycle_and_fourteen_real_audit_mutations(self):
        path=self.d/'nand.jsonl';rows=[json.loads(x) for x in path.read_text().splitlines()]
        delta=json.loads(self.paths[0].read_text())['delta'];good=audit(path,delta)
        self.assertEqual(good['intents'],14)
        mutations=[]
        for key,value in [('pc_raw',1),('state',112),('row',1),('column',1),('dirty_blocks',1),('value',1),('seq',3),
                          ('pending_address_bytes_observed_on_previous_cx_write',1)]:
            mutations.append((key,lambda x,key=key,value=value:x[2].update({key:value})))
        mutations += [('large marker',lambda x:x[3].update(value=0)),('late teardown',lambda x:x.append(copy.deepcopy(x[2]))),
            ('missing teardown',lambda x:x.pop(2)),('missing commit',lambda x:x.pop(next(i for i,v in enumerate(x) if v['kind']=='mutation-committed'))),
            ('incomplete coverage',lambda x:x[-1].update(complete=False)),
            ('CP15 count',lambda x:next(v for v in x if v['kind']=='cp15-run-coverage').update(observed_hooks=1))]
        for name,change in mutations:
            rows2=copy.deepcopy(rows);change(rows2)
            with tempfile.TemporaryDirectory() as tmp:
                p=Path(tmp)/'audit.jsonl';p.write_text(''.join(json.dumps(v)+'\n' for v in rows2))
                with self.subTest(name=name),self.assertRaises(ValueError):audit(p,delta)
        self.assertEqual(len(mutations),14)

if __name__=='__main__':unittest.main()
