"""Host-only CX contract tests; metadata fixtures never claim guest execution."""
import copy
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import cx64_probe_contract as c
import cx64_probe_evidence as ev
import execute_cx64_probe as runner

class ShapeTests(unittest.TestCase):
    def setUp(self):
        self.roles=dict(model=dict(path='/model'),probe=dict(path='/probe',bytes=1431,sha256=c.PROBE_SHA),
                        boot1=dict(path='/boot1'),fixed_time=dict(path='/time'))
        self.pair=dict(snapshot=dict(path='/snapshot'))
        self.events=dict(keys=[],touches=[],frames=[])
    def test_exact_upload_shape(self):
        argv,env=c.shape('upload',self.roles,self.pair,Path('/new'),90000000,self.events)
        self.assertEqual(argv[-6:],['--send-file','/probe',c.REMOTE,'--get-file',c.REMOTE,'/new/probe.readback.tns'])
    def test_ui_has_only_bounded_normal_events(self):
        events=dict(keys=[[10,0,1,1],[20,0,1,0]],touches=[[30,.5,.25,1,1],[40,.5,.25,0,0]],frames=[50])
        argv,env=c.shape('ui',self.roles,self.pair,Path('/new'),100,events)
        self.assertNotIn('--send-file',argv);self.assertNotIn('--get-file',argv)
        self.assertNotIn('--entry',argv);self.assertNotIn('--boot1',argv)
        self.assertEqual(env['PN_AUDIT_SNAPSHOT_FLASH'],'/new/media.owned.raw')
    def test_upload_rejects_UI_actions(self):
        with self.assertRaises(ValueError):c.shape('upload',self.roles,self.pair,Path('/new'),90000000,dict(keys=[[0,1,1,1]],touches=[],frames=[]))
    def test_upload_rejects_different_binary(self):
        self.roles['probe']['sha256']='0'*64
        with self.assertRaises(ValueError):c.shape('upload',self.roles,self.pair,Path('/new'),90000000,self.events)
    def test_event_negative_boundaries(self):
        bad=[dict(keys=[[1,8,0,1]],touches=[],frames=[]),dict(keys=[[1,0,11,1]],touches=[],frames=[]),
             dict(keys=[[100,0,0,1]],touches=[],frames=[]),dict(keys=[[1,0,0,2]],touches=[],frames=[]),
             dict(keys=[],touches=[[1,float('nan'),0,1,0]],frames=[]),
             dict(keys=[],touches=[[1,0,2,1,0]],frames=[]),dict(keys=[],touches=[],frames=[1,1]),
             dict(keys=[[i,0,0,0] for i in range(65)],touches=[],frames=[])]
        for events in bad:
            with self.subTest(events=events),self.assertRaises(ValueError):c.events_checked(events,100)
    def test_time_and_unknown_event_fields_rejected(self):
        for t in (0,90000001,True):
            with self.subTest(t=t),self.assertRaises(ValueError):c.events_checked(self.events,t)
        with self.assertRaises(ValueError):c.events_checked({**self.events,'pc':0},100)

class AuditTests(unittest.TestCase):
    def fixture(self):
        return [dict(kind='audit-start',schema='cx64-nand-audit/1-mva-runs'),
            dict(kind='snapshot-resume-begin',seq=1),
            dict(kind='summary',program_attempts=0,erase_attempts=0,dirty_blocks=0),
            dict(kind='cp15-run-coverage',pending_hooks=0,run_records=0,compressed_hooks=0,observed_hooks=0),
            dict(kind='delta-export-complete',dirty_blocks=0,raw_block_bytes=135168),
            dict(kind='audit-coverage',complete=True,overflow=False,maximum_sites_per_map=65536)]
    def observe(self,rows):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'synthetic.jsonl';p.write_text(''.join(json.dumps(x)+'\n' for x in rows))
            return ev.audit(p,dict(dirty_blocks=[]))
    def test_synthetic_resume_contract(self):
        self.assertEqual(self.observe(self.fixture())['actual_snapshot_resume_events'],1)
    def test_no_resume_is_rejected(self):
        rows=self.fixture();rows.pop(1)
        with self.assertRaises(ValueError):self.observe(rows)
    def test_duplicate_resume_is_rejected(self):
        rows=self.fixture();rows.insert(2,dict(kind='snapshot-resume-begin',seq=2))
        with self.assertRaises(ValueError):self.observe(rows)
    def test_incomplete_audit_rejected(self):
        rows=self.fixture();rows[-1]['complete']=False
        with self.assertRaises(ValueError):self.observe(rows)
    def test_CP15_accounting_rejected(self):
        rows=self.fixture();rows[3]['observed_hooks']=1
        with self.assertRaises(ValueError):self.observe(rows)

@unittest.skipUnless(os.getenv('CX64_FIXTURE_ROOT'),'private exact CX fixture required')
class ActualAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=Path(os.environ['CX64_FIXTURE_ROOT'])
        cls.paths=[cls.root/'cx64-cold-executor-request-r2/execution/RESULT.json',cls.root/'CX64-COLD-ROOT-REVIEW.json',
                   cls.root/'CX64-COLD-INDEPENDENT-MEDIA-VERIFICATION.json',cls.root/'cx64-readonly-probe-r4/BUILD.json']
        cls.before=[c.pin(p) for p in cls.paths]
        cls.a=c.make_admission(*cls.paths)
    def test_real_cold_scope_stays_separate(self):
        self.assertIsNone(self.a['cold_original_accepted_pair'])
        self.assertFalse(self.a['original_cold_snapshot_actually_resumed'])
        self.assertFalse(self.a['SDK_semantics_qualified'])
        self.assertEqual(self.a['stock_observation']['VFS']['VFS_active_file_count'],0)
        self.assertEqual([c.pin(p) for p in self.paths],self.before)
    def test_actual_request_and_metadata_mutations(self):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            tmp=Path(tmp);ad=tmp/'ADMISSION.json';cold=__import__('execute_cx64_cold');cold.write_new(ad,self.a)
            req=runner.make_request(ad,self.paths[0],'upload',tmp/'request',a=self.a)
            self.assertEqual(runner.validate_request(req,self.a),req)
            mutations=[('extra CPU input',lambda q:q['argv'].extend(['--entry','0'])),
                ('extra UI during PUT',lambda q:q['argv'].extend(['--key-at-us','1','1','1','1'])),
                ('wrong preload',lambda q:q['environment'].update(LD_PRELOAD='/wrong')),
                ('larger budget',lambda q:q.update(guest_us=90000001)),
                ('drop source',lambda q:q['source_pins'].pop()),
                ('wrong model pin',lambda q:q['roles']['model'].update(sha256='0'*64)),
                ('wrong probe pin',lambda q:q['roles']['probe'].update(sha256='0'*64)),
                ('borrowed parent pair',lambda q:q['parent_pair']['NAND'].update(sha256='0'*64)),
                ('missing marker',lambda q:q.update(schema='ordinary-result/1'))]
            for name,change in mutations:
                bad=copy.deepcopy(req);change(bad)
                with self.subTest(name=name),self.assertRaises(ValueError):runner.validate_request(bad,self.a)
            with self.assertRaises(ValueError):runner.make_request(ad,self.paths[0],'ui',tmp/'ui',a=self.a)
            self.assertFalse((tmp/'request/execution').exists())
    def test_existing_output_is_never_owned_or_written(self):
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            tmp=Path(tmp);ad=tmp/'ADMISSION.json';cold=__import__('execute_cx64_cold');cold.write_new(ad,self.a)
            req=runner.make_request(ad,self.paths[0],'upload',tmp/'request',a=self.a)
            out=Path(req['future_output']);out.mkdir(parents=True)
            foreign=out/'foreign.txt';foreign.write_bytes(b'preexisting foreign data')
            before=c.pin(foreign);request=tmp/'request/REQUEST.json';cold.write_new(request,req)
            result=runner.execute(request,req)
            self.assertFalse(result['owned_output_created']);self.assertFalse(result['model_segment_accepted'])
            self.assertEqual(c.pin(foreign),before);self.assertFalse((out/'RESULT.json').exists())
            self.assertEqual(list(out.iterdir()),[foreign])
    def test_wrong_cold_result_not_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'RESULT.json';r=json.loads(self.paths[0].read_text());r['model_segment_accepted']=True
            path.write_text(json.dumps(r))
            with self.assertRaises(ValueError):c.make_admission(path,*self.paths[1:])


class UIReviewTests(unittest.TestCase):
    def test_UI_requires_direct_review(self):
        with self.assertRaises(ValueError):c.ui_review(None,{},'ui',100,dict(keys=[],touches=[],frames=[]))
    def test_review_binds_parent_target_events(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);frame=d/'frame.ppm';frame.write_bytes(b'host test fixture')
            parent=d/'result.json';parent.write_text(json.dumps(dict(endpoint_evidence={'final.ppm':c.pin(frame)})))
            pp=c.pin(parent);events=dict(keys=[[10,0,1,1],[20,0,1,0]],touches=[],frames=[])
            good=dict(schema='cx64-public-probe-UI-review/1',reviewer='root',parent=pp,source_frame=c.pin(frame),
                direct_frame_observed=True,target_remote=c.REMOTE,purpose='navigate-to-probe',events=events,
                guest_us=100,observed_parent_UI='Synthetic metadata fixture, never a real UI observation.',
                no_install_or_delete_or_other_program=True)
            review=d/'review.json';review.write_text(json.dumps(good))
            self.assertEqual(c.ui_review(review,pp,'ui',100,events),c.pin(review))
            for key,value in [('target_remote','/other.tns'),('direct_frame_observed',False),
                              ('purpose','delete'),('guest_us',101),('no_install_or_delete_or_other_program',False)]:
                bad=copy.deepcopy(good);bad[key]=value;review.write_text(json.dumps(bad))
                with self.subTest(key=key),self.assertRaises(ValueError):c.ui_review(review,pp,'ui',100,events)

class FrameTests(unittest.TestCase):
    def fixture(self,d):
        (d/'frames').mkdir();row=dict(kind='observed-frame',index=0,requested_ns=1000,applied_ns=1010,step=10)
        (d/'trace.jsonl').write_text(json.dumps(row)+'\n');(d/'summary.json').write_text(json.dumps(dict(guest_elapsed_ns=2000)))
        frame=d/'frames/frame-000.ppm';frame.write_bytes(b'P6\n320 240\n255\n'+bytes(230400))
        metadata=dict(schema='phoeNirvana-continuous-observation-v1',model='cx',checkpoint=False,
            requested_ns=1000,applied_ns=1010,guest_elapsed_ns=1010,instructions=10,ram_mib=64,sram_bytes=0x20000,
            unsupported_accesses=0,halted_exception=-1,fault_state=dict(address=0),machine_resets=0)
        frame.with_suffix('.json').write_text(json.dumps(metadata))
    def test_complete_frame_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);self.fixture(d);self.assertEqual(len(ev.frames(d,[1])['frames']),2)
    def test_missing_and_extra_frames_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);self.fixture(d)
            with self.assertRaises(ValueError):ev.frames(d,[1,2])
            (d/'frames/extra.ppm').write_bytes(b'bad')
            with self.assertRaises(ValueError):ev.frames(d,[1])
    def test_mismatched_frame_time_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d);self.fixture(d)
            with self.assertRaises(ValueError):ev.frames(d,[2])

if __name__=='__main__':unittest.main()
