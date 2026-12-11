"""Executor boundary controls; no model invocation or invented actual acceptance."""
import copy
import json
import os
from pathlib import Path
import sys
import time
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import execute_host_installed_ui as subject


class Boundaries(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def test_review_binds_exact_request_source_future_and_scope(self):
        pin=dict(path='/request',bytes=2,sha256='a'*64)
        sources=[dict(path='/source',bytes=3,sha256='b'*64)]
        request=dict(future=dict(root='/future'),UI=dict(seconds=5))
        review=dict(schema=subject.REVIEW_SCHEMA,request=pin,executor_sources=sources,
            future=request['future'],guest_seconds=5,execution_authorized=True,
            physical_execution_allowed=False,scope='one foreground ordinary UI model segment')
        subject.review_gate(review,pin,request,sources)
        for key,value in [('guest_seconds',True),('guest_seconds',6),('execution_authorized',False),
                          ('physical_execution_allowed',True),('scope','any future execution'),
                          ('request',dict(pin,sha256='c'*64)),('executor_sources',[])]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                subject.review_gate(dict(review,**{key:value}),pin,request,sources)
    def test_old_or_partial_request_never_copies(self):
        r=self.base/'request';v=self.base/'review';r.write_text('{}');v.write_text('{}')
        with patch.object(subject,'copy_owned') as copy_child:
            with self.assertRaises((KeyError,ValueError)):
                subject.execute_body(r,v,None,None,{})
        copy_child.assert_not_called();self.assertEqual({x.name for x in self.base.iterdir()},{'request','review'})
    def test_independent_readonly_copy_and_exclusive_output(self):
        p=self.base/'parent';p.write_bytes(b'exact-parent-16!');p.chmod(0o444);original=subject.outputs.pin(p)
        child=self.base/'child'
        with patch.object(subject.planner,'NAND_BYTES',len(p.read_bytes())):
            row=subject.copy_owned(original,child)
            with self.assertRaises(ValueError):subject.copy_owned(original,child)
        self.assertEqual(row['sha256'],original['sha256']);self.assertNotEqual(row['stat']['st_ino'],original['stat']['st_ino'])
        self.assertEqual(row['stat']['st_mode']&0o777,0o444)
        self.assertEqual(subject.outputs.pin(p),original)
    def test_copy_failure_retains_owned_partial(self):
        p=self.base/'parent';p.write_bytes(bytes(16));p.chmod(0o444);original=subject.outputs.pin(p);child=self.base/'child'
        with patch.object(subject.planner,'NAND_BYTES',16),patch.object(subject.os,'write',return_value=0):
            with self.assertRaisesRegex(ValueError,'short child copy'):subject.copy_owned(original,child)
        self.assertTrue(child.is_file());self.assertEqual(subject.outputs.pin(p),original)
    def owned_state(self):
        root=self.base/'run';root.mkdir();segment=root/'segment';segment.mkdir()
        return dict(root=root,segment=segment,root_identity=(root.stat().st_dev,root.stat().st_ino),
                    segment_identity=(segment.stat().st_dev,segment.stat().st_ino),request={'path':'/request'})
    def test_failure_keeps_child_and_cannot_retry(self):
        state=self.owned_state();(state['root']/'child').write_bytes(b'partial')
        subject.record_failure(state,RuntimeError('deliberate host control'),subject.owned.Deadline())
        rec=json.loads((state['segment']/'FAILURE.json').read_text())
        self.assertFalse(rec['model_segment_accepted']);self.assertFalse(rec['retry_automatically'])
        self.assertEqual((state['root']/'child').read_bytes(),b'partial')
        with self.assertRaises(ValueError):subject.record_failure(state,RuntimeError('again'),subject.owned.Deadline())
    def test_postpublication_failure_binds_candidate_without_rewriting(self):
        state=self.owned_state();result=state['segment']/'RESULT.json';result.write_bytes(b'{"candidate":true}\n')
        original=result.read_bytes();state['closed_result_pin']=subject.outputs.pin(result);subject.record_failure(state,RuntimeError('late cleanup'),subject.owned.Deadline())
        rec=json.loads((state['segment']/'POST-PUBLICATION-FAILURE.json').read_text())
        self.assertTrue(rec['published_candidate_is_not_admitted']);self.assertEqual(result.read_bytes(),original)
        self.assertFalse((state['segment']/'FAILURE.json').exists())
        self.assertEqual(rec['candidate_result']['sha256'],subject.outputs.pin(result)['sha256'])
    def test_replaced_output_directory_never_receives_failure_marker(self):
        state=self.owned_state();state['segment'].rename(state['root']/'original');state['segment'].mkdir()
        with self.assertRaisesRegex(ValueError,'directory replaced'):subject.record_failure(state,RuntimeError('bad'),subject.owned.Deadline())
        self.assertEqual(list(state['segment'].iterdir()),[])
    def test_unknown_output_cannot_enter_accepted_artifact_closure(self):
        d=self.base/'segment';d.mkdir();(d/'unexpected').write_bytes(b'x')
        with self.assertRaisesRegex(ValueError,'exact completed output'):subject.artifact_closure(d,0)

if __name__=='__main__':unittest.main()

class FailureBudgetTests(unittest.TestCase):
    setUp=Boundaries.setUp
    tearDown=Boundaries.tearDown
    owned_state=Boundaries.owned_state

    def test_slow_failure_write_is_interrupted_at_same_hard_end(self):
        state=self.owned_state();error=RuntimeError('host primary failure')
        with subject.owned.Deadline() as deadline:
            deadline.end=time.monotonic()+.08
            started=time.monotonic()
            with patch.object(subject,'write_new',side_effect=lambda *args:time.sleep(3)):
                subject.best_effort_failure(state,error,deadline)
            self.assertLess(time.monotonic()-started,.5)
        self.assertTrue(state['failure_receipt_attempted'])
        self.assertIn('TimeoutError',error.__notes__[0])
        self.assertFalse((state['segment']/'FAILURE.json').exists())

    def test_exhausted_end_performs_no_failure_file_io(self):
        state=self.owned_state();error=RuntimeError('expired')
        deadline=subject.owned.Deadline();deadline.end=time.monotonic()-1
        with patch.object(subject,'record_failure') as writer:
            subject.best_effort_failure(state,error,deadline)
        writer.assert_not_called();self.assertTrue(error.__notes__)

    def test_candidate_without_closed_pin_is_explicitly_incomplete(self):
        state=self.owned_state();(state['segment']/'RESULT.json').write_bytes(b'partial')
        with patch.object(subject.outputs,'pin',side_effect=AssertionError('must not rehash candidate')):
            subject.record_failure(state,RuntimeError('late'),subject.owned.Deadline())
        row=json.loads((state['segment']/'POST-PUBLICATION-FAILURE.json').read_text())
        self.assertIsNone(row['candidate_result']);self.assertFalse(row['candidate_identity_complete'])

    def test_long_error_is_bounded_metadata(self):
        state=self.owned_state();subject.record_failure(state,RuntimeError('x'*1000000),subject.owned.Deadline())
        self.assertLess((state['segment']/'FAILURE.json').stat().st_size,65536)

    def test_ordinary_failure_marker_finishes_before_existing_end(self):
        state=self.owned_state();error=RuntimeError('normal host failure')
        with subject.owned.Deadline() as deadline:
            deadline.end=time.monotonic()+.5
            subject.best_effort_failure(state,error,deadline)
            self.assertLess(time.monotonic(),deadline.end)
        row=json.loads((state['segment']/'FAILURE.json').read_text())
        self.assertFalse(row['failure_publication']['budget_extended'])
        self.assertFalse(row['model_segment_accepted'])
