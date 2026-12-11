"""Synthetic metadata/current-pair controls; no model, old media or ARM.

Only CM_MEDIA_BYTES is reduced for tiny bytes. Source files are real fixed
project files. All completed-process JSON here is explicitly a test fixture,
not an actual root completion or a runtime qualification.
"""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import si34_ordinary_endpoint_admission as gate


class Endpoint(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory();self.root = Path(self.tmp.name)
        self.segment = self.root/'segment';self.segment.mkdir()
        self.result_path=self.segment/'RESULT.json';self.parent_path=self.root/'parent.json'
        self.plan_path=self.segment/'PLAN.json';self.request_path=self.root/'REQUEST.json'
        self.review_path=self.root/'REVIEW.json';self.completion_path=self.root/'COMPLETION.json'
        self.map_path=self.root/'map.json'
        self.snp=self.segment/'final.snp';self.snp.write_bytes(b'current synthetic snapshot')
        self.media=self.segment/'media.raw';self.media.write_bytes(b'current synthetic media')
        self.geom=mock.patch.object(gate,'CM_MEDIA_BYTES',self.media.stat().st_size);self.geom.start()
        self.old={k:dict(path=str(self.root/'absent-original'/k),bytes=10,sha256='1'*64)
                  for k in ('snapshot','media')}
        current={k:dict(v,path=str(self.root/'also-absent-historical'/k))for k,v in self.old.items()}
        fixture={k:dict(path=str(self.root/k),bytes=1,sha256=h)for k,h in zip(('binary','boot1','fixed_time'),gate.MODEL)}
        self.parent=dict(schema='si34-ordinary-lifecycle-segment/1',accepted=True,clean=True,returncode=0,
                         inputs=fixture,paired_state=self.old)
        self.write(self.parent_path,self.parent)
        self.relocation=dict(schema='si34-ordinary-paired-state-relocation/1',parent=self.pin(self.parent_path),map=None,
            original=self.old,current=current,protected_inputs=[],only_snapshot_and_media_paths_relocated=True,
            content_identity_preserved=True,memory_or_register_intervention=False)
        mapping=dict(schema='si34-ordinary-paired-state-map/1',parent=self.pin(self.parent_path),
            **{k:dict(original=self.old[k],current=current[k])for k in self.old})
        self.write(self.map_path,mapping);self.relocation['map']=self.pin(self.map_path)
        inputs=dict(fixture,parent=self.pin(self.parent_path),actions=dict(path=str(self.root/'actions.json'),bytes=1,sha256='2'*64),
                    snapshot=current['snapshot'],nand=current['media'],paired_state_map=self.pin(self.map_path))
        self.run=dict(schema='si34-ordinary-lifecycle-segment/2',inputs=inputs,accepted=True,clean=True,returncode=0,
            forced_stop=None,NAND_audit_complete=True,input_bytes_unchanged=True,media_unchanged_during_guest=True,
            ordered=True,usb_complete=True,physical_execution=False,parent_schema=self.parent['schema'],
            paired_state_relocation=self.relocation,paired_state=dict(snapshot=self.pin(self.snp),media=self.pin(self.media)))
        sources={n:self.pin(gate.ROOT/'tools'/n)for n in gate.SOURCES}
        self.plan=dict(schema='si34-ordinary-lifecycle-plan/2',inputs=inputs,parent_schema=self.run['parent_schema'],
            paired_state_relocation=self.relocation,physical_execution=False,snapshot_modified=False,RAM_or_register_injection=False,
            runner=sources['run_si34_ordinary_lifecycle.py'],executed_source=sources['run_si34_ordinary_lifecycle.py'])
        self.request=dict(schema='si34-owned-ordinary-request/2',segment=str(self.segment),output_root=str(self.root),
            parent=inputs['parent'],actions=inputs['actions'],parent_schema=self.run['parent_schema'],paired_state_relocation=self.relocation,
            source=sources,frozen_source=sources,independent_parent_evidence={'synthetic':True})
        self.publish()

    def tearDown(self):self.geom.stop();self.tmp.cleanup()
    def pin(self,path):return gate.tuple_pin(gate.ordinary.paired_own_pin(str(path)))
    def write(self,p,d):p.write_text(json.dumps(d))
    def publish(self):
        self.write(self.plan_path,self.plan);self.run['plan']=self.pin(self.plan_path);self.write(self.result_path,self.run)
        self.write(self.request_path,self.request)
        self.write(self.review_path,dict(schema='si34-root-reviewed-owned-ordinary/1',request=self.pin(self.request_path),
            parent_evidence=self.request['independent_parent_evidence'],physical_execution=False))
        self.completion=dict(schema='si34-owned-ordinary-completion/1',actual_result=self.pin(self.result_path),
            request=self.pin(self.request_path),root_review=self.pin(self.review_path),error=None,bounded_process_completed=True,
            source_and_inputs_rechecked=True,physical_execution=False,
            process=dict(passed=True,error=None,returncode=0,observed_exit=0,cleanup=dict(errors=[],remaining=[],leader_reaped=True)))
        self.write(self.completion_path,self.completion)
    def admit(self):return gate.admit_schema2(self.result_path,json.loads(self.result_path.read_text()))
    def rejects(self,fn):
        fn();self.publish()
        with self.assertRaises((ValueError,KeyError,FileNotFoundError)):self.admit()

    def test_mapped_direct_edge_no_old_media(self):
        a=self.admit();r=a.finish();self.assertTrue(r['direct_parent_edge_only']);self.assertFalse(r['historical_media_reopened'])
        self.assertFalse((self.root/'absent-original').exists())
    def test_unmapped_schema2_successor(self):
        self.parent=dict(self.run);self.write(self.parent_path,self.parent)
        self.run['inputs']=dict(self.run['inputs'],parent=self.pin(self.parent_path),snapshot=self.parent['paired_state']['snapshot'],nand=self.parent['paired_state']['media'])
        self.run['inputs'].pop('paired_state_map');self.run['parent_schema']=self.parent['schema'];self.run['paired_state_relocation']=None
        for d in (self.plan,self.request):d.update(parent_schema=self.parent['schema'],paired_state_relocation=None)
        self.plan['inputs']=self.run['inputs'];self.request['parent']=self.run['inputs']['parent'];self.publish();self.admit().finish()
    def test_wrong_plan_schema(self):self.rejects(lambda:self.plan.update(schema='si34-ordinary-lifecycle-plan/1'))
    def test_plan_input_mismatch(self):self.rejects(lambda:self.plan.update(inputs=dict(self.run['inputs'],extra='bad')))
    def test_unknown_parent_schema(self):self.rejects(lambda:self.run.update(parent_schema='unknown/2'))
    def test_changed_map(self):
        self.map_path.write_text('{}')
        with self.assertRaises(ValueError):self.admit()
    def test_changed_current_media(self):
        self.media.write_bytes(b'changed')
        with self.assertRaises(ValueError):self.admit()
    def test_failed_completion(self):
        self.completion['error']='interrupted';self.write(self.completion_path,self.completion)
        with self.assertRaises(ValueError):self.admit()
    def test_unreaped_completion(self):
        self.completion['process']['cleanup']['leader_reaped']=False;self.write(self.completion_path,self.completion)
        with self.assertRaises(ValueError):self.admit()
    def test_wrong_actual_result(self):
        self.completion['actual_result']['sha256']='0'*64;self.write(self.completion_path,self.completion)
        with self.assertRaises(ValueError):self.admit()
    def test_current_media_mutation_after_admission(self):
        a=self.admit();self.media.write_bytes(b'changed')
        with self.assertRaises(ValueError):a.finish()
    def test_plan_mutation_after_admission(self):
        a=self.admit();self.plan_path.write_text(self.plan_path.read_text()+' ')
        with self.assertRaises(ValueError):a.finish()
    def test_transient_decoded_bytes_rejected(self):
        original=Path.read_bytes
        def altered(path):
            if path == self.plan_path:return b'{}'
            return original(path)
        with mock.patch.object(Path,'read_bytes',altered):
            with self.assertRaisesRegex(ValueError,'decoded bytes'):self.admit()
    def test_foreign_helper(self):
        with mock.patch.object(gate.ordinary,'__file__',str(self.root/'foreign.py')):
            with self.assertRaises(ValueError):self.admit()
    def test_original_pair_mismatch(self):
        self.parent['paired_state']=dict(self.old,media=dict(self.old['media'],sha256='3'*64));self.write(self.parent_path,self.parent)
        self.run['inputs']['parent']=self.pin(self.parent_path);self.relocation['parent']=self.run['inputs']['parent']
        self.request['parent']=self.run['inputs']['parent'];self.publish()
        with self.assertRaises(ValueError):self.admit()
    def test_boolean_returncode(self):self.rejects(lambda:self.run.update(returncode=False))
    def test_legacy_not_reinterpreted_by_helper(self):self.rejects(lambda:self.run.update(schema='si34-ordinary-lifecycle-segment/1'))


if __name__=='__main__':unittest.main()
