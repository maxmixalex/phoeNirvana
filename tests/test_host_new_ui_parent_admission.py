"""Negative/new-parent component controls; no historical/model qualification."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import host_new_ui_parent_admission as subject
import prepare_host_installed_ui as planner
import execute_host_installed_ui as executor


class ParentBoundaryTests(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.base=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def test_failure_and_uncertain_marker_rejected_before_any_ancestry(self):
        p=self.base/'RESULT.json';p.write_text('{}');pin=subject.outputs.pin(p)
        for name in ('FAILURE.json','POST-PUBLICATION-FAILURE.json'):
            marker=self.base/name;marker.write_text('{}')
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'failed or uncertain'):
                subject.verify(None,pin,{},None,{},None)
            marker.unlink()
    def test_failed_outcome_not_promoted_by_schema_string(self):
        p=self.base/'RESULT.json';p.write_text(json.dumps(dict(schema=executor.SCHEMA,model_segment_accepted=False)))
        with self.assertRaisesRegex(ValueError,'outcome scope'):
            subject.verify(None,subject.outputs.pin(p),{},None,{},None)
    def test_cached_pin_requires_current_bytes_and_stat(self):
        p=self.base/'source';p.write_bytes(b'exact');pin=subject.outputs.pin(p);closure={}
        subject.put(closure,pin);p.chmod(0o400)
        with self.assertRaisesRegex(ValueError,'cached closure drift'):subject.put(closure,pin)
    def test_readonly_new_snapshot_serialized_actual_paths(self):
        import gzip,struct
        p=self.base/'new.snp';p.write_bytes(gzip.compress(struct.pack('<II',0xcafebee0,0x504e0106)+
            b'/actual/boot'.ljust(512,b'\0')+b'/new/child'.ljust(512,b'\0')+bytes(32)))
        bindings=dict(snapshot=dict(original=dict(path='/new/snapshot'),actual=dict(path=str(p))),
            boot1=dict(original=dict(path='/historical/boot'),actual=dict(path='/actual/boot')),
            NAND=dict(original=dict(path='/new/child'),actual=dict(path='/new/child')))
        with self.assertRaises(ValueError):planner.snapshot_paths(bindings)
        got=planner.snapshot_paths(bindings,dict(boot1='/actual/boot',NAND='/new/child'))
        self.assertEqual(got['serialized_paths']['boot1'],'/actual/boot')
    def test_spec_two_requires_explicit_external_completion(self):
        spec=dict(schema=planner.CONTINUATION_SCHEMA,catalog={},parent={},host_profile={},ui={},sources={},
                  runtime_dependencies={},future_parent=str(self.base),future_name='future')
        with self.assertRaisesRegex(ValueError,'specification fields'):planner.prepare(spec)
        self.assertFalse((self.base/'future').exists())
    def test_external_completion_failure_cannot_be_replaced_by_process_zero(self):
        command=dict(launch_argv=['/fixture'],environment={},cwd='/tmp')
        proc=dict(argv=['/fixture'],environment={},cwd='/tmp',pid=123,pgid=123,foreground_only=True,session_owned=True)
        result=dict(process=dict(returncode=0,observed_returncode=0,forced_stop=None,elapsed_seconds=1,
                    sampled_peak_RSS_bytes=1,minimum_free_bytes=2000*subject.MIB,
                    cleanup=dict(leader_reaped=True,errors=[],remaining=[])),
                    whole_command_resources=dict(sampled_peak_RSS_bytes=1,minimum_free_bytes=2000*subject.MIB,
                    supervisor_ru_maxrss_checked=True))
        subject.process_finished(result,proc,proc,dict(proposed_execution=command))
        for change in ({'forced_stop':'timeout'},{'returncode':True},{'cleanup':dict(leader_reaped=True,errors=['TERM failure'],remaining=[])}):
            bad=copy.deepcopy(result);bad['process'].update(change)
            with self.subTest(change=change),self.assertRaises(ValueError):subject.process_finished(bad,proc,proc,dict(proposed_execution=command))
        # A clean native process is only one predicate; this component provides
        # no substitute external command completion and no admitted report.
        self.assertNotIn('ordinary_parent_admitted',result)

if __name__=='__main__':unittest.main()
