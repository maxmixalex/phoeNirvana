"""Host-only relocation controls; no model and no full NAND fixture.

Wrapper prepare fixtures explicitly bypass only its fixed138MB geometry check
and free-space sample, so every fixture file remains under1KiB. The production
geometry gate is unchanged and is separately exercised as a rejection.
"""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import run_si34_ordinary_lifecycle as runner
import si34_ordinary_owned as wrapper


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.snapshot=self.root/'restored.snp';self.snapshot.write_bytes(b'host snapshot fixture')
        self.media=self.root/'restored.raw';self.media.write_bytes(b'host media fixture')
        self.parent=self.root/'parent.json';self.mapping=self.root/'map.json'
        self.pair={k:runner.pin(p) for k,p in [('snapshot',self.snapshot),('media',self.media)]}
        self.old={k:dict(v,path=str(self.root/'missing-old'/k)) for k,v in self.pair.items()}
        self.metadata=dict(schema='si34-ordinary-lifecycle-segment/1',accepted=True,paired_state=self.old,inputs={})
        self.write_parent()

    def tearDown(self):self.tmp.cleanup()

    def write_parent(self):
        self.parent.write_text(json.dumps(self.metadata))
        self.value=dict(schema='si34-ordinary-paired-state-map/1',parent=runner.pin(self.parent),
            **{k:dict(original=self.old[k],current=self.pair[k]) for k in self.pair})
        self.write_map()

    def write_map(self):self.mapping.write_text(json.dumps(self.value))

    def resolve(self):return runner.paired_state_inputs(self.metadata,runner.pin(self.parent),self.mapping)

    def reject_change(self,fn):
        fn(self.value);self.write_map()
        with self.assertRaises(ValueError):self.resolve()


class Relocation(Fixture):
    def test_exact_missing_old_paths_pass(self):
        roles,proof=self.resolve()
        self.assertEqual(roles['snapshot'],self.pair['snapshot'])
        self.assertEqual(proof['original'],self.old)
        self.assertEqual(len(proof['protected_inputs']),4)
        runner.recheck_paired_state(proof)

    def test_no_map_keeps_old_tuple(self):
        roles,proof=runner.paired_state_inputs(self.metadata,runner.pin(self.parent))
        self.assertEqual(roles,dict(snapshot=self.old['snapshot'],nand=self.old['media']))
        self.assertIsNone(proof);self.assertEqual(runner.paired_version(self.metadata,proof),1)

    def test_no_extra_override(self):self.reject_change(lambda v:v.update(binary=self.pair['snapshot']))
    def test_schema(self):self.reject_change(lambda v:v.update(schema='generic-map/1'))
    def test_parent_identity(self):self.reject_change(lambda v:v['parent'].update(sha256='0'*64))
    def test_parent_path(self):self.reject_change(lambda v:v['parent'].update(path=str(self.root/'other.json')))
    def test_original_role(self):self.reject_change(lambda v:v['snapshot']['original'].update(path=str(self.root/'wrong-old')))
    def test_current_hash(self):self.reject_change(lambda v:v['media']['current'].update(sha256='0'*64))
    def test_boolean_size(self):self.reject_change(lambda v:v['media']['current'].update(bytes=True))
    def test_unknown_role_field(self):self.reject_change(lambda v:v['media'].update(offset=0))

    def test_wrong_actual_bytes(self):
        self.media.write_bytes(b'changed actual fixture')
        with self.assertRaises(ValueError):self.resolve()

    def test_symlink_and_directory(self):
        alias=self.root/'alias';alias.symlink_to(self.media)
        self.value['media']['current']['path']=str(alias);self.write_map()
        with self.assertRaises(ValueError):self.resolve()
        self.value['media']['current']['path']=str(self.root);self.write_map()
        with self.assertRaises(ValueError):self.resolve()

    def test_duplicate_control_json(self):
        self.mapping.write_text(self.mapping.read_text()[:-1]+',"schema":"si34-ordinary-paired-state-map/1"}')
        with self.assertRaises(ValueError):self.resolve()

    def test_restored_content_still_rejects_stat_change(self):
        _,proof=self.resolve();old=self.media.read_bytes()
        self.media.write_bytes(b'changed');self.media.write_bytes(old)
        with self.assertRaises(ValueError):runner.recheck_paired_state(proof)

    def test_map_and_parent_after_read_changes(self):
        _,proof=self.resolve();self.mapping.write_text(self.mapping.read_text()+' ')
        with self.assertRaises(ValueError):runner.recheck_paired_state(proof)
        self.write_map();_,proof=self.resolve();self.parent.write_text(self.parent.read_text()+' ')
        with self.assertRaises(ValueError):runner.recheck_paired_state(proof)

    def test_successor_parent_preserves_schema_chain(self):
        roles,proof=self.resolve()
        successor=dict(schema='si34-ordinary-lifecycle-segment/2',parent_schema=self.metadata['schema'],
            accepted=True,paired_state=self.pair,paired_state_relocation=proof,
            inputs=dict(parent=runner.pin(self.parent),**roles))
        out,rel=runner.paired_state_inputs(successor,{'path':'/unused','bytes':1,'sha256':'0'*64})
        self.assertEqual(out,dict(snapshot=self.pair['snapshot'],nand=self.pair['media']))
        self.assertIsNone(rel);self.assertEqual(runner.paired_version(successor,rel),2)
        successor['inputs']['snapshot']=self.old['snapshot']
        with self.assertRaises(ValueError):runner.paired_parent_schema(successor)


class Wrapper(Fixture):
    def setUp(self):
        super().setUp()
        self.actions=self.root/'actions.json';self.actions.write_text('{"seconds":6,"wall_seconds":180,"keys":[]}')
        self.evidence=self.root/'evidence.json';self.evidence.write_text('{"host_fixture":true}')
        self.binaries=[]
        for name in ('binary','boot1','fixed_time'):
            p=self.root/name;p.write_bytes(('host '+name).encode());self.binaries.append(p)
            self.metadata['inputs'][name]=runner.pin(p)
        self.write_parent();self.model=tuple(runner.pin(p)['sha256'] for p in self.binaries)

    def prepare(self,mapped=True,output='prepared',geometry_fixture=True):
        need=wrapper.need
        def fixture_need(ok,message):
            if geometry_fixture and message=='exact CM media geometry required':return
            need(ok,message)
        with mock.patch.object(wrapper,'MODEL',self.model),mock.patch.object(wrapper,'need',side_effect=fixture_need),\
             mock.patch.object(wrapper.shutil,'disk_usage',return_value=types.SimpleNamespace(free=3<<30)):
            return wrapper.prepare(self.parent,self.actions,self.evidence,self.root/output,
                self.mapping if mapped else None)

    def test_prepare_map_and_closed_command(self):
        request=self.prepare()
        self.assertEqual(request['schema'],'si34-owned-ordinary-request/2')
        self.assertEqual(request['command'][-2:],['--paired-state-map',str(self.mapping)])
        self.assertEqual(request['command'].count('--paired-state-map'),1)
        self.assertTrue(all(p in request['protected_inputs'] for p in request['paired_state_relocation']['protected_inputs']))
        self.assertEqual(set(request['source']),set(wrapper.SOURCES))
        self.assertFalse((self.root/'prepared/segment').exists())

    def test_default_prepare_unchanged(self):
        self.metadata['paired_state']=self.pair;self.write_parent()
        request=self.prepare(mapped=False)
        self.assertEqual(request['schema'],'si34-owned-ordinary-request/1')
        self.assertNotIn('paired_state_relocation',request);self.assertNotIn('--paired-state-map',request['command'])

    def test_geometry_still_rejects_small_fixture(self):
        with self.assertRaisesRegex(ValueError,'geometry'):self.prepare(geometry_fixture=False)

    def test_prepare_mutation_before_publication_rejects(self):
        original=wrapper.shutil.copyfileobj;changed=False
        def copy(a,b,*args):
            nonlocal changed
            result=original(a,b,*args)
            if not changed:self.mapping.write_text(self.mapping.read_text()+' ');changed=True
            return result
        with mock.patch.object(wrapper.shutil,'copyfileobj',side_effect=copy):
            with self.assertRaises(ValueError):self.prepare()
        self.assertFalse((self.root/'prepared/REQUEST.json').exists())

    def test_execute_rechecks_map_before_any_process(self):
        request=self.prepare();root=self.root/'prepared';req=root/'REQUEST.json'
        review=dict(schema='si34-root-reviewed-owned-ordinary/1',request=wrapper.owned.pin(req),
            parent_evidence=request['independent_parent_evidence'],root_review='Host synthetic fixture; no model execution is authorised.',physical_execution=False)
        rp=root/'REVIEW.json';rp.write_text(json.dumps(review))
        self.mapping.write_text(self.mapping.read_text()+' ')
        deadline=types.SimpleNamespace(started=0,stop=250,check=lambda **kw:None)
        with mock.patch.object(wrapper,'MODEL',self.model),mock.patch.object(wrapper.owned,'run_owned') as run:
            with self.assertRaises(ValueError):wrapper.execute_body(req,rp,deadline)
            run.assert_not_called()

    def test_foreign_import_rejected(self):
        with mock.patch.object(wrapper.ordinary,'__file__',str(self.root/'foreign.py')):
            with self.assertRaisesRegex(ValueError,'imports'):self.prepare()


if __name__=='__main__':unittest.main()
