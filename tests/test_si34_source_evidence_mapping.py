"""Tiny real-Git source controls; no native inspection, media, ARM or model.

Fixture modules only exercise imported-file identity checks. They do not stand
in for production validators or qualify a capacity, seed application or build.
"""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import si34_source_evidence_mapping as m


class SourceEvidenceMappingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='source-map-control-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.repo, self.old = self.base / 'current', self.base / 'old'
        self.repo.mkdir(); self.old.mkdir()
        self.git('init', '-q')
        self.git('config', 'user.name', 'Host control')
        self.git('config', 'user.email', 'host-control@example.invalid')
        for role in m.VALIDATOR_ROLES:
            p = self.repo / role; p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('# host fixture ' + role + '\n')
            if role in m.SOURCE_ROLES:
                q = self.old / role; q.parent.mkdir(parents=True, exist_ok=True)
                q.write_bytes(p.read_bytes())
        self.git('add', '.'); self.git('commit', '-qm', 'host fixture')
        commit, tree = self.git('rev-parse', 'HEAD'), self.git('rev-parse', 'HEAD^{tree}')
        self.capacity_file, self.seed_file = self.base/'CAPACITY.json', self.base/'SEED.json'
        self.capacity = dict(original_inputs=[m.pin(self.old / r) for r in m.CAPACITY_ROLES], derived_files=[])
        self.seed = dict(inputs={key: m.pin(self.old/role) for key, role in m.SEED_ROLES.items()})
        for role in ('raw','j4','adapter','legacy_log_source','rtc_model_source'):
            p=self.base/role;p.write_text('unmapped original '+role)
            self.seed['inputs'][role]=m.pin(p)
        self.write(self.capacity_file, self.capacity); self.write(self.seed_file, self.seed)
        self.mapping = dict(schema=m.SCHEMA,
            historical_source=dict(root=str(self.old), commit=commit, tree=tree),
            validation_source=dict(root=str(self.repo), commit=commit, tree=tree),
            sources={r:dict(original=m.pin(self.old/r), actual=m.pin(self.old/r),
                            blob=self.git('rev-parse', commit+':'+r)) for r in m.SOURCE_ROLES},
            validation_files={r:dict(file=m.pin(self.repo/r), base_blob=self.git('rev-parse',commit+':'+r))
                              for r in m.VALIDATOR_ROLES},
            proofs=dict(capacity=[m.pin(self.capacity_file)], seed=[m.pin(self.seed_file)]))
        self.mapping['sources'][m.BUILDER]['actual'] = m.pin(self.repo/m.BUILDER)
        helper = 'tools/lean/resource_profiles.py'
        restored = self.base / 'historical-profile.py'
        restored.write_bytes((self.old/helper).read_bytes())
        self.mapping['sources'][helper]['actual'] = m.pin(restored)
        (self.old/helper).write_text('# unrelated newer profile\n')
        self.mapfile = self.base/'MAPPING.json'
        self.modules = {}
        for name, role in m.VALIDATOR_MODULES.items():
            module = types.ModuleType(name); module.__file__ = str(self.repo / role)
            for entry in m.VALIDATOR_ENTRYPOINTS.get(name,()):
                exec(compile('def '+entry+'(*args, **kwargs): pass\n',module.__file__,'exec'),vars(module))
            self.modules[name] = module

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.repo), *args],
                                       stderr=subprocess.DEVNULL, text=True).strip()

    @staticmethod
    def write(path, value):
        path.write_text(json.dumps(value, sort_keys=True)+'\n')

    def obj(self):
        self.write(self.mapfile, self.mapping)
        return m.SourceEvidenceMapping(m.pin(self.mapfile))

    def bind(self, obj):
        with patch.dict(sys.modules, self.modules):
            obj.bind(self.capacity, m.pin(self.capacity_file), self.repo)
            obj.bind_seed(self.seed, m.pin(self.seed_file), self.seed['inputs'], self.repo)
            return obj.finish()

    def update_proof(self, kind):
        path, body = (self.capacity_file, self.capacity) if kind == 'capacity' else (self.seed_file, self.seed)
        self.write(path, body); self.mapping['proofs'][kind] = [m.pin(path)]

    def test_exact_historical_bytes_and_separate_current_validator(self):
        before = self.capacity_file.read_bytes(), self.seed_file.read_bytes()
        current = self.repo/'tools/lean/resource_profiles.py'
        current.write_text('# explicitly pinned newer validator\n')
        self.mapping['validation_files']['tools/lean/resource_profiles.py']['file'] = m.pin(current)
        obj = self.obj(); result = self.bind(obj)
        self.assertEqual(before, (self.capacity_file.read_bytes(), self.seed_file.read_bytes()))
        self.assertIn('tools/lean/resource_profiles.py', result['validator_changes_from_base'])
        self.assertEqual(len(result['historical_sources']), 10)
        self.assertFalse(result['complete_storage_verification_claimed'])
        self.assertFalse(result['input_artifact_paths_mapped'])
        self.assertFalse(result['ARM_executed'])
        for row in self.capacity['original_inputs']:
            self.assertIsNotNone(obj.capacity_path(row))
        self.assertIsNone(obj.capacity_path(dict(path='/non-source/raw', bytes=1, sha256='0'*64)))
        with self.assertRaisesRegex(ValueError, 'non-source'): obj.seed_path('raw', self.seed['inputs']['worker'])

    def test_missing_extra_wrong_source_roles(self):
        for action in ('missing', 'extra', 'swapped'):
            with self.subTest(action=action):
                saved = copy.deepcopy(self.mapping)
                if action == 'missing': self.mapping['sources'].pop(m.BUILDER)
                elif action == 'extra': self.mapping['sources']['payload.pncz.tns'] = self.mapping['sources'][m.BUILDER]
                else:
                    a,b=m.SOURCE_ROLES[:2]
                    self.mapping['sources'][a],self.mapping['sources'][b]=self.mapping['sources'][b],self.mapping['sources'][a]
                with self.assertRaises(ValueError): self.obj()
                self.mapping = saved

    def test_wrong_tuple_blob_tree_commit_or_current_bytes(self):
        mutations = [
            lambda x:x['sources'][m.BUILDER]['original'].update(path=str(self.base/'same-name.py')),
            lambda x:x['sources'][m.BUILDER]['original'].update(bytes=True),
            lambda x:x['sources'][m.BUILDER].update(blob='1'*40),
            lambda x:x['historical_source'].update(tree='1'*40),
            lambda x:x['historical_source'].update(commit='1'*40),
            lambda x:x['sources']['tools/lean/resource_profiles.py'].update(actual=m.pin(self.old/'tools/lean/resource_profiles.py')),
            lambda x:x['validation_files'][m.BUILDER].update(base_blob='1'*40),
        ]
        for mutate in mutations:
            saved=copy.deepcopy(self.mapping); mutate(self.mapping)
            with self.assertRaises((ValueError,subprocess.CalledProcessError)): self.obj()
            self.mapping=saved

    def test_missing_extra_current_validation_roles_and_foreign_path(self):
        for action in ('missing','extra','path'):
            saved=copy.deepcopy(self.mapping)
            if action=='missing': self.mapping['validation_files'].pop(m.BUILDER)
            elif action=='extra': self.mapping['validation_files']['media.sqlite']=self.mapping['validation_files'][m.BUILDER]
            else: self.mapping['validation_files'][m.BUILDER]['file']=m.pin(self.old/m.BUILDER)
            with self.assertRaises(ValueError): self.obj()
            self.mapping=saved

    def test_source_alias_symlink_rejected(self):
        original=self.mapping['sources'][m.BUILDER]['actual']; link=self.base/'link.py'
        link.symlink_to(original['path'])
        self.mapping['sources'][m.BUILDER]['actual']=dict(original,path=str(link))
        with self.assertRaises(ValueError): self.obj()

    def test_wrong_capacity_role_duplicate_extra_and_derived_artifact(self):
        for action in ('missing','duplicate','extra','wrong','derived'):
            saved=copy.deepcopy(self.capacity)
            if action=='missing': self.capacity['original_inputs'].pop()
            elif action=='duplicate': self.capacity['original_inputs'].append(self.capacity['original_inputs'][0])
            elif action=='extra': self.capacity['original_inputs'].append(dict(self.capacity['original_inputs'][0],path=str(self.old/'tools/unknown.py')))
            elif action=='wrong': self.capacity['original_inputs'][0]['sha256']='0'*64
            else: self.capacity['derived_files'].append(self.capacity['original_inputs'][0])
            self.update_proof('capacity')
            with self.assertRaises(ValueError): self.bind(self.obj())
            self.capacity=saved
        self.update_proof('capacity')

    def test_non_source_original_duplicate_is_not_reclassified(self):
        raw=dict(path=str(self.base/'original.raw'),bytes=4,sha256='0'*64)
        self.capacity['original_inputs'] += [raw,copy.deepcopy(raw)]
        self.update_proof('capacity'); self.bind(self.obj())

    def test_seed_role_swap_and_unbound_inputs_rejected(self):
        obj=self.obj()
        with self.assertRaisesRegex(ValueError,'unbound'): obj.seed_path('worker',self.seed['inputs']['worker'])
        with patch.dict(sys.modules,self.modules):
            bad=copy.deepcopy(self.seed['inputs']); bad['worker']=bad['manager']
            with self.assertRaisesRegex(ValueError,'dict differs'):
                obj.bind_seed(self.seed,m.pin(self.seed_file),bad,self.repo)
        self.seed['inputs']['worker']=self.seed['inputs']['manager'];self.update_proof('seed')
        with self.assertRaisesRegex(ValueError,'seed source role'): self.bind(self.obj())

    def test_unlisted_proof_changed_record_and_wrong_root(self):
        obj=self.obj(); other=self.base/'OTHER.json'; other.write_bytes(self.capacity_file.read_bytes())
        with self.assertRaisesRegex(ValueError,'unlisted'): obj.bind(self.capacity,m.pin(other),self.repo)
        with self.assertRaisesRegex(ValueError,'substituted'): obj.bind(dict(self.capacity,extra=True),m.pin(self.capacity_file),self.repo)
        with self.assertRaisesRegex(ValueError,'different validator tree'): obj.bind(self.capacity,m.pin(self.capacity_file),self.old)

    def test_foreign_module_and_function_filename(self):
        obj=self.obj(); module=self.modules['si34_log_seed']
        module.__file__=str(self.old/'tools/si34_log_seed.py')
        with self.assertRaisesRegex(ValueError,'foreign imported'): self.bind(obj)
        module.__file__=str(self.repo/'tools/si34_log_seed.py')
        exec(compile('def injected(): pass\n',str(self.old/'tools/si34_log_seed.py'),'exec'),vars(module))
        with self.assertRaisesRegex(ValueError,'foreign executing'): self.bind(obj)

    def test_foreign_entrypoint_module_is_not_skipped(self):
        obj=self.obj();function=self.modules['si34_log_seed'].verify_application
        function.__module__='foreign.validator'
        with self.assertRaisesRegex(ValueError,'validator entrypoint'): self.bind(obj)

    def test_repeated_proof_binding_cannot_reset_original_stat(self):
        obj=self.obj();self.bind(obj)
        data=self.capacity_file.read_bytes();self.capacity_file.write_bytes(data)
        with patch.dict(sys.modules,self.modules):
            with self.assertRaisesRegex(ValueError,'replaced during repeated binding'):
                obj.bind(self.capacity,m.pin(self.capacity_file),self.repo)

    def test_mapping_proof_source_and_validator_drift(self):
        for kind in ('mapping','proof','source','validator'):
            obj=self.obj(); self.bind(obj)
            target={'mapping':self.mapfile,'proof':self.capacity_file,
                    'source':Path(self.mapping['sources']['tools/lean/resource_profiles.py']['actual']['path']),
                    'validator':self.repo/'tools/si34_log_seed.py'}[kind]
            before=target.read_bytes();target.write_bytes(before+b' ')
            with patch.dict(sys.modules,self.modules):
                with self.assertRaises(ValueError): obj.finish()
            target.write_bytes(before)

    def test_arbitrary_object_and_subclass_not_storage_admitted(self):
        sys.path.insert(0,str(ROOT/'host'))
        from phoeplatform.storage import verify_binding
        binding=self.base/'BINDING.json';self.write(binding,dict(schema='si34-offline-seeded-storage-binding/1'))
        class Subclass(m.SourceEvidenceMapping): pass
        for obj in (types.SimpleNamespace(repo=ROOT),object.__new__(Subclass)):
            obj.repo=ROOT
            with self.assertRaisesRegex(ValueError,'explicit source mapping'): verify_binding(binding,source_relocation=obj)

    def test_legacy_relocation_does_not_gain_seeded_admission(self):
        sys.path.insert(0,str(ROOT/'host'))
        from phoeplatform.storage import verify_binding
        from si34_capacity_binding_relocation import CapacitySourceRelocation
        old=object.__new__(CapacitySourceRelocation);old.repo=ROOT
        binding=self.base/'BINDING.json';self.write(binding,dict(schema='si34-offline-seeded-storage-binding/1'))
        with self.assertRaisesRegex(ValueError,'only defined for capacity binding /2'):
            verify_binding(binding,source_relocation=old)


class MappingForwardingTests(unittest.TestCase):
    """Stop at each named dependency; never execute native or phase validators."""
    class Reached(Exception): pass

    def setUp(self):
        sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'host')]
        import si34_log_seed, phoeplatform.storage
        self.seed,self.storage=si34_log_seed,phoeplatform.storage
        self.temp=tempfile.TemporaryDirectory(prefix='source-map-forwarding-')
        self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name)
        self.token=object()

    def file(self,name,body):
        path=self.base/name;path.write_text(json.dumps(body));return path

    def stop(self,expected):
        def dependency(path,*,source_relocation=None):
            self.assertEqual(path,expected);self.assertIs(source_relocation,self.token)
            raise self.Reached()
        return dependency

    def test_seeded_inputs_forward_after_unmapped_input_checks(self):
        paths={key:self.file(key,{}) for key in ('container','resource_profile','logical_volume','seed_application')}
        inputs={key:self.storage.pin(path) for key,path in paths.items()}
        with patch.object(self.seed,'verify_application',self.stop(paths['seed_application'])):
            with self.assertRaises(self.Reached): self.storage._seeded_inputs(inputs,source_relocation=self.token)
            paths['container'].write_text('changed media bytes')
            with self.assertRaisesRegex(ValueError,'storage input changed'):
                self.storage._seeded_inputs(inputs,source_relocation=self.token)

    def application(self):
        source=self.file('SOURCE.json',{});proof=self.file('PROOF.json',{})
        record=dict(schema='si34-log-seed-application/1',passed=True,physical_execution=False,
                    ordinary_boot_speedup_measured=False,original_inputs_unchanged=True,
                    source_binding=self.storage.pin(source),seed_proof=self.storage.pin(proof))
        return self.file('APPLICATION.json',record),source,proof

    def test_application_forwards_to_fresh_binding(self):
        app,source,_=self.application()
        with patch.object(self.seed,'fresh_binding',self.stop(source)):
            with self.assertRaises(self.Reached): self.seed.verify_application(app,source_relocation=self.token)

    def test_application_forwards_same_object_to_seed_proof(self):
        app,source,proof=self.application()
        def fresh(path,*,source_relocation=None):
            self.assertEqual(path,source);self.assertIs(source_relocation,self.token)
            return {}
        with patch.object(self.seed,'fresh_binding',fresh),patch.object(self.seed,'verify_seed_proof',self.stop(proof)):
            with self.assertRaises(self.Reached): self.seed.verify_application(app,source_relocation=self.token)

    def test_fresh_binding_forwards_and_still_rejects_seeded_input(self):
        path=self.file('FRESH.json',dict(schema='si34-offline-storage-binding/2'))
        with patch.object(self.seed,'verify_binding',self.stop(path)):
            with self.assertRaises(self.Reached): self.seed.fresh_binding(path,source_relocation=self.token)
            path.write_text(json.dumps(dict(schema='si34-offline-seeded-storage-binding/1')))
            with self.assertRaisesRegex(ValueError,'fresh unseeded'): self.seed.fresh_binding(path,source_relocation=self.token)


if __name__ == '__main__': unittest.main()
