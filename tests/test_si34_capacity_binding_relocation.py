"""Real Git/file relocation controls; tiny helper bodies are host fixtures.

The fixtures do not validate ARM proofs or substitute for the separate four
real C-backed capacity-binding revalidations.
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
import si34_capacity_binding_relocation as r


class SourceRelocationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='capacity-source-control-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.repo = self.base / 'current'; self.repo.mkdir()
        self.old = self.base / 'original'; self.old.mkdir()
        self.git('init', '-q')
        self.git('config', 'user.name', 'Host fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        for rel in r.CURRENT_ROLES:
            data = ('# tiny Git role: ' + rel + '\n').encode()
            for root in (self.repo, self.old):
                path = root / rel; path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        self.git('add', '.'); self.git('commit', '-qm', 'historical host fixture')
        self.commit = self.git('rev-parse', 'HEAD').strip()
        self.tree = self.git('rev-parse', 'HEAD^{tree}').strip()
        self.proof = self.base / 'PROOF.json'
        self.body = {'original_inputs': [r.pin(self.old / rel) for rel in r.SOURCE_ROLES]}
        self.write(self.proof, self.body)
        self.mapping = dict(schema=r.SCHEMA,
            historical_source=dict(root=str(self.old), commit=self.commit, tree=self.tree),
            current_source=dict(root=str(self.repo), commit=self.commit, tree=self.tree),
            original_builder=r.pin(self.old / r.BUILDER), logical_proofs=[r.pin(self.proof)])
        self.mapfile = self.base / 'MAPPING.json'
        self.write(self.mapfile, self.mapping)
        self.modules = {name: types.SimpleNamespace(__file__=str(self.repo / rel))
                        for name, rel in r.IMPORTED_ROLES.items()}

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.repo), *args], text=True,
                                       stderr=subprocess.DEVNULL)

    def write(self, path, value):
        path.write_text(json.dumps(value, sort_keys=True) + '\n')

    def obj(self):
        self.write(self.mapfile, self.mapping)
        return r.CapacitySourceRelocation(r.pin(self.mapfile))

    def bind(self, obj):
        with patch.dict(sys.modules, self.modules):
            obj.bind(self.body, r.pin(self.proof), self.repo)
            return obj.finish()

    def test_exact_alias_and_original_proof_preserved(self):
        original = self.proof.read_bytes()
        (self.old / r.BUILDER).unlink()  # this precise alias is the only missing path allowed
        result = self.bind(self.obj())
        self.assertEqual(self.proof.read_bytes(), original)
        self.assertEqual(result['original_builder'], self.mapping['original_builder'])
        self.assertEqual(result['actual_builder']['path'], str(self.repo / r.BUILDER))
        self.assertFalse(result['ARM_executed'])
        self.assertFalse(result['model_execution_authorized'])

    def test_wrong_original_path_even_same_basename_rejected(self):
        self.mapping['original_builder']['path'] = str(self.base / Path(r.BUILDER).name)
        with self.assertRaisesRegex(ValueError, 'exact historical Git role'): self.obj()

    def test_wrong_tree_and_unknown_commit_rejected(self):
        for field in ('commit', 'tree'):
            with self.subTest(field=field):
                bad = copy.deepcopy(self.mapping)
                bad['historical_source'][field] = '1' * 40
                self.write(self.mapfile, bad)
                with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    r.CapacitySourceRelocation(r.pin(self.mapfile))

    def test_uncommitted_current_content_rejected(self):
        (self.repo / r.BUILDER).write_bytes(b'changed')
        with self.assertRaises(ValueError): self.obj()

    def test_changed_builder_commit_cannot_be_alias(self):
        (self.repo / r.BUILDER).write_bytes(b'new builder')
        self.git('add', '.'); self.git('commit', '-qm', 'different builder')
        self.mapping['current_source'].update(commit=self.git('rev-parse','HEAD').strip(),
                                              tree=self.git('rev-parse','HEAD^{tree}').strip())
        with self.assertRaisesRegex(ValueError, 'builder versions differ'): self.obj()

    def test_changed_helper_requires_explicit_new_tree_and_is_not_historical(self):
        rel = 'tools/lean/resource_profiles.py'
        (self.repo / rel).write_bytes(b'# separately committed current verifier\n')
        self.git('add', '.'); self.git('commit', '-qm', 'new verifier fixture')
        self.mapping['current_source'].update(commit=self.git('rev-parse','HEAD').strip(),
                                              tree=self.git('rev-parse','HEAD^{tree}').strip())
        report = self.bind(self.obj())
        self.assertNotEqual(report['historical_sources'][rel]['sha256'],
                            report['current_validation_sources'][rel]['sha256'])

    def test_mixed_historical_source_role_rejected(self):
        self.body['original_inputs'][1]['sha256'] = '0' * 64
        self.write(self.proof, self.body); self.mapping['logical_proofs'] = [r.pin(self.proof)]
        with self.assertRaisesRegex(ValueError, 'mixed historical source'): self.bind(self.obj())

    def test_duplicate_historical_role_rejected(self):
        self.body['original_inputs'].append(copy.deepcopy(self.body['original_inputs'][0]))
        self.write(self.proof, self.body); self.mapping['logical_proofs'] = [r.pin(self.proof)]
        with self.assertRaisesRegex(ValueError, 'duplicate'): self.bind(self.obj())

    def test_unlisted_proof_and_changed_dict_rejected(self):
        obj = self.obj()
        bad = copy.deepcopy(self.body); bad['extra'] = True
        with patch.dict(sys.modules, self.modules):
            with self.assertRaisesRegex(ValueError, 'substituted'): obj.bind(bad, r.pin(self.proof), self.repo)
            other = self.base / 'OTHER.json'; other.write_bytes(self.proof.read_bytes())
            with self.assertRaisesRegex(ValueError, 'unlisted'): obj.bind(self.body, r.pin(other), self.repo)

    def test_non_builder_old_path_still_required(self):
        (self.old / r.SOURCE_ROLES[1]).unlink()
        with self.assertRaises(FileNotFoundError): self.bind(self.obj())

    def test_current_mode_and_symlink_rejected(self):
        p = self.repo / r.BUILDER
        p.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'mode'): self.obj()
        p.chmod(0o644); data = p.read_bytes(); p.unlink()
        elsewhere = self.base / 'builder-copy'; elsewhere.write_bytes(data); p.symlink_to(elsewhere)
        with self.assertRaises(ValueError): self.obj()

    def test_foreign_import_rejected(self):
        self.modules['rebuild_si2_resource_volume'] = types.SimpleNamespace(__file__=str(self.old / r.BUILDER))
        with self.assertRaisesRegex(ValueError, 'foreign'): self.bind(self.obj())

    def test_mapping_and_helper_drift_rejected_at_finish(self):
        obj = self.obj(); self.bind(obj)
        self.mapfile.write_bytes(self.mapfile.read_bytes() + b' ')
        with self.assertRaises(ValueError): obj.finish()
        obj = self.obj(); self.bind(obj)
        (self.repo / r.SOURCE_ROLES[1]).write_bytes(b'drift')
        with self.assertRaises(ValueError): obj.finish()

    def test_wrong_current_root_rejected(self):
        obj = self.obj()
        with self.assertRaisesRegex(ValueError, 'different current source tree'):
            obj.bind(self.body, r.pin(self.proof), self.old)


if __name__ == '__main__': unittest.main()
