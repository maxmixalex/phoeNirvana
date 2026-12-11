"""Independent tiny host fixtures: no model, ARM, original reports or disks."""
from pathlib import Path
import copy
import importlib.util
import json
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('reviewed_full_runner', ROOT/'tools/run_si2_full_system.py')
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


class ResumeContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.paths = {}
        for role in ('binary', 'runtime', 'nand', 'boot1', 'fixed_time', 'snapshot', 'volume', 'extra'):
            p = self.root/role
            p.write_bytes(('distinct fixture '+role).encode())
            self.paths[role] = p
        self.paths['runtime'].write_text(json.dumps({'symbols': {'pnsi_model_transfer': 0x11538000}, 'sectors': 15555}))
        self.current = {k: r.pin(p) for k, p in self.paths.items() if k != 'extra'}
        self.inv = {'schema': 'si2-complete-os-invocation/2',
                    'input_roles': copy.deepcopy(self.current),
                    'inputs': list(copy.deepcopy(self.current).values())+[r.pin(self.paths['extra'])]}
        self.invpath = self.root/'invocation.json'
        self.invpath.write_text(json.dumps(self.inv))
        state = {'uuid': '2'*32, 'generation': 3, 'sectors': 15555,
                 'sector_bytes': 2048, 'stored_sectors': 1,
                 'semantic_sha256': '0'*64, 'capacity_bytes': 15555*2048, 'base_sha256': None}
        self.report = {'schema': 'si2-complete-os-model-run/2', 'returncode': 0,
            'server_returncode': 0, 'invocation': r.pin(self.invpath), 'invocation_unchanged': True,
            'summary': {'stop_reason': 'guest-time-limit', 'unsupported_accesses': 0,
                        'fault_state': {'address': 0, 'data_status': 0, 'instruction_status': 0}},
            'storage': {'schema': 'si2-model-disk-server/1', 'error': None, 'state_error': None,
                        'close_error': None, 'completion': 'transport_closed',
                        'failed_write_may_have_committed': False, 'requests': 1,
                        'acknowledgements_written': 1, 'before': copy.deepcopy(state), 'after': state},
            'nand_audit_complete': True, 'nand_mutation_intents': 0, 'inputs_unchanged': True,
            'model_segment_accepted': True,
            'paired_state': {'snapshot': self.current['snapshot'], 'volume': self.current['volume'],
                             'storage_after': copy.deepcopy(state)},
            'artifacts': [self.current['snapshot'], self.current['volume'], r.pin(self.paths['extra'])]}
        self.manifest = self.root/'result.json'
        self.save_report()

    def tearDown(self):
        self.tmp.cleanup()

    def save_report(self):
        self.manifest.write_text(json.dumps(self.report))

    def save_invocation_as_captured(self):
        self.invpath.write_text(json.dumps(self.inv))
        self.report['invocation'] = r.pin(self.invpath)
        self.save_report()

    def test_valid_and_verified_relocation(self):
        self.assertEqual(r.verify_resume(self.manifest, self.current)['expected_state'], self.report['storage']['after'])
        relocated = dict(self.current)
        for name in self.current:
            p = self.root/('relocated-'+name)
            p.write_bytes(self.paths[name].read_bytes())
            relocated[name] = r.pin(p)
        self.assertEqual(r.verify_resume(self.manifest, relocated)['expected_state'], self.report['storage']['after'])

    def test_old_v1_rejected(self):
        self.report['schema'] = 'si2-complete-os-model-run/1'
        self.save_report()
        with self.assertRaises(ValueError): r.verify_resume(self.manifest, self.current)

    def test_input_role_substitution(self):
        for role in ('binary', 'runtime', 'nand', 'boot1', 'fixed_time'):
            wrong = dict(self.current)
            wrong[role] = r.pin(self.paths['extra'])  # already in captured inputs
            with self.subTest(role=role), self.assertRaises(ValueError): r.verify_resume(self.manifest, wrong)

    def test_snapshot_and_volume_role_substitution(self):
        for role in ('snapshot', 'volume'):
            wrong = dict(self.current)
            wrong[role] = r.pin(self.paths['extra'])  # already a captured artifact
            with self.subTest(role=role), self.assertRaises(ValueError): r.verify_resume(self.manifest, wrong)

    def test_clock_none_present_and_missing_are_distinct(self):
        current = dict(self.current, fixed_time=None)
        with self.assertRaises(ValueError): r.verify_resume(self.manifest, current)
        self.inv['input_roles']['fixed_time'] = None
        self.save_invocation_as_captured()
        r.verify_resume(self.manifest, current)
        with self.assertRaises(ValueError): r.verify_resume(self.manifest, self.current)
        del self.inv['input_roles']['fixed_time']
        self.save_invocation_as_captured()
        with self.assertRaises(ValueError): r.verify_resume(self.manifest, current)

    def test_modified_invocation_rejected(self):
        self.inv['input_roles']['runtime'] = self.current['binary']
        self.invpath.write_text(json.dumps(self.inv))  # do not change captured result pin
        with self.assertRaises(ValueError): r.verify_resume(self.manifest, self.current)

    def test_missing_role_membership_rejected(self):
        self.inv['inputs'] = [p for p in self.inv['inputs'] if p != self.current['runtime']]
        self.save_invocation_as_captured()
        with self.assertRaises(ValueError): r.verify_resume(self.manifest, self.current)

    def test_missing_paired_artifact_or_state_rejected(self):
        original = copy.deepcopy(self.report)
        self.report['artifacts'] = [self.current['volume']]
        self.save_report()
        with self.assertRaises(ValueError): r.verify_resume(self.manifest, self.current)
        self.report = original
        self.report['paired_state']['storage_after']['generation'] += 1
        self.save_report()
        with self.assertRaises(ValueError): r.verify_resume(self.manifest, self.current)

    def test_fault_prior_and_unverified_invocation_rejected(self):
        original = copy.deepcopy(self.report)
        for mutate in (
            lambda x: x['summary']['fault_state'].update(address=4),
            lambda x: x['summary'].update(stop_reason='stop-pc'),
            lambda x: x['summary'].update(stop_reason='wall-time-limit'),
            lambda x: x.update(invocation_unchanged=False),
            lambda x: x.update(model_segment_accepted=False),
        ):
            self.report = copy.deepcopy(original)
            mutate(self.report)
            self.save_report()
            with self.assertRaises(ValueError): r.verify_resume(self.manifest, self.current)

    def test_explicit_storage_failures_and_missing_fields_rejected(self):
        for key in ('error', 'state_error', 'close_error', 'completion',
                    'failed_write_may_have_committed', 'requests',
                    'acknowledgements_written', 'before', 'after'):
            bad = copy.deepcopy(self.report)
            del bad['storage'][key]
            with self.subTest(key=key): self.assertTrue(r.execution_failures(bad))
        bad = copy.deepcopy(self.report)
        bad['storage']['failed_write_may_have_committed'] = True
        self.assertTrue(r.execution_failures(bad))

    def test_invalid_resume_refused_before_output_copy_or_process(self):
        self.report['schema'] = 'si2-complete-os-model-run/1'
        self.save_report()
        out = self.root/'must-not-be-created'
        argv = ['runner', '--resume', '--resume-manifest', str(self.manifest), '--output', str(out)]
        for role in ('binary', 'runtime', 'snapshot', 'nand', 'boot1', 'volume'):
            argv += ['--'+role, str(self.paths[role])]
        argv += ['--fixed-time', str(self.paths['fixed_time'])]
        with mock.patch.object(sys, 'argv', argv), mock.patch.object(r, 'VirtualDisk') as disk, \
             mock.patch.object(r.shutil, 'copyfileobj') as copyfile, \
             mock.patch.object(r.subprocess, 'Popen') as process:
            with self.assertRaises(ValueError): r.main()
            disk.assert_not_called()
            copyfile.assert_not_called()
            process.assert_not_called()
        self.assertFalse(out.exists())

    def test_unknown_storage_schema_rejected(self):
        bad = copy.deepcopy(self.report)
        bad['storage']['schema'] = 'unrelated-report/1'
        self.assertTrue(r.execution_failures(bad))

    def test_empty_or_incomplete_volume_states_rejected_before_copy(self):
        for role in ('before', 'after'):
            for state in ({}, {'uuid': '2'*32}):
                bad = copy.deepcopy(self.report)
                bad['storage'][role] = state
                if role == 'after':
                    bad['paired_state']['storage_after'] = state
                with self.subTest(role=role, state=state):
                    self.assertTrue(r.execution_failures(bad))
                    self.manifest.write_text(json.dumps(bad))
                    with self.assertRaises(ValueError): r.verify_resume(self.manifest, self.current)

    def test_negative_or_noninteger_ack_counts_rejected(self):
        for request, ack in [(-1, -1), (1, True), (1, 1.0)]:
            bad = copy.deepcopy(self.report)
            bad['storage'].update(requests=request, acknowledgements_written=ack)
            with self.subTest(request=request, ack=ack): self.assertTrue(r.execution_failures(bad))


if __name__ == '__main__':
    unittest.main()
