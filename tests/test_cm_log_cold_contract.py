"""Mutations of actual archived metadata, without opening any payload."""
import copy
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import audit_cm_log_cold_contract as audit

FIXTURES = os.environ.get('CM_LOG_COLD_FIXTURE_ROOT')


@unittest.skipUnless(FIXTURES, 'set CM_LOG_COLD_FIXTURE_ROOT to the preserved metadata workspace')
class ColdMetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = Path(FIXTURES)
        base = cls.workspace / 'reset-transaction-r1/cut-descriptor-r1'
        cls.original = [json.loads((base / name).read_text()) for name in
            ('segment-0/plan.json', 'segment-0/result.json', 'segment-1-cold-boot1/plan.json')]
        cls.original.append([json.loads(x) for x in (base / 'segment-0/nand.jsonl').read_text().splitlines()])

    def setUp(self):
        self.docs = copy.deepcopy(self.original)

    def test_actual_metadata_binding_has_no_admission(self):
        result = audit.bind_historical(*self.docs)
        self.assertTrue(result['metadata_binding_passed'])
        for name in ('execution_authorized', 'model_segment_accepted', 'whole_system_acceptance',
                     'archived_media_bytes_revalidated', 'new_log_boundary_observed'):
            self.assertIs(result[name], False)

    def test_real_cold_planner_discards_all_volatile_sentinels(self):
        cut, result, cold, _ = self.docs
        # regenerate_cold supplies a snapshot, raw payload, explicit PC and key;
        # these must all disappear through the real original cold=True branch.
        self.assertEqual(cold, audit.regenerate_cold(cut, cold, result['phases'][1]['media']))
        self.assertEqual(set(cold['input_roles']), {'binary', 'nand', 'boot1', 'fixed_time'})

    def test_historical_reader_never_opens_payload_or_executes(self):
        original_open = Path.open
        def metadata_open(path, *args, **kwargs):
            self.assertIn(path.suffix, ('.json', '.jsonl', '.py', '.inc', '.md', '.cpp'))
            return original_open(path, *args, **kwargs)
        with patch.object(Path, 'open', metadata_open), \
             patch('subprocess.Popen', side_effect=AssertionError('model execution forbidden')), \
             patch.object(audit.reset, 'execute', side_effect=AssertionError('reset execution forbidden')):
            report = audit.review(self.workspace)
        self.assertEqual(len(report['historical']), 2)
        self.assertFalse(report['new_cold_contract_complete'])


def change_argv(cold, flag, value):
    cold['argv'][cold['argv'].index(flag) + 1] = value


def first_row(docs, kind):
    return next(row for row in docs[3] if row['kind'] == kind)


MUTATIONS = {
    'cpu_only_is_not_cold': lambda d: d[0].update(action='cpu-only'),
    'event_reset_is_not_cold': lambda d: d[0].update(action='whole-model'),
    'wrong_exit_code': lambda d: d[1].update(returncode=0),
    'forced_stop': lambda d: d[1].update(forced_stop='wall limit'),
    'input_changed': lambda d: d[1].update(inputs_unchanged=False),
    'incomplete_capture': lambda d: d[1].update(capture_complete=False),
    'wrong_actual_PC': lambda d: d[1]['phases'][1]['observation'].update(pc=0x114fa300),
    'inside_MMIO_is_not_instruction_cut': lambda d: d[1]['phases'][1]['observation'].update(inside_device_handler=True),
    'wrong_capture_action': lambda d: d[1]['phases'][1]['observation'].update(action='cpu-only'),
    'torn_page_claim': lambda d: d[1]['phases'][1]['observation'].update(torn_electrical_programming_modeled=True),
    'wrong_geometry': lambda d: d[1]['phases'][1]['media'].update(bytes=128 << 20),
    'cold_uses_initial_not_cut_media': lambda d: d[2]['input_roles'].update(nand=d[0]['input_roles']['nand']),
    'hidden_snapshot_role': lambda d: d[2]['input_roles'].update(snapshot=d[0]['input_roles']['snapshot']),
    'cold_PC_override': lambda d: change_argv(d[2], '--entry', '0x114fa300'),
    'second_entry_override': lambda d: d[2]['argv'].extend(['--entry', '0x10000000']),
    'snapshot_resume_in_argv': lambda d: d[2]['argv'].extend(['--snapshot-in', '/old.snp']),
    'payload_injection': lambda d: d[2]['argv'].extend(['--load', '0x10000000', '/payload.bin']),
    'CPSR_injection': lambda d: d[2]['argv'].extend(['--set-register', '16', '0x13']),
    'created_memory_injection': lambda d: d[2]['argv'].extend(['--store', '0x114fb644', '0']),
    'UI_at_cold_start': lambda d: d[2]['argv'].extend(['--key-at-us', '1', '0', '1', '1']),
    'different_identity_profile': lambda d: change_argv(d[2], '--cm-identity-profile', 'other'),
    'different_model_hash': lambda d: d[0]['input_roles']['binary'].update(sha256='f' * 64),
    'parent_writable': lambda d: d[2]['environment'].update(PN_NAND_READONLY='0'),
    'wrong_serialized_media_path': lambda d: d[2]['environment'].update(PN_AUDIT_SNAPSHOT_FLASH='/unrelated.raw'),
    'event_in_cold_process': lambda d: d[2]['environment'].update(PN_SI34_ACTION='cpu-only'),
    'extra_environment': lambda d: d[2]['environment'].update(PN_UNKNOWN='1'),
    'unknown_audit_event': lambda d: d[3][-1].update(kind='ignored-write'),
    'audit_sequence_gap': lambda d: d[3][-1].update(seq=d[3][-1]['seq'] + 1),
    'cut_before_final_capture': lambda d: d[3].pop(),
    'wrong_commit_row': lambda d: first_row(d, 'mutation-committed').update(row=0),
    'wrong_commit_command': lambda d: first_row(d, 'mutation-committed').update(value=0xd0),
    'wrong_capture_mutation_ordinal': lambda d: d[1]['phases'][1]['observation'].update(nand_mutation_ordinal=0),
    'normal_footer_substituted_for_cut': lambda d: d[3].append({'kind':'audit-coverage','seq':746,'complete':True}),
}


for name, mutate in MUTATIONS.items():
    def negative(self, mutate=mutate):
        mutate(self.docs)
        with self.assertRaises(ValueError):
            audit.bind_historical(*self.docs)
    setattr(ColdMetadataTests, 'test_reject_' + name, negative)


if __name__ == '__main__':
    unittest.main()
