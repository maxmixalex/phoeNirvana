# SPDX-License-Identifier: MIT
"""Synthetic callback/profile negatives; no firmware or model execution."""
import copy
import importlib.util
from pathlib import Path
import struct
import unittest

PATH = Path(__file__).resolve().parents[1]/'tools/revalidate_si34_save_cut_v3.py'
SPEC = importlib.util.spec_from_file_location('save_cut_addendum', PATH)
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class SchedulerProfileTests(unittest.TestCase):
    def setUp(self):
        names = tuple(dict.fromkeys(M.PROFILES['resumed-core'] + M.PROFILES['cold-frontend']))
        self.symbols = {name: 0x1000 + i * 0x100 for i, name in enumerate(names)}
        self.bias = 0x550000000000

    def state(self, profile, bias=None):
        raw = bytearray(152)
        for i, name in enumerate(M.PROFILES[profile]):
            struct.pack_into('<Q', raw, i*24+16,
                (self.bias if bias is None else bias) + self.symbols[name])
        return raw

    def test_exact_cold_and_resume_profiles(self):
        for profile in M.PROFILES:
            with self.subTest(profile=profile):
                result = M.callbacks(self.state(profile), self.symbols, profile)
                self.assertEqual(result['ELF_load_bias'], self.bias)
                self.assertEqual(result['profile'], profile)
                self.assertEqual(len(result['callbacks']), 5)
                self.assertFalse(result['profiles_normalized_together'])

    def test_cold_rejected_as_resume(self):
        with self.assertRaises(ValueError):
            M.callbacks(self.state('cold-frontend'), self.symbols, 'resumed-core')

    def test_resume_rejected_as_cold(self):
        with self.assertRaises(ValueError):
            M.callbacks(self.state('resumed-core'), self.symbols, 'cold-frontend')

    def test_every_corrupt_callback_rejected(self):
        for profile in M.PROFILES:
            for index in range(5):
                with self.subTest(profile=profile, index=index):
                    raw = self.state(profile)
                    raw[index*24+16] ^= 1
                    with self.assertRaises(ValueError):
                        M.callbacks(raw, self.symbols, profile)

    def test_one_callback_from_another_bias_rejected(self):
        raw = self.state('cold-frontend')
        value = struct.unpack_from('<Q', raw, 16+2*24)[0]
        struct.pack_into('<Q', raw, 16+2*24, value+4096)
        with self.assertRaises(ValueError):
            M.callbacks(raw, self.symbols, 'cold-frontend')

    def test_common_unaligned_bias_rejected(self):
        for profile in M.PROFILES:
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                M.callbacks(self.state(profile, self.bias+1), self.symbols, profile)

    def test_zero_bias_and_null_callback_rejected(self):
        with self.assertRaises(ValueError):
            M.callbacks(self.state('cold-frontend', 0), self.symbols, 'cold-frontend')
        raw = self.state('cold-frontend'); struct.pack_into('<Q', raw, 16, 0)
        with self.assertRaises(ValueError):
            M.callbacks(raw, self.symbols, 'cold-frontend')

    def test_unknown_profile_and_missing_symbol_rejected(self):
        with self.assertRaises(ValueError):
            M.callbacks(self.state('cold-frontend'), self.symbols, 'any')
        symbols = dict(self.symbols); del symbols[M.COMMON[0]]
        with self.assertRaises(ValueError):
            M.callbacks(self.state('cold-frontend'), symbols, 'cold-frontend')

    def test_wrong_scheduler_abi_rejected(self):
        for size in (0, 151, 153):
            with self.subTest(size=size), self.assertRaises(ValueError):
                M.callbacks(bytes(size), self.symbols, 'cold-frontend')


class ColdAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.plan = dict(cold_boot1_start=True, raw_payload_intervention=False,
            action='none', input_roles={'nand': {}}, argv=['model', '--boot1', 'boot', '--flash', 'nand'])
        self.summary = dict(machine_resets=0, scheduler_resets=0)

    def test_exact_cold_admitted(self):
        self.assertEqual(M.cold_admission(self.plan, self.summary), 'cold-frontend')

    def test_inherited_snapshot_payload_or_action_rejected(self):
        changes = [('cold_boot1_start', False), ('raw_payload_intervention', True),
            ('action', 'power-cycle-model'), ('input_roles', {'snapshot': {}}),
            ('argv', ['--snapshot-in', 'state']), ('argv', ['--payload', 'code'])]
        for key, value in changes:
            plan = copy.deepcopy(self.plan); plan[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                M.cold_admission(plan, self.summary)

    def test_actual_or_unknown_reset_rejected(self):
        for key in self.summary:
            for value in (1, -1, None, False):
                summary = dict(self.summary); summary[key] = value
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    M.cold_admission(self.plan, summary)


if __name__ == '__main__':
    unittest.main()
