# SPDX-License-Identifier: MIT
"""Synthetic rejection tests only; no firmware or ADC endpoint execution."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location('nest_adc', Path(__file__).parents[1]/'tools/observe_si34_nest_adc_endpoint.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class Admission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ram = bytes(M.RAM_BYTES)
        cls.reader = dict(path='/synthetic/reader.py', bytes=1, sha256=M.ADC_READER_SHA)
        cls.p = dict(reader=cls.reader, schema='si34-pn0506-endpoint-read/1',
            source_schema_verified='si34-cm-adc-segment/1', RAM_bytes=M.RAM_BYTES,
            SRAM_bytes=0x20000, state=dict(RAM_SHA256=hashlib.sha256(cls.ram).hexdigest()))
        cls.p.update({k: True for k in ('source_result_not_transformed', 'input_files_unchanged',
            'every_cumulative_dirty_block_compared_to_snapshot_and_NAND',
            'full_CPU_NZCV_CP15_verified', 'complete_original_device_tail', 'gzip_trailer_verified')})
        cls.p.update({k: False for k in ('guest_execution', 'guest_memory_modified',
            'physical_execution', 'execution_resume_permitted', 'whole_system_qualified')})

    def test_synthetic_contract_only(self):
        M.validate_provenance(self.ram, self.p, self.reader)

    def test_PN0306_cross_profile_refused(self):
        p = copy.deepcopy(self.p); p['source_schema_verified'] = 'si34-wfi-stock-segment/3'
        with self.assertRaises(ValueError): M.validate_provenance(self.ram, p, self.reader)

    def test_schema_refused(self):
        p = copy.deepcopy(self.p); p['schema'] = 'si34-pn0306-endpoint-read/1'
        with self.assertRaises(ValueError): M.validate_provenance(self.ram, p, self.reader)

    def test_all_proof_flags_required(self):
        for key, value in self.p.items():
            if type(value) is bool:
                with self.subTest(key=key):
                    p = copy.deepcopy(self.p); p[key] = not value
                    with self.assertRaises(ValueError): M.validate_provenance(self.ram, p, self.reader)

    def test_changed_reader_refused(self):
        reader = dict(self.reader, sha256='0'*64)
        with self.assertRaises(ValueError): M.validate_provenance(self.ram, self.p, reader)

    def test_changed_RAM_refused(self):
        p = copy.deepcopy(self.p); p['state']['RAM_SHA256'] = '0'*64
        with self.assertRaises(ValueError): M.validate_provenance(self.ram, p, self.reader)

    def test_truncated_RAM_refused(self):
        with self.assertRaises(ValueError): M.validate_provenance(self.ram[:-1], self.p, self.reader)

    def test_parent_pair_controls(self):
        roles = {r: {'synthetic': r} for r in ('binary', 'boot1', 'fixed_time', 'model_build')}
        parent = dict(schema='si34-cm-adc-segment/1', clean=True, inputs=roles,
            paired_state=dict(snapshot={'synthetic': 'SNP'}, media={'synthetic': 'NAND'}))
        child = dict(inputs=dict(roles, snapshot=parent['paired_state']['snapshot'], nand=parent['paired_state']['media']))
        M.paired_parent_identity(child, parent)
        for key in ('snapshot', 'nand', *roles):
            with self.subTest(key=key):
                bad = copy.deepcopy(child); bad['inputs'][key] = {'synthetic': 'different'}
                with self.assertRaises(ValueError): M.paired_parent_identity(bad, parent)
        for key, value in (('clean', False), ('schema', 'si34-wfi-stock-segment/3')):
            bad = dict(parent); bad[key] = value
            with self.assertRaises(ValueError): M.paired_parent_identity(child, bad)


if __name__ == '__main__':
    unittest.main()
