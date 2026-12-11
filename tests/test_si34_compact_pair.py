"""Host-only compact closure tests; no CPU execution or full NAND copies."""
import copy
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from si34_compact_pair import identity, read_compact_ram, snapshot_delta, verify_pair, SCHEMA
from si34_compact_ordinary_media import blocks
from si34_lifecycle_stock import pin


class DeltaFormat(unittest.TestCase):
    def test_rejects_malformed_or_trailing_delta(self):
        header = b'PNDELTA1' + struct.pack('<4I', 2112, 65536, 6, 0)
        cases = [b'', header + b'x', b'PNDELTA1' + struct.pack('<4I', 2048, 65536, 6, 0),
                 b'PNDELTA1' + struct.pack('<4I', 2112, 65536, 6, 1) + struct.pack('<I', 1024)]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bad.delta'
            for data in cases:
                with self.subTest(data=data):
                    path.write_bytes(data)
                    with self.assertRaises(ValueError): list(blocks(path))

    def test_no_other_platform_identity_inherited(self):
        for model, product, ram in [('cx', 256, 64), ('cm', 256, 32), ('cm-cas', 272, 64)]:
            with self.subTest(model=model, ram=ram), self.assertRaises(ValueError):
                identity(dict(model=model, product=product, ram_mib=ram))


@unittest.skipUnless(os.getenv('CM_COMPACT_PARENT') and os.getenv('CM_COMPACT_BASE'),
                     'retained accepted ordinary Home fixture required')
class ActualOrdinaryHome(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parent = Path(os.environ['CM_COMPACT_PARENT'])
        cls.base = Path(os.environ['CM_COMPACT_BASE'])
        cls.result = json.loads(cls.parent.read_text())
        cls.snapshot = Path(cls.result['paired_state']['snapshot']['path'])
        cls.delta = cls.parent.parent / 'final.delta'
        cls.boot = cls.result['inputs']['boot1']['path']
        cls.flash = cls.result['paired_state']['media']['path']
        cls.before = [pin(p) for p in (cls.parent, cls.base, cls.snapshot, cls.delta)]

    @classmethod
    def tearDownClass(cls):
        if [pin(r['path']) for r in cls.before] != cls.before:
            raise AssertionError('actual fixture changed during host observation')

    def rejected_result(self, mutate):
        r = copy.deepcopy(self.result); mutate(r)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'RESULT.json'; path.write_text(json.dumps(r))
            with self.assertRaises(ValueError): verify_pair(path, self.base)

    def test_failed_parent_rejected(self):
        self.rejected_result(lambda r: r.update(accepted=False))

    def test_changed_model_rejected(self):
        self.rejected_result(lambda r: r['inputs']['binary'].update(sha256='0' * 64))

    def test_incomplete_audit_rejected(self):
        self.rejected_result(lambda r: r.update(commits=r['mutation_intents'] + 1))

    def test_plan_input_mismatch_rejected(self):
        self.rejected_result(lambda r: r['inputs']['actions'].update(sha256='0' * 64))

    def test_unreviewed_compact_runner_rejected(self):
        r = copy.deepcopy(self.result)
        plan = json.loads(Path(r['plan']['path']).read_text())
        plan.update(schema='si34-compact-ordinary-lifecycle-plan/1',
                    cumulative_snapshot_overlay=True, raw_NAND_created=False, helper_sources=[])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'PLAN.json'; path.write_text(json.dumps(plan))
            r.update(schema=SCHEMA, plan=pin(path))
            result = Path(tmp) / 'RESULT.json'; result.write_text(json.dumps(r))
            with self.assertRaisesRegex(ValueError, 'independently reviewed compact runner required'):
                verify_pair(result, self.base)

    def test_wrong_base_rejected_without_materialization(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'wrong.raw'; path.write_bytes(b'not the original base')
            with self.assertRaises(ValueError): verify_pair(self.parent, path)

    def test_missing_snapshot_dirty_blocks_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'empty.delta'
            path.write_bytes(b'PNDELTA1' + struct.pack('<4I', 2112, 65536, 6, 0))
            with self.assertRaisesRegex(ValueError, 'snapshot/delta dirty bytes differ'):
                snapshot_delta(self.snapshot, self.result['summary'], path, self.boot, self.flash)

    def test_summary_CPU_mismatch_rejected(self):
        summary = copy.deepcopy(self.result['summary']); summary['registers'][0] ^= 1
        with self.assertRaisesRegex(ValueError, 'CPU/CP15 snapshot summary mismatch'):
            snapshot_delta(self.snapshot, summary, self.delta, self.boot, self.flash)

    def test_serialized_path_substitution_rejected(self):
        with self.assertRaisesRegex(ValueError, 'snapshot path closure differs'):
            snapshot_delta(self.snapshot, self.result['summary'], self.delta, self.boot, self.base)

    def test_callback_identity_rejects_unknown_symbol_or_unaligned_bias(self):
        from compare_si34_compact_host_callbacks import callback_identity
        model = self.result['inputs']['binary']['path']
        offsets = [0x24b90, 0x450a0, 0xfbc0, 0x15b50, 0x15880]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'component-tail.gz'
            for bad_bias, bad_symbol in [(True, False), (False, True)]:
                data = bytearray(536); bias = 0x100001 if bad_bias else 0x100000
                for i, offset in enumerate(offsets):
                    struct.pack_into('<Q', data, i*24+16, bias+offset+(8 if bad_symbol and i == 3 else 0))
                for offset, magic, size in [(0, 0x4d554e50, 32), (32, 0x53534e50, 256),
                                           (288, 0x57504e50, 32), (320, 0x48504e50, 64)]:
                    struct.pack_into('<3I', data, 152+offset, magic, 1, size)
                path.write_bytes(gzip.compress(data, mtime=0))
                with self.subTest(bad_bias=bad_bias, bad_symbol=bad_symbol), self.assertRaisesRegex(ValueError, 'every callback'):
                    callback_identity(path, len(data), model)

    def test_actual_snapshot_delta_and_whole_NAND_equal(self):
        proof = verify_pair(self.parent, self.base)
        self.assertEqual(proof['logical_media']['sha256'], self.result['paired_state']['media']['sha256'])
        self.assertEqual(proof['snapshot_verification']['dirty_blocks'], 472)
        self.assertTrue(proof['snapshot_verification']['complete_original_device_tail'])
        self.assertFalse(proof['raw_NAND_created'])

    def test_observer_reads_identical_native_RAM(self):
        from si34_launcher_handoff.read_stock_vfs import read_ram
        ram, proof = read_compact_ram(self.parent, self.base)
        digest = hashlib.sha256(ram).hexdigest(); self.assertEqual(len(ram), 32 << 20)
        del ram
        ordinary, layout = read_ram(self.snapshot, self.result['summary'])
        self.assertEqual(hashlib.sha256(ordinary).hexdigest(), digest)
        self.assertEqual(proof['serialized_layout'], layout)
        self.assertFalse(proof['guest_execution'])


if __name__ == '__main__': unittest.main()
