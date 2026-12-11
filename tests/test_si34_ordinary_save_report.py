from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from report_si34_ordinary_native_save import checked_pin, ordinary_gate, compact_gate, pin


class OrdinarySaveInputTests(unittest.TestCase):
    def accepted(self):
        return dict(schema='si34-ordinary-lifecycle-segment/1', accepted=True, clean=True,
            input_bytes_unchanged=True, media_unchanged_during_guest=True,
            NAND_audit_complete=True, ordered=True, returncode=0, forced_stop=None,
            physical_execution=False, paired_state=dict(snapshot={}, media={}),
            mutation_intents=3, commits=3)

    def test_real_ordinary_shape(self):
        ordinary_gate(self.accepted())

    def test_rejects_failed_or_incomplete_ordinary_evidence(self):
        for field in ('accepted', 'clean', 'input_bytes_unchanged',
                      'media_unchanged_during_guest', 'NAND_audit_complete', 'ordered'):
            for value in (False, None, 1):
                row=self.accepted();row[field]=value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    ordinary_gate(row)

    def test_does_not_accept_legacy_names_in_place_of_real_schema(self):
        row=self.accepted();del row['accepted'];row['model_segment_accepted']=True
        with self.assertRaises(ValueError):ordinary_gate(row)
        row=self.accepted();row['paired_state']['NAND']=row['paired_state'].pop('media')
        with self.assertRaises(ValueError):ordinary_gate(row)

    def test_rejects_forced_stop_and_inconsistent_commit_counts(self):
        for field,value in (('forced_stop','host-time-limit'),('returncode',False),
                            ('commits',2),('commits',-1),('physical_execution',True)):
            row=self.accepted();row[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):ordinary_gate(row)

    def test_input_pin_detects_same_size_mutation(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'input';p.write_bytes(b'first');record=pin(p)
            self.assertEqual(checked_pin(record),p)
            p.write_bytes(b'other')
            with self.assertRaises(ValueError):checked_pin(record)


class CompactSaveInputTests(unittest.TestCase):
    def accepted(self):
        return dict(schema='si34-compact-ordinary-lifecycle-segment/1', accepted=True, clean=True,
            input_bytes_unchanged=True, media_unchanged_during_guest=True,
            NAND_audit_complete=True, ordered=True, usb_complete=True, returncode=0, forced_stop=None,
            physical_execution=False, raw_NAND_created=False,
            cumulative_overlay=dict(bytes=138412032, sha256='fixture', dirty_blocks=[], every_materialized_byte_compared=False),
            paired_state=dict(snapshot={}, media_base={}, media_delta={}, reconstructed_media={},
                              snapshot_verification={}), mutation_intents=3, commits=3)

    def test_actual_compact_shape_is_distinct(self):
        compact_gate(self.accepted())
        with self.assertRaises(ValueError):ordinary_gate(self.accepted())
        with self.assertRaises(ValueError):compact_gate(OrdinarySaveInputTests().accepted())

    def test_missing_or_renamed_compact_evidence_rejected(self):
        for field in self.accepted()['paired_state']:
            row=self.accepted();row['paired_state'].pop(field)
            with self.subTest(field=field),self.assertRaises(ValueError):compact_gate(row)
        row=self.accepted();row['paired_state']['media']=row['paired_state'].pop('reconstructed_media')
        with self.assertRaises(ValueError):compact_gate(row)

    def test_failed_or_unpaired_compact_result_rejected(self):
        for field,value in [('accepted',1),('clean',False),('usb_complete',False),
                            ('forced_stop','host-time-limit'),('raw_NAND_created',True),
                            ('cumulative_overlay',False),('commits',2),('returncode',False)]:
            row=self.accepted();row[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):compact_gate(row)


if __name__ == '__main__':
    unittest.main()
