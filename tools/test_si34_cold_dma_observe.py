#!/usr/bin/env python3
"""Host-only COW/trace failure controls; no guest or real media input."""
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest

from si34_cold_dma_observe import BOOT2, scan_delta, trace_report, audit_report


class ColdObservationControls(unittest.TestCase):
    def delta(self, rows, geometry=(4, 12, 2), count=None):
        return io.BytesIO(b'PNDELTA1' + struct.pack('<4I', *geometry, len(rows) if count is None else count) +
                          b''.join(struct.pack('<I', i) + data for i, data in rows))

    def test_streamed_delta_equals_independent_materialization(self):
        base = bytes(range(48)); changed = b'\x55'*16
        result = scan_delta(io.BytesIO(base), self.delta([(1, changed)]), (4, 12, 2))
        actual = bytearray(base); actual[16:32] = changed
        self.assertEqual(result['final_SHA256'], hashlib.sha256(actual).hexdigest())
        self.assertEqual(result['changed_bytes'], 16)
        self.assertEqual(result['first_changed_offsets'], list(range(16, 32)))
        self.assertEqual(result['compared_bytes'], 48)

    def test_dirty_identical_and_empty_delta_preserve_full_hash(self):
        base = bytes(range(48))
        for rows in ([], [(0, base[:16]), (2, base[32:])]):
            result = scan_delta(io.BytesIO(base), self.delta(rows), (4, 12, 2))
            self.assertEqual(result['before_SHA256'], result['final_SHA256'])
            self.assertEqual(result['changed_bytes'], 0)

    def test_delta_rejects_duplicate_reordered_outside_and_truncated(self):
        for rows in ([(1, b'0'*16), (1, b'0'*16)], [(2, b'0'*16), (0, b'0'*16)],
                     [(3, b'0'*16)], [(0, b'0'*15)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                scan_delta(io.BytesIO(b'\0'*48), self.delta(rows), (4, 12, 2))

    def test_delta_rejects_geometry_trailer_and_wrong_count(self):
        for blob in (self.delta([], (8, 6, 1)).getvalue(), self.delta([]).getvalue()+b'x',
                     self.delta([(0, b'0'*16)], count=2).getvalue(), b'PNDELTA1\0'):
            with self.subTest(blob=blob), self.assertRaises(ValueError):
                scan_delta(io.BytesIO(b'\0'*48), io.BytesIO(blob), (4, 12, 2))

    def trace(self, events, summary):
        base = [dict(kind='configuration', initial_state='synthetic-reset', entry=0),
                dict(kind='pc-watch', pc=0, step=0)]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'trace.jsonl'
            path.write_text(''.join(json.dumps(x)+'\n' for x in base+events))
            return trace_report(path, summary)

    def test_first_BC_zero_is_not_hardware_evidence(self):
        e = dict(kind='bad-access', step=9, pc=0xdac4, address=0xbc00001c, value=0, width=4, write=False)
        report = self.trace([e, dict(e, kind='mmio')], dict(mmio_accesses=1, unsupported_accesses=1,
            stop_reason='bad-access', instructions=10))
        self.assertEqual(report['outcome'], 'first-BC-unsupported')
        self.assertFalse(report['unsupported_return_values_are_hardware_evidence'])
        self.assertFalse(report['controller_subtype_established'])

    def test_full_no_BC_window_stops_before_boot2(self):
        report = self.trace([], dict(mmio_accesses=0, unsupported_accesses=0, stop_reason='stop-pc', pc=BOOT2))
        self.assertEqual(report['outcome'], 'Boot2-handoff-before-first-BC')
        self.assertFalse(report['no_BC_outside_this_window_proven'])

    def test_truncated_mmio_and_unsupported_streams_rejected(self):
        for mmio, bad in ((1, 0), (0, 1)):
            with self.subTest(mmio=mmio, bad=bad), self.assertRaises(ValueError):
                self.trace([], dict(mmio_accesses=mmio, unsupported_accesses=bad, stop_reason='stop-pc', pc=BOOT2))

    def test_continuation_after_bad_access_rejected(self):
        e = dict(kind='bad-access', step=9, pc=0xdac4, address=0xbc00001c, value=0, width=4, write=False)
        with self.assertRaises(ValueError):
            self.trace([e, dict(e, kind='mmio')], dict(mmio_accesses=1, unsupported_accesses=1,
                stop_reason='bad-access', instructions=11))

    def test_earlier_unsupported_remains_distinct(self):
        e = dict(kind='bad-access', step=9, pc=0x1234, address=0x90120028, value=0, width=4, write=False)
        report = self.trace([e, dict(e, kind='mmio')], dict(mmio_accesses=1, unsupported_accesses=1,
            stop_reason='bad-access', instructions=10))
        self.assertEqual(report['outcome'], 'earlier-unsupported-before-BC')

    def test_audit_rejects_incomplete_commit_missing_export_and_overflow(self):
        good = [dict(kind='delta-export-complete', dirty_blocks=0, raw_block_bytes=135168),
                dict(kind='summary', dirty_blocks=0, program_attempts=0, erase_attempts=0),
                dict(kind='audit-coverage', complete=True, overflow=False)]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'nand.jsonl'
            path.write_text(''.join(json.dumps(x)+'\n' for x in good))
            self.assertTrue(audit_report(path, dict(dirty_blocks=[]))['complete'])
            overflow = copy.deepcopy(good); overflow[-1]['overflow'] = True
            for rows in (good[1:], overflow, [dict(kind='mutation-intent', row=1)]+good,
                         [dict(kind='mutation-committed', row=1)]+good):
                path.write_text(''.join(json.dumps(x)+'\n' for x in rows))
                with self.subTest(rows=rows), self.assertRaises(ValueError):
                    audit_report(path, dict(dirty_blocks=[]))


if __name__ == '__main__': unittest.main()
