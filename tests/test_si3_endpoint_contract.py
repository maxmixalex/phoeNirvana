"""Bound idle continuations must not invent fresh storage-call evidence."""
import copy
import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from si3_runtime_evidence import inspect_resident, STATS


class EndpointContract(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        start = 0x1153c000
        self.runtime = dict(reserved_start=start, reserved_end=start + 4096,
            private_ttbr=start, service_symbols={'pnr_stats': 0x11000080},
            physical_pages=[dict(va=0x11000000, pa=start, mapped=True)],
            tail_canary=dict(address=start + 4032, bytes=64, value=0xa7), symbols={})
        shared = bytearray(0x4000)
        for i, (key, value) in enumerate(dict(calls=2, ready=1, busy=0,
                fault=0, closed=0, last_op=1, last_lba=0).items()):
            self.runtime['symbols']['pnsg_' + key] = 0x11538000 + i * 4
            struct.pack_into('<I', shared, i * 4, value)
        private = bytearray(4096)
        stats = dict.fromkeys(STATS, 0)
        stats.update(initialized=1, mounted=1, last_sequence=2, calls=2,
                     reads=1, lower_calls=1, heap_live=256, heap_peak=512)
        struct.pack_into('<20I', private, 128, *(stats[k] for k in STATS))
        private[4032:] = bytes([0xa7]) * 64
        self.pins = {}
        for name, data in [('module.ram.bin', shared), ('resident.ram.bin', private)]:
            (self.directory / name).write_bytes(data)
            self.pins[name] = dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        self.summary = {'ttbr': 0x10afc000}
        self.events = [dict(kind='si3-gateway-return', layer=layer, result=0,
                           state_restored=True, guest_instructions=100, guest_ns=200)
                       for layer in ('address-space', 'complete-call')]
        self.previous = inspect_resident(self.runtime, self.directory, self.summary, self.events)
        self.assertTrue(self.previous['passed'])
        self.prior = dict(resident_checks=self.previous, ram_pins=self.pins)

    def check(self, events=(), prior=None, requests=0):
        return inspect_resident(self.runtime, self.directory, self.summary, events,
                                prior=prior, storage_requests=requests)

    def test_unobserved_fresh_segment_is_rejected(self):
        self.assertFalse(self.check()['passed'])

    def test_exact_bound_idle_retains_zero_samples(self):
        result = self.check(prior=self.prior)
        self.assertTrue(result['passed'])
        self.assertEqual(result['observed_return_events'], 0)
        self.assertEqual(result['sampled_guest_cost'], {})
        self.assertEqual(result['segment_service_activity'], 'unchanged-bound-resident-state')

    def test_changed_ram_without_observation_is_rejected(self):
        for name in self.pins:
            with self.subTest(name=name):
                path = self.directory / name
                original = path.read_bytes()
                changed = bytearray(original); changed[2048] ^= 1
                path.write_bytes(changed)
                self.assertFalse(self.check(prior=self.prior)['passed'])
                path.write_bytes(original)

    def test_lower_activity_or_missing_counter_rejects_idle(self):
        for value in (1, None, True):
            with self.subTest(value=value):
                self.assertFalse(self.check(prior=self.prior, requests=value)['passed'])

    def test_missing_pin_or_failed_parent_rejects_idle(self):
        for field in ('pin', 'parent'):
            prior = copy.deepcopy(self.prior)
            if field == 'pin': del prior['ram_pins']['resident.ram.bin']
            else: prior['resident_checks']['passed'] = False
            self.assertFalse(self.check(prior=prior)['passed'])

    def test_partial_or_failed_call_cannot_use_idle_path(self):
        self.assertFalse(self.check(events=self.events[:1], prior=self.prior)['passed'])
        events = copy.deepcopy(self.events); events[1]['state_restored'] = False
        self.assertFalse(self.check(events=events, prior=self.prior)['passed'])


if __name__ == '__main__':
    unittest.main()
