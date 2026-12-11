import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import cx64_native_heap_component as h


class CXHeapObservation(unittest.TestCase):
    def fixture(self):
        image = bytearray(0x4000)
        base = h.BASE
        variable, fixed = base+0x100, base+0x180
        nodes, table, partition = base+0x1000, base+0x2000, base+0x3000
        def put(address, words):
            struct.pack_into('<'+str(len(words))+'I', image, address-base, *words)
        v = [fixed, fixed, 0, 0, 0, 0x44594e41, 0, 0,
             nodes, 128, 16, 96, nodes, nodes, 1, 0, 0]
        f = [variable, variable, 0, 0, 0, 0x44594e41, 0, 0,
             partition, partition+256, 128, 256, table, table+8, 1, 0, 0]
        put(variable, v); put(fixed, f)
        put(nodes, [nodes+112, 0, 1, variable, nodes, nodes])
        put(table, [partition, partition+128])
        view = h.View(lambda address, size: image[address-base:address-base+size])
        return image, view, dict(default=variable, fixed=fixed), put, nodes, table

    def test_two_distinct_pool_structures(self):
        _, view, config, _, _, _ = self.fixture()
        pools = h.observe(view, config)
        self.assertEqual([p['kind'] for p in pools], ['variable', 'fixed'])
        self.assertEqual([p['free_payload'] for p in pools], [96, 256])

    def test_variable_counter_must_match_actual_extents(self):
        _, view, config, put, _, _ = self.fixture()
        put(config['default']+44, [100])
        with self.assertRaisesRegex(ValueError, 'count differs'):
            h.observe(view, config)

    def test_reciprocal_links_and_owner_are_required(self):
        for offset, value, message in ((12, h.BASE, 'identity'), (20, h.BASE, 'nonreciprocal')):
            with self.subTest(offset=offset):
                _, view, config, put, nodes, _ = self.fixture()
                put(nodes+offset, [value])
                with self.assertRaisesRegex(ValueError, message):
                    h.observe(view, config)

    def test_fixed_duplicate_and_outside_pointers_rejected(self):
        for value in (h.BASE+0x3000, h.BASE+0x4000):
            with self.subTest(value=value):
                _, view, config, put, _, table = self.fixture()
                put(table+4, [value])
                with self.assertRaises(ValueError):
                    h.observe(view, config)

    def test_busy_pool_rejected(self):
        _, view, config, put, _, _ = self.fixture()
        put(config['default']+12, [h.BASE+0x200])
        with self.assertRaisesRegex(ValueError, 'owner, waiter'):
            h.observe(view, config)

    def test_CM32_boundary_is_not_CX64_boundary(self):
        view = h.View(lambda address, size: bytes(size))
        self.assertEqual(view.physical(0x13fffffc, 4), bytes(4))
        with self.assertRaises(ValueError):
            view.physical(0x14000000, 4)

    def test_retained_real_component_scope_and_identity(self):
        evidence = ROOT/'evidence/cx64-native-heap-r1'
        r = json.loads((evidence/'RESULT.json').read_text())
        self.assertTrue(r['passed'])
        self.assertEqual(len(r['cases']), 8)
        self.assertTrue(all(c['passed'] and c['ABI_preserved'] and c['pools_restored'] for c in r['cases']))
        crossing = [c['report']['request_bytes'] for c in r['cases'] if c['crosses_CM32_end']]
        self.assertEqual(crossing, [16 << 20, 32 << 20])
        self.assertEqual(r['inputs'][0]['sha256'], h.COLD)
        self.assertEqual(r['inputs'][1]['sha256'], h.SNAP)
        self.assertEqual(hashlib.sha256((evidence/'caller.elf').read_bytes()).hexdigest(), r['caller_elf']['sha256'])
        self.assertFalse(r['original_model_segment_accepted'])
        self.assertIsNone(r['original_paired_state'])
        for key in ('whole_OS_model_resume', 'ordinary_PRG_launch', 'OS64_runtime_qualified',
                    'Ndless_installation_qualified', 'NAND_access', 'physical_execution'):
            self.assertFalse(r[key])


if __name__ == '__main__':
    unittest.main()
