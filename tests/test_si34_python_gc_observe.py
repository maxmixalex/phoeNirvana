"""GC accounting rejects corrupt ownership and separates aliased contexts."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from si34_python_gc_observe import BASE, CTX, inspect, inspect_contexts


class NativeGCFixture:
    def __init__(self):
        self.ram = bytearray(32 << 20)
        self.owner = BASE + 0x1000
        self.put(self.owner + 20, 0x44594e41)
        self.ram[0x1018:0x1020] = b'PSMEM\0\0\0'
        self.put(self.owner + 32, BASE + 0x2000, 0x100000, 0, 100000)
        self.put(0x11330390, self.owner)

    def put(self, address, *words):
        struct.pack_into('<' + 'I' * len(words), self.ram, address - BASE, *words)

    def arena(self, context, pointer, table):
        # Four 16-byte GC blocks per AT byte; native allocation includes tables.
        table_bytes = len(table)
        final = pointer + table_bytes
        start = (final + (table_bytes * 4 + 7) // 8 + 15) & ~15
        end = start + table_bytes * 64
        previous = pointer - 32
        self.put(previous, pointer - 16)
        self.put(pointer - 16, end, previous, 0, self.owner)
        self.put(end, end + 32, pointer - 16, 1, self.owner)
        self.ram[pointer - BASE:pointer - BASE + table_bytes] = table
        self.put(context + 0x274, pointer, table_bytes, final, start, end)
        return end


class PythonGCObservation(unittest.TestCase):
    def setUp(self):
        self.f = NativeGCFixture()
        self.pointer = BASE + 0x3000
        # HEAD, TAIL, FREE, FREE, HEAD, FREE, FREE, FREE.
        self.f.arena(CTX, self.pointer, bytes([0x09, 0x01]))

    def test_runtime_capacity_and_fragmentation(self):
        observed = inspect(self.f.ram)
        gc = observed['GC']
        self.assertEqual(gc['total_bytes'], 128)
        self.assertEqual(gc['used_bytes'], 48)
        self.assertEqual(gc['free_bytes'], 80)
        self.assertEqual(gc['largest_free_bytes'], 48)
        self.assertEqual(gc['allocation_count'], 2)
        self.assertEqual(gc['backing_metadata_and_alignment_bytes'], 16)
        self.assertEqual([a['bytes'] for a in gc['allocations']], [32, 16])

    def test_saved_and_global_aliases_count_once(self):
        saved = BASE + 0x6000
        self.f.ram[saved-BASE:saved-BASE+0x3a0] = self.f.ram[CTX-BASE:CTX-BASE+0x3a0]
        observed = inspect_contexts(self.f.ram, [CTX, saved])
        self.assertEqual(observed['unique_arena_count'], 1)
        self.assertEqual(observed['aliases_not_counted_as_additional_arenas'], 1)
        self.assertEqual(observed['total_GC_capacity_bytes'], 128)
        self.assertEqual(observed['total_GC_used_bytes'], 48)
        self.assertTrue(observed['context_ownership_must_be_established_by_caller'])

    def test_two_context_budgets_are_separate_from_native_free(self):
        saved = BASE + 0x6000
        self.f.arena(saved, BASE + 0x4000, bytes([0, 0, 0, 0]))
        observed = inspect_contexts(self.f.ram, [CTX, saved])
        self.assertEqual(observed['total_GC_capacity_bytes'], 384)
        self.assertEqual(observed['total_GC_free_bytes'], 336)
        self.assertEqual(observed['largest_request_in_any_one_arena_bytes'], 256)
        self.assertEqual(len(observed['native_owners']), 1)
        self.assertEqual(observed['native_owners'][0]['native_free_bytes'], 100000)

    def test_free_or_nonreciprocal_backing_is_rejected(self):
        for label, address, value in [
                ('extent/status', self.pointer-8, 1),
                ('predecessor', self.pointer-32, self.pointer),
                ('successor', self.pointer+144+4, self.pointer)]:
            with self.subTest(label=label):
                changed = bytearray(self.f.ram)
                struct.pack_into('<I', changed, address-BASE, value)
                with self.assertRaisesRegex(ValueError, label):
                    inspect(changed)

    def test_mark_phase_or_orphan_tail_rejected(self):
        for value, label in [(3, 'mark phase'), (2, 'orphan')]:
            with self.subTest(label=label):
                changed = bytearray(self.f.ram)
                changed[self.pointer-BASE] = value
                with self.assertRaisesRegex(ValueError, label):
                    inspect(changed)

    def test_alias_with_different_boundaries_rejected(self):
        saved = BASE + 0x6000
        self.f.ram[saved-BASE:saved-BASE+0x3a0] = self.f.ram[CTX-BASE:CTX-BASE+0x3a0]
        # Individually valid smaller arena inside the same native allocation.
        start = self.pointer + 16
        self.f.put(saved+0x278, 1, self.pointer+1, start, start+64)
        with self.assertRaisesRegex(ValueError, 'aliased contexts disagree'):
            inspect_contexts(self.f.ram, [CTX, saved])

    def test_explicit_unique_contexts_required(self):
        for contexts in ([], [CTX, CTX]):
            with self.assertRaisesRegex(ValueError, 'unique context'):
                inspect_contexts(self.f.ram, contexts)

    def test_distinct_but_overlapping_backings_rejected(self):
        saved = BASE + 0x6000
        self.f.arena(CTX, self.pointer, bytes(32))
        self.f.arena(saved, self.pointer+256, bytes(2))
        with self.assertRaisesRegex(ValueError, 'allocations overlap'):
            inspect_contexts(self.f.ram, [CTX, saved])


if __name__ == '__main__':
    unittest.main()
