import struct
import sys
import unittest
import gzip
import json
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from cx64_public_abi import Memory, SERVICES, dispatch
from build_cx64_readonly_probe import fnv, svc_audit


class PageMemory(Memory):
    def __init__(self, words):
        self.control, self.ttbr, self.words = 1, 0x10000000, words

    def physical(self, address, size):
        if size != 4 or address not in self.words:
            raise ValueError('not an observed table word')
        return struct.pack('<I', self.words[address])


class StaticABI(unittest.TestCase):
    def test_original_low_vector_section_mapping(self):
        m = PageMemory({0x10000000: 0xa4000c12})
        self.assertEqual(m.translate(8), 0xa4000008)

    def test_coarse_small_page_mapping(self):
        m = PageMemory({0x10000000: 0x10004001, 0x1000400c: 0x10008002})
        self.assertEqual(m.translate(0x3123), 0x10008123)

    def test_unmapped_and_unsupported_descriptors(self):
        for descriptor in (0, 3):
            with self.assertRaises(ValueError):
                PageMemory({0x10000000: descriptor}).translate(0)
        for descriptor in (0, 1, 3):
            with self.assertRaises(ValueError):
                PageMemory({0x10000000: 0x10004001, 0x10004000: descriptor}).translate(0)

    def test_virtual_bounds_reject_overflow_and_large_read(self):
        m = PageMemory({})
        for address, count in ((-1, 4), (0xffffffff, 4), (0, 0), (0, 65537)):
            with self.assertRaises(ValueError):
                m.virtual(address, count)

    def test_wrong_firmware_rejected_before_memory(self):
        with self.assertRaisesRegex(ValueError, 'original CX3.1'):
            dispatch(None, b'wrong CM firmware', b'wrong r914')

    def test_probe_has_no_mutating_public_service(self):
        numbers = {row[0] for row in SERVICES}
        self.assertEqual(numbers, {0, 1, 3, 5, 6, 14, 30, 74})
        self.assertFalse(numbers & {2, 15, 16, 19, 20})

    def test_fnv_known_vectors(self):
        self.assertEqual(fnv(b''), 0x811c9dc5)
        self.assertEqual(fnv(b'hello'), 0x4f9f2cab)

    def test_unexpected_compiled_svc_is_rejected(self):
        text = '\n'.join('svc 0x%08x' % x for x in (0, 1, 3, 5, 6, 14, 30, 74))
        self.assertEqual(len(svc_audit(text)), 8)
        with self.assertRaisesRegex(ValueError, 'SVC'):
            svc_audit(text+'\nsvc 0x00000002')
        with self.assertRaisesRegex(ValueError, 'SVC'):
            svc_audit(text.replace('svc 0x0000004a', 'svc 0x00000014'))


class PatchedMemory(Memory):
    def __init__(self, original, patch):
        super().__init__(original.data, original.control, original.ttbr)
        self.patch = patch

    def physical(self, address, size):
        data = bytearray(super().physical(address, size))
        for location, value in self.patch.items():
            if address <= location < address+size:
                data[location-address] ^= value
        return bytes(data)


@unittest.skipUnless(os.environ.get('CX64_FIXTURE_ROOT'), 'requires exact historical private fixture')
class ExactFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from cx64_public_abi import RESOURCE_REL
        root = Path(os.environ['CX64_FIXTURE_ROOT'])
        report = json.loads((root/'CX64-BASELINE-VERIFIED.json').read_text())
        with gzip.open(root/'cx64-base/target/cx31/10-original-about.snp', 'rb') as stream:
            stream.seek(report['snapshot']['cpu_offset'])
            cpu = stream.read(204)
            stream.seek(report['snapshot']['memory_blob_offset'])
            cls.memory = Memory(stream.read(0x40a0000), *struct.unpack_from('<II', cpu, 72))
        cls.raw = (root/'cx64-source/inputs/CX31-original-main.bin').read_bytes()
        cls.resources = (root/'cx64-source'/RESOURCE_REL).read_bytes()

    def test_actual_original_table_and_entries(self):
        result = dispatch(self.memory, self.raw, self.resources)
        self.assertEqual(len(result['services']), 8)
        self.assertTrue(all(x['original_raw_equal'] for x in result['services']))

    def test_wrong_table_vector_dispatcher_or_service_rejected(self):
        for address in (0xa4000008, 0x111fe960, 0x112066fc, 0x103778e0):
            with self.subTest(address=hex(address)), self.assertRaises(ValueError):
                dispatch(PatchedMemory(self.memory, {address: 1}), self.raw, self.resources)

    def test_wrong_raw_or_r914_rejected(self):
        with self.assertRaisesRegex(ValueError, 'original CX3.1'):
            dispatch(self.memory, b'X'+self.raw[1:], self.resources)
        with self.assertRaisesRegex(ValueError, 'r914'):
            dispatch(self.memory, self.raw, b'X'+self.resources[1:])

    def test_wrong_translation_context_rejected(self):
        memory = PatchedMemory(self.memory, {})
        memory.ttbr ^= 0x4000
        with self.assertRaisesRegex(ValueError, 'translation context'):
            dispatch(memory, self.raw, self.resources)


if __name__ == '__main__':
    unittest.main()
