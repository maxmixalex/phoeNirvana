"""Bounded document preparation must retain native XML and reject corrupt ZIP metadata."""
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

TOOLS = Path(__file__).resolve().parents[1]/'tools'
spec = importlib.util.spec_from_file_location('balanced', TOOLS/'prepare_si34_python_balanced_workload.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def fixture():
    rows = []
    for index, name in enumerate(m.NAMES):
        clear = b'print(1)\n' if index >= 3 else b'opaque native XML token stream'
        if index >= 3:
            c = zlib.compressobj(wbits=-15)
            body = c.compress(clear)+c.flush()
        else:
            body = clear
        # The fixture deliberately leaves XML opaque; the actual-export control
        # separately uses the existing independent method-13/TIXC decoder.
        fields = [20, 20, 0, 13 if index < 3 else 8, 0, 0x21,
                  zlib.crc32(clear), len(body), len(clear), len(name), 0, 0, 0, 0, 0, 0]
        rows.append(dict(name=name, fields=fields, body=body, plain=None))
    return m.pack_members(rows)


class BalancedWorkload(unittest.TestCase):
    def test_replacement_retains_all_XML_bodies_and_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            template = Path(d)/'original.tns'
            data = fixture()
            template.write_bytes(data)
            result = m.prepare(template, Path(d)/'prepared', 16384)
            rows = m.read_members(Path(result['generated_document']['path']).read_bytes())
            for before, after in zip(m.read_members(data)[:3], rows[:3]):
                self.assertEqual(before['body'], after['body'])
                self.assertEqual(before['fields'][:15], after['fields'][:15])
            self.assertEqual(template.read_bytes(), data)
            self.assertEqual([len(r['plain']) for r in rows[3:]], [16384, 16384])

    def test_corrupt_Python_CRC_rejected(self):
        rows = m.read_members(fixture())
        rows[3]['fields'][6] ^= 1
        with self.assertRaisesRegex(ValueError, 'CRC'):
            m.read_members(m.pack_members(rows))

    def test_wrong_local_offset_rejected(self):
        data = bytearray(fixture())
        central = struct.unpack_from('<I', data, len(data)-6)[0]
        struct.pack_into('<I', data, central+42, 1)
        with self.assertRaisesRegex(ValueError, 'offset'):
            m.read_members(bytes(data))

    def test_duplicate_or_unexpected_member_rejected(self):
        rows = m.read_members(fixture())
        rows[4]['name'] = 'ownerone.py'
        with self.assertRaisesRegex(ValueError, 'name'):
            m.read_members(m.pack_members(rows))

    def test_source_is_bounded_valid_syntax_with_short_lines(self):
        for size in (4096, 16384, 32768):
            source = m.program(size, 'a', 50000)
            self.assertEqual(len(source), size)
            self.assertLessEqual(max(map(len, source.splitlines())), 80)
            self.assertIn(b'a=list(range(50000))', source)
        for size in (1023, 32769):
            with self.assertRaises(ValueError):
                m.program(size, 'a', 50000)


if __name__ == '__main__':
    unittest.main()
