import io
import pathlib
import struct
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
sys.path.insert(0, str(ROOT/'host'))
from verify_cx64_original_baseline import header, nand_layout, read_exact, checked, BOOT1_PATH, FLASH_PATH
from phoeplatform import diagnose, example_request


class HistoricalCXBaseline(unittest.TestCase):
    def make_header(self, version=0x504e0005, flash=FLASH_PATH):
        return struct.pack('<II', 0xcafebee0, version) + BOOT1_PATH.encode().ljust(512,b'\0') + flash.encode().ljust(512,b'\0')

    def test_no_conversion_or_identity_swapping(self):
        result = header(io.BytesIO(self.make_header()))
        self.assertFalse(result['identity_tag_present'])
        for version in (0x504e0105, 0x504e0106, 3):
            with self.assertRaises(ValueError):
                header(io.BytesIO(self.make_header(version=version)))
        for flash in ('/tmp/other-NAND.raw', FLASH_PATH+'x'):
            with self.assertRaises(ValueError):
                header(io.BytesIO(self.make_header(flash=flash)))
        with self.assertRaises(ValueError):
            header(io.BytesIO(self.make_header()[:-1]))

    def test_modified_NAND_map_and_geometry_are_bounded(self):
        data = bytearray(4232)
        struct.pack_into('<BBHB3xI', data, 0, 0xec, 0xa1, 2112, 6, 65536)
        data[49+1023] = 1
        self.assertEqual(sum(nand_layout(data)), 1)
        for offset, value in ((49,2), (49+1024,1), (4,7)):
            bad = data.copy(); bad[offset] = value
            with self.assertRaises(ValueError): nand_layout(bad)
        with self.assertRaises(ValueError): nand_layout(data[:-1])

    def test_actual_bytes_and_read_bounds(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory)/'not-a-pinned-input'; path.write_bytes(b'changed')
            with self.assertRaises(ValueError): checked(path, {'bytes':7, 'sha256':'0'*64})
        for size in (-1, 135169):
            with self.assertRaises(ValueError): read_exact(io.BytesIO(b''), size)
        with self.assertRaises(ValueError): read_exact(io.BytesIO(b'a'), 2)

    def test_historical_CX_observation_does_not_register_SI34(self):
        request = example_request(); request['platform'] = 'cx'; request['identity']['ram_bytes'] = 64<<20
        result = diagnose(request)
        self.assertFalse(result['configuration_recognized'])
        self.assertFalse(result['offline_model_build_allowed'])
        self.assertFalse(result['model_execution_authorized'])
        self.assertFalse(result['physical_launch_allowed'])


if __name__ == '__main__': unittest.main()
