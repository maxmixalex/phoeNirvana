"""Seed import boundaries and the explicit RTC model, without a physical device."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'host')]
from si34_log_seed import check_seed, copy_new, fresh_binding, SEED_BYTES
from si34_log_seed_rtc import RTC, RTC_DESCRIPTOR, admit_request
from phoeplatform.storage import pin, verify_binding


class LogSeedBoundaries(unittest.TestCase):
    def test_seed_checks_all_bytes_and_exact_size(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'seed.bin'
            path.write_bytes(b'\xff'*SEED_BYTES)
            self.assertEqual(check_seed(pin(path)), path)
            with path.open('r+b') as file:
                file.seek(SEED_BYTES-1)
                file.write(b'\xfe')
            with self.assertRaisesRegex(ValueError, 'exact native empty'):
                check_seed(pin(path))
            path.write_bytes(b'\xff'*(SEED_BYTES-1))
            with self.assertRaisesRegex(ValueError, 'exact native empty'):
                check_seed(pin(path))

    def test_seeded_or_unknown_input_is_rejected_before_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'binding.json'
            for schema in ('si34-offline-seeded-storage-binding/1', 'unknown'):
                path.write_text(json.dumps(dict(schema=schema)))
                before = path.read_bytes()
                with self.assertRaisesRegex(ValueError, 'fresh unseeded'):
                    fresh_binding(path)
                self.assertEqual(path.read_bytes(), before)

    def test_copy_is_independent_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as directory:
            source, target = (Path(directory)/name for name in ('source', 'target'))
            source.write_bytes(b'immutable fresh volume')
            copy_new(source, target)
            self.assertNotEqual(source.stat().st_ino, target.stat().st_ino)
            target.write_bytes(b'independent mutation')
            self.assertEqual(source.read_bytes(), b'immutable fresh volume')
            with self.assertRaises(FileExistsError):
                copy_new(source, target)
            self.assertEqual(target.read_bytes(), b'independent mutation')

    def test_symlink_input_cannot_be_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            source, link = (Path(directory)/name for name in ('source', 'link'))
            source.write_text('{}')
            link.symlink_to(source)
            with self.assertRaisesRegex(ValueError, 'regular unmapped'):
                verify_binding(link)


class RTCModelBoundaries(unittest.TestCase):
    def test_epoch_is_external_and_programmed_offset_is_respected(self):
        rtc = RTC(1700000000)
        self.assertEqual(rtc.read(0, 4, 0x100174dc), 1700000000)
        rtc.write(8, 4, 42, 0x10017500)
        self.assertEqual(rtc.read(0, 4, 0x100174dc), 42)
        self.assertEqual(rtc.read(0x14, 4, 0), 0)
        with self.assertRaisesRegex(ValueError, 'unknown RTC read'):
            rtc.read(4, 4, 0)
        with self.assertRaisesRegex(ValueError, 'unknown RTC write'):
            rtc.write(0, 4, 1, 0)
        with self.assertRaisesRegex(ValueError, 'unknown RTC read'):
            rtc.read(0, 1, 0)

    def test_only_original_rtc_registration_and_original_time_caller_admitted(self):
        handle, request = RTC_DESCRIPTOR, 0x30300100
        words = {handle+0xc: 1, handle+0x64: 5, handle+0x70: 0x10016c80,
                 handle+0x40: handle, handle+0x44: 0x494f4452, handle+0x48: 0x10074aa8,
                 request: 0x3e9, request+4: 0, request+0x24: 0x30300200}
        word = lambda address: words[address]
        self.assertEqual(admit_request(word, handle, request, 0x100170e4)['opcode'], 0x3e9)
        with self.assertRaisesRegex(ValueError, 'original time caller'):
            admit_request(word, handle, request, 0x100170e8)
        words[request] = 0x3ea
        with self.assertRaisesRegex(ValueError, 'opcode/output'):
            admit_request(word, handle, request, 0x100170e4)
        words[request] = 0x3e9
        words[handle+0x70] = 0x12345678
        with self.assertRaisesRegex(ValueError, 'registration differs'):
            admit_request(word, handle, request, 0x100170e4)


if __name__ == '__main__':
    unittest.main()
