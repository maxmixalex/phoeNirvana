"""Actual archive/restore C with ordinary host file ABI and I/O fault injection."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from build_si34_container_archive import expected_header,parse_record,paths


class ArchiveFiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.base=Path(cls.temp.name)
        cls.identity=dict(bytes=22528+2048*8,sectors=8,uuid='20'*16,protocol=1)
        cls.nonce=bytes.fromhex('39'*16);cls.names=paths(cls.identity,cls.nonce)
        (cls.base/'archive_expected.h').write_text(expected_header(cls.identity,cls.nonce))
        header=bytearray(2048);header[:8]=b'PNSTX03\0'
        struct.pack_into('<6I',header,8,3,2048,2048,8,4,22528);header[32:48]=bytes.fromhex(cls.identity['uuid'])
        struct.pack_into('<I',header,48,1);struct.pack_into('<I',header,52,zlib.crc32(header))
        cls.user=bytes(header)+bytes((i*37+19)%256 for i in range(cls.identity['bytes']-2048))
        cls.executables={};legacy=ROOT/'legacy/CM24/source/boot/compressed'
        for mode in ('archive','restore'):
            target=cls.base/mode
            subprocess.run(['cc','-std=c11','-O2','-DZ7_SFX','-Wall','-Wextra','-Werror',
                '-DPNA_RESTORE='+str(int(mode=='restore')),'-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
                '-I'+str(cls.base),'-I'+str(ROOT/'src/installer'),'-I'+str(ROOT/'src/stock_container'),'-I'+str(legacy),
                str(ROOT/'tests/model/si34_archive_file_shim.c'),str(ROOT/'src/installer/ordinary_archive.c'),
                str(ROOT/'src/installer/pn_container_archive.c'),str(ROOT/'src/stock_container/pnsc_transaction.c'),
                str(legacy/'vendor/7zip/Sha256.c'),'-o',str(target)],check=True)
            cls.executables[mode]=target
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def setUp(self):
        self.case=tempfile.TemporaryDirectory(dir=self.base);self.root=Path(self.case.name)
        (self.root/'documents').mkdir();self.current=self.root/'phoe-os.pnsc';self.current.write_bytes(self.user)
        self.archive=self.root/self.names['archive'].lstrip('/');self.record=self.root/self.names['record'].lstrip('/')
        self.preserved={'phoe-os.previous.pnsc.tns':b'prior Full backup remains untouched',
            'documents/payload.pncz.tns':b'old payload remains untouched','documents/Launcher.tns':b'old launcher',
            'documents/homework.tns':b'unknown user document'}
        for path,data in self.preserved.items():(self.root/path).write_bytes(data)
    def tearDown(self):
        for path,data in self.preserved.items():self.assertEqual((self.root/path).read_bytes(),data)
        self.case.cleanup()
    def run_prg(self,mode='archive',fault='none'):
        return int(subprocess.check_output([str(self.executables[mode]),str(self.root),fault],text=True))
    def verify_saved(self):
        self.assertFalse(self.current.exists());self.assertEqual(self.archive.read_bytes(),self.user)
        record=parse_record(self.record.read_bytes());self.assertEqual(record['sha256'],hashlib.sha256(self.user).hexdigest())
        self.assertEqual(record['uuid'],self.identity['uuid']);self.assertEqual(record['nonce'],self.nonce.hex())
    def test_dynamic_user_bytes_archive_retry_restore_retry(self):
        # Content differs from any provisioned blank/initial volume; no hash is compiled in.
        self.assertEqual(self.run_prg(),0);self.verify_saved()
        record=self.record.read_bytes();self.assertEqual(self.run_prg(),0);self.verify_saved()
        self.assertEqual(self.run_prg('restore'),0);self.assertEqual(self.current.read_bytes(),self.user)
        self.assertFalse(self.archive.exists());self.assertEqual(self.run_prg('restore'),0)
        self.assertEqual(self.record.read_bytes(),record)
    def test_unknown_and_duplicate_targets_never_overwritten(self):
        self.archive.parent.mkdir();self.archive.write_bytes(b'unknown existing archive')
        self.assertEqual(self.run_prg(),-5921);self.assertEqual(self.current.read_bytes(),self.user)
        self.assertEqual(self.archive.read_bytes(),b'unknown existing archive');self.assertFalse(self.record.exists())
        self.archive.write_bytes(self.user);self.assertEqual(self.run_prg(),-5921)
    def test_foreign_intent_directory_is_preserved(self):
        self.archive.parent.mkdir();foreign=self.archive.parent/'unknown';foreign.write_bytes(b'keep')
        self.assertEqual(self.run_prg(),-5922);self.assertEqual(foreign.read_bytes(),b'keep')
        self.assertEqual(self.current.read_bytes(),self.user);self.assertFalse(self.record.exists())
    def test_wrong_header_length_and_read_close_errors_before_move(self):
        for fault in ('header','short','trailing','open-error','read-error','close-error','memory'):
            with self.subTest(fault=fault):
                data=bytearray(self.user)
                if fault=='header':data[52]^=1
                if fault=='short':data=data[:-1]
                if fault=='trailing':data+=b'x'
                self.current.write_bytes(data)
                self.assertNotEqual(self.run_prg(fault=fault),0)
                self.assertEqual(self.current.read_bytes(),data);self.assertFalse(self.archive.parent.exists())
    def test_flush_failure_prevents_container_move(self):
        self.assertEqual(self.run_prg(fault='flush-error'),-5922)
        self.assertEqual(self.current.read_bytes(),self.user);self.assertFalse(self.archive.exists())
    def test_overwriting_rename_primitive_is_rejected(self):
        self.assertEqual(self.run_prg(fault='overwrite'),-5922)
        self.assertEqual(self.current.read_bytes(),self.user);self.assertFalse(self.archive.exists())
    def test_rename_error_before_move_can_retry(self):
        self.assertEqual(self.run_prg(fault='rename-before'),-5923)
        self.assertEqual(self.current.read_bytes(),self.user);self.assertFalse(self.archive.exists())
        self.assertEqual(self.run_prg(),0);self.verify_saved()
    def test_lost_archive_ack_can_retry(self):
        self.assertEqual(self.run_prg(fault='rename-after'),-5923);self.verify_saved()
        self.assertEqual(self.run_prg(),0);self.verify_saved()
    def test_lost_restore_ack_can_retry(self):
        self.assertEqual(self.run_prg(),0);self.assertEqual(self.run_prg('restore','restore-after'),-5923)
        self.assertEqual(self.current.read_bytes(),self.user);self.assertFalse(self.archive.exists())
        self.assertEqual(self.run_prg('restore'),0)
    def test_postrename_read_error_preserves_bytes_and_allows_verified_retry(self):
        self.assertEqual(self.run_prg(fault='post-read-error'),-5924);self.verify_saved()
        self.assertEqual(self.run_prg(),0)
    def test_restore_refuses_new_install_or_changed_archive(self):
        self.assertEqual(self.run_prg(),0);self.current.write_bytes(b'new installation must survive')
        self.assertEqual(self.run_prg('restore'),-5921);self.assertEqual(self.current.read_bytes(),b'new installation must survive')
        self.current.unlink();changed=bytearray(self.user);changed[4096]^=1;self.archive.write_bytes(changed)
        self.assertEqual(self.run_prg('restore'),-5922);self.assertEqual(self.archive.read_bytes(),changed)
    def test_torn_or_missing_record_does_not_reconstruct_authority(self):
        self.assertEqual(self.run_prg(),0);self.record.write_bytes(b'torn')
        self.assertEqual(self.run_prg('restore'),-5922);self.assertEqual(self.archive.read_bytes(),self.user)
        self.record.unlink();self.assertEqual(self.run_prg('restore'),-5922);self.assertFalse(self.current.exists())
    def test_source_changes_after_measurement_block_rename(self):
        self.assertEqual(self.run_prg(fault='mutate-before-second-read'),-5921)
        self.assertTrue(self.current.exists());self.assertFalse(self.archive.exists())
        self.assertEqual(parse_record(self.record.read_bytes())['sha256'],hashlib.sha256(self.user).hexdigest())
    def test_racing_destination_preserved_and_source_not_overwritten(self):
        self.assertEqual(self.run_prg(fault='destination-race'),-5923)
        self.assertEqual(self.current.read_bytes(),self.user);self.assertEqual(self.archive.read_bytes(),b'foreign occupant')
    def test_restored_file_with_new_user_writes_needs_new_operation(self):
        self.assertEqual(self.run_prg(),0);self.assertEqual(self.run_prg('restore'),0)
        changed=bytearray(self.user);changed[4096]^=1;self.current.write_bytes(changed)
        self.assertEqual(self.run_prg(),-5922);self.assertEqual(self.current.read_bytes(),changed)
        self.assertFalse(self.archive.exists())


if __name__=='__main__':unittest.main()
