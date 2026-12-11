"""Synthetic 1004-byte publication controls; no stock, ARM or model execution."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import si34_cm_power_leaf as leaf


class LeafPublicationTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='leaf-publication-')
        self.addCleanup(temporary.cleanup);self.root=Path(temporary.name)
        self.stock=self.root/'synthetic-stock.bin';self.output=self.root/'output'
        self.binary=self.output/'cm-modern-power-leaf.bin'
        self.include=self.output/'pn_cm_power_leaf.inc'
        self.metadata=self.output/'LEAF.json'
        self.temporary=self.output/'LEAF.json.tmp'
        data=bytearray((i*29+11)&255 for i in range(1004))
        struct.pack_into('<I',data,996,0x10afc000)
        self.original=bytes(data);self.stock.write_bytes(data)
        fixture=mock.patch.multiple(leaf,STOCK=hashlib.sha256(data).hexdigest(),
            BASE=0x10000000,END=0x100003ec,FIXUP=996)
        fixture.start();self.addCleanup(fixture.stop)

    def change(self,path):
        data=bytearray(path.read_bytes());data[0]^=1;path.write_bytes(data)

    def create(self):return leaf.create(self.stock,self.output)

    def test_stable_component_preserves_original_schema_and_single_fixup(self):
        before=leaf.pin(self.stock);record=self.create()
        expected=bytearray(self.original);struct.pack_into('<I',expected,996,0xa4004000)
        self.assertEqual(self.binary.read_bytes(),expected)
        self.assertEqual(record['schema'],'si34-CM-modern-SRAM-leaf/1')
        self.assertEqual(record['source'],before)
        self.assertEqual(record['original_sha256'],hashlib.sha256(self.original).hexdigest())
        self.assertEqual(record['fixup'],dict(offset=996,original=0x10afc000,modern_common_TTBR=0xa4004000))
        self.assertFalse(record['whole_CM_power_backend_complete'])
        self.assertFalse(record['guest_executed'])
        self.assertEqual(json.loads(self.metadata.read_text()),record)
        values=self.include.read_text().split('{',1)[1].split('}',1)[0]
        decoded=bytes(int(x,16) for x in values.replace('\n','').split(',') if x.strip())
        self.assertEqual(decoded,expected)
        self.assertFalse(self.temporary.exists())
        self.assertEqual(self.stock.read_bytes(),self.original)

    def test_wrong_initial_source_rejected_before_output(self):
        self.change(self.stock)
        with self.assertRaisesRegex(ValueError,'original stock identity'):self.create()
        self.assertFalse(self.output.exists())

    def test_original_after_first_pin_race_rejected_before_output(self):
        original=leaf.pin;changed=False
        def pin(path):
            nonlocal changed
            row=original(path)
            if Path(path)==self.stock and not changed:
                changed=True;self.change(self.stock)
            return row
        with mock.patch.object(leaf,'pin',pin),self.assertRaisesRegex(ValueError,'changed during read'):
            self.create()
        self.assertFalse(self.output.exists())

    def test_wrong_original_literal_rejected_before_output(self):
        data=bytearray(self.original);struct.pack_into('<I',data,996,0)
        self.stock.write_bytes(data)
        with mock.patch.object(leaf,'STOCK',hashlib.sha256(data).hexdigest()),self.assertRaisesRegex(ValueError,'TTBR literal'):
            self.create()
        self.assertFalse(self.output.exists())

    def test_source_changed_after_artifact_write_has_no_success(self):
        original=leaf.write_exclusive
        def write(path,data):
            owner=original(path,data)
            if path==self.include:self.change(self.stock)
            return owner
        with mock.patch.object(leaf,'write_exclusive',write),self.assertRaisesRegex(ValueError,'source changed'):
            self.create()
        self.assertFalse(self.metadata.exists())

    def test_binary_corruption_after_write_has_no_success(self):
        original=leaf.write_exclusive
        def write(path,data):
            owner=original(path,data)
            if path==self.binary:self.change(path)
            return owner
        with mock.patch.object(leaf,'write_exclusive',write),self.assertRaises(ValueError):self.create()
        self.assertFalse(self.metadata.exists())

    def test_include_corruption_after_write_has_no_success(self):
        original=leaf.write_exclusive
        def write(path,data):
            owner=original(path,data)
            if path==self.include:self.change(path)
            return owner
        with mock.patch.object(leaf,'write_exclusive',write),self.assertRaises(ValueError):self.create()
        self.assertFalse(self.metadata.exists())

    def test_temporary_metadata_corruption_has_no_success(self):
        original=leaf.write_exclusive
        def write(path,data):
            owner=original(path,data)
            if path==self.temporary:self.change(path)
            return owner
        with mock.patch.object(leaf,'write_exclusive',write),self.assertRaises(ValueError):self.create()
        self.assertFalse(self.metadata.exists())

    def test_source_mutation_during_publication_revokes_own_metadata(self):
        original=leaf.os.link
        def link(*args,**kwargs):original(*args,**kwargs);self.change(self.stock)
        with mock.patch.object(leaf.os,'link',link),self.assertRaises(ValueError):self.create()
        self.assertFalse(self.metadata.exists())

    def test_include_mutation_during_publication_revokes_own_metadata(self):
        original=leaf.os.link
        def link(*args,**kwargs):original(*args,**kwargs);self.change(self.include)
        with mock.patch.object(leaf.os,'link',link),self.assertRaises(ValueError):self.create()
        self.assertFalse(self.metadata.exists())

    def test_keyboard_interrupt_after_actual_link_revokes_own_metadata(self):
        original=leaf.os.link
        def link(*args,**kwargs):original(*args,**kwargs);raise KeyboardInterrupt('after actual publication')
        with mock.patch.object(leaf.os,'link',link),self.assertRaises(KeyboardInterrupt):self.create()
        self.assertFalse(self.metadata.exists())
        self.assertTrue(self.binary.exists())  # Explicit unaccepted diagnostics.

    def test_interrupt_before_link_publishes_nothing(self):
        with mock.patch.object(leaf.os,'link',side_effect=KeyboardInterrupt('before link')),self.assertRaises(KeyboardInterrupt):self.create()
        self.assertFalse(self.metadata.exists())

    def test_existing_output_directory_not_overwritten(self):
        self.output.mkdir();self.metadata.write_bytes(b'existing')
        with self.assertRaises(FileExistsError):self.create()
        self.assertEqual(self.metadata.read_bytes(),b'existing')

    def test_foreign_metadata_before_link_not_overwritten_or_removed(self):
        original=leaf.os.link
        def link(*args,**kwargs):self.metadata.write_bytes(b'foreign');original(*args,**kwargs)
        with mock.patch.object(leaf.os,'link',link),self.assertRaises(FileExistsError):self.create()
        self.assertEqual(self.metadata.read_bytes(),b'foreign')

    def test_foreign_metadata_replacement_after_link_not_removed(self):
        original=leaf.os.link
        def link(*args,**kwargs):
            original(*args,**kwargs);self.metadata.unlink();self.metadata.write_bytes(b'foreign')
        with mock.patch.object(leaf.os,'link',link),self.assertRaisesRegex(ValueError,'published metadata inode'):
            self.create()
        self.assertEqual(self.metadata.read_bytes(),b'foreign')

    def test_foreign_temp_after_link_preserved_and_own_success_revoked(self):
        original=leaf.os.link
        def link(*args,**kwargs):
            original(*args,**kwargs);self.temporary.unlink();self.temporary.write_bytes(b'foreign-temp')
        with mock.patch.object(leaf.os,'link',link),self.assertRaisesRegex(ValueError,'temporary metadata inode'):
            self.create()
        self.assertFalse(self.metadata.exists())
        self.assertEqual(self.temporary.read_bytes(),b'foreign-temp')

if __name__=='__main__':unittest.main()
