"""Source/publication controls only; fake small runtime, no ARM or model."""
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
import si34_cm_power_header as header

class HeaderSourceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='header-source-')
        self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.image=self.root/'runtime.bin';self.manifest=self.root/'runtime.json';self.out=self.root/'output'
        raw=bytearray(0x107218);raw[0x107188:0x10718c]=bytes.fromhex('f0412de9')
        for address,old,_,_ in header.PATCHES:struct.pack_into('<I',raw,address-0x10000000,old)
        self.original=bytes(raw);self.image.write_bytes(raw)
        # Only this synthetic host fixture substitutes its full-body identity.
        # Production has one fixed original-function SHA and no override input.
        fixture_sha=hashlib.sha256(raw[0x107188:0x107218]).hexdigest()
        fixture_guard=mock.patch.object(header,'NATIVE_HEADER_SHA',fixture_sha)
        fixture_guard.start();self.addCleanup(fixture_guard.stop)
        self.record=dict(model_image=header.pin(self.image),stock_raw=dict(sha256=header.CM24),
            all_resident_physical_pages_within_32MiB=True,cpu_instances=1,
            schema='si3-native-resident-runtime/1',physical_backend=True,complete_static_closure=False)
        self.manifest.write_text(json.dumps(self.record)+'\n')

    def change_image(self):
        data=bytearray(self.image.read_bytes());data[0x80]^=1;self.image.write_bytes(data)

    def test_static_source_and_exact_three_patch_semantics(self):
        manifest_pin=header.pin(self.manifest)
        observed=header.create(self.manifest,self.out)
        expected=bytearray(self.original)
        for address,_,new,_ in header.PATCHES:struct.pack_into('<I',expected,address-0x10000000,new)
        self.assertEqual((self.out/'runtime.cm-header-component.bin').read_bytes(),expected)
        self.assertEqual(observed['input_manifest'],manifest_pin)
        self.assertEqual(observed['input_runtime'],self.record['model_image'])
        self.assertTrue(observed['source_unchanged'])
        self.assertFalse(observed['CM_power_backend_complete'])
        self.assertFalse(observed['ordinary_Launcher_candidate'])
        self.assertFalse(observed['guest_executed'])
        self.assertEqual(json.loads((self.out/'HEADER.json').read_text()),observed)
        self.assertFalse((self.out/'HEADER.json.tmp').exists())
        self.assertEqual(self.image.read_bytes(),self.original)

    def test_initial_runtime_identity_mismatch_rejected(self):
        self.change_image()
        with self.assertRaisesRegex(ValueError,'initial input identity'):header.create(self.manifest,self.out)
        self.assertFalse(self.out.exists())

    def test_changed_body_with_same_prefix_and_patch_words_rejected(self):
        data=bytearray(self.original);data[0x107190]^=1;self.image.write_bytes(data)
        self.record['model_image']=header.pin(self.image)
        self.manifest.write_text(json.dumps(self.record)+'\n')
        with self.assertRaisesRegex(ValueError,'complete native header function differs'):
            header.create(self.manifest,self.out)
        self.assertFalse(self.out.exists())

    def test_manifest_mutation_after_initial_pin_rejected(self):
        original_pin=header.pin;changed=False
        def pin(path):
            nonlocal changed
            row=original_pin(path)
            if Path(path)==self.manifest and not changed:
                changed=True;self.manifest.write_text(json.dumps(dict(self.record,cpu_instances=2))+'\n')
            return row
        with mock.patch.object(header,'pin',pin),self.assertRaisesRegex(ValueError,'changed during read'):
            header.create(self.manifest,self.out)
        self.assertFalse(self.out.exists())

    def test_original_image_race_after_first_pin_rejected(self):
        original_pin=header.pin;changed=False
        def pin(path):
            nonlocal changed
            row=original_pin(path)
            if Path(path)==self.image and not changed:changed=True;self.change_image()
            return row
        with mock.patch.object(header,'pin',pin),self.assertRaisesRegex(ValueError,'changed during read'):
            header.create(self.manifest,self.out)
        self.assertFalse(self.out.exists())

    def test_input_changed_after_component_write_has_no_success_metadata(self):
        original_pin=header.pin;changed=False
        def pin(path):
            nonlocal changed
            row=original_pin(path)
            if Path(path)==self.out/'runtime.cm-header-component.bin' and not changed:
                changed=True;self.change_image()
            return row
        with mock.patch.object(header,'pin',pin),self.assertRaisesRegex(ValueError,'runtime changed before publication'):
            header.create(self.manifest,self.out)
        self.assertFalse((self.out/'HEADER.json').exists())

    def test_manifest_changed_after_component_write_has_no_success_metadata(self):
        original_pin=header.pin;changed=False
        def pin(path):
            nonlocal changed
            row=original_pin(path)
            if Path(path)==self.out/'runtime.cm-header-component.bin' and not changed:
                changed=True;self.manifest.write_text(json.dumps(dict(self.record,cpu_instances=2))+'\n')
            return row
        with mock.patch.object(header,'pin',pin),self.assertRaisesRegex(ValueError,'manifest changed before publication'):
            header.create(self.manifest,self.out)
        self.assertFalse((self.out/'HEADER.json').exists())

    def test_detected_mutation_during_publication_removes_owned_metadata(self):
        original_link=header.os.link
        def link(source,target):original_link(source,target);self.change_image()
        with mock.patch.object(header.os,'link',link),self.assertRaises(ValueError):header.create(self.manifest,self.out)
        self.assertFalse((self.out/'HEADER.json').exists())

    def test_interruption_after_link_does_not_leave_success_metadata(self):
        original_link=header.os.link
        def link(source,target):original_link(source,target);raise KeyboardInterrupt('injected after link')
        with mock.patch.object(header.os,'link',link),self.assertRaises(KeyboardInterrupt):header.create(self.manifest,self.out)
        self.assertFalse((self.out/'HEADER.json').exists())

    def test_existing_directory_not_overwritten(self):
        self.out.mkdir();p=self.out/'HEADER.json';p.write_bytes(b'original')
        with self.assertRaises(FileExistsError):header.create(self.manifest,self.out)
        self.assertEqual(p.read_bytes(),b'original')

    def test_foreign_metadata_not_overwritten_or_unlinked(self):
        original_link=header.os.link
        def link(source,target):Path(target).write_bytes(b'foreign');original_link(source,target)
        with mock.patch.object(header.os,'link',link),self.assertRaises(FileExistsError):header.create(self.manifest,self.out)
        self.assertEqual((self.out/'HEADER.json').read_bytes(),b'foreign')

if __name__=='__main__':unittest.main()
