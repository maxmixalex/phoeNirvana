"""Host controls for finalizer recovery inputs; no ARM or snapshot execution."""
import copy
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zlib

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from test_si34_cm_power_finalize_arm import ExactInputs,initial_state,decode_vic_state
from si34_usb_cable_profile import pin


class FinalizerInputs(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.file=self.root/'bytes';self.file.write_bytes(b'exact immutable input')
        self.local=pin(self.file)
        self.declared=dict(self.local,path='/original/exact-input')
        self.spec=dict(schema='si34-power-component-input-map/1',files=[dict(declared=self.declared,local=self.local)])
        self.map=self.root/'map.json'

    def load(self,spec=None):
        self.map.write_text(json.dumps(self.spec if spec is None else spec))
        return ExactInputs(self.map)

    def test_exact_relocation_and_terminal_check(self):
        r=self.load();self.assertEqual(r(self.declared),self.file)
        result=r.finish();self.assertTrue(result['all_used'] and result['all_final_pins_equal'])

    def test_duplicate_and_unmatched_rows_refuse(self):
        spec=copy.deepcopy(self.spec);spec['files'].append(spec['files'][0])
        with self.assertRaises(AssertionError):self.load(spec)
        r=self.load()
        with self.assertRaises(AssertionError):r(dict(self.declared,path='/not-declared'))
        with self.assertRaises(AssertionError):r(dict(self.declared,sha256='0'*64))
        with self.assertRaises(AssertionError):r.finish()

    def test_metadata_drift_and_wrong_types_refuse(self):
        for field,value in [('bytes',1),('bytes',True),('sha256','0'*64)]:
            spec=copy.deepcopy(self.spec);spec['files'][0]['local'][field]=value
            with self.subTest(field=field,value=value),self.assertRaises(AssertionError):self.load(spec)
        for key,value in [('schema','wrong'),('extra',True)]:
            spec=copy.deepcopy(self.spec);spec[key]=value
            with self.subTest(key=key),self.assertRaises(AssertionError):self.load(spec)

    def test_actual_byte_drift_refuses_before_and_after(self):
        r=self.load();r(self.declared);self.file.write_bytes(b'altered')
        with self.assertRaises(AssertionError):r(self.declared)
        with self.assertRaises(AssertionError):r.finish()

    def test_map_drift_refuses_at_finish(self):
        r=self.load();r(self.declared);self.map.write_text('{}')
        with self.assertRaises(AssertionError):r.finish()

    def test_symlink_file_directory_and_map_refuse(self):
        symlink=self.root/'alias';symlink.symlink_to(self.file)
        spec=copy.deepcopy(self.spec);spec['files'][0]['local']['path']=str(symlink)
        with self.assertRaises(AssertionError):self.load(spec)
        directory=self.root/'dir-alias';directory.symlink_to(self.root,target_is_directory=True)
        spec['files'][0]['local']['path']=str(directory/'bytes')
        with self.assertRaises(AssertionError):self.load(spec)
        self.load();alias=self.root/'map-alias';alias.symlink_to(self.map)
        with self.assertRaises(AssertionError):ExactInputs(alias)

    def test_actual_capture_expands_only_to_bound_ABI(self):
        capture=json.loads((ROOT/'evidence/si34-cm-power-functional/20261209/integrated-capture-r1.json').read_text())['endpoint']['adapter']
        for generation,date,size in [('r2','20261209',128),('r3','20261209',128),('r4','20261210',136)]:
            m=json.loads((ROOT/f'evidence/si34-cm-power-functional/{date}/modern-adapter-{generation}/MODULE.json').read_text())
            with self.subTest(generation=generation):
                raw=initial_state(m,capture);self.assertEqual(len(raw),size)
                self.assertEqual(raw[84:],bytes(size-84))
                wrong=copy.deepcopy(capture);wrong['identity_crc']^=1
                with self.assertRaises(AssertionError):initial_state(m,wrong)
        m['state_bytes']=128
        with self.assertRaises(AssertionError):initial_state(m,capture)

    def test_VIC_layout_uses_all_words_and_byte_controls(self):
        raw=bytearray(160)
        struct.pack_into('<2I',raw,16,0xc0082,0x1234)
        struct.pack_into('<I',raw,76,0x10100100)
        vectors=[0x10110000+4*i for i in range(16)]
        struct.pack_into('<16I',raw,80,*vectors);raw[144:160]=bytes(range(0x20,0x30))
        registers,state=decode_vic_state(raw)
        route=[0x1234,0x10100100,*vectors,*range(0x20,0x30)]
        self.assertEqual(state['routing_words'],route)
        self.assertEqual(state['routing_crc'],zlib.crc32(struct.pack('<34I',*route)))
        self.assertEqual(registers[0xdc000010],0xc0082)
        self.assertEqual(len(registers),35)
        for i in range(16):
            self.assertEqual(registers[0xdc000100+4*i],vectors[i])
            self.assertEqual(registers[0xdc000200+4*i],0x20+i)
        for wrong in (raw[:-1],raw+b'\0',bytes(160)):
            with self.assertRaises(AssertionError):decode_vic_state(wrong)


if __name__=='__main__':unittest.main()
