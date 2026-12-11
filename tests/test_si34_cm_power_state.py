"""Pure host checks for the bound power state ABI; never open a snapshot."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest
import zlib

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from observe_si34_cm_adapter_lifecycle import bind_state_module,decode_state,final_phase,state_bytes
from build_si34_cm_power_adapter import elf_data
from si34_usb_cable_profile import pin

def fixture(size,phase=1,generation=0,completed=0):
    identity=[0x49504e50,0x00400001,2,0x11,0x110,0xfe018011,32<<20,0x10000101,
              0x102dc6b0,0,0x12345678,0x9abcdef0,2,4096]
    crc=zlib.crc32(struct.pack('<14I',*identity));identity.extend([crc,((~crc)|1)&0xffffffff])
    words=[0x314d4350,phase,generation,completed,*identity,
           zlib.crc32(struct.pack('<16I',*identity)),0x2000,0x0c000a7d,0xc1c,0,0x7a,0,0,
           int(phase==2),0x116fe000,0xa4001014,1004]
    if size==136:words.extend([0x00090000,0x7341a691])
    if generation:
        payload=[generation,*words[20:26],*(words[32:34] if size==136 else [])]
        words[26]=zlib.crc32(struct.pack('<'+str(len(payload))+'I',*payload))
    return struct.pack('<'+str(size//4)+'I',*words)

def word(raw,index,value):
    out=bytearray(raw);struct.pack_into('<I',out,index*4,value);return bytes(out)

class PowerStateABI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.modules={};cls.paths={}
        catalog=json.loads((ROOT/'host/phoeplatform/catalog.json').read_text())
        for generation,date in [('r2','20261209'),('r3','20261209'),('r4','20261210')]:
            rel=f'evidence/si34-cm-power-functional/{date}/modern-adapter-{generation}/MODULE.json'
            body=(ROOT/rel).read_bytes()
            evidence=[p for t in catalog['additional_offline_tuples'] for p in t['evidence'] if p['path']==rel]
            assert len(evidence)==1 and evidence[0]['bytes']==len(body) and evidence[0]['sha256']==hashlib.sha256(body).hexdigest()
            cls.modules[generation]=json.loads(body)
            cls.paths[generation]=ROOT/rel

    def test_runtime_row_is_bound_to_the_actual_module_and_ABI(self):
        for name,module in self.modules.items():
            row=dict(id='native-cm-power-adapter-v1',manifest=pin(self.paths[name]),
                     **{k:module[k] for k in ('symbols','pages','patches')})
            if name=='r4':row.update(state_bytes=module['state_bytes'],interrupt_resume=module['interrupt_resume'])
            self.assertEqual(bind_state_module({'native_modules':[row]},self.paths[name],module),136 if name=='r4' else 128)
            bad_rows=[[],[row,row]]
            wrong=copy.deepcopy(row);wrong['manifest']=pin(self.paths['r3' if name=='r4' else 'r4']);bad_rows.append([wrong])
            wrong=copy.deepcopy(row);wrong['state_bytes']=128 if name=='r4' else 136;bad_rows.append([wrong])
            wrong=copy.deepcopy(row);wrong['patches']=[];bad_rows.append([wrong])
            wrong=copy.deepcopy(row);wrong['interrupt_resume']={};bad_rows.append([wrong])
            for i,rows in enumerate(bad_rows):
                with self.subTest(generation=name,case=i),self.assertRaises(AssertionError):
                    bind_state_module({'native_modules':rows},self.paths[name],module)

    def test_actual_ELF_state_size_agrees_with_manifest_dispatch(self):
        for name,module in self.modules.items():
            with self.subTest(generation=name):
                body=Path(module['elf']['path']).read_bytes()
                self.assertEqual(len(body),module['elf']['bytes'])
                self.assertEqual(hashlib.sha256(body).hexdigest(),module['elf']['sha256'])
                # Actual ELF ownership/size/stack checks, without loading raw
                # firmware, executing ARM or invoking a compiler.
                _,symbols,loads=elf_data(module['elf']['path'])
                self.assertEqual(symbols,module['symbols']);self.assertEqual(loads,module['loads'])
                self.assertEqual(state_bytes(module),136 if name=='r4' else 128)

    def test_capture_sleep_wake_for_all_generations(self):
        for name,module in self.modules.items():
            size=136 if name=='r4' else 128
            for phase,g,c,kind,armed,lcd in [(1,0,0,'capture',False,1),(2,1,0,'sleep',True,0),(1,1,1,'wake',False,1)]:
                with self.subTest(generation=name,phase=kind):
                    state=decode_state(fixture(size,phase,g,c),module)
                    final_phase(state,kind,armed,lcd)
                    self.assertEqual(state['generation'],g)
                    self.assertEqual('state_bytes'in state,size==136)
                    self.assertEqual('saved_vic_enable'in state,size==136)

    def test_old_output_shape_and_seven_word_crc_are_preserved(self):
        for name in ('r2','r3'):
            state=decode_state(fixture(128,1,1,1),self.modules[name])
            self.assertEqual(set(state),{'magic','phase','generation','completed','identity_words','identity_crc',
                'saved_wake_mask','saved_gate18','saved_gate20','saved_gpio154','saved_clock','saved_crc','last_error','borrowed'})
            self.assertEqual(state['borrowed'],dict(state=0,backup=0x116fe000,entry=0xa4001014,bytes=1004))

    def test_restoring_is_only_a_new_ABI_intermediate(self):
        state=decode_state(fixture(136,3,1,0),self.modules['r4'])
        for kind,armed in [('capture',False),('sleep',True),('wake',False)]:
            with self.subTest(kind=kind),self.assertRaises(AssertionError):final_phase(state,kind,armed,1)
        for name in ('r2','r3'):
            with self.subTest(generation=name),self.assertRaises(AssertionError):decode_state(fixture(128,3,1,0),self.modules[name])

    def test_schema_size_and_irq_contract_mismatches_reject(self):
        changes=[('schema','si34-native-cm-power-adapter-build/2'),('schema','unknown'),('state_bytes',128),('state_bytes',136.0)]
        for field,value in changes:
            m=copy.deepcopy(self.modules['r4']);m[field]=value
            with self.subTest(field=field,value=value),self.assertRaises(AssertionError):state_bytes(m)
        m=copy.deepcopy(self.modules['r4']);m['interrupt_resume']['hook']+=4
        with self.assertRaises(AssertionError):state_bytes(m)
        m=copy.deepcopy(self.modules['r4']);del m['symbols']['pn_cm_power_resume_devices']
        with self.assertRaises(AssertionError):state_bytes(m)
        for name in ('r2','r3'):
            for field,value in [('state_bytes',136),('interrupt_resume',{})]:
                m=copy.deepcopy(self.modules[name]);m[field]=value
                with self.subTest(generation=name,field=field),self.assertRaises(AssertionError):state_bytes(m)

    def test_truncated_extended_or_cross_ABI_state_rejects(self):
        for name,module in self.modules.items():
            size=136 if name=='r4' else 128
            for raw in (fixture(size)[:-4],fixture(size)+bytes(4),fixture(128 if size==136 else 136)):
                with self.subTest(generation=name,bytes=len(raw)),self.assertRaises(AssertionError):decode_state(raw,module)

    def test_wrong_crc_algorithm_and_saved_word_mutations_reject(self):
        for name,module in self.modules.items():
            size=136 if name=='r4' else 128;raw=fixture(size,2,1,0)
            w=struct.unpack('<'+str(size//4)+'I',raw)
            wrong=[w[2],*w[20:26]] if size==136 else [w[2],*w[20:26],0x90000,0x7341a691]
            bad=word(raw,26,zlib.crc32(struct.pack('<'+str(len(wrong))+'I',*wrong)))
            with self.subTest(generation=name,case='wrong_algorithm'),self.assertRaises(AssertionError):decode_state(bad,module)
            for i in [20,21,22,23,24,25,26]+([32,33]if size==136 else []):
                with self.subTest(generation=name,index=i),self.assertRaises(AssertionError):decode_state(word(raw,i,w[i]^1),module)

    def test_bad_identity_magic_and_error_reject(self):
        for name,module in self.modules.items():
            raw=fixture(136 if name=='r4' else 128)
            for index,value in [(0,0),(8,0x111),(18,0),(20,0),(27,0xfffffff4)]:
                with self.subTest(generation=name,index=index),self.assertRaises(AssertionError):decode_state(word(raw,index,value),module)

    def test_r4_phase_generation_and_borrow_ownership_reject(self):
        module=self.modules['r4']
        for phase in (0,4,0x80000003):
            with self.subTest(phase=phase),self.assertRaises(AssertionError):decode_state(fixture(136,phase,1,0),module)
        for phase,g,c in [(1,1,0),(2,1,1),(3,1,1),(1,0,1)]:
            with self.subTest(phase=phase,g=g,c=c),self.assertRaises(AssertionError):decode_state(fixture(136,phase,g,c),module)
        for phase,g,c in [(1,1,1),(2,1,0),(3,1,0)]:
            raw=fixture(136,phase,g,c)
            with self.subTest(phase=phase),self.assertRaises(AssertionError):decode_state(word(raw,28,0 if phase==2 else 1),module)

    def test_wake_requires_ready_complete_awake_and_lcd(self):
        state=decode_state(fixture(136,1,1,1),self.modules['r4'])
        for phase,g,c,armed,lcd in [(3,1,1,False,1),(1,1,0,False,1),(1,0,0,False,1),(1,1,1,True,1),(1,1,1,False,0)]:
            s=dict(state,phase=phase,generation=g,completed=c)
            with self.subTest(phase=phase,g=g,c=c,armed=armed,lcd=lcd),self.assertRaises(AssertionError):final_phase(s,'wake',armed,lcd)

if __name__=='__main__':unittest.main()
