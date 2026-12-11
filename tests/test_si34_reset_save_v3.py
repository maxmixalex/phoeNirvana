# SPDX-License-Identifier: MIT
"""Synthetic refusal tests; no firmware, native code, guest or model execution."""
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import si34_reset_save_v3 as target


def bl(pc,destination,opcode=0xeb):
    return opcode<<24 | (((destination-pc-8)//4)&0xffffff)


def fixture():
    base=0x2000;words=[0xe1a00000]*8;starts=[]
    symbols={'encode_record':0x3000,'replay.part.0':0x3100}
    for comparison,destination in zip((0xe3500000,0xe2507000),symbols.values()):
        i=len(words);starts.append(i)
        words += [0xe5943000,0xe5940004,0xe5933008,0xe12fff33,comparison,
            bl(base+4*(i+5),base+4,0x1a),0xe28d1008,0xe1a00004,
            bl(base+4*(i+8),destination)]+[0xe1a00000]*4
    return base,words,symbols,starts


class Derivation(unittest.TestCase):
    def derive(self,words,base,symbols):
        return target.derive_windows(struct.pack('<'+'I'*len(words),*words),base,symbols)

    def test_resolves_two_actual_success_targets(self):
        base,words,symbols,starts=fixture();result=self.derive(words,base,symbols)
        self.assertEqual([v['PC']for v in result.values()],[base+4*(i+6)for i in starts])
        self.assertEqual([v['call_target']for v in result.values()],list(symbols.values()))

    def test_return_condition_or_call_changes_refuse(self):
        base,original,symbols,starts=fixture()
        for offset,value in ((4,0xe3500001),(5,0x0afffff0),(6,0xe28d100c),(8,0xeb000000)):
            with self.subTest(offset=offset):
                words=original.copy();words[starts[0]+offset]=value
                with self.assertRaises(ValueError):self.derive(words,base,symbols)

    def test_failure_branch_must_leave_success_path(self):
        base,words,symbols,starts=fixture();i=starts[0]
        words[i+5]=bl(base+4*(i+5),base+4*(i+6),0x1a)
        with self.assertRaises(ValueError):self.derive(words,base,symbols)

    def test_missing_or_third_sync_is_not_guessed(self):
        base,words,symbols,starts=fixture()
        with self.assertRaises(ValueError):self.derive(words[:starts[1]],base,symbols)
        words+=words[starts[0]:starts[0]+9]
        with self.assertRaises(ValueError):self.derive(words,base,symbols)

    def test_symbol_binding_not_only_instruction_similarity(self):
        base,words,symbols,_=fixture();symbols['encode_record']+=4
        with self.assertRaises(ValueError):self.derive(words,base,symbols)


class Admission(unittest.TestCase):
    def test_absent_failed_or_plan_only_control_cannot_start_process(self):
        candidates=[{}, {'schema':'si34-v3-save-passive-control/1','passed':False,'guest_executed':True},
            {'schema':'si34-v3-save-passive-control/1','passed':True,'guest_executed':False},
            {'schema':'si34-v3-save-passive-control/1','passed':1,'guest_executed':True},
            {'schema':'si34-reset-save-control/1','passed':True,'guest_executed':True}]
        with tempfile.TemporaryDirectory()as directory,patch.object(target.subprocess,'Popen')as process:
            path=Path(directory)/'control.json'
            with self.assertRaises(FileNotFoundError):target.verify_control(path)
            for value in candidates:
                path.write_text(json.dumps(value))
                with self.subTest(value=value),self.assertRaises(ValueError):target.verify_control(path)
            process.assert_not_called()

    def test_success_bit_cannot_replace_recomputed_equality(self):
        control={'schema':'si34-v3-save-passive-control/1','passed':True,'guest_executed':True,
                 'request':{},'segment':{},'comparison':{'equality':{'full_snapshot':True}}}
        with (patch.object(target,'load',side_effect=[control,{}]),patch.object(target,'checked',return_value=Path('/unused')),
             patch.object(target,'recheck_request'),patch.object(target,'passive_comparison',side_effect=ValueError('mismatch')),
             patch.object(target.subprocess,'Popen')as process):
            with self.assertRaisesRegex(ValueError,'mismatch'):target.verify_control(Path('/control'))
            process.assert_not_called()

    def test_recomputed_proof_must_match_recorded_control(self):
        control={'schema':'si34-v3-save-passive-control/1','passed':True,'guest_executed':True,
                 'request':{},'segment':{},'comparison':{'selected':{'pc':1}}}
        with (patch.object(target,'load',side_effect=[control,{}]),patch.object(target,'checked',return_value=Path('/unused')),
             patch.object(target,'recheck_request'),patch.object(target,'passive_comparison',return_value={'selected':{'pc':2}})):
            with self.assertRaisesRegex(ValueError,'actual captured bytes'):target.verify_control(Path('/control'))

    def test_changed_pin_or_unreviewed_elf_refuses(self):
        with tempfile.TemporaryDirectory()as directory:
            p=Path(directory)/'tiny';p.write_bytes(b'one');record=target.pin(p);p.write_bytes(b'two')
            with self.assertRaisesRegex(ValueError,'changed input'):target.checked(record)
            build=Path(directory)/'build.json';build.write_text(json.dumps({'elf':target.pin(p),'container_format':3,'nest_gateway':True}))
            with self.assertRaisesRegex(ValueError,'reviewed resident-r7'):target.transaction_code(build)

    def test_no_guest_bytes_excluded_from_summary(self):
        a={'host_elapsed_ns':1,'pc_watches':[1],'pc':0x1000,'registers':[1],'power_state':{'x':1}}
        b=dict(a,host_elapsed_ns=2,pc_watches=[2])
        self.assertEqual(target.normalized_summary(a),target.normalized_summary(b))
        for key,value in (('pc',0x1004),('registers',[2]),('power_state',{'x':2})):
            c=dict(b);c[key]=value
            self.assertNotEqual(target.normalized_summary(a),target.normalized_summary(c))

    def test_cut_requires_exact_complete_command_prefix(self):
        with tempfile.TemporaryDirectory()as directory:
            a=Path(directory)/'a.jsonl';b=Path(directory)/'b.jsonl'
            rows=[{'kind':'mutation-intent','row':1},{'kind':'mutation-committed','row':1},
                  {'kind':'mutation-intent','row':2},{'kind':'mutation-committed','row':2}]
            b.write_text(''.join(json.dumps(r)+'\n'for r in rows))
            a.write_text(''.join(json.dumps(r)+'\n'for r in rows[:2]))
            self.assertTrue(target.mutation_prefix(a,b)['equal'])
            for bad in (rows[2:],rows[::-1],rows+rows):
                a.write_text(''.join(json.dumps(r)+'\n'for r in bad))
                with self.assertRaisesRegex(ValueError,'NAND commands'):target.mutation_prefix(a,b)

    def test_full_stream_detects_cpu_ram_and_device_changes(self):
        with tempfile.TemporaryDirectory()as directory:
            a=Path(directory)/'a.gz';b=Path(directory)/'b.gz';data=bytearray(range(256))*4
            with gzip.open(a,'wb')as f:f.write(data)
            baseline=target.normalized_snapshot(a,[(32,b'\0'*8)],len(data))
            for offset in (0,256,512,1023):
                mutated=data.copy();mutated[offset]^=1
                with gzip.open(b,'wb')as f:f.write(mutated)
                self.assertNotEqual(baseline,target.normalized_snapshot(b,[(32,b'\0'*8)],len(data)))
            mutated=data.copy();mutated[32:40]=b'hostonly'
            with gzip.open(b,'wb')as f:f.write(mutated)
            self.assertEqual(baseline,target.normalized_snapshot(b,[(32,b'\0'*8)],len(data)))
            with self.assertRaisesRegex(ValueError,'length'):target.normalized_snapshot(b,[],len(data)+1)


class LateStartup(unittest.TestCase):
    def setUp(self):
        self.boot=dict(magic=0x52424e50,stage=8,completed=1,active=0,result=0,
                       lease_status=0,release_status=0,native_cursor_active=0)
        self.nest=dict(active=0,direction=1,result=0,admission_refused=0)

    def test_stage8_completed_and_released_inbound(self):
        result=target.late_boot_complete(self.boot,self.nest,0)
        self.assertTrue(result['boot_startup_complete'])
        self.assertFalse(result['queued_files_copied_qualified'])
        self.assertFalse(result['power_refusal_cleared'])

    def test_early_completed_stage5_and_intermediate_stage6_refuse(self):
        for stage in (0,1,4,5,6,7,255):
            with self.subTest(stage=stage),self.assertRaisesRegex(ValueError,'stage8'):
                target.late_boot_complete(dict(self.boot,stage=stage),self.nest,0)

    def test_each_boot_failure_or_live_cursor_refuses(self):
        for key,value in (('magic',0),('completed',0),('active',1),('result',-6102),
                          ('lease_status',-1),('release_status',-1),('native_cursor_active',1)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                target.late_boot_complete(dict(self.boot,**{key:value}),self.nest,0)

    def test_actual_lease_and_inbound_ownership_required(self):
        for nest,lease in ((dict(self.nest,active=1),0),(dict(self.nest,direction=0),0),
                           (dict(self.nest,direction=2),0),(self.nest,0x11700000),(self.nest,None)):
            with self.subTest(nest=nest,lease=lease),self.assertRaises(ValueError):
                target.late_boot_complete(self.boot,nest,lease)

    def test_allowed_deferral_does_not_claim_copy_or_normal_power(self):
        for code in (0,1,2,3,4,-6104,-6109):
            with self.subTest(code=code):
                result=target.late_boot_complete(self.boot,dict(self.nest,result=code),0)
                self.assertTrue(result['boot_startup_complete'])
                self.assertFalse(result['queued_files_copied_qualified'])
                self.assertFalse(result['power_refusal_cleared'])
        for code in (-6107,-6108):
            with self.subTest(code=code),self.assertRaises(ValueError):
                target.late_boot_complete(self.boot,dict(self.nest,result=code),0)
            self.assertTrue(target.late_boot_complete(self.boot,
                dict(self.nest,result=code,admission_refused=1),0)['boot_startup_complete'])

    def test_unknown_io_or_busy_cannot_be_softened_by_admission_bit(self):
        for code in (-6101,-6102,-6103,-6105,-6106,-9999,5,None):
            with self.subTest(code=code),self.assertRaises(ValueError):
                target.late_boot_complete(self.boot,dict(self.nest,result=code,admission_refused=1),0)

    def fixture_manifests(self,directory,version):
        root=Path(directory);source=root/'source.c';source.write_text('synthetic source '+str(version))
        elf=root/'object.elf';elf.write_bytes(b'synthetic identity, not executed '+bytes([version]))
        nest=dict(elf=target.pin(elf),sources=[target.pin(source)],
                  native_capacity_preflight=True,native_battery_adapter=True)
        np=root/'nest.json';np.write_text(json.dumps(nest));nest_pin=target.pin(np)
        boot=dict(elf=target.pin(elf),sources=[target.pin(source)],nest_post_documents=True,nest_module=nest_pin)
        bp=root/'boot.json';bp.write_text(json.dumps(boot))
        return boot,target.pin(bp),nest,nest_pin

    def test_manifest_identity_comes_from_current_references(self):
        observed=[]
        for version in (1,2):
            with tempfile.TemporaryDirectory()as directory:
                args=self.fixture_manifests(directory,version)
                result=target.late_manifest_binding(*args)
                self.assertTrue(result['candidate_identity_from_runtime'])
                self.assertTrue(result['rebuilt_candidate_requires_fresh_control'])
                observed.append(result['modules'][0]['elf']['sha256'])
        self.assertNotEqual(*observed)

    def test_changed_source_or_cross_binding_and_early_manifest_refuse(self):
        with tempfile.TemporaryDirectory()as directory:
            args=self.fixture_manifests(directory,1)
            Path(args[0]['sources'][0]['path']).write_text('changed')
            with self.assertRaisesRegex(ValueError,'changed input'):target.late_manifest_binding(*args)
        for field,value in (('nest_post_documents',False),('nest_module',{})):
            with tempfile.TemporaryDirectory()as directory:
                boot,bp,nest,np=self.fixture_manifests(directory,1);boot[field]=value
                Path(bp['path']).write_text(json.dumps(boot));bp=target.pin(bp['path'])
                with self.assertRaisesRegex(ValueError,'post-Documents'):
                    target.late_manifest_binding(boot,bp,nest,np)

    def test_receipt_symbol_must_belong_to_one_writable_segment(self):
        class Image:
            def __init__(self,segments):self.elf=self;self.segments=segments
            def object(self,name,size):return 0x2000
            def iter_segments(self):return iter(self.segments)
        valid={'p_type':'PT_LOAD','p_flags':6,'p_vaddr':0x2000,'p_memsz':80}
        self.assertEqual(target.writable_object(Image([valid]),'receipt',80),0x2000)
        for segments in ([],[dict(valid,p_flags=5)],[dict(valid,p_flags=7)],
                         [dict(valid,p_memsz=79)],[valid,valid]):
            with self.subTest(segments=segments),self.assertRaises(ValueError):
                target.writable_object(Image(segments),'receipt',80)


if __name__=='__main__':unittest.main()
