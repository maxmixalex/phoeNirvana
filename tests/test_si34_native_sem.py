"""Synthetic host protocol controls, never native execution or guest return injection."""
import ast
import copy
import collections
import time
from types import SimpleNamespace
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import si34_native_sem as s
import prepare_si34_native_sem_leaf as p
import run_si34_native_sem_leaf as run
AT=0x3002001c;SP=0x303ffe00;FP=AT-28

def obj(count=1,magic=s.MAGIC):
    return dict(address=AT,bytes_hex=struct.pack('<4I8s4I',AT,AT,0,magic,b'FLK0003\0',count,0,0,0).hex())

def event(pc,before,after,pre=None,post=None):
    args=[AT,0,0,0];name=None;outs=None;file=None;lr=0x10020000
    if pc==s.CREATE:args=[AT,0x30007000,1,11];name=b'FLK0003\0'.hex()
    elif pc==s.OBTAIN:args[1]=0xffffffff
    elif pc==s.INFO:
        args=[AT,SP+8,SP+24,SP+31,SP+20,SP+16];lr=0x10428c20
        outs=dict(name=b'FLK0003\0'.hex(),count=0,order=11,waiting=0,first_waiting_TASK=0)
        b=bytearray(76);struct.pack_into('<I',b,4,3);struct.pack_into('<I',b,24,1);b[28:68]=bytes.fromhex(pre['bytes_hex']);struct.pack_into('<I',b,68,s.TASK);file=b.hex()
    return dict(index=0,call_index=4,operation=s.ENTRIES[pc],entry=pc,lr=lr,SP=SP,args=args,
        object_before=pre,object_after=post,registry_before=before,registry_after=after,
        **{'return':0},return_SP=SP,return_PC=lr,information_outputs=outs,name_input=name,
        task_before=s.TASK,task_after=s.TASK,protect_before='00'*8,protect_after='00'*8,
        FILE_before=file,FILE_after=file)

def fixture():
    free=obj(magic=0);one=obj();zero=obj(count=0)
    events=[event(s.INIT,[],[]),event(s.CREATE,[],[one],free,one),
        event(s.OBTAIN,[one],[zero],one,zero),event(s.INFO,[zero],[zero],zero,zero),
        event(s.RELEASE,[zero],[one],zero,one),event(s.DELETE,[one],[],one,free)]
    for i,e in enumerate(events):e['index']=i
    return dict(schema='si34-original-native-SEM/1',events=events,error=None,pending=None,initialized=True,
        final_registry=[],success_return_stubs=0,objects_copied_from_snapshot=False)

class Controls(unittest.TestCase):
    def test_full_native_shape_recomputation(self):
        v=s.validate(fixture());self.assertEqual(v['events'],6);self.assertEqual(v['live_objects'],0)
    def test_missing_or_duplicate_init(self):
        for change in (lambda v:v['events'].pop(0),lambda v:v.update(initialized=False),lambda v:v.update(pending={'entry':s.INFO})):
            v=fixture();change(v)
            with self.assertRaises(ValueError):s.validate(v)
    def test_sixth_is_not_count_or_current_owner(self):
        for value in (s.TASK,1,True):
            v=fixture();v['events'][3]['information_outputs']['first_waiting_TASK']=value
            with self.assertRaises(ValueError):s.validate(v)
    def test_bad_six_argument_extent_or_alias(self):
        for index,value in ((4,0x30007000),(5,SP+20),(1,SP+4)):
            v=fixture();v['events'][3]['args'][index]=value
            with self.assertRaises(ValueError):s.validate(v)
    def test_wrong_native_return_and_bool(self):
        for key,value in (('return',1),('return',True),('return_SP',SP-4),('call_index',False)):
            v=fixture();v['events'][2][key]=value
            with self.assertRaises(ValueError):s.validate(v)
    def test_registered_object_count_and_magic(self):
        for rowkey in ('object_before','object_after'):
            v=fixture();v['events'][2][rowkey]=obj(7)
            with self.assertRaises(ValueError):s.validate(v)
    def test_waitlist_and_registry_link_rejected(self):
        for offset,value in ((32,1),(36,0x30003000),(4,AT+4),(12,0)):
            v=fixture();b=bytearray.fromhex(v['events'][1]['registry_after'][0]['bytes_hex']);struct.pack_into('<I',b,offset,value);v['events'][1]['registry_after'][0]['bytes_hex']=b.hex()
            with self.assertRaises(ValueError):s.validate(v)
    def test_FILE_owner_or_descriptor_mismatch(self):
        for offset,value in ((4,7),(68,s.TASK+8)):
            v=fixture();b=bytearray.fromhex(v['events'][3]['FILE_before']);struct.pack_into('<I',b,offset,value)
            v['events'][3]['FILE_before']=v['events'][3]['FILE_after']=b.hex()
            with self.assertRaises(ValueError):s.validate(v)
    def test_no_success_shim_or_transplant(self):
        for key,value in (('success_return_stubs',1),('objects_copied_from_snapshot',True)):
            v=fixture();v[key]=value
            with self.assertRaises(ValueError):s.validate(v)
    def test_derivation_exact_readonly_and_original_primitives(self):
        original=(ROOT.parent/'recovery/sample-oracle-native-r2/strict-resource-harness.py').read_text();code,diff=p.derive(original)
        compile(code,'host-only','exec');self.assertNotIn('semaphores[',code);self.assertNotIn('semaphores={}',code)
        self.assertIn('native_sem=NativeSem(u,state,raw)',code);self.assertIn('initialized=call(0x10a4d6a8)',code)
        self.assertIn('count=300000000',code);self.assertIn('20000000',code)
        self.assertIn('0x114869b4',code);self.assertIn('STOP_UNMODELED_OS_SERVICE',code)
        self.assertNotIn("UNKNOWN={0x103a7c6c:",code);self.assertIn('native_sem.after_call(done)',code)
        self.assertIn("if op in (2,4):",code);self.assertIn("native_SEM_validation_error",code)
        with self.assertRaises(ValueError):p.derive(original+'\n')
    def test_global_call_never_resumes_a_failed_or_pending_context(self):
        original=(ROOT.parent/'recovery/sample-oracle-native-r2/strict-resource-harness.py').read_text()
        code,_=p.derive(original);tree=ast.parse(code)
        call=next(n for n in ast.walk(tree)if isinstance(n,ast.FunctionDef)and n.name=='call')
        module=ast.fix_missing_locations(ast.Module(body=[call],type_ignores=[]))
        for error,invalid,pending in (('STOP',[],None),(None,[1],None),(None,[],{'entry':s.INFO})):
            scope={'state':{'error':error,'invalid':invalid,'native_call_safe':True},'native_sem':type('Sem',(),{'frame':pending})()}
            exec(compile(module,'only call definition, no ARM worker','exec'),scope)
            with self.assertRaisesRegex(AssertionError,'no further guest execution'):scope['call'](s.INFO)
    def test_general_budget_or_direct_raise_latches_no_further_call(self):
        original=(ROOT.parent/'recovery/sample-oracle-native-r2/strict-resource-harness.py').read_text()
        code,_=p.derive(original);call=next(n for n in ast.walk(ast.parse(code))if isinstance(n,ast.FunctionDef)and n.name=='call')
        module=ast.fix_missing_locations(ast.Module(body=[call],type_ignores=[]))
        class FakeCPU:
            # Host adapter only: never constructs Unicorn or executes ARM.
            def __init__(self,mode):self.r={};self.mode=mode;self.starts=0
            def reg_write(self,r,value):self.r[r]=value
            def reg_read(self,r):return self.r.get(r,0)
            def emu_start(self,pc,stop,**limits):
                self.starts+=1;self.limits=limits
                if self.mode=='raise':raise RuntimeError('host driver stopped before native return')
                self.r[102]=stop if self.mode=='complete'else pc+4
        for mode in ('budget','raise','complete'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory()as temp:
                u=FakeCPU(mode);state=dict(native_call_safe=True,error=None,invalid=[],instruction_entries=0,
                    host_intercepts=0,trace=[],transport=collections.Counter(),calls=[])
                scope=dict(state=state,native_sem=None,u=u,UC_ARM_REG_SP=100,UC_ARM_REG_LR=101,UC_ARM_REG_PC=102,
                    UC_ARM_REG_CPSR=103,UC_ARM_REG_R0=0,REGS=list(range(4)),SAVED=list(range(4,12)),SP=0x303fff00,
                    STOP=0x20001000,START=time.monotonic(),time=time,sym={},db=SimpleNamespace(generation=42),
                    UcError=type('FakeUcError',(Exception,),{}),cli=SimpleNamespace(count_instructions=False),O=Path(temp),json=json)
                exec(compile(module,'only call function with non-ARM host adapter','exec'),scope)
                if mode=='raise':
                    with self.assertRaises(RuntimeError):scope['call'](0x10424760)
                else:
                    row=scope['call'](0x10424760)
                    self.assertEqual(row['completed'],mode=='complete')
                    self.assertIsNone(row['error']);self.assertEqual(state['invalid'],[])
                self.assertEqual(u.limits,{'count':300000000,'timeout':20000000})
                if mode=='complete':
                    self.assertTrue(state['native_call_safe']);scope['call'](0x1042403c);self.assertEqual(u.starts,2)
                else:
                    self.assertFalse(state['native_call_safe'])
                    with self.assertRaisesRegex(AssertionError,'no further guest execution'):scope['call'](0x1042403c)
                    self.assertEqual(u.starts,1)
    def test_guard_has_no_guest_memory_or_register_writes(self):
        tree=ast.parse((ROOT/'tools/si34_native_sem.py').read_text())
        names=[n.attr for n in ast.walk(tree)if isinstance(n,ast.Attribute)]
        self.assertNotIn('mem_write',names);self.assertNotIn('reg_write',names)
    def test_missing_required_output_is_rejected(self):
        m=p.monitor_module()
        with tempfile.TemporaryDirectory()as temp:
            d=Path(temp)
            for role in run.ROLES:
                q=d/role;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(b'x')
            self.assertEqual(len(run.outputs(d,m)),6)
            (d/'native/logical-trace.jsonl.gz').unlink()
            with self.assertRaises(ValueError):run.outputs(d,m)
    def test_parent_receipt_change_during_frozen_validation_rejected(self):
        original_pin=p.pin
        changed=[False]
        class Validator:
            def safe_host(self):pass
            def validate_completed(self,path):changed[0]=True;return {'host_fixture':True}
        def pin(path):
            row=original_pin(path)
            if changed[0]and Path(path)==p.RESULT:row={**row,'sha256':'0'*64}
            return row
        with patch.object(p,'monitor_module',return_value=Validator()),patch.object(p,'pin',side_effect=pin):
            with self.assertRaisesRegex(ValueError,'changed during validation'):p.parent()
    def test_exact_actual_parent_is_fixed(self):
        self.assertEqual(p.pin(p.REQUEST)['sha256'],p.REQUEST_SHA)
        self.assertEqual(p.pin(p.RESULT)['sha256'],p.RESULT_SHA)
        self.assertEqual(p.pin(p.MONITOR)['sha256'],p.MONITOR_SHA)
        self.assertTrue(p.read(p.RESULT)['passed'])

if __name__=='__main__':unittest.main(verbosity=2)
