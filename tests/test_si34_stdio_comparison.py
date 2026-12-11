"""Bounded host controls; fake CPU records below never execute ARM."""
import ast
import collections
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import prepare_si34_stdio_comparison as p
import run_si34_stdio_comparison as runner
import si34_sample_stdio_compare as leaf
import si34_stdio_owned_monitor as monitor

CONFIG=Path('/tmp/phoe-fresh-sample-candidate-lmrjz3zj/STDIO-CONFIG-r3.json')

class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config=json.loads(CONFIG.read_text());cls.original=Path(cls.config['base_harness']).read_text()
        cls.raw=Path(cls.config['raw']).read_bytes()
        with zipfile.ZipFile(cls.config['pnrs']) as package:
            with zipfile.ZipFile(io.BytesIO(package.read('samples.zip'))) as nested:cls.payload=nested.read('copysamples')

    def test_exact_actual_candidate_and_original_list_oracles(self):
        p.config_check(self.config)
        self.assertEqual(len(leaf.expected_lines(self.payload)),32)
        self.assertEqual(leaf.expected_lines(b'\n'),[b'\n'])
        for payload in (b'',self.payload.replace(b'sample000000',b'sample000099'),b'x'*656+b'\n'):
            with self.assertRaises(ValueError):leaf.expected_lines(payload)

    def test_actual_three_derivations_and_wrong_parent_rejected(self):
        for profile,is_leaf in [('standard_profile',True),('experimental_profile',False),('experimental_profile',True)]:
            code,diff=p.derive(self.original,self.config,self.config[profile],leaf=is_leaf)
            compile(code,'only syntax, not worker execution','exec')
            self.assertEqual('semaphores['in code,not is_leaf)
            self.assertEqual('native_sem=NativeSem(u,state,raw,O)'in code,is_leaf)
            self.assertIn('count=300000000',code);self.assertIn('20000000',code)
            if is_leaf:self.assertIn("assert op not in (2,4)",code)
        with self.assertRaises(ValueError):p.derive(self.original+'\n',self.config,self.config['standard_profile'],leaf=True)

    def test_isolated_backend_import_origin_without_constructor_or_ARM(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp);back=d/'si2_strict_backend.py';back.write_text(p.backend())
            source=p.derive(self.original,self.config,self.config['standard_profile'],leaf=True)[0]
            tree=ast.parse(source)
            statement=next(n for n in tree.body if isinstance(n,ast.Assign) and
                isinstance(n.targets[0],ast.Subscript)and ast.unparse(n.targets[0])=='sys.path[:0]')
            import_prefix=ast.unparse(statement)
            proof=d/'import_only.py';proof.write_text('from pathlib import Path\nimport sys,json,hashlib\n'+import_prefix+
                '\nimport si2_strict_backend as b\nprint(json.dumps({"file":str(Path(b.__file__).resolve()),"sha256":hashlib.sha256(Path(b.__file__).read_bytes()).hexdigest(),"ARM_imported":"unicorn" in sys.modules}))\n')
            result=subprocess.run([str(Path(sys.executable).resolve()),'-I','-B',str(proof)],env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},capture_output=True,text=True,timeout=10,check=True)
            actual=json.loads(result.stdout)
            self.assertEqual(actual,dict(file=str(back),sha256=hashlib.sha256(back.read_bytes()).hexdigest(),ARM_imported=False))

    def test_actual_call_latch_on_incomplete_or_raised_host_driver(self):
        source=p.derive(self.original,self.config,self.config['standard_profile'],leaf=True)[0]
        function=next(n for n in ast.walk(ast.parse(source))if isinstance(n,ast.FunctionDef)and n.name=='call')
        module=ast.fix_missing_locations(ast.Module(body=[function],type_ignores=[]))
        class FakeCPU:
            def __init__(self,mode):self.regs={};self.mode=mode;self.starts=0
            def reg_read(self,r):return self.regs.get(r,0)
            def reg_write(self,r,v):self.regs[r]=v
            def emu_start(self,pc,stop,**limits):
                self.starts+=1
                if self.mode=='raise':raise RuntimeError('no completed native return')
                self.regs[102]=stop if self.mode=='complete'else pc+4
        for mode in ('budget','raise','complete'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory()as temp:
                cpu=FakeCPU(mode);state=dict(native_call_safe=True,error=None,invalid=[],instruction_entries=0,
                    host_intercepts=0,trace=[],transport=collections.Counter(),calls=[])
                scope=dict(state=state,native_sem=None,u=cpu,UC_ARM_REG_SP=100,UC_ARM_REG_LR=101,UC_ARM_REG_PC=102,
                    UC_ARM_REG_CPSR=103,UC_ARM_REG_R0=0,REGS=list(range(4)),SAVED=list(range(4,12)),SP=0x303fff00,
                    STOP=0x21000000,START=time.monotonic(),time=time,sym={},db=SimpleNamespace(generation=738),
                    UcError=type('FakeUcError',(Exception,),{}),cli=SimpleNamespace(count_instructions=False),O=Path(temp),json=json)
                exec(compile(module,'extracted call only, fake CPU','exec'),scope)
                if mode=='raise':
                    with self.assertRaises(RuntimeError):scope['call'](0x10424208)
                else:scope['call'](0x10424208)
                if mode=='complete':self.assertTrue(state['native_call_safe'])
                else:
                    with self.assertRaisesRegex(AssertionError,'no further execution'):scope['call'](0x1042403c)
                    self.assertEqual(cpu.starts,1)

    def test_stdio_direct_exception_never_invokes_close(self):
        class Memory:
            def __init__(self):self.ram={}
            def mem_write(self,a,b):self.ram.update({a+i:v for i,v in enumerate(b)})
            def mem_read(self,a,n):
                if 0x10000000<=a and a+n<=0x10000000+len(selfraw):return selfraw[a-0x10000000:a-0x10000000+n]
                return bytes(self.ram.get(a+i,0)for i in range(n))
        selfraw=self.raw;u=Memory();state=dict(calls=[],allocations=[],frees=[],native_call_safe=True,error=None,invalid=[])
        entries=[];fp=0x30020000
        def call(pc,*args):
            entries.append(pc)
            if pc==leaf.ENTRIES['fgets']:raise RuntimeError('fake host driver abort before returned native call')
            value=fp if pc==leaf.ENTRIES['open']else 0
            abi=dict(SP=0x303fff00,CPSR=16,r4_r11=list(range(0xabb00000,0xabb00008)),r0_r3=list(args[:4])+[0]*(4-len(args[:4])))
            row=dict(completed=True,ABI_preserved=True,error=None,mode=16,**{'return':value},
                args=list(args),ABI_entry=abi,ABI_exit=abi)
            state['calls'].append(row);return row
        value=leaf.run_leaf(u,call,state,self.raw,b'\n',SimpleNamespace(registry=lambda:[]))
        self.assertFalse(value['close_attempted']);self.assertTrue(value['unsafe_to_resume'])
        self.assertNotIn(leaf.ENTRIES['close'],entries)

    def test_required_native_outputs_not_dynamic_list(self):
        with tempfile.TemporaryDirectory()as temp:
            d=Path(temp)
            for name in runner.NATIVE_ROLES:(d/name).write_bytes(b'x')
            runner.exact_files(d,runner.NATIVE_ROLES)
            (d/'logical-trace.jsonl.gz').unlink()
            with self.assertRaises(ValueError):runner.exact_files(d,runner.NATIVE_ROLES)

    def test_trace_mutation_truncation_and_unclaimed_calls_rejected(self):
        with tempfile.TemporaryDirectory()as temp:
            d=Path(temp);row=dict(op='read',generation=738,lba=0,count=1,sha256='a'*64)
            call=dict(completed=True,ABI_preserved=True,mode=16,error=None,trace_start=0,trace_end=1,generation_before=738,generation_after=738)
            result=dict(trace_events=1,calls=[call],generation_before=738,generation_after=738)
            (d/'call-journal.jsonl').write_text(json.dumps(call)+'\n')
            def trace(value):
                with gzip.open(d/'logical-trace.jsonl.gz','wt')as out:out.write(json.dumps(value)+'\n')
            trace(row);runner.trace_closure(d,result,True)
            for changed in ({**row,'op':'write','generation':739},{**row,'unknown':0},{**row,'generation':True}):
                trace(changed)
                with self.assertRaises(ValueError):runner.trace_closure(d,result,True)
            trace(row);data=(d/'logical-trace.jsonl.gz').read_bytes();(d/'logical-trace.jsonl.gz').write_bytes(data[:-5])
            with self.assertRaises((EOFError,OSError)):runner.trace_closure(d,result,True)

    def test_live_sampler_only_tolerates_missing_file(self):
        with tempfile.TemporaryDirectory()as temp:
            d=Path(temp);journal=d/'lf.sqlite-journal';journal.write_bytes(b'x')
            original=Path.lstat
            def missing(path,*a,**kw):
                if path==journal:raise FileNotFoundError('journal removed between enumerate/stat')
                return original(path,*a,**kw)
            with patch.object(Path,'lstat',missing):self.assertEqual(monitor.output_bytes(d),0)
            def denied(path,*a,**kw):
                if path==journal:raise PermissionError('unexpected namespace error')
                return original(path,*a,**kw)
            with patch.object(Path,'lstat',denied):
                with self.assertRaises(PermissionError):monitor.output_bytes(d)

if __name__=='__main__':unittest.main(verbosity=2)
