"""Host controls of the real call wrapper; never instantiate an ARM emulator."""
import ast
from collections import Counter
import json
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from si34_inner_rel_inventory import DirectoryTrace


class DriverError(Exception):pass


class CallSafety(unittest.TestCase):
    def setup_call(self,temp,mode):
        node=next(n for n in ast.walk(ast.parse((ROOT/'tools/si34_inner_rel_worker.py').read_text()))
                  if isinstance(n,ast.FunctionDef)and n.name=='call')
        body=ast.fix_missing_locations(ast.Module(body=[node],type_ignores=[]))
        state=dict(native_call_safe=True,error=None,invalid=[],instruction_entries=0,
                   host_intercepts=0,trace=[],transport=Counter(),calls=[])
        class CPU:
            # Only a host driver double. It cannot decode or execute instructions.
            def __init__(self):self.r={};self.starts=0
            def reg_write(self,k,v):self.r[k]=v
            def reg_read(self,k):return self.r.get(k,0)
            def emu_start(self,pc,stop,**limits):
                self.starts+=1
                if mode=='driver-exception':raise RuntimeError('driver stopped')
                if mode=='emulator-error':raise DriverError('emulator stopped')
                self.r[102]=pc+4 if mode=='budget'else stop
                if mode=='ABI':self.r[100]-=4
                if mode=='returned-error':self.r[0]=0xfffff430
                if mode=='invalid':state['invalid'].append({'host_control':True})
        u=CPU();lower=DirectoryTrace()
        scope=dict(state=state,u=u,lower_trace=lower,UC_ARM_REG_SP=100,UC_ARM_REG_LR=101,
                   UC_ARM_REG_PC=102,UC_ARM_REG_CPSR=103,UC_ARM_REG_R0=0,REGS=list(range(4)),
                   SAVED=list(range(4,12)),SP=0x303fff00,STOP=0x21000000,START=time.monotonic(),
                   time=time,sym={},db=SimpleNamespace(generation=0),UcError=DriverError,
                   cli=SimpleNamespace(count_instructions=False),O=Path(temp),json=json)
        exec(compile(body,'original inner worker call with non-ARM host driver','exec'),scope)
        return scope,u,state

    def test_unfinished_or_unsafe_return_prevents_cleanup_ARM(self):
        for mode in ('budget','ABI','emulator-error','invalid'):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory()as temp:
                scope,u,state=self.setup_call(temp,mode)
                scope['call'](0x104cb240)
                self.assertFalse(state['native_call_safe'])
                with self.assertRaisesRegex(AssertionError,'further ARM forbidden'):
                    scope['call'](0x104cbc28)
                self.assertEqual(u.starts,1)

    def test_direct_driver_exception_stays_latched(self):
        with tempfile.TemporaryDirectory()as temp:
            scope,u,state=self.setup_call(temp,'driver-exception')
            with self.assertRaisesRegex(RuntimeError,'driver stopped'):scope['call'](0x104cb240)
            self.assertFalse(state['native_call_safe'])
            with self.assertRaisesRegex(AssertionError,'further ARM forbidden'):scope['call'](0x104cbc28)
            self.assertEqual(u.starts,1)

    def test_journal_failure_stays_latched_after_native_return(self):
        with tempfile.TemporaryDirectory()as temp:
            scope,u,state=self.setup_call(Path(temp)/'missing-output','complete')
            with self.assertRaises(FileNotFoundError):scope['call'](0x104cb240)
            self.assertTrue(state['calls'][0]['completed'])
            self.assertFalse(state['native_call_safe'])
            with self.assertRaisesRegex(AssertionError,'further ARM forbidden'):scope['call'](0x104cbc28)
            self.assertEqual(u.starts,1)

    def test_unfinished_directory_observation_never_enters_driver(self):
        with tempfile.TemporaryDirectory()as temp:
            scope,u,state=self.setup_call(temp,'complete')
            scope['lower_trace'].begin(0,0x1049691c)
            with self.assertRaisesRegex(AssertionError,'further ARM forbidden'):scope['call'](0x10496850)
            self.assertEqual(u.starts,0)

    def test_completed_error_status_can_be_followed_by_safe_cleanup(self):
        with tempfile.TemporaryDirectory()as temp:
            scope,u,state=self.setup_call(temp,'returned-error')
            row=scope['call'](0x104cb240)
            self.assertTrue(row['completed']);self.assertEqual(row['return'],0xfffff430)
            self.assertTrue(state['native_call_safe'])
            scope['call'](0x104cbc28)
            self.assertEqual(u.starts,2)

if __name__=='__main__':unittest.main(verbosity=2)
