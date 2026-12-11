"""Host-only exact nested-call controls plus the preserved actual failure."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from si34_inner_rel_inventory import *


def observed_fixture(status=0):
    trace=DirectoryTrace();trace.begin(8,FIRST)
    root=trace.enter(LOW_FIRST,0x104cc614,0x303ffe00,[0x30008000,0x30010000,0,65535],0x30010008)
    child=trace.enter(LOW_NEXT,0x104d3228,0x303ffce0,[0x30010008,0,0,0],None)
    trace.returned(child,0x104d3228,0x303ffce0,status)
    trace.returned(root,0x104cc614,0x303ffe00,status)
    call=dict(entry=hex(FIRST),**{'return':0 if status==0 else END},**trace.end())
    return trace,call


class NestedDirectoryControls(unittest.TestCase):
    def test_fixed_success_and_empty_directory_EOF(self):
        for status in (0,18):
            trace,call=observed_fixture(status)
            self.assertEqual(validate_directory_call(call,trace.rows),0x30010008)
        trace,first=observed_fixture()
        trace.begin(9,NEXT)
        row=trace.enter(LOW_NEXT,0x104cc858,0x303ffe00,[0x30010008,0,0,0],None)
        trace.returned(row,0x104cc858,0x303ffe00,18)
        call=dict(entry=hex(NEXT),**{'return':END},**trace.end())
        self.assertEqual(validate_directory_call(call,trace.rows[2:],0x30010008),0x30010008)

    def test_every_parent_child_status_stack_and_order_constraint(self):
        trace,call=observed_fixture()
        changes=[(0,'return_pc',0x104cc858),(1,'return_pc',0x104cc614),
            (0,'parent',0),(1,'parent',None),(1,'outer_call',9),(0,'outer_entry',NEXT),
            (1,'depth',0),(0,'returned_event',3),(1,'returned_event',4),
            (1,'entered_event',1),(0,'returned',False),(1,'status',18),(0,'status',5),
            (1,'sp',0x303ffce4),(1,'return_sp',0x303ffce4),(0,'stack_arg0',0x3001000c),
            (1,'stack_arg0',0),(1,'args',[0x3001000c,0,0,0]),(1,'index',False)]
        for index,key,value in changes:
            rows=copy.deepcopy(trace.rows);rows[index][key]=value
            with self.subTest(index=index,key=key),self.assertRaises(ValueError):
                validate_directory_call(call,rows)
        for rows in ([],trace.rows[:1],trace.rows+trace.rows[-1:],list(reversed(trace.rows))):
            with self.subTest(count=len(rows)),self.assertRaises(ValueError):
                validate_directory_call(call,rows)

    def test_recorder_rejects_nonLIFO_unknown_extra_or_missing_return(self):
        trace=DirectoryTrace();trace.begin(8,FIRST)
        root=trace.enter(LOW_FIRST,0x104cc614,0x303ffe00,[0,0,0,65535],0x30010008)
        child=trace.enter(LOW_NEXT,0x104d3228,0x303ffce0,[0x30010008,0,0,0],None)
        with self.assertRaisesRegex(ValueError,'LIFO'):trace.returned(root,0x104cc614,0x303ffe00,0)
        with self.assertRaises(ValueError):trace.end()
        with self.assertRaises(ValueError):trace.enter(LOW_NEXT,0x104d3228,0x303ffbc0,[0]*4,None)
        trace.returned(child,0x104d3228,0x303ffce0,0);trace.returned(root,0x104cc614,0x303ffe00,0)
        with self.assertRaises(ValueError):trace.enter(LOW_FIRST,0x104cc614,0x303ffe00,[0]*4,0)
        trace.end();trace.begin(9,OPEN)
        with self.assertRaises(ValueError):trace.enter(LOW_NEXT,0x104cc858,0x303ffe00,[0]*4,None)

    def test_unknown_error_or_NEXT_cursor_is_not_EOF(self):
        for status in (1,5,17,19,0xffffffff):
            trace,call=observed_fixture(status)
            with self.assertRaisesRegex(ValueError,'not clean'):validate_directory_call(call,trace.rows)
        trace,first=observed_fixture();trace.begin(9,NEXT)
        row=trace.enter(LOW_NEXT,0x104cc858,0x303ffe00,[0x30010008,0,0,0],None)
        trace.returned(row,0x104cc858,0x303ffe00,18)
        call=dict(entry=hex(NEXT),**{'return':END},**trace.end())
        with self.assertRaisesRegex(ValueError,'cursor'):validate_directory_call(call,trace.rows[2:],0x3001000c)

    def test_preserved_actual_failure_and_original_CM24_branch_identity(self):
        raw=ROOT.parent/'recovery/inputs/history-entry/history/inputs/CM24.raw'
        result=ROOT.parent/'recovery/standard-r6-inner-inventory-fixed-r2/rel-stage/native/RESULT.json'
        if not raw.exists()or not result.exists():self.skipTest('preserved exact actual evidence required')
        data=raw.read_bytes();receipt=result.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),'84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc')
        self.assertEqual(hashlib.sha256(receipt).hexdigest(),'9279d339ce4463cc3918f3122917a66893443d60a78021c2cf689bc9fdbe20ea')
        v=json.loads(receipt);self.assertFalse(v['passed'])
        self.assertIn('one original lower directory return required',v['fatal_error'])
        self.assertEqual([(x['kind'],x['entry'],x['return_pc'],x['status'])for x in v['lower_directory_returns']],
                         [('first',LOW_FIRST,0x104cc614,0),('next',LOW_NEXT,0x104d3228,0)])
        for address,target in ((0x104cc610,LOW_FIRST),(0x104d3224,LOW_NEXT),(0x104cc854,LOW_NEXT)):
            word=struct.unpack_from('<I',data,address-0x10000000)[0]
            self.assertEqual(word>>24,0xeb);offset=word&0xffffff
            if offset&0x800000:offset-=1<<24
            self.assertEqual(address+8+offset*4,target)


if __name__=='__main__':unittest.main()
