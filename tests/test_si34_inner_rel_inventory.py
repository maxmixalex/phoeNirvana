import hashlib
from pathlib import Path
import struct
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from si34_inner_rel_inventory import *

class NativeDouble:
    """Traversal logic fixture only. Does not represent native execution."""
    def __init__(self):
        self.mem=bytearray(65536);self.trace=DirectoryTrace();self.lower=self.trace.rows;self.calls=0;self.closed=[];self.cursor=False
        self.payload=b'observed content';self.offset=0;self.fail=None
    def write(self,a,b):self.mem[a-0x30000000:a-0x30000000+len(b)]=b
    def read(self,a,n):return bytes(self.mem[a-0x30000000:a-0x30000000+n])
    def call(self,pc,*args):
        rc=0;self.trace.begin(self.calls,pc);self.calls+=1
        if pc==FIRST:
            self.cursor=True;data=bytearray(0x140);data[13:22]=b'data.tns\0'
            struct.pack_into('<I',data,0x120,len(self.payload));struct.pack_into('<II',data,0x124,0x114cc7d8,0x30010000)
            self.write(INFO,data)
            parent=self.trace.enter(LOW_FIRST,0x104cc614,0x303ffe00,[0x30008000,0x30010000,0,65535],0x30010008)
            child=self.trace.enter(LOW_NEXT,0x104d3228,0x303ffce0,[0x30010008,0,0,0],None)
            self.trace.returned(child,0x104d3228,0x303ffce0,0)
            self.trace.returned(parent,0x104cc614,0x303ffe00,0)
        elif pc==NEXT:
            row=self.trace.enter(LOW_NEXT,0x104cc858,0x303ffe00,[0x30010008,0,0,0],None)
            self.trace.returned(row,0x104cc858,0x303ffe00,5 if self.fail=='lower' else 18);rc=END
        elif pc==CLOSE_DIR:
            self.closed.append('directory');self.cursor=False;self.write(INFO,bytes(0x140))
            if self.fail=='dir-close':rc=1
        elif pc==OPEN:
            self.assert_readonly=args[2:]==(0,0x100);rc=3
        elif pc==READ:
            n=args[2];data=self.payload[self.offset:self.offset+n];self.offset+=len(data)
            self.write(BUFFER,data);rc=len(data)
            if self.fail=='read'and rc:rc-=1
            if self.fail=='eof'and not data:rc=1
        elif pc==CLOSE:
            self.closed.append('file')
            if self.fail=='file-close':rc=1
        else:raise AssertionError(hex(pc))
        return dict(returned=True,completed=True,ABI_preserved=True,error=None,mode=16,entry=hex(pc),**{'return':rc},**self.trace.end())
    def run(self,**kwargs):return inventory(self.call,self.read,self.write,self.lower,**kwargs)

class Inventory(unittest.TestCase):
    def test_complete_native_call_protocol(self):
        d=NativeDouble();v=d.run()
        self.assertTrue(d.assert_readonly);self.assertEqual(d.closed,['directory','file'])
        self.assertEqual(v['files'][0]['sha256'],hashlib.sha256(d.payload).hexdigest())
        self.assertTrue(v['files'][0]['EOF']);self.assertEqual(v['files'][0]['close'],0)
    def test_directory_error_is_not_end_and_cursor_closed(self):
        d=NativeDouble();d.fail='lower'
        with self.assertRaisesRegex(ValueError,'not clean'):d.run()
        self.assertEqual(d.closed,['directory'])
    def test_failed_read_and_eof_still_close(self):
        for mode in ('read','eof'):
            d=NativeDouble();d.fail=mode
            with self.subTest(mode=mode),self.assertRaises(ValueError):d.run()
            self.assertEqual(d.closed,['directory','file'])
    def test_close_failure_never_qualifies(self):
        for mode in ('dir-close','file-close'):
            d=NativeDouble();d.fail=mode
            with self.subTest(mode=mode),self.assertRaisesRegex(ValueError,'close failed'):d.run()
    def test_budget_rejection_closes_directory(self):
        d=NativeDouble()
        with self.assertRaisesRegex(ValueError,'entry budget'):d.run(maximum_entries=0)
        self.assertEqual(d.closed,['directory'])
        d=NativeDouble()
        with self.assertRaisesRegex(ValueError,'file budget'):d.run(maximum_bytes=0)
        self.assertEqual(d.closed,['directory'])

if __name__=='__main__':unittest.main()
