"""Host tests of the bounded traversal contract, not native storage qualification."""
import ctypes as C
import copy
from pathlib import Path
import subprocess,tempfile,unittest

ROOT=Path(__file__).resolve().parents[1]
U=C.c_uint32;I=C.c_int32
class Entry(C.Structure):_fields_=[('name',C.c_char*256),('attributes',U)]
class Walk(C.Structure):
    _fields_=[(x,U)for x in 'directories entries scans closed recovered absent orphans depth max_depth iterator_open finished'.split()]+[
        ('result',I),('callback_status',I),('path',C.c_char*256),('after',C.c_char*256),('best',C.c_char*256),
        ('lengths',C.c_uint16*128),('entry',Entry)]
class Pending(C.Structure):_fields_=[('files',U),('first',C.c_char*256)]
Recover=C.CFUNCTYPE(I,C.c_void_p,C.c_char_p)
First=C.CFUNCTYPE(I,C.c_void_p,C.c_char_p,C.POINTER(Entry))
Next=C.CFUNCTYPE(I,C.c_void_p,C.POINTER(Entry))
Close=C.CFUNCTYPE(I,C.c_void_p)
class API(C.Structure):_fields_=[('recover',Recover),('first',First),('next',Next),('close',Close)]

class Fixture:
    def __init__(self,tree,fault=None,repaired=None):
        self.tree=tree;self.fault=fault;self.repaired=repaired or set();self.events=[];self.recoveries=[]
        self.open=False;self.live_max=0;self.queue=[];self.cursor_path=None;self.errors=[];self.next_count=0
        def guarded(fn):
            def run(*a):
                try:return fn(*a)
                except Exception as e:self.errors.append(repr(e));return -9999
            return run
        self.callbacks=[Recover(guarded(self.recover)),First(guarded(self.first)),Next(guarded(self.next)),Close(guarded(self.close))]
        self.api=API(*self.callbacks);self.walk=Walk()
    def recover(self,_,path):
        path=path.decode();assert not self.open;self.events.append(('recover',path));self.recoveries.append(path)
        if self.fault==('recover',path):return -5104
        if path in self.repaired:
            self.tree[path]=[(n,a)for n,a in self.tree[path]if '.pn34'not in n];return 0
        return 1
    def put(self,e):
        if not self.queue:return 1
        name,attr=self.queue.pop(0);e[0].name=name.encode();e[0].attributes=attr;return 0
    def first(self,_,path,e):
        path=path.decode();assert not self.open;self.events.append(('first',path));self.cursor_path=path
        if self.fault==('first',path):return -3024
        self.queue=list(self.tree[path])
        if not self.queue:return 1
        self.open=True;self.live_max=max(self.live_max,1);return self.put(e)
    def next(self,_,e):
        assert self.open;self.next_count+=1;self.events.append(('next',self.cursor_path))
        if self.fault==('next',self.cursor_path):return -3024
        return self.put(e)
    def close(self,_):
        assert self.open;self.events.append(('close',self.cursor_path))
        if self.fault==('close',self.cursor_path):return -5
        self.open=False;return 0
    def execute(self,lib):
        rc=lib.pnbr_walk_root(C.byref(self.api),None,C.byref(self.walk));assert not self.errors,self.errors;return rc
    def execute_pending(self,lib):
        self.pending=Pending()
        rc=lib.pnbr_walk_root_pending(C.byref(self.api),None,C.byref(self.walk),C.byref(self.pending))
        assert not self.errors,self.errors
        return rc

class BootTraversalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();p=Path(cls.tmp.name)
        (p/'size.c').write_text('#include "pn_boot_recover.h"\nunsigned walk_size(void){return sizeof(struct pnbr_walk);}\n')
        subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared',
            '-I'+str(ROOT/'src/save_service'),str(ROOT/'src/save_service/pn_boot_recover.c'),str(p/'size.c'),'-o',str(p/'walk.so')],check=True)
        cls.lib=C.CDLL(str(p/'walk.so'));assert cls.lib.walk_size()==C.sizeof(Walk)
        cls.lib.pnbr_walk_root.argtypes=[C.POINTER(API),C.c_void_p,C.POINTER(Walk)]
        cls.lib.pnbr_walk_root.restype=I
        cls.lib.pnbr_walk_root_pending.argtypes=[C.POINTER(API),C.c_void_p,C.POINTER(Walk),C.POINTER(Pending)]
        cls.lib.pnbr_walk_root_pending.restype=I
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def test_nonlexical_native_order_and_nested_recovery(self):
        t={'/':[('z',16),('plain.tns',0),('a',16),('.',16),('..',16),('卷',16)],
           '/a':[('y',16),('b',16)],'/a/b':[], '/a/y':[('.pn34-save.intent',0),('d.tns.pn34tmp.tns',0)],
           '/z':[], '/卷':[]}
        f=Fixture(t,repaired={'/a/y'});self.assertEqual(f.execute(self.lib),0)
        self.assertEqual(f.recoveries,['/','/a','/a/b','/a/y','/z','/卷'])
        self.assertEqual((f.walk.finished,f.walk.recovered,f.walk.absent,f.live_max,f.open),(1,1,5,1,False))
    def test_one_iterator_supports_depth_beyond_native_handle_capacity(self):
        t={};p='/'
        for _ in range(100):t[p]=[('d',16)];p=p.rstrip('/')+'/d'
        t[p]=[];f=Fixture(t);self.assertEqual(f.execute(self.lib),0)
        self.assertEqual((f.walk.max_depth,len(f.recoveries),f.live_max,f.open),(100,101,1,False))
    def test_native_style_end_error_must_not_look_empty(self):
        f=Fixture({'/':[]},fault=('first','/'));self.assertEqual(f.execute(self.lib),-6002)
        self.assertFalse(f.walk.finished);self.assertEqual(f.events,[('recover','/'),('first','/')])
    def test_read_error_after_an_entry_is_terminal_without_more_IO(self):
        f=Fixture({'/':[('a',16)],'/a':[]},fault=('next','/'));self.assertEqual(f.execute(self.lib),-6002)
        self.assertTrue(f.open);self.assertEqual(f.recoveries,['/']);self.assertEqual(f.events[-1],('next','/'))
    def test_close_error_does_not_descend_or_claim_release(self):
        f=Fixture({'/':[('a',16)],'/a':[]},fault=('close','/'));self.assertEqual(f.execute(self.lib),-6002)
        self.assertTrue(f.walk.iterator_open);self.assertEqual(f.recoveries,['/'])
    def test_corrupt_journal_stops_before_enumeration(self):
        f=Fixture({'/':[]},fault=('recover','/'));self.assertEqual(f.execute(self.lib),-6003)
        self.assertEqual(f.events,[('recover','/')]);self.assertEqual(f.walk.callback_status,-5104)
    def test_unowned_temporaries_backups_and_unremoved_journal_are_preserved(self):
        for name in ['old.tns.pn34tmp.tns','old.tns.pn34bak.tns','.pn34-save.intent']:
            with self.subTest(name=name):
                t={'/':[(name,0)]};f=Fixture(t);self.assertEqual(f.execute(self.lib),-6006)
                self.assertEqual(t['/'],[(name,0)]);self.assertTrue(f.open);self.assertEqual(f.walk.orphans,1)
    def test_reserved_text_with_a_different_final_basename_is_not_an_orphan(self):
        names=['document.pn34tmp.tns.copy','document.pn34bak.tns.copy',
               '.pn34-save.intent.copy','prefix.pn34-save.intent']
        f=Fixture({'/':[(name,0) for name in names]})
        self.assertEqual(f.execute(self.lib),0)
        self.assertEqual((f.walk.finished,f.walk.orphans,f.open),(1,0,False))
    def test_pending_temporary_is_distinct_from_success_and_keeps_original_names(self):
        t={'/':[('documents',16)],'/documents':[('old.tns',0),('old.tns.pn34tmp.tns',0)]}
        before=copy.deepcopy(t);f=Fixture(t)
        self.assertEqual(f.execute_pending(self.lib),2)
        self.assertEqual((f.walk.result,f.walk.finished,f.walk.iterator_open,f.open),(2,1,0,False))
        self.assertEqual((f.pending.files,f.pending.first),(1,b'/documents/old.tns.pn34tmp.tns'))
        self.assertEqual(t,before)
        # Repeated boots have identical read-only outcomes, not automatic
        # publication/deletion and not a success claim for an incomplete save.
        again=Fixture(t);self.assertEqual(again.execute_pending(self.lib),2)
        self.assertEqual((again.pending.files,again.pending.first),(f.pending.files,f.pending.first))
        self.assertEqual(t,before)
    def test_pending_rescans_do_not_double_count_and_unicode_paths_survive(self):
        t={'/':[('documents',16)],'/documents':[('中文 空格.tns.pn34tmp.tns',0),('z',16),('a',16)],
           '/documents/a':[('new.tns.pn34tmp.tns',0)],'/documents/z':[]}
        before=copy.deepcopy(t);f=Fixture(t);self.assertEqual(f.execute_pending(self.lib),2)
        self.assertEqual((f.pending.files,f.walk.orphans,f.walk.finished,f.open),(2,2,1,False))
        self.assertEqual(f.pending.first,'/documents/中文 空格.tns.pn34tmp.tns'.encode())
        self.assertEqual(t,before)
    def test_pending_does_not_hide_later_read_or_close_errors(self):
        for failure in ('next','close'):
            with self.subTest(failure=failure):
                t={'/':[('old.tns.pn34tmp.tns',0)]};f=Fixture(t,fault=(failure,'/'))
                self.assertEqual(f.execute_pending(self.lib),-6002)
                self.assertEqual((f.pending.files,f.walk.finished,f.walk.iterator_open),(1,0,1))
                self.assertTrue(f.open)
    def test_pending_does_not_hide_a_later_corrupt_journal(self):
        t={'/':[('old.tns.pn34tmp.tns',0),('later',16)],'/later':[]}
        f=Fixture(t,fault=('recover','/later'));self.assertEqual(f.execute_pending(self.lib),-6003)
        self.assertEqual(f.pending.files,1);self.assertFalse(f.walk.finished)
        self.assertEqual(f.events[-1],('recover','/later'))
    def test_pending_does_not_admit_backups_intents_or_ambiguous_reserved_names(self):
        for name in ('old.tns.pn34bak.tns','.pn34-save.intent','.pn34tmp.tns',
                     '.pn34-save.intent.pn34tmp.tns','old.pn34bak.tns.pn34tmp.tns',
                     'old.pn34tmp.tns.pn34tmp.tns'):
            with self.subTest(name=name):
                t={'/':[(name,0)]};f=Fixture(t);self.assertEqual(f.execute_pending(self.lib),-6006)
                self.assertEqual(t['/'],[(name,0)]);self.assertFalse(f.walk.finished)
    def test_pending_native_path_overflow_remains_explicit_failure(self):
        name='x'*241+'.pn34tmp.tns';f=Fixture({'/':[(name,0)]})
        self.assertEqual(f.execute_pending(self.lib),-6006);self.assertFalse(f.walk.finished)
    def test_pending_opt_in_without_a_temporary_is_normal_success(self):
        f=Fixture({'/':[('documents',16)],'/documents':[('ordinary.tns',0)]})
        self.assertEqual(f.execute_pending(self.lib),0)
        self.assertEqual((f.pending.files,f.pending.first,f.walk.finished,f.open),(0,b'',1,False))
    def test_alias_and_non_directory_dot_rejected(self):
        for name,attr in [('x/y',16),('x\\y',16),('A:x',0),('.',0),('..',0),('\x01bad',0)]:
            with self.subTest(name=name):
                f=Fixture({'/':[(name,attr)]});self.assertEqual(f.execute(self.lib),-6004);self.assertFalse(f.walk.finished)
    def test_path_overflow_stops_explicitly(self):
        t={};p='/'
        for _ in range(128):t[p]=[('d',16)];p=p.rstrip('/')+'/d'
        t[p]=[];f=Fixture(t);self.assertEqual(f.execute(self.lib),-6005);self.assertFalse(f.walk.finished)
    def test_empty_directory_does_not_close_unowned_cursor(self):
        f=Fixture({'/':[]});self.assertEqual(f.execute(self.lib),0);self.assertEqual(f.walk.closed,0)
    def test_volume_label_not_treated_as_a_child(self):
        f=Fixture({'/':[('CM',8),('normal',0)]});self.assertEqual(f.execute(self.lib),0);self.assertEqual(f.recoveries,['/'])

if __name__=='__main__':unittest.main()
