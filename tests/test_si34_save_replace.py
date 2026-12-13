"""Real ordinary-file tests of the C publication core, with explicit I/O cuts.

These exercise namespace algorithms, not TI filesystem durability or power loss.
"""
import ctypes as C
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zlib

ROOT=Path(__file__).resolve().parents[1]
OK,ABSENT,INVALID,IO,BUSY,CORRUPT,CONFLICT=0,1,-5101,-5102,-5103,-5104,-5105
TARGET='document.tns';TEMP=TARGET+'.pn34tmp.tns';BAK=TARGET+'.pn34bak.tns';JOURNAL='.pn34save.txn'
OLD=b'old valid document\x00'*101;NEW=b'new valid document\xff'*121

class Fingerprint(C.Structure):
    _fields_=[('bytes',C.c_uint32),('sha256',C.c_uint8*32)]
FP=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_char_p,C.POINTER(Fingerprint))
READ=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_char_p,C.c_void_p,C.c_uint32)
RENAME=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_char_p,C.c_char_p)
REMOVE=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_char_p)
SYNC=C.CFUNCTYPE(C.c_int,C.c_void_p)
class Ops(C.Structure):
    _fields_=[('fingerprint',FP),('read_intent',READ),('create_intent',READ),
              ('rename',RENAME),('remove',REMOVE),('sync',SYNC)]

class Files:
    def __init__(self,root,old=OLD,new=NEW,durable_guard=False):
        self.root=Path(root);self.trace=[];self.cut=None;self.cut_after=False
        self.cut_name=None;self.exception=None;self.new=new;self.durable_guard=durable_guard
        if old is not None:(self.root/TARGET).write_bytes(old)
        (self.root/TEMP).write_bytes(new)
        self.committed=self.contents()
        self.callbacks=[FP(self.fingerprint),READ(self.read),READ(self.create),
                        RENAME(self.rename),REMOVE(self.remove),SYNC(self.sync)]
        self.ops=Ops(*self.callbacks)
    def path(self,raw):
        s=raw.decode('utf-8')
        if not s or '/'in s or '\\'in s or s in ('.','..'):raise ValueError('not owned basename')
        p=self.root/s
        if p.is_symlink():raise ValueError('symlink')
        return p
    def operation(self,name,fn):
        self.trace.append(name)
        fail=(len(self.trace)==self.cut or name==self.cut_name)
        if fail and not self.cut_after:return IO
        try:rc=fn()
        except Exception as e:
            self.exception=repr(e);return IO
        return IO if fail and self.cut_after else rc
    def fingerprint(self,owner,path,out):
        def action():
            p=self.path(path)
            if not p.exists():return ABSENT
            b=p.read_bytes();out.contents.bytes=len(b)
            for n,v in enumerate(hashlib.sha256(b).digest()):out.contents.sha256[n]=v
            return OK
        return self.operation('fingerprint:'+path.decode(),action)
    def read(self,owner,path,out,n):
        def action():
            p=self.path(path)
            if not p.exists():return ABSENT
            b=p.read_bytes()
            if len(b)!=n:return CORRUPT
            C.memmove(out,b,len(b));return OK
        return self.operation('read:'+path.decode(),action)
    def create(self,owner,path,data,n):
        def action():
            p=self.path(path)
            if p.exists():return BUSY
            with p.open('xb') as f:f.write(C.string_at(data,n));f.flush();os.fsync(f.fileno())
            return OK
        return self.operation('create:'+path.decode(),action)
    def rename(self,owner,src,dst):
        def action():
            a,b=self.path(src),self.path(dst)
            if b.exists():return BUSY
            # Fixture has a single exclusive namespace owner. POSIX rename is
            # atomic; this precheck is not proposed as concurrent no-replace API.
            os.rename(a,b);return OK
        return self.operation('rename:'+src.decode()+'->'+dst.decode(),action)
    def remove(self,owner,path):
        def action():
            if self.durable_guard and path.decode() in (BAK,JOURNAL):
                if self.committed.get(TARGET)!=self.new:
                    raise ValueError('discarding recovery state before new content is committed')
                if path.decode()==JOURNAL and any(n in self.committed for n in (TEMP,BAK)):
                    raise ValueError('discarding intent before temporary/backup cleanup is committed')
            self.path(path).unlink();return OK
        return self.operation('remove:'+path.decode(),action)
    def sync(self,owner):
        def action():
            for p in self.root.iterdir():
                with p.open('rb') as f:os.fsync(f.fileno())
            fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
            self.committed=self.contents()
            return OK
        return self.operation('sync',action)
    def contents(self):return {p.name:p.read_bytes() for p in self.root.iterdir()}
    def reset_to_committed(self):
        # Fixture reset discards effects since the last completed sync. This
        # models the callback contract, not TI storage or electrical power loss.
        for p in self.root.iterdir():p.unlink()
        for name,data in self.committed.items():(self.root/name).write_bytes(data)
        self.cut=None;self.cut_name=None;self.cut_after=False;self.trace=[]

class SaveReplace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build=tempfile.TemporaryDirectory(prefix='pnsv-build-')
        so=Path(cls.build.name)/'publish.so'
        subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
                        str(ROOT/'src/save_service/pn_save_replace.c'),'-o',str(so)],check=True)
        cls.lib=C.CDLL(str(so))
        cls.lib.pnsv_publish.argtypes=[C.POINTER(Ops),C.c_void_p,C.c_char_p,C.c_char_p]
        cls.lib.pnsv_recover.argtypes=[C.POINTER(Ops),C.c_void_p,C.c_char_p]
    @classmethod
    def tearDownClass(cls):cls.build.cleanup()
    def publish(self,f):return self.lib.pnsv_publish(C.byref(f.ops),None,JOURNAL.encode(),TARGET.encode())
    def recover(self,f):return self.lib.pnsv_recover(C.byref(f.ops),None,JOURNAL.encode())
    def test_existing_new_and_identical(self):
        for old,new in [(OLD,NEW),(None,NEW),(OLD,OLD),(b'',NEW)]:
            with self.subTest(old=old is not None,identical=old==new),tempfile.TemporaryDirectory() as d:
                f=Files(d,old,new);self.assertEqual(self.publish(f),OK,f.exception)
                self.assertEqual(f.contents(),{TARGET:new})
                self.assertEqual(self.recover(f),ABSENT)
    def test_recovery_state_is_removed_only_after_its_prerequisites_are_committed(self):
        for old,new in [(None,NEW),(OLD,NEW),(OLD,OLD)]:
            with self.subTest(old=old is not None,identical=old==new),tempfile.TemporaryDirectory() as d:
                f=Files(d,old,new,durable_guard=True)
                self.assertEqual(self.publish(f),OK,f.exception)
                self.assertEqual(f.committed,{TARGET:new})
                self.assertIsNone(f.exception)
    def test_new_file_resets_around_intent_removal_preserve_exact_published_content(self):
        with tempfile.TemporaryDirectory() as d:
            f=Files(d,None,durable_guard=True);self.assertEqual(self.publish(f),OK)
            remove=f.trace.index('remove:'+JOURNAL)+1
            self.assertEqual(f.trace[remove:],["sync"])
        for after in (False,True):
            for cut in (remove,remove+1):
                with self.subTest(cut=cut,after=after),tempfile.TemporaryDirectory() as d:
                    f=Files(d,None,durable_guard=True);f.cut=cut;f.cut_after=after
                    self.assertEqual(self.publish(f),IO,f.exception)
                    f.reset_to_committed()
                    self.assertIn(self.recover(f),(OK,ABSENT),f.exception)
                    self.assertEqual(f.contents(),{TARGET:NEW})
                    self.assertEqual(f.committed,{TARGET:NEW})
                    self.assertIsNone(f.exception)
    def test_completed_publication_survives_another_interrupted_recovery(self):
        with tempfile.TemporaryDirectory() as d:
            f=Files(d,None,durable_guard=True);f.cut_name='remove:'+JOURNAL
            self.assertEqual(self.publish(f),IO,f.exception)
            f.reset_to_committed()
            self.assertEqual(f.contents().keys(),{TARGET,JOURNAL})
            f.cut_name='remove:'+JOURNAL;f.cut_after=True
            self.assertEqual(self.recover(f),IO,f.exception)
            f.reset_to_committed()
            self.assertEqual(f.contents().keys(),{TARGET,JOURNAL})
            self.assertEqual(self.recover(f),OK,f.exception)
            self.assertEqual(f.contents(),{TARGET:NEW})
            self.assertEqual(f.committed,{TARGET:NEW})
            self.assertEqual(self.recover(f),ABSENT)
            self.assertIsNone(f.exception)
    def test_every_operation_failure_before_and_after_effect(self):
        with tempfile.TemporaryDirectory() as d:
            f=Files(d);self.assertEqual(self.publish(f),OK);count=len(f.trace)
        for after in (False,True):
            for cut in range(1,count+1):
                with self.subTest(cut=cut,after=after),tempfile.TemporaryDirectory() as d:
                    f=Files(d);f.cut=cut;f.cut_after=after
                    self.assertNotEqual(self.publish(f),OK)
                    # A new healthy owner recovers exact ordinary files. No
                    # failed operation is automatically retried by publication.
                    f.cut=None;f.cut_after=False
                    rc=self.recover(f);self.assertIn(rc,(OK,ABSENT),f.contents())
                    actual=f.contents()
                    self.assertIn(actual[TARGET],(OLD,NEW))
                    if rc==OK:self.assertEqual(actual,{TARGET:NEW})
                    self.assertEqual(self.recover(f),ABSENT)
                    self.assertIsNone(f.exception)
    def test_collisions_never_delete_unowned_files(self):
        for name in (BAK,JOURNAL):
            with self.subTest(name=name),tempfile.TemporaryDirectory() as d:
                f=Files(d);(Path(d)/name).write_bytes(b'unrelated');before=f.contents()
                self.assertEqual(self.publish(f),BUSY)
                self.assertEqual(f.contents(),before)
                self.assertFalse(any(x.startswith(('rename:','remove:','create:'))for x in f.trace))
    def test_torn_intent_is_explicit_corruption(self):
        for n in (0,1,100,347,349):
            with self.subTest(n=n),tempfile.TemporaryDirectory() as d:
                f=Files(d);(Path(d)/JOURNAL).write_bytes(b'X'*n);before=f.contents()
                self.assertEqual(self.recover(f),CORRUPT)
                self.assertEqual(f.contents(),before)
                self.assertEqual(len(f.trace),1)
    def test_corrupt_intent_crc_is_not_removed(self):
        with tempfile.TemporaryDirectory() as d:
            f=Files(d);f.cut_name='rename:'+TARGET+'->'+BAK
            self.assertEqual(self.publish(f),IO);f.cut_name=None
            p=Path(d)/JOURNAL;b=bytearray(p.read_bytes());b[32]^=1;p.write_bytes(b)
            before=f.contents();self.assertEqual(self.recover(f),CORRUPT)
            self.assertEqual(f.contents(),before)
    def test_changed_temporary_or_target_stops_recovery(self):
        for name in (TARGET,TEMP):
            with self.subTest(name=name),tempfile.TemporaryDirectory() as d:
                f=Files(d);f.cut_name='rename:'+TARGET+'->'+BAK
                self.assertEqual(self.publish(f),IO);f.cut_name=None
                (Path(d)/name).write_bytes(b'unexpected changed bytes');before=f.contents()
                self.assertEqual(self.recover(f),CONFLICT)
                self.assertEqual(f.contents(),before)
    def test_cross_directory_and_journal_alias_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            f=Files(d);before=f.contents()
            for target,journal in [(b'dir/doc.tns',b'.pn34save.txn'),(b'doc.tns',b'doc.tns'),
                                   (b'doc.tns',b'doc.tns.pn34tmp.tns'),(b'',b'j')]:
                self.assertEqual(self.lib.pnsv_publish(C.byref(f.ops),None,journal,target),INVALID)
            self.assertEqual(f.contents(),before);self.assertFalse(f.trace)
    def test_boot_reserved_targets_rejected_before_any_file_callback(self):
        for target in ('.pn34-save.intent','document.pn34tmp.tns','document.pn34bak.tns',
                       '.pn34tmp.tns','.pn34bak.tns','\u4e2d\u6587.pn34tmp.tns'):
            with self.subTest(target=target),tempfile.TemporaryDirectory() as d:
                f=Files(d);before=f.contents()
                self.assertEqual(self.lib.pnsv_publish(C.byref(f.ops),None,
                                 JOURNAL.encode(),target.encode()),INVALID)
                self.assertEqual(f.contents(),before);self.assertFalse(f.trace)
    def test_reserved_text_inside_a_normal_basename_remains_usable(self):
        for target in ('document.pn34tmp.tns.copy','document.pn34bak.tns.copy',
                       '.pn34-save.intent.copy','prefix.pn34-save.intent'):
            with self.subTest(target=target),tempfile.TemporaryDirectory() as d:
                f=Files(d);(Path(d)/(target+'.pn34tmp.tns')).write_bytes(NEW)
                self.assertEqual(self.lib.pnsv_publish(C.byref(f.ops),None,
                                 JOURNAL.encode(),target.encode()),OK)
                self.assertEqual((Path(d)/target).read_bytes(),NEW)
                self.assertFalse((Path(d)/JOURNAL).exists());self.assertIsNone(f.exception)
    def test_existing_reserved_target_intent_still_recovers_exact_bytes(self):
        # An older coordinator could already persist this name. Admission for
        # new saves must not silently redefine or discard that existing intent.
        for target in ('legacy.pn34tmp.tns','legacy.pn34bak.tns'):
            with self.subTest(target=target),tempfile.TemporaryDirectory() as d:
                f=Files(d);f.cut_name='rename:'+TARGET+'->'+BAK
                self.assertEqual(self.publish(f),IO);f.cut_name=None
                p=Path(d)/JOURNAL;intent=bytearray(p.read_bytes())
                name=target.encode();intent[88:344]=name+bytes(256-len(name))
                intent[344:348]=zlib.crc32(intent[:344]).to_bytes(4,'little');p.write_bytes(intent)
                (Path(d)/TARGET).rename(Path(d)/target)
                (Path(d)/TEMP).rename(Path(d)/(target+'.pn34tmp.tns'))
                self.assertEqual(self.recover(f),OK)
                self.assertEqual(f.contents(),{target:NEW});self.assertIsNone(f.exception)

if __name__=='__main__':unittest.main()
