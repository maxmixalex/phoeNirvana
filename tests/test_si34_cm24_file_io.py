"""Real host files behind the CM24 ABI table; never a TI durability claim."""
import ctypes as C
import errno
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
OK,ABSENT,INVALID,IO,BUSY,CORRUPT=0,1,-5101,-5102,-5103,-5104
class Stat(C.Structure):
    _fields_=[('dev',C.c_uint16),('ino',C.c_uint32),('mode',C.c_uint32),
              ('nlink',C.c_uint16),('uid',C.c_uint16),('gid',C.c_uint16),
              ('rdev',C.c_uint16),('bytes',C.c_uint32),('atime',C.c_uint32),
              ('mtime',C.c_uint32),('ctime',C.c_uint32)]
class Fingerprint(C.Structure):
    _fields_=[('bytes',C.c_uint32),('sha256',C.c_uint8*32)]
STAT=C.CFUNCTYPE(C.c_int32,C.c_char_p,C.POINTER(Stat))
OPEN=C.CFUNCTYPE(C.c_int32,C.c_char_p,C.c_uint32,C.c_uint32)
RW=C.CFUNCTYPE(C.c_int32,C.c_int32,C.c_void_p,C.c_uint32)
CLOSE=C.CFUNCTYPE(C.c_int32,C.c_int32)
RENAME=C.CFUNCTYPE(C.c_int32,C.c_char_p,C.c_char_p)
UNLINK=C.CFUNCTYPE(C.c_int32,C.c_char_p)
ERRNO=C.CFUNCTYPE(C.c_void_p)
SYNC=C.CFUNCTYPE(C.c_int,C.c_void_p)
FP=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_char_p,C.POINTER(Fingerprint))
READ=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_char_p,C.c_void_p,C.c_uint32)
REN=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_char_p,C.c_char_p)
REM=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_char_p)
class API(C.Structure):
    _fields_=[('stat',STAT),('open',OPEN),('read',RW),('write',RW),('close',CLOSE),
              ('rename',RENAME),('unlink',UNLINK),('errno_addr',ERRNO)]
class Ops(C.Structure):
    _fields_=[('fingerprint',FP),('read_intent',READ),('create_intent',READ),
              ('rename',REN),('remove',REM),('sync',SYNC)]
class Owner(C.Structure):
    _fields_=[('api',C.POINTER(API)),('durable_sync',SYNC),('sync_owner',C.c_void_p),
              ('directory',C.c_char*256),('faulted',C.c_uint32),('open_descriptors',C.c_uint32),
              ('opened',C.c_uint32),('closed',C.c_uint32),
              ('last_native_status',C.c_int32),('last_errno',C.c_int32)]

class NativeABIHostFiles:
    def __init__(self,root):
        self.root=Path(root);self.err=C.c_int32();self.fds=set();self.trace=[]
        self.fail=None;self.read_override=None;self.write_override=None;self.exception=None
        self.change_after=False;self.stats=0;self.corrupt_write=False
        self.callbacks=[STAT(self.stat),OPEN(self.open),RW(self.read),RW(self.write),
                        CLOSE(self.close),RENAME(self.rename),UNLINK(self.unlink),ERRNO(lambda:C.addressof(self.err))]
        self.api=API(*self.callbacks);self.sync_callback=SYNC(self.sync)
    def p(self,path):
        text=path.decode();assert text.startswith('/documents/')
        name=text[len('/documents/'):];assert '/' not in name
        return self.root/name
    def op(self,name,fn):
        self.trace.append(name)
        if self.fail==name:self.err.value=errno.EIO;return -1
        try:return fn()
        except OSError as e:self.err.value=e.errno;return -1
        except Exception as e:self.exception=e;self.err.value=errno.EIO;return -1
    def stat(self,path,out):
        def action():
            self.stats+=1;s=self.p(path).stat();o=out.contents
            o.dev=s.st_dev&65535;o.ino=s.st_ino&0xffffffff;o.mode=s.st_mode
            o.bytes=s.st_size;o.mtime=int(s.st_mtime);o.ctime=int(s.st_ctime)
            if self.change_after and self.stats>1:setattr(o,self.change_after,getattr(o,self.change_after)+1)
            return 0
        return self.op('stat',action)
    def open(self,path,flags,mode):
        def action():
            assert flags in (1,0x32),flags
            fd=os.open(self.p(path),os.O_RDONLY if flags==1 else os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
            self.fds.add(fd);return fd
        return self.op('open',action)
    def read(self,fd,out,n):
        def action():
            count=n
            if self.read_override is not None:
                if self.read_override<=0:return self.read_override
                count=min(count,self.read_override)
            b=os.read(fd,count);C.memmove(out,b,len(b));return len(b)
        return self.op('read',action)
    def write(self,fd,data,n):
        def action():
            count=n
            if self.write_override is not None:
                if self.write_override<=0:return self.write_override
                count=min(count,self.write_override)
            b=C.string_at(data,count)
            if self.corrupt_write:b=b'!'+b[1:]
            return os.write(fd,b)
        return self.op('write',action)
    def close(self,fd):
        def action():os.close(fd);self.fds.remove(fd);return 0
        return self.op('close',action)
    def rename(self,a,b):
        def action():
            if self.p(b).exists():raise FileExistsError(errno.EEXIST,'exists')
            os.rename(self.p(a),self.p(b));return 0
        return self.op('rename',action)
    def unlink(self,p):
        def action():self.p(p).unlink();return 0
        return self.op('unlink',action)
    def sync(self,unused):
        def action():
            for p in self.root.iterdir():
                with p.open('rb') as f:os.fsync(f.fileno())
            fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
            return 0
        return self.op('sync',action)
    def cleanup(self):
        for fd in self.fds:os.close(fd)
        self.fds.clear()

class FileAdapter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();so=Path(cls.temp.name)/'file.so'
        subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror',
                        '-fsanitize=undefined','-fno-sanitize-recover=all','-shared','-fPIC',
                        str(ROOT/'src/save_service/cm24_file_io.c'),
                        str(ROOT/'src/save_service/pn_save_replace.c'),'-o',str(so)],check=True)
        cls.lib=C.CDLL(str(so));cls.ops=Ops.in_dll(cls.lib,'cm24_file_io')
        cls.lib.cm24_file_owner_init.argtypes=[C.POINTER(Owner),C.POINTER(API),C.c_char_p,SYNC,C.c_void_p]
        cls.lib.pnsv_publish.argtypes=[C.POINTER(Ops),C.c_void_p,C.c_char_p,C.c_char_p]
        cls.lib.pnsv_recover.argtypes=[C.POINTER(Ops),C.c_void_p,C.c_char_p]
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def setUp(self):
        self.tempdir=tempfile.TemporaryDirectory();self.addCleanup(self.tempdir.cleanup)
        self.files=NativeABIHostFiles(self.tempdir.name);self.addCleanup(self.files.cleanup)
        self.owner=self.make_owner()
    def make_owner(self):
        o=Owner();self.assertEqual(self.lib.cm24_file_owner_init(C.byref(o),C.byref(self.files.api),
                                b'/documents',self.files.sync_callback,None),OK);return o
    def tearDown(self):self.assertIsNone(self.files.exception)
    def fingerprint(self,name=b'file'):
        out=Fingerprint();rc=self.ops.fingerprint(C.byref(self.owner),name,C.byref(out));return rc,out
    def create(self,data=b'x'*348):
        b=C.create_string_buffer(data);return self.ops.create_intent(C.byref(self.owner),b'intent',b,len(data))
    def test_sha256_vectors_and_descriptor_balance(self):
        vectors=[b'',b'abc',b'a'*1000000]+[bytes((i*17)&255 for i in range(n))
                    for n in (1,55,56,57,63,64,65,127,128,511,512,513,4096,65537)]
        for data in vectors:
            (self.files.root/'file').write_bytes(data);rc,fp=self.fingerprint()
            self.assertEqual(rc,OK);self.assertEqual(fp.bytes,len(data))
            self.assertEqual(bytes(fp.sha256),hashlib.sha256(data).digest())
            self.assertEqual(self.owner.open_descriptors,0);self.assertFalse(self.files.fds)
        self.assertEqual(self.owner.opened,self.owner.closed)
    def test_only_stat_enoent_is_absent(self):
        self.assertEqual(self.fingerprint()[0],ABSENT);self.assertFalse(self.owner.faulted)
        self.files.fail='stat';self.assertEqual(self.fingerprint()[0],IO)
        self.assertEqual(self.owner.last_errno,errno.EIO);self.assertTrue(self.owner.faulted)
        self.assertEqual(self.files.trace,['stat','stat'])
        self.files.fail=None;self.assertEqual(self.fingerprint()[0],IO)
        self.assertEqual(self.files.trace,['stat','stat'])
    def test_open_failure_after_stat_never_becomes_absent(self):
        (self.files.root/'file').write_bytes(b'abc');self.files.fail='open'
        self.assertEqual(self.fingerprint()[0],IO);self.assertEqual(self.owner.opened,0)
    def test_native_drive_prefix_path_boundary_before_any_file_call(self):
        prefix=b'/documents/'
        for count in (254,255):
            absolute=prefix+b'x'*(count-len(prefix));relative=absolute[len(prefix):]
            for name in (absolute,relative):
                with self.subTest(bytes=count,absolute=name.startswith(b'/')):
                    self.assertEqual(self.fingerprint(name)[0],INVALID)
                    self.assertFalse(self.files.trace);self.assertFalse(self.owner.faulted)
        maximum=b'x'*(253-len(prefix));(self.files.root/maximum.decode()).write_bytes(b'safe maximum')
        rc,fp=self.fingerprint(maximum);self.assertEqual(rc,OK)
        self.assertEqual(bytes(fp.sha256),hashlib.sha256(b'safe maximum').digest())
        self.assertEqual(self.owner.open_descriptors,0)
    def test_early_eof_short_and_failed_reads_close_descriptor(self):
        (self.files.root/'file').write_bytes(b'x'*1024)
        for value in (0,1,511,-1):
            self.owner=self.make_owner();self.files.read_override=value
            self.assertEqual(self.fingerprint()[0],IO)
            self.assertTrue(self.owner.faulted);self.assertEqual(self.owner.open_descriptors,0)
            self.assertEqual(self.owner.opened,self.owner.closed);self.assertFalse(self.files.fds)
    def test_metadata_change_and_trailing_data_fail(self):
        (self.files.root/'file').write_bytes(b'x'*100)
        for field in ('bytes','mtime','ctime','mode','dev','ino'):
            self.owner=self.make_owner();self.files.stats=0;self.files.change_after=field
            self.assertEqual(self.fingerprint()[0],IO);self.assertFalse(self.files.fds)
        self.files.change_after=False;self.owner=self.make_owner()
        original=self.files.callbacks[0]
        def understate(p,out):
            rc=original(p,out)
            if not rc:out.contents.bytes=99
            return rc
        callback=STAT(understate);self.files.api.stat=callback
        self.assertEqual(self.fingerprint()[0],IO);self.assertFalse(self.files.fds)
    def test_close_error_preserves_uncertain_owner(self):
        (self.files.root/'file').write_bytes(b'abc');self.files.fail='close'
        self.assertEqual(self.fingerprint()[0],IO)
        self.assertEqual(self.owner.open_descriptors,1);self.assertEqual(self.owner.closed,0)
        self.assertTrue(self.owner.faulted)
    def test_exclusive_intent_and_readback(self):
        self.assertEqual(self.create(),OK);self.assertFalse(self.files.fds)
        self.assertEqual((self.files.root/'intent').read_bytes(),b'x'*348)
        self.assertEqual(self.create(b'y'*348),BUSY)
        self.assertFalse(self.owner.faulted)
        out=C.create_string_buffer(348)
        self.assertEqual(self.ops.read_intent(C.byref(self.owner),b'intent',out,348),OK)
        self.assertEqual(out.raw,b'x'*348)
    def test_bad_intent_size_and_write_failure_preserved(self):
        p=self.files.root/'intent'
        for count in (0,1,100,347,349):
            p.write_bytes(b'x'*count);out=C.create_string_buffer(348)
            self.assertEqual(self.ops.read_intent(C.byref(self.owner),b'intent',out,348),CORRUPT)
        p.unlink()
        for written in (0,1,347,-1):
            self.owner=self.make_owner();self.files.write_override=written
            self.assertEqual(self.create(),IO);self.assertTrue(p.exists())
            self.assertFalse(self.files.fds);self.assertEqual(self.owner.open_descriptors,0)
            p.unlink()
        self.owner=self.make_owner();self.files.write_override=None;self.files.corrupt_write=True
        self.assertEqual(self.create(),IO);self.assertTrue(p.exists());self.assertFalse(self.files.fds)
    def test_paths_and_file_types(self):
        (self.files.root/'file').write_bytes(b'abc')
        self.assertEqual(self.fingerprint(b'/documents/file')[0],OK)
        calls=len(self.files.trace)
        for name in (b'',b'.',b'..',b'/other/file',b'/documents/../file',b'/documents//file',
                     b'A:/documents/file',b'a/b',b'a\\b',b'a\nb',b'x'*256):
            self.assertEqual(self.fingerprint(name)[0],INVALID)
        self.assertEqual(len(self.files.trace),calls)
        (self.files.root/'directory').mkdir();self.assertEqual(self.fingerprint(b'directory')[0],IO)
    def test_publication_through_actual_file_adapter(self):
        target=self.files.root/'doc.tns';temp=self.files.root/'doc.tns.pn34tmp.tns'
        target.write_bytes(b'old'*100);temp.write_bytes(b'new'*121)
        self.assertEqual(self.lib.pnsv_publish(C.byref(self.ops),C.byref(self.owner),b'journal',b'doc.tns'),OK)
        self.assertEqual(target.read_bytes(),b'new'*121)
        self.assertEqual(sorted(p.name for p in self.files.root.iterdir()),['doc.tns'])
        self.assertEqual(self.owner.opened,self.owner.closed);self.assertFalse(self.files.fds)
        self.assertEqual(self.lib.pnsv_recover(C.byref(self.ops),C.byref(self.owner),b'journal'),ABSENT)
    def test_sync_failure_requires_new_healthy_context(self):
        (self.files.root/'doc.tns').write_bytes(b'old');(self.files.root/'doc.tns.pn34tmp.tns').write_bytes(b'new')
        self.files.fail='sync'
        self.assertEqual(self.lib.pnsv_publish(C.byref(self.ops),C.byref(self.owner),b'journal',b'doc.tns'),IO)
        self.assertTrue(self.owner.faulted);calls=len(self.files.trace)
        self.assertEqual(self.lib.pnsv_recover(C.byref(self.ops),C.byref(self.owner),b'journal'),IO)
        self.assertEqual(len(self.files.trace),calls)
        self.files.fail=None;self.owner=self.make_owner()
        self.assertEqual(self.lib.pnsv_recover(C.byref(self.ops),C.byref(self.owner),b'journal'),OK)
        self.assertEqual((self.files.root/'doc.tns').read_bytes(),b'new')

if __name__=='__main__':unittest.main()
