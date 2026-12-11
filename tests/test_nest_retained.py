"""Synthetic lifetime and refusal controls for the actual retained C helpers."""
import ctypes,json,shutil,struct,subprocess,tempfile,unittest,zlib
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

def fixture():
    value=bytearray(struct.pack('<8I',0x524e4e50,1,544,0x700,0x102dc6b0,1,0,0))
    for text in (b'A:\\documents\\phoenirvana\\nest\\',b'A:\\documents\\'):
        value+=text+bytes(256-len(text))
    crc=zlib.crc32(value);struct.pack_into('<2I',value,24,crc,0x524e4e50^crc)
    return bytes(value)

class RetainedNest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler=shutil.which('cc')
        if not compiler:raise unittest.SkipTest('C compiler unavailable')
        cls.temp=tempfile.TemporaryDirectory();library=Path(cls.temp.name)/'retained.so'
        subprocess.run([compiler,'-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
            '-fsanitize=undefined','-fno-sanitize-recover=all',
            str(ROOT/'src/nest/pn_nest_handoff.c'),str(ROOT/'src/nest/pn_nest_retained.c'),'-o',str(library)],check=True)
        cls.lib=ctypes.CDLL(str(library));cls.install=cls.lib.pnnest_retained_install
        cls.install.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_void_p,
                              ctypes.c_uint32,ctypes.c_uint32,ctypes.c_uint32]
        cls.valid=cls.lib.pnnest_retained_valid;cls.valid.argtypes=[ctypes.c_void_p,ctypes.c_uint32]
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()
    def buffers(self):
        source=ctypes.create_string_buffer(fixture(),544)
        target=ctypes.create_string_buffer(b'PRE!'+bytes(576)+b'POST',584)
        return source,target,ctypes.byref(target,4)
    def test_original_context_can_disappear(self):
        source,target,p=self.buffers()
        self.assertEqual(self.install(p,576,source,0x700,0x102dc6b0,83),0)
        ctypes.memset(source,0,544)
        self.assertEqual(self.valid(p,83),1)
        self.assertEqual(target.raw[36:580],fixture())
        self.assertEqual(target.raw[:4]+target.raw[-4:],b'PRE!POST')
    def test_refusal_preserves_every_target_byte(self):
        for variant in ('source','length','context','signature','epoch','occupied','overlap','rebind'):
            with self.subTest(variant=variant):
                source,target,p=self.buffers();args=[p,576,source,0x700,0x102dc6b0,83]
                if variant=='source':source[0]=b'\0'
                if variant=='length':args[1]=575
                if variant=='context':args[3]=0x4e0
                if variant=='signature':args[4]^=4
                if variant=='epoch':args[5]=84
                if variant=='occupied':target[579]=b'\1'
                if variant=='overlap':
                    ctypes.memmove(ctypes.byref(target,36),source,544);args[2]=ctypes.byref(target,36)
                if variant=='rebind':self.assertEqual(self.install(*args),0)
                before=target.raw;self.assertEqual(self.install(*args),-6101);self.assertEqual(target.raw,before)
    def test_corruption_and_wrong_generation_rejected(self):
        source,target,p=self.buffers();self.assertEqual(self.install(p,576,source,0x700,0x102dc6b0,83),0)
        saved=target.raw
        for offset in (0,4,8,12,16,20,24,28,32,56,64,575):
            with self.subTest(offset=offset):
                ctypes.memmove(target,saved,584);target[4+offset]=bytes([saved[4+offset]^1])
                self.assertEqual(self.valid(p,83),0)
        ctypes.memmove(target,saved,584);self.assertEqual(self.valid(p,84),0)

if __name__=='__main__':unittest.main()
