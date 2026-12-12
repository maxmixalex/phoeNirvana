"""Actual C state machine; no model, device or library filesystem operations."""
import hashlib,pathlib,shutil,struct,subprocess,sys,tempfile,unittest,zlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from build_si34_container_promote import expected_header
class PromotionStateTests(unittest.TestCase):
    def test_all_namespace_states_and_interrupted_renames(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe=pathlib.Path(tmp)/'states'
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror',
                '-I'+str(ROOT/'src/installer'),str(ROOT/'tests/model/si34_container_promote.c'),
                str(ROOT/'src/installer/pn_container_promote.c'),'-o',str(exe)],check=True)
            result=subprocess.run([str(exe)],check=True,capture_output=True,text=True)
            self.assertIn('269 promotion states/failures PASS',result.stdout)

class PromotionFileBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.base=pathlib.Path(cls.tmp.name)
        def image(sectors,tag):
            header=bytearray(2048);header[:8]=b'PNSTX03\0'
            struct.pack_into('<6I',header,8,3,2048,2048,sectors,4,22528)
            header[32:48]=bytes([tag])*16;struct.pack_into('<I',header,48,1)
            struct.pack_into('<I',header,52,zlib.crc32(header))
            data=bytes(header)+bytes([tag])*(22528+2048*sectors-2048)
            return data,dict(bytes=len(data),sectors=sectors,uuid=header[32:48].hex(),sha256=hashlib.sha256(data).hexdigest())
        cls.new,ns=image(8,1);cls.old,os=image(16,2)
        legacy=ROOT/'legacy/CM24/source/boot/compressed'
        for name,old in [('existing',os),('fresh',None)]:
            directory=cls.base/name;directory.mkdir()
            (directory/'promotion_expected.h').write_text(expected_header(ns,old,b'exact test intent'))
            executable=directory/'files'
            subprocess.run(['cc','-std=c11','-O2','-ffunction-sections','-fdata-sections','-Wl,--gc-sections','-DZ7_SFX','-Wall','-Wextra','-Werror',
                '-I'+str(directory),'-I'+str(ROOT/'src/installer'),'-I'+str(ROOT/'src/stock_container'),'-I'+str(legacy),
                str(ROOT/'tests/model/si34_promote_file_shim.c'),str(ROOT/'src/installer/ordinary_promote.c'),
                str(ROOT/'src/installer/pn_container_promote.c'),str(ROOT/'src/stock_container/pnsc_transaction.c'),
                str(legacy/'vendor/7zip/Sha256.c'),'-o',str(executable)],check=True)
            if old is None:cls.fresh_exe=executable
            else:cls.exe=executable
    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()
    def setUp(self):
        self.case=tempfile.TemporaryDirectory(dir=self.base);self.root=pathlib.Path(self.case.name)
        (self.root/'documents').mkdir()
        (self.root/'documents/phoe-os.pnsc.tns').write_bytes(self.new)
        (self.root/'phoe-os.pnsc').write_bytes(self.old)
        (self.root/'homework.tns').write_bytes(b'untouched user document')
    def tearDown(self):
        self.assertEqual((self.root/'homework.tns').read_bytes(),b'untouched user document')
        self.case.cleanup()
    def run_prg(self,fault='none'):
        return int(subprocess.check_output([str(self.exe),str(self.root),fault],text=True))
    def run_fresh(self,fault='none'):
        return int(subprocess.check_output([str(self.fresh_exe),str(self.root),fault],text=True))
    def intact_old(self):
        self.assertTrue(any(p.exists() and p.read_bytes()==self.old for p in
            (self.root/'phoe-os.pnsc',self.root/'phoe-os.previous.pnsc.tns')))
    def test_complete_then_idempotent(self):
        self.assertEqual(self.run_prg(),0);self.assertEqual(self.run_prg(),0)
        self.assertEqual((self.root/'phoe-os.pnsc').read_bytes(),self.new)
        self.assertEqual((self.root/'phoe-os.previous.pnsc.tns').read_bytes(),self.old)
        self.assertFalse((self.root/'documents/phoe-os.pnsc.tns').exists())
    def test_allocation_failure_uses_full_dialog_ABI_without_file_changes(self):
        self.assertEqual(self.run_prg('memory'),-5601)
        self.assertEqual((self.root/'documents/phoe-os.pnsc.tns').read_bytes(),self.new)
        self.assertEqual((self.root/'phoe-os.pnsc').read_bytes(),self.old)
        self.assertFalse(list(self.root.glob('phoe-install-*')))
    def test_root_alias_cannot_substitute_documents_stage(self):
        (self.root/'documents/phoe-os.pnsc.tns').unlink()
        (self.root/'phoe-os.pnsc.tns').write_bytes(self.new)
        self.assertEqual(self.run_prg(),-5603);self.intact_old()
        self.assertFalse(list(self.root.glob('phoe-install-*')))
        (self.root/'documents/phoe-os.pnsc.tns').write_bytes(self.new)
        self.assertEqual(self.run_prg(),0)
        self.assertEqual((self.root/'phoe-os.pnsc.tns').read_bytes(),self.new)
    def test_actual_header_hash_length_and_IO_failures(self):
        for kind in ('header','hash','short','trailing','open-error','close-error','read-error'):
            with self.subTest(kind=kind):
                data=bytearray(self.new)
                if kind=='header':data[52]^=1
                if kind=='hash':data[4096]^=1
                if kind=='short':data=data[:-1]
                if kind=='trailing':data+=b'x'
                (self.root/'documents/phoe-os.pnsc.tns').write_bytes(data)
                self.assertNotEqual(self.run_prg(kind),0);self.intact_old()
                self.assertFalse(list(self.root.glob('phoe-install-*')))
    def test_existing_backup_or_wrong_old_preserved(self):
        p=self.root/'phoe-os.previous.pnsc.tns';p.write_bytes(b'unknown backup')
        self.assertNotEqual(self.run_prg(),0);self.assertEqual(p.read_bytes(),b'unknown backup')
        p.unlink();(self.root/'phoe-os.pnsc').write_bytes(b'unknown canonical')
        self.assertNotEqual(self.run_prg(),0)
        self.assertEqual((self.root/'phoe-os.pnsc').read_bytes(),b'unknown canonical')
    def test_fresh_install_and_retry_never_open_independent_backup(self):
        (self.root/'phoe-os.pnsc').unlink()
        backup=self.root/'phoe-os.previous.pnsc.tns';backup.write_bytes(b'older Full user backup')
        before=backup.stat()
        self.assertEqual(self.run_fresh('backup-read'),0)
        self.assertEqual(self.run_fresh('backup-read'),0)
        self.assertEqual((self.root/'phoe-os.pnsc').read_bytes(),self.new)
        self.assertEqual(backup.read_bytes(),b'older Full user backup')
        self.assertEqual((backup.stat().st_ino,backup.stat().st_mtime_ns),(before.st_ino,before.st_mtime_ns))
        self.assertFalse(list(self.root.glob('phoe-install-*')))
        records=list((self.root/'documents').glob('phoe-install-*/intent'))
        self.assertEqual(len(records),1)
        self.assertEqual(records[0].read_bytes(),b'exact test intent')
    def test_fresh_still_refuses_an_existing_user_container(self):
        (self.root/'phoe-os.previous.pnsc.tns').write_bytes(b'older independent backup')
        self.assertEqual(self.run_fresh('backup-read'),-5603)
        self.assertEqual((self.root/'phoe-os.pnsc').read_bytes(),self.old)
        self.assertEqual((self.root/'documents/phoe-os.pnsc.tns').read_bytes(),self.new)
        self.assertFalse(list(self.root.glob('phoe-install-*')))
        self.assertFalse(list((self.root/'documents').glob('phoe-install-*')))
    def test_fresh_interrupted_publication_preserves_backup_and_retries(self):
        (self.root/'phoe-os.pnsc').unlink()
        backup=self.root/'phoe-os.previous.pnsc.tns';backup.write_bytes(b'older Full backup')
        self.assertEqual(self.run_fresh('promote-after'),-5604)
        self.assertEqual(self.run_fresh('backup-read'),0)
        self.assertEqual((self.root/'phoe-os.pnsc').read_bytes(),self.new)
        self.assertEqual(backup.read_bytes(),b'older Full backup')
    def test_reject_overwriting_rename_primitive(self):
        self.assertEqual(self.run_prg('overwrite'),-5602);self.intact_old()
        self.assertEqual((self.root/'documents/phoe-os.pnsc.tns').read_bytes(),self.new)
    def test_actual_failed_after_backup_can_resume(self):
        self.assertEqual(self.run_prg('backup-after'),-5604);self.intact_old()
        self.assertFalse((self.root/'phoe-os.pnsc').exists())
        self.assertEqual(self.run_prg(),0);self.intact_old()
    def test_actual_failed_after_promote_can_resume(self):
        self.assertEqual(self.run_prg('promote-after'),-5604);self.intact_old()
        self.assertEqual(self.run_prg(),0);self.intact_old()
    def test_torn_intent_blocks_retry_without_touching_files(self):
        self.assertEqual(self.run_prg('backup-after'),-5604)
        next(self.root.glob('phoe-install-*/intent')).write_bytes(b'torn')
        self.assertEqual(self.run_prg(),-5602);self.intact_old()
        self.assertEqual((self.root/'documents/phoe-os.pnsc.tns').read_bytes(),self.new)
if __name__=='__main__':unittest.main()
