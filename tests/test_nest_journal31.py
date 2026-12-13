"""Native-session journal contract fixtures; no native or media claim."""
from pathlib import Path
import subprocess,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
class NativeJournal(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.tmp=tempfile.TemporaryDirectory();cls.exe=Path(cls.tmp.name)/'journal'
  legacy=ROOT/'legacy/CM24/source/boot/compressed'
  subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-DZ7_SFX','-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
   '-I'+str(ROOT/'src/nest'),'-I'+str(legacy),str(ROOT/'tests/model/nest_journal31.c'),
   str(ROOT/'src/nest/pn_nest_journal31.c'),str(ROOT/'src/nest/pn_nest_path.c'),str(legacy/'vendor/7zip/Sha256.c'),'-o',str(cls.exe)],check=True)
 @classmethod
 def tearDownClass(cls):cls.tmp.cleanup()
 def test_immutable_phases_and_fail_closed(self):
  for case in ('probe','normal','restart1','restart2','restart3','restart4','changed-source',
               'torn','trailing','checksum','gap','error-not-absence','flush-failed','lease-lost',
               'after-delete-error','no-phase-skip','different-digest','cancel',
               'adopt1','adopt2','adopt3','adopt4','adopt-mismatch','adopt-torn-auth','adopt-again','adopt-full',
               'inspect-tree-subset','inspect-absent','inspect-wrong-kind','inspect-corrupt','early-adopt-ready-only','completed-hole0','completed-hole1','completed-hole2',
               'completed-corrupt-slot','completed-corrupt-marker','completed-io','completed-barrier-cut',
               'discover-completed','discover-published','discover-wrong-name',
               'routes-separated','route-recovery-proof','route1-double-interruption','route-invalid'):
   with self.subTest(case=case):self.assertEqual(subprocess.check_output([str(self.exe),case],text=True),'ok\n')
if __name__=='__main__':unittest.main()
