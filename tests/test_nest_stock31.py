"""Source-only capability and fault tests; no original firmware input."""
from pathlib import Path
import subprocess,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
class Stock31Destination(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.tmp=tempfile.TemporaryDirectory();cls.exe=Path(cls.tmp.name)/'gateway'
  legacy=ROOT/'legacy/CM24/source/boot/compressed'
  subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-DZ7_SFX','-ffunction-sections','-fdata-sections','-Wl,--gc-sections','-I'+str(ROOT/'src/nest'),'-I'+str(legacy),str(ROOT/'tests/model/nest_stock31_shim.c'),str(ROOT/'src/nest/pn_nest_stock31.c'),str(ROOT/'src/nest/pn_nest_path.c'),str(legacy/'vendor/7zip/Sha256.c'),'-o',str(cls.exe)],check=True)
 @classmethod
 def tearDownClass(cls):cls.tmp.cleanup()
 def test_capability_and_faults(self):
  for case in ('complete','empty','conflict','preflight','preflight-error','preflight-lease','exclusive','short','corrupt','close','lease','cancel','paths','sequence','utf8','root-utf8','root-switch','tree','tree-empty','tree-incomplete','tree-path','tree-conflict','tree-preflight-error','tree-lease','tree-cancel','tree-race','capacity-low','capacity-error','capacity-query',
               'recover-complete','recover-empty','recover-different','recover-low-space','recover-lease','recover-no-intent',
               'restart-phase1','restart-phase2','restart-collisions','restart-no-space','restart-published-missing','restart-temp-limit','restart-digest-differs','restart-readback-corrupt',
               'tree-recover-subset','tree-restart-empty','tree-recover-incomplete'):
   with self.subTest(case=case):self.assertEqual(subprocess.check_output([str(self.exe),case],text=True),'ok\n')
if __name__=='__main__':unittest.main()
