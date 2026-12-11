import copy
import json
import os
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from run_si34_inner_capture import validate_request
from prepare_si34_inner_inventory import pin

@unittest.skipUnless(os.environ.get('SI34_CAPTURE_REQUEST'),'explicit actual prepared fixture required')
class ActualRequest(unittest.TestCase):
    def setUp(self):self.value=json.loads(Path(os.environ['SI34_CAPTURE_REQUEST']).read_text())
    def test_actual_request_readonly_admission_without_execution(self):
        out=validate_request(self.value);self.assertFalse(out.exists())
    def test_wrong_source_and_geometry_rejected(self):
        for mutate in (lambda r:r['inputs']['NAND'].update(sha256='0'*64),
                       lambda r:r['budget'].update(diagnostic_export_bytes=1)):
            bad=copy.deepcopy(self.value);mutate(bad)
            with self.assertRaises(ValueError):validate_request(bad)
    def test_no_extra_or_relabelled_commands(self):
        for extra in (['--key','Enter'],['--snapshot','other.snp'],['--max-instructions','9000000000']):
            bad=copy.deepcopy(self.value);bad['argv']+=extra
            with self.subTest(extra=extra),self.assertRaises(ValueError):validate_request(bad)
        bad=copy.deepcopy(self.value);i=bad['argv'].index('--entry');bad['argv'][i+1]='0'
        with self.assertRaises(ValueError):validate_request(bad)
    def test_missing_sources_and_cross_Home_media_rejected(self):
        bad=copy.deepcopy(self.value);bad['sources']=[]
        with self.assertRaisesRegex(ValueError,'source closure'):validate_request(bad)
        path=Path(__file__).resolve().parents[2]/'runs/integrated-system-r4/open/media.child.raw'
        self.assertTrue(path.exists(),'protected actual r4 control is required')
        bad=copy.deepcopy(self.value);bad['inputs']['NAND']=pin(path)
        bad['argv'][bad['argv'].index('--flash')+1]=str(path)
        with self.assertRaisesRegex(ValueError,'roles differ'):validate_request(bad)
    def test_missing_roles_and_injected_environment_rejected(self):
        for name in ('snapshot','PLAN','EXECUTION'):
            bad=copy.deepcopy(self.value);bad['inputs'].pop(name)
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'roles differ'):validate_request(bad)
        for name in ('LD_PRELOAD','LD_AUDIT','PYTHONOPTIMIZE'):
            bad=copy.deepcopy(self.value);bad['execution_environment'][name]='1'
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'environment'):validate_request(bad)
    def test_drop_readonly_or_fake_symbols_rejected(self):
        bad=copy.deepcopy(self.value);bad['environment']['PN_NAND_READONLY']='0'
        with self.assertRaises(ValueError):validate_request(bad)
        bad=copy.deepcopy(self.value);bad['probe_symbols']['pnr_phys_start']+=4
        with self.assertRaises(ValueError):validate_request(bad)

if __name__=='__main__':unittest.main()
