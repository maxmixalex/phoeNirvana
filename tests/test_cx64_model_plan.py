import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from prepare_cx64_cold import cold_command
from build_cx64_model import replace

class CXColdPlan(unittest.TestCase):
    def test_fresh_original_boot1_only(self):
        command=cold_command('/model','/boot1','/readonly-media',Path('/new-cold'))
        self.assertEqual(command[command.index('--model')+1],'cx')
        self.assertEqual(command[command.index('--cx-mode')+1],'cold')
        self.assertEqual(command[command.index('--entry')+1],'0')
        for flag in ('--snapshot-in','--payload','--reg','--set32','--redirect-pc',
                     '--send-file','--get-file','--send-os','--key-at-us','--touch-at-us'):
            self.assertNotIn(flag,command)

    def test_cold_budgets_are_fixed(self):
        command=cold_command('/model','/boot1','/media',Path('/cold'))
        for flag,value in (('--max-instructions','12000000000'),('--max-guest-us','60000000'),
                           ('--max-wall-seconds','330')):
            self.assertEqual(command[command.index(flag)+1],value)

    def test_source_drift_fails_before_replacement(self):
        with self.assertRaises(ValueError):replace('missing','anchor','new')
        with self.assertRaises(ValueError):replace('anchor anchor','anchor','new')
        self.assertEqual(replace('one anchor','anchor','new'),'one new')

if __name__=='__main__':unittest.main()
