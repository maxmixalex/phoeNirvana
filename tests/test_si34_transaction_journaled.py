"""Durable journal acknowledgements through actual C and torn byte fixtures."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]


class JournaledTransactionTests(unittest.TestCase):
    def test_ordered_writes_overlay_and_repeated_interruption(self):
        cc=os.environ.get('CC') or shutil.which('cc')
        self.assertIsNotNone(cc)
        with tempfile.TemporaryDirectory(prefix='pnst-journaled-') as tmp:
            binary=Path(tmp)/'test'
            command=[cc,'-std=c11','-O2','-g','-Wall','-Wextra','-Werror','-pedantic',
                     '-fsanitize=address,undefined','-fno-omit-frame-pointer',
                     '-I',str(ROOT/'src/stock_container'),
                     str(ROOT/'src/stock_container/pnsc_transaction.c'),
                     str(ROOT/'tests/model/si34_transaction_journaled.c'),'-o',str(binary)]
            subprocess.run(command,capture_output=True,text=True,check=True)
            env=dict(os.environ,ASAN_OPTIONS='detect_leaks=0:abort_on_error=1',
                     UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1')
            result=subprocess.run([str(binary)],env=env,capture_output=True,text=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            report=json.loads(result.stdout)
            self.assertEqual(report['status'],'PASS')
            self.assertEqual(report['continuous_two_writes_plus_sync_barriers'],5)
            if destination:=os.environ.get('PNST_JOURNALED_REPORT'):
                Path(destination).write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':
    unittest.main()
