"""Fixed resource synchronization with existing ordinary-file transactions."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]

class NdlessSyncTests(unittest.TestCase):
    def test_optional_resource_and_transaction_failures(self):
        compiler=os.environ.get('CC') or shutil.which('cc')
        self.assertIsNotNone(compiler)
        sources=['src/native_app/pn_ndless_sync.c','src/save_service/cm24_file_io.c',
                 'src/save_service/pn_save_replace.c','tests/model/ndless_sync.c']
        with tempfile.TemporaryDirectory(prefix='ndless-sync-') as directory:
            target=Path(directory)/'test'
            build=subprocess.run([compiler,'-std=c11','-O1','-g','-Wall','-Wextra','-Werror',
                '-fsanitize=address,undefined','-fno-omit-frame-pointer',
                *[str(ROOT/p) for p in sources],'-o',str(target)],text=True,capture_output=True)
            self.assertEqual(build.returncode,0,build.stdout+build.stderr)
            result=subprocess.run([str(target)],text=True,capture_output=True,timeout=30,
                env=dict(os.environ,UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1'))
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            report=json.loads(result.stdout)
            self.assertEqual(report['status'],'PASS')
            self.assertEqual(report['identical_resource_writes'],0)
            self.assertTrue(report['config_and_startup_preserved'])
            self.assertFalse(report['native_OS_executed'])

if __name__=='__main__':unittest.main()
