"""Compile the resident format3 service and exercise its native ABI fixture."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]


class ResidentFormat3Tests(unittest.TestCase):
    def test_lifecycle_durable_ids_and_every_write_callback_failure(self):
        compiler=os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc")
        self.assertIsNotNone(compiler,"A host C compiler is required")
        sources=[ROOT/'src/stock_container'/name for name in
                 ('pnsc_transaction.c','pnst_rel31_io.c','pnst_rel31_cycle.c')]
        sources += [ROOT/'src/resident/resident_format3.c',ROOT/'tests/model/si3_resident_format3.c']
        with tempfile.TemporaryDirectory(prefix='si3-resident-format3-') as directory:
            binary=Path(directory)/'test'
            command=[compiler,'-std=c11','-O2','-g','-Wall','-Wextra','-Werror','-pedantic',
                     '-DPN_RESIDENT_FORMAT3_TEST=1','-fsanitize=address,undefined','-fno-omit-frame-pointer',
                     *['-I'+str(ROOT/path) for path in ('src/resident','src/stock_container','src/virtual_disk')],
                     *map(str,sources),'-o',str(binary)]
            subprocess.run(command,check=True,capture_output=True,text=True)
            result=subprocess.run([str(binary)],capture_output=True,text=True,timeout=30,
                                  env=dict(os.environ,ASAN_OPTIONS='detect_leaks=0:abort_on_error=1',
                                           UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1'))
            if output:=os.environ.get('PNR3_TEST_REPORT'):
                files=sources+[Path(__file__),ROOT/'src/resident/resident_format3.h',
                               ROOT/'tests/model/si3_rel31_adapter.c']
                receipt=dict(schema='si3-resident-format3-host/1',compiler_command=command,
                             exit_code=result.returncode,stdout=result.stdout,stderr=result.stderr,
                             sanitizers=['address','undefined'],leak_detection=False,
                             original_rel_filesystem_execution=False,
                             source_sha256={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files})
                Path(output).write_text(json.dumps(receipt,indent=2)+'\n')
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            receipt=json.loads(result.stdout)
            self.assertEqual(receipt['status'],'PASS')
            self.assertGreater(receipt['cases'],200)
            self.assertLess(receipt['service_bytes'],4096)


if __name__=='__main__':unittest.main()
