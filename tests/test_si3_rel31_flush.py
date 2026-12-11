"""Qualified-flush callback ordering, lease loss, fd stability and poisoning."""
from pathlib import Path
import hashlib,json,os,shutil,subprocess,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
class FlushTests(unittest.TestCase):
    def test_failure_boundary(self):
        cc=os.environ.get('CC') or shutil.which('cc')
        self.assertTrue(cc)
        sources=[ROOT/'src/stock_container/pnst_rel31_flush.c',ROOT/'tests/model/si3_rel31_flush.c']
        with tempfile.TemporaryDirectory(prefix='si34-flush-') as directory:
            executable=Path(directory)/'test'
            command=[cc,'-std=c11','-O2','-g','-Wall','-Wextra','-Werror','-pedantic',
                     '-fsanitize=address,undefined','-fno-omit-frame-pointer',
                     '-I'+str(ROOT/'src/stock_container'),*map(str,sources),'-o',str(executable)]
            subprocess.run(command,check=True,capture_output=True,text=True)
            result=subprocess.run([str(executable)],capture_output=True,text=True,timeout=30,
                env=dict(os.environ,ASAN_OPTIONS='detect_leaks=0:abort_on_error=1',UBSAN_OPTIONS='halt_on_error=1'))
            if output:=os.environ.get('PNST_FLUSH_TEST_REPORT'):
                paths=sources+[Path(__file__),ROOT/'src/stock_container/pnst_rel31_flush.h',ROOT/'src/stock_container/pnst_rel31_io.h']
                Path(output).write_text(json.dumps(dict(schema='si34-qualified-flush-contract/1',
                    compiler_command=command,exit_code=result.returncode,stdout=result.stdout,stderr=result.stderr,
                    sanitizers=['address','undefined'],hardware=False,original_rel_execution=False,
                    source_sha256={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}),indent=2)+'\n')
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            report=json.loads(result.stdout);self.assertEqual(report['status'],'PASS')
            self.assertGreaterEqual(report['cases'],30)
if __name__=='__main__':unittest.main()
