from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]

class NestLauncherArguments(unittest.TestCase):
    def test_observed_ndless_argument_and_strict_negatives(self):
        with tempfile.TemporaryDirectory()as d:
            executable=Path(d)/'arguments'
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-O1',
                '-fsanitize=undefined','-fno-sanitize-recover=all',
                '-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
                str(ROOT/'tests/model/nest_launcher_arguments.c'),
                str(ROOT/'src/launcher_v2/pn_nest_setup_capacity31.c'),
                str(ROOT/'src/nest/pn_nest_handoff.c'),'-o',str(executable)],check=True)
            subprocess.run([str(executable)],check=True,capture_output=True,text=True)

if __name__=='__main__':unittest.main()
