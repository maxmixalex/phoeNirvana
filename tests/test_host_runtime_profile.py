import copy
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import unittest
from unittest.mock import patch

TOOL=Path(__file__).resolve().parents[1]/"tools/host_runtime_profile.py"
spec=importlib.util.spec_from_file_location("host_profile",TOOL)
h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)


class HostRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=os.environ.get("SI34_HOST_RUNTIME_PATHS")
        if not path:
            raise RuntimeError("actual recovered host input paths are required")
        cls.paths=json.loads(Path(path).read_text())
        cls.profile=h.create_profile(cls.paths)

    def test_actual_profile(self):
        self.assertIs(h.validate_profile(self.profile),self.profile)

    def test_exact_seven_ELF_and_fixed_time(self):
        self.assertEqual(len(self.profile["snapshot"]["files"]),8)
        self.assertEqual(set(self.profile["snapshot"]["aliases"]),set(h.ALIASES))

    def test_profile_has_no_guest_admission(self):
        for field in ("ordinary_execution_admitted","ARM_executed","model_main_executed"):
            self.assertIs(self.profile[field],False)

    def test_claimed_guest_admission_rejected(self):
        p=copy.deepcopy(self.profile);p["ordinary_execution_admitted"]=True
        with self.assertRaises(ValueError):h.validate_profile(p)

    def test_boolean_zero_not_accepted(self):
        p=copy.deepcopy(self.profile);p["ARM_executed"]=0
        with self.assertRaises(ValueError):h.validate_profile(p)

    def test_directory_identity_drift_rejected(self):
        p=copy.deepcopy(self.profile);p["snapshot"]["library_directory"]["stat"]["st_ino"]+=1
        with self.assertRaises(ValueError):h.validate_profile(p)

    def test_unknown_profile_field_rejected(self):
        p=copy.deepcopy(self.profile);p["extra"]=None
        with self.assertRaises(ValueError):h.validate_profile(p)

    def test_wrong_prefix_rejected(self):
        p=copy.deepcopy(self.profile);p["prefix"][1]="--preload"
        with self.assertRaises(ValueError):h.validate_profile(p)

    def test_changed_library_pin_rejected(self):
        p=copy.deepcopy(self.profile);p["snapshot"]["files"]["libc"]["sha256"]="0"*64
        with self.assertRaises(ValueError):h.validate_profile(p)

    def test_changed_python_pin_rejected(self):
        p=copy.deepcopy(self.profile);p["snapshot"]["python"]["executable"]["sha256"]="0"*64
        with self.assertRaises(ValueError):h.validate_profile(p)

    def test_missing_input_role_rejected(self):
        p=dict(self.paths);p.pop("fixed_time")
        with self.assertRaises(ValueError):h.create_profile(p)

    def test_wrong_actual_file_bytes_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"bad";p.write_bytes(b"not-the-model")
            paths=dict(self.paths);paths["model"]=str(p)
            with self.assertRaises(ValueError):h.create_profile(paths)

    def test_symlink_regular_input_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"model";p.symlink_to(self.paths["model"])
            paths=dict(self.paths);paths["model"]=str(p)
            with self.assertRaises(ValueError):h.create_profile(paths)

    def test_changed_or_escaping_alias_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"alias";p.symlink_to("../outside")
            with self.assertRaises(ValueError):h.alias_pin(p,"target")

    def test_help_dual_argv_not_executed(self):
        v=h.dual_argv(self.profile,[self.paths["model"],"--help"])
        self.assertEqual(v["launch_argv"],self.profile["prefix"]+["--help"])
        self.assertFalse(v["execution_allowed"])

    def test_wrong_model(self):
        with self.assertRaises(ValueError):h.dual_argv(self.profile,["/tmp/wrong","--help"])

    def test_flag_injection(self):
        for flag in ("--entry","--register","--memory-write","--preload","--library-path"):
            with self.subTest(flag=flag),self.assertRaises(ValueError):
                h.dual_argv(self.profile,[self.paths["model"],flag,"0"])

    def valid_argv(self):
        return [self.paths["model"],"--model","cm-cas","--cm-identity-profile",
                "observed-cm-cas-20261205","--snapshot-in","/tmp/not-opened.snp",
                "--max-guest-us","90000000","--max-instructions","12000000000",
                "--max-wall-seconds","330","--no-instruction-tail","--stop-on-bad",
                "--stop-on-fault","--trace-limit","0","--io-trace-limit","0"]

    def test_semantic_argv_requires_separate_ordinary_validator(self):
        v=h.dual_argv(self.profile,self.valid_argv())
        self.assertFalse(v["ordinary_request_validated"])
        self.assertFalse(v["execution_allowed"])
        self.assertEqual(v["launch_argv"][3:],self.valid_argv())

    def test_bounds_and_truncation(self):
        for name,value in [("--max-guest-us","90000001"),("--max-wall-seconds","331"),
                           ("--max-instructions","12000000001")]:
            argv=self.valid_argv();argv[argv.index(name)+1]=value
            with self.subTest(name=name),self.assertRaises(ValueError):
                h.dual_argv(self.profile,argv)
        with self.assertRaises(ValueError):
            h.dual_argv(self.profile,self.valid_argv()+["--get-file","one"])

    def test_no_kill_after_exit_or_successful_wait(self):
        class Closed:
            def poll(self):return 0
        with patch.object(h.os,"killpg") as kill:
            h.stop_owned(Closed());kill.assert_not_called()
        class Live:
            pid=123
            def poll(self):return None
            def wait(self,timeout):return 0
        with patch.object(h.os,"killpg") as kill:
            h.stop_owned(Live());self.assertEqual(kill.call_count,1)
            self.assertEqual(kill.call_args.args[1],signal.SIGTERM)

    def test_timeout_escalates_only_live_process(self):
        class Live:
            pid=123
            n=0
            def poll(self):return None
            def wait(self,timeout):
                self.n+=1
                if self.n==1:raise subprocess.TimeoutExpired("fixture",timeout)
                return -9
        with patch.object(h.os,"killpg") as kill:
            h.stop_owned(Live())
            self.assertEqual([x.args[1] for x in kill.call_args_list],
                             [signal.SIGTERM,signal.SIGKILL])

    def test_write_never_overwrites(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"record";p.write_bytes(b"original")
            with self.assertRaises(FileExistsError):h.write_new(p,{})
            self.assertEqual(p.read_bytes(),b"original")


if __name__=="__main__":unittest.main()
