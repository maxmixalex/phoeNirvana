"""Host-only refusal controls using the actual prepared plan; no model launch."""
import copy
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from plan_cm_boot2_dma import validate_static_contract, branch_target


class Boot2PlanControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=Path(os.environ.get('BOOT2_DMA_PLAN',str(Path(__file__).resolve().parents[1]/'evidence/si34-boot2-dma/20261209/REQUEST.json')))
        cls.plan=json.loads(path.read_text())

    def reject(self,change):
        plan=copy.deepcopy(self.plan);change(plan)
        with self.assertRaises(ValueError):validate_static_contract(plan)

    def test_actual_host_plan(self):self.assertTrue(validate_static_contract(self.plan))

    def test_no_execution_or_resume_upgrade(self):
        for name in ('execution_enabled','executor_present','source_model_GPIO_fix_included'):
            with self.subTest(name=name):self.reject(lambda p:p.__setitem__(name,True))
        self.reject(lambda p:p['proposed_argv'].extend(['--snapshot-in','old.snp']))

    def test_guest_injections_and_unknown_flags_rejected(self):
        for flag in ('--redirect-pc','--payload','--key','--send','--unknown'):
            with self.subTest(flag=flag):self.reject(lambda p:p['proposed_argv'].extend([flag,'0']))

    def test_cold_entry_and_stock_stop_exact(self):
        for flag,value in (('--entry','0x11800000'),('--stop-pc','0x11800000'),('--model','cx-cas')):
            with self.subTest(flag=flag):
                self.reject(lambda p:p['proposed_argv'].__setitem__(p['proposed_argv'].index(flag)+1,value))

    def test_unknown_access_and_fault_stops_required(self):
        for flag in ('--stop-on-bad','--stop-on-fault'):
            with self.subTest(flag=flag):self.reject(lambda p:p['proposed_argv'].remove(flag))

    def test_instruction_time_trace_bounds_exact(self):
        for flag in ('--max-instructions','--max-guest-us','--max-wall-seconds','--io-trace-limit','--trace-limit','--watch-pc-limit'):
            with self.subTest(flag=flag):
                self.reject(lambda p:p['proposed_argv'].__setitem__(p['proposed_argv'].index(flag)+1,'1' if flag=='--trace-limit' else '0'))

    def test_watch_cannot_be_missing_extra_or_duplicate(self):
        def remove(p):
            i=p['proposed_argv'].index('--watch-pc');del p['proposed_argv'][i:i+2]
        self.reject(remove)
        self.reject(lambda p:p['proposed_argv'].extend(['--watch-pc','0x11111110']))
        self.reject(lambda p:p['proposed_argv'].extend(['--watch-pc','0']))

    def test_argument_duplicate_or_missing_value_rejected(self):
        self.reject(lambda p:p['proposed_argv'].extend(['--stop-pc','0x10000000']))
        self.reject(lambda p:p['proposed_argv'].append('--watch-pc'))

    def test_environment_readonly_and_no_phase_export(self):
        self.reject(lambda p:p['environment'].__setitem__('PN_NAND_READONLY','0'))
        self.reject(lambda p:p['environment'].__setitem__('PN_SI34_PHASE_DIR','/tmp/phases'))
        self.reject(lambda p:p['environment'].__setitem__('PN_UNKNOWN','1'))

    def test_resource_limits_cannot_be_lowered_or_new_media_added(self):
        for key in ('initial_free_bytes','remaining_free_bytes','output_tree_bytes','individual_file_bytes','rss_mib','external_wall_seconds','raw_copies'):
            with self.subTest(key=key):self.reject(lambda p:p['resource_limits'].__setitem__(key,0))

    def test_unproven_pre_OS_guard_cannot_be_promoted(self):
        self.reject(lambda p:p.__setitem__('strict_no_OS_execution_admission_pending',False))
        self.reject(lambda p:p.__setitem__('pre_OS_stop_scope','all alternate entries guarded'))

    def test_original_ARM_BL_targets_decode_in_both_directions(self):
        self.assertEqual(branch_target(0x118c5a24,0xebffffc6),0x118c5944)
        self.assertEqual(branch_target(0x118c72a8,0xeb000634),0x118c8b80)
        self.assertIsNone(branch_target(0x118c5984,0xe593e01c))

    def test_actual_CLI_has_no_execution_option_and_creates_nothing(self):
        with tempfile.TemporaryDirectory()as tmp:
            out=Path(tmp)/'forbidden-output'
            tool=Path(__file__).resolve().parents[1]/'tools/plan_cm_boot2_dma.py'
            p=subprocess.run([sys.executable,str(tool),'--workspace',tmp,'--output',str(out),'--execute'],capture_output=True,text=True,timeout=10)
            self.assertEqual(p.returncode,2)
            self.assertIn('unrecognized arguments: --execute',p.stderr)
            self.assertFalse(out.exists())


if __name__=='__main__':unittest.main()
