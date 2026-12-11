import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('r6_bindings', ROOT/'tools/validate_si34_standard_r6_app_bindings.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)

class BindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = json.loads((ROOT/'evidence/si34-standard-apps/plan-r6-bindings/BINDING.json').read_text())
        if not Path(cls.original['build']['path']).exists():
            raise unittest.SkipTest('exact private frozen r6 host inputs are not installed')

    def reject(self, edit, message):
        value = copy.deepcopy(self.original)
        edit(value)
        with self.assertRaisesRegex(ValueError, message):
            M.validate(value)

    def test_all_ten_compile_without_execution(self):
        result = M.validate(self.original)
        self.assertEqual(len(result['plans']), 10)
        self.assertTrue(result['all_ten_exact_UI_pins_compiled'])
        for key in ('Home_admitted','wrapper_executed','planner_executed','guest_executed','new_NAND_created'):
            self.assertIs(result[key], False)

    def test_old_build_rejected(self):
        self.reject(lambda x:x['build'].update(sha256='1d5fe81f398b51bb0e53301ac3b8c60b5a87c9b4969d4090cd797db70c8fec02'), 'r6 BUILD')

    def test_wrong_revision_rejected(self):
        self.reject(lambda x:x['runtime_revision'].update(sha256='0'*64), 'r6 revision')

    def test_old_execution_commit_rejected(self):
        self.reject(lambda x:x['execution'].update(commit='da70c84e8d286acd51e7efa9d820debe79d33bdc'), 'execution commit')

    def test_unearned_home_rejected(self):
        self.reject(lambda x:x['actual_Home'].update(admitted=True), 'Home admission')

    def test_lower_pool_requirement_rejected(self):
        self.reject(lambda x:x['Home_requirements'].update(strict_native_pool_observer_pass_and_count=79), 'Home requirements')

    def test_missing_owner_gate_rejected(self):
        self.reject(lambda x:x['Home_requirements'].pop('zero_complete_Python_owners_before_first_Python'), 'every gate')

    def test_relaxed_bounds_rejected(self):
        self.reject(lambda x:x['bounds'].update(guards_MiB=[1000,900,800]), 'execution limits')

    def test_changed_ui_pin_rejected(self):
        self.reject(lambda x:x['plans'][0]['ui'].update(sha256='0'*64), 'UI pin/order')

    def test_unobserved_problem_claim_rejected(self):
        self.reject(lambda x:x['plans'][5].update(menu_or_navigation_observed_on_Standard_r6=True), 'unobserved UI draft')

if __name__ == '__main__':
    unittest.main()
