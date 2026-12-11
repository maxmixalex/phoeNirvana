"""Admission negatives for the independent read-only PN0306 observer."""
import copy
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from read_si34_power_endpoint import gate, MODEL_SHA, BOOT_SHA, TIME_SHA, RUNNER_SHA


class PowerEndpointGate(unittest.TestCase):
    def setUp(self):
        # A gate-only fixture: no snapshot, model or guest is constructed.
        inputs = {name: {'sha256': value} for name, value in
                  (('binary', MODEL_SHA), ('boot1', BOOT_SHA), ('fixed_time', TIME_SHA))}
        flags = dict(snapshot_rewritten=False, RAM_or_register_injection=False, physical_execution=False)
        self.result = dict(schema='si34-wfi-stock-segment/1', inputs=inputs, clean=True,
            inputs_unchanged=True, media_unchanged_during_guest=True, NAND_audit_complete=True,
            returncode=0, forced_stop=None, commits=4, mutation_intents=4,
            paired_state={'snapshot': {}, 'media': {}}, **flags,
            summary=dict(model='cm-cas', product=0x110, ram_mib=32, sram_bytes=0x20000,
                cm_identity_profile=dict(name='observed-cm-cas-20261205', asic_900a0000=0x10000101,
                                         user_hi_900a002c=0x8c001cc4, user_lo_900a0028=2),
                snapshot_write_version=0x504e0306,
                cm_power_functional=dict(profile='si34-cm-power-functional-v2', faults=0),
                unsupported_accesses=0, halted_exception=-1,
                fault_state=dict(address=0, data_status=0, instruction_status=0),
                stop_reason='guest-time-limit'))
        runner = dict(bytes=14664, sha256=RUNNER_SHA)
        self.plan = dict(schema='si34-wfi-stock-plan/1', inputs=inputs, CPU_only_reset=None,
            device_controls_modified=False, runner=runner, preserved_runner=copy.deepcopy(runner),
            environment=dict(PN_NAND_READONLY='1', PN_HISTORY_SPARSE_FLAGS='1'),
            ordinary_USB_actions=None, **flags)

    def rejects(self):
        with self.assertRaises(ValueError):
            gate(self.result, self.plan)

    def test_actual_schema_gate(self):
        gate(self.result, self.plan)

    def test_old_schema_is_not_translated(self):
        self.result['schema'] = 'si34-ordinary-lifecycle-segment/1'
        self.rejects()

    def test_failed_process(self):
        self.result['returncode'] = -9
        self.rejects()

    def test_unaudited_write(self):
        self.result['commits'] -= 1
        self.rejects()

    def test_injected_memory(self):
        self.plan['RAM_or_register_injection'] = True
        self.rejects()

    def test_unknown_model(self):
        self.result['inputs']['binary']['sha256'] = '0' * 64
        self.rejects()

    def test_cpu_reset_not_an_application_endpoint(self):
        self.plan['CPU_only_reset'] = 'idle'
        self.rejects()

    def test_wrong_snapshot_serialization(self):
        self.result['summary']['snapshot_write_version'] = 0x504e0106
        self.rejects()

    def test_unfinished_usb(self):
        self.plan['ordinary_USB_actions'] = {'send': [1], 'get': [1]}
        self.result['summary']['stop_reason'] = 'usb-actions-complete'
        self.result['USB_readbacks'] = [{'exact': False}]
        self.result['summary']['usb_actions'] = [{'finished': False, 'progress': 0}]
        self.rejects()

    def test_power_model_fault(self):
        self.result['summary']['cm_power_functional']['faults'] = 1
        self.rejects()


if __name__ == '__main__':
    unittest.main()
