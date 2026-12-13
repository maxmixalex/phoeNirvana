"""Gate-only v4 fixtures; no real or synthetic CPU/NAND execution receipts."""
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1]/'tools'
sys.path.insert(0, str(TOOLS))
import read_si34_power_endpoint_v4 as reader
from read_si34_power_endpoint_v3 import gate as gate_v3
from si34_fixed_seed_usb import execution_budget, scan_nand_audit, seed_receipt
from si34_lifecycle_stock import pin


class EndpointV4Gate(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='phoe-v4-gate-only-')
        self.root = Path(self.temp.name)
        self.budget = execution_budget(None, 1, 1, 768)
        self.parent_plan_path = self.root/'parent-plan.json'
        self.parent_plan_path.write_text(json.dumps(dict(USB_contract=None)))
        self.parent_path = self.root/'parent-result.json'
        self.parent_path.write_text(json.dumps(dict(schema='si34-wfi-stock-segment/3',
            plan=pin(self.parent_plan_path), clean=True)))
        self.audit = self.root/'nand.jsonl'
        rows = [dict(kind='audit-start',schema='legacy-cm-nand-audit/2-mva-runs'),
            dict(kind='delta-export-complete'), dict(kind='summary', program_attempts=0, erase_attempts=0),
            dict(kind='cp15-run-coverage',encoding='mva-u32-step1024-v1',observed_hooks=0,
                 compressed_hooks=0,run_records=0,pending_hooks=0,
                 scope='pre-effect-observations-not-confirmed-execution',guest_semantics_changed=False),
            dict(kind='audit-coverage', complete=True, overflow=False, maximum_sites_per_map=65536)]
        self.audit.write_text(''.join(json.dumps(row)+'\n' for row in rows))
        # These named model/snapshot/media fields are deliberately metadata
        # only. The shared byte parser is not called by these gate unit tests.
        inputs = {role: dict(path=str(self.root/role), bytes=1, sha256=sha)
                  for role, sha in (('binary', reader.MODEL_SHA), ('boot1', reader.BOOT_SHA),
                                    ('fixed_time', reader.TIME_SHA))}
        inputs.update(parent=pin(self.parent_path), snapshot=dict(path=str(self.root/'input.snp')))
        flags = dict(snapshot_rewritten=False, RAM_or_register_injection=False, physical_execution=False)
        runner = TOOLS/'run_si34_wfi_stock_v4.py'
        preserved_runner = self.root/'runner-source.py'; shutil.copyfile(runner, preserved_runner)
        contracts = {}; preserved = {}
        for role, name in (('fixed_seed', 'si34_fixed_seed_usb.py'), ('small_usb', 'run_si34_wfi_stock_v3.py')):
            source = TOOLS/name; target = self.root/(role+'-source.py'); shutil.copyfile(source,target)
            contracts[role] = pin(source); preserved[role] = pin(target)
        environment = dict(PN_HISTORY_SPARSE_FLAGS='1', PN_NAND_READONLY='1',
            PN_AUDIT_SNAPSHOT_FLASH=str(self.root/'media.raw'), PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],
            PN_NAND_AUDIT=str(self.audit), PN_NAND_AUDIT_MAX_SITES='65536',
            PN_NAND_DELTA=str(self.root/'final.delta'), LD_PRELOAD=inputs['fixed_time']['path'])
        self.plan = dict(schema='si34-wfi-stock-plan/4', inputs=inputs, CPU_only_reset=None,
            device_controls_modified=False, runner=pin(runner), preserved_runner=pin(preserved_runner),
            contract_sources=contracts, preserved_contract_sources=preserved, environment=environment,
            resource_budget=self.budget, instruction_limit=8000000000, cold_boot1=False,
            ordinary_USB_actions=None, USB_contract=None, host_usb_protocol='native',
            ordinary_key_events=[], ordinary_touch_events=[], ordinary_VBUS_events=[],
            argv=['model-metadata-only', '--usb-protocol','native', '--max-instructions','8000000000',
                  '--max-guest-us','1000000','--max-wall-seconds','1',
                  '--snapshot-in',inputs['snapshot']['path']], **flags)
        self.result = dict(schema='si34-wfi-stock-segment/4', inputs=inputs,
            clean=True, inputs_unchanged=True, media_unchanged_during_guest=True, NAND_audit_complete=True,
            returncode=0, forced_stop=None, commits=0, mutation_intents=0,
            paired_state=dict(snapshot={},media={}), USB_exact_backup_qualified=False,
            USB_readbacks=[], host_usb_protocol='native', seed_transfer=None,
            NAND_audit=scan_nand_audit(self.audit, self.budget['nand_audit_bytes']), NAND_audit_error=None,
            summary=dict(model='cm-cas', product=0x110, ram_mib=32, sram_bytes=0x20000,
                cm_identity_profile=dict(name='observed-cm-cas-20261205', asic_900a0000=0x10000101,
                                         user_hi_900a002c=0x8c001cc4,user_lo_900a0028=2),
                snapshot_write_version=0x504e0306, cm_power_functional=dict(profile='si34-cm-power-functional-v2',faults=0),
                unsupported_accesses=0, halted_exception=-1,
                fault_state=dict(address=0,data_status=0,instruction_status=0),
                stop_reason='guest-time-limit', usb_protocol='navnet'), **flags)
        self.save_plan()

    def tearDown(self): self.temp.cleanup()

    def save_plan(self):
        p=self.root/'PLAN.json'; p.write_text(json.dumps(self.plan)); self.result['plan']=pin(p)

    def test_explicit_v4_sources_and_gate_are_consistent(self):
        reader.verify_sources()
        reader.gate(self.result,self.plan)
        with self.assertRaises(ValueError): gate_v3(self.result,self.plan)

    def test_changed_preserved_helper_is_rejected(self):
        p=Path(self.plan['preserved_contract_sources']['fixed_seed']['path'])
        p.write_bytes(p.read_bytes()+b'\n')
        with self.assertRaises(ValueError): reader.gate(self.result,self.plan)

    def test_resource_budget_cannot_be_relabelled(self):
        self.plan['resource_budget']=dict(self.budget,instructions=8000000001)
        self.save_plan()
        with self.assertRaises(ValueError): reader.gate(self.result,self.plan)

    def test_injected_cold_entry_or_writable_media_is_rejected(self):
        self.plan['argv'] += ['--entry','0']; self.save_plan()
        with self.assertRaises(ValueError): reader.gate(self.result,self.plan)
        self.plan['argv']=self.plan['argv'][:-2]
        self.plan['environment']['PN_NAND_READONLY']='0'; self.save_plan()
        with self.assertRaises(ValueError): reader.gate(self.result,self.plan)

    def test_audit_bytes_are_independently_rechecked(self):
        data=self.audit.read_bytes();self.audit.write_bytes(data.rsplit(b'\n',2)[0]+b'\n')
        with self.assertRaises(ValueError): reader.gate(self.result,self.plan)

    def test_no_invented_seed_qualification(self):
        self.result['seed_transfer']={'complete_full_readback_verified':True}
        with self.assertRaises(ValueError): reader.gate(self.result,self.plan)

    def test_reader_also_blocks_ui_from_pending_put_parent(self):
        previous=dict(mode='fixed-seed',phase='put',capacity_mib=32,
                      binding={},seed={},put_result=None)
        parent_plan=dict(USB_contract=previous)
        self.parent_plan_path.write_text(json.dumps(parent_plan))
        parent=dict(schema='si34-wfi-stock-segment/4',plan=pin(self.parent_plan_path),clean=True,
                    seed_transfer=seed_receipt(previous,True))
        self.parent_path.write_text(json.dumps(parent))
        self.plan['inputs']['parent']=pin(self.parent_path);self.save_plan()
        with self.assertRaises(ValueError): reader.gate(self.result,self.plan)


if __name__ == '__main__':
    unittest.main()
