"""Host-only boundaries for fixed-capacity USB; no model or firmware execution."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
import si34_fixed_seed_usb as seed_usb
import run_si34_wfi_stock_v3 as v3


class FixedSeedContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='phoe-fixed-seed-test-')
        self.root = Path(self.temp.name)
        self.seed = self.root/'phoe-os.pnsc'
        # Sparse transport-only fixture. It is not a filesystem or a model.
        with self.seed.open('wb') as f:
            f.truncate(32 * seed_usb.MIB + 22528)
        source = seed_usb.pin(self.seed)
        self.known = dict(seed_usb.FIXED[32], seed_sha256=source['sha256'])
        self.binding = self.root/'STORAGE-32.json'
        self.record = dict(schema=seed_usb.RETAINED_SCHEMA,
            storage=dict(format=3, transaction_protocol=1, sector_bytes=2048,
                sectors=16384, file_bytes=source['bytes'], outer_sectors=59008,
                uuid=self.known['uuid'], profile='Standard',
                resource_contract_sha256=seed_usb.RESOURCE_SHA,
                initial_container_sha256=source['sha256']),
            inputs=dict(container=source),
            basis=dict(native_family=dict(sha256=seed_usb.FAMILY_SHA)))
        self.patch = mock.patch.dict(seed_usb.FIXED, {32: self.known})
        self.patch.start()
        self.value = dict(schema=seed_usb.SCHEMA, phase='put', capacity_mib=32,
                          binding=None, seed=source, put_result=None)
        self.write_binding()

    def tearDown(self):
        self.patch.stop()
        self.temp.cleanup()

    def write_binding(self):
        self.binding.write_text(json.dumps(self.record))
        pinned = seed_usb.pin(self.binding)
        self.known.update(binding_bytes=pinned['bytes'], binding_sha256=pinned['sha256'])
        self.value['binding'] = pinned

    def get_contract(self):
        put = seed_usb.validate_fixed_seed(self.value)
        parent_plan = dict(USB_contract=put)
        parent = dict(schema='si34-wfi-stock-segment/4', clean=True,
                      seed_transfer=seed_usb.seed_receipt(put, True))
        p = self.root/'put-result.json'; p.write_text(json.dumps(parent))
        parent_pin = seed_usb.pin(p)
        value = dict(self.value, phase='verify-get', put_result=parent_pin)
        return seed_usb.validate_fixed_seed(value), parent, parent_plan, parent_pin

    def test_exact_fixed_seed_put_has_no_premature_readback_claim(self):
        contract = seed_usb.validate_fixed_seed(self.value)
        self.assertEqual(seed_usb.expected_actions(contract), [('put-file', '/phoe-os.pnsc.tns')])
        self.assertEqual(contract['get'], [])
        receipt = seed_usb.seed_receipt(contract, True)
        self.assertFalse(receipt['complete_full_readback_verified'])
        self.assertFalse(receipt['ordinary_continuation_allowed'])

    def test_no_arbitrary_capacity_path_or_extra_budget(self):
        for changes in ({'capacity_mib': 16}, {'capacity_mib': True}, {'capacity_mib': 48},
                        {'remote': '/system/other.tns'}, {'instructions': 10**15}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                seed_usb.validate_fixed_seed(dict(self.value, **changes))

    def test_mixed_uuid_geometry_and_seed_digest_are_rejected(self):
        for field, value in (('uuid', '00'*16), ('sectors', 32768), ('outer_sectors', 8192)):
            previous = self.record['storage'][field]
            self.record['storage'][field] = value; self.write_binding()
            with self.subTest(field=field), self.assertRaises(ValueError):
                seed_usb.validate_fixed_seed(self.value)
            self.record['storage'][field] = previous; self.write_binding()
        value = copy.deepcopy(self.value); value['seed']['sha256'] = '0'*64
        with self.assertRaises(ValueError): seed_usb.validate_fixed_seed(value)

    def test_changed_binding_and_changed_seed_fail_full_identity(self):
        self.binding.write_text(self.binding.read_text()+' ')
        with self.assertRaises(ValueError): seed_usb.validate_fixed_seed(self.value)
        self.write_binding()
        with self.seed.open('r+b') as f:
            f.seek(2048); f.write(b'changed')
        with self.assertRaises(ValueError): seed_usb.validate_fixed_seed(self.value)

    def test_symlink_is_not_an_exact_source(self):
        link = self.root/'alias'; link.symlink_to(self.seed)
        row = dict(self.value['seed'], path=str(link))
        with self.assertRaises(ValueError): seed_usb.exact_file(row, row['bytes'])

    def test_pending_put_allows_only_matching_get(self):
        get, parent, plan, parent_pin = self.get_contract()
        seed_usb.check_parent_phase(parent, plan, parent_pin, get)
        for next_contract in (None, seed_usb.validate_fixed_seed(self.value),
                              dict(get, capacity_mib=48),
                              dict(get, put_result=dict(parent_pin, sha256='0'*64))):
            with self.subTest(next_contract=next_contract), self.assertRaises(ValueError):
                seed_usb.check_parent_phase(parent, plan, parent_pin, next_contract)
        with self.assertRaises(ValueError):
            seed_usb.check_parent_phase(dict(parent, clean=False), plan, parent_pin, get)
        with self.assertRaises(ValueError):
            seed_usb.check_parent_phase(parent, dict(USB_contract=None), parent_pin, get)
        completed = dict(parent, seed_transfer=seed_usb.seed_receipt(get, True))
        seed_usb.check_parent_phase(completed, dict(USB_contract=get), parent_pin, None)

    def test_full_get_is_independent_and_partial_corrupt_or_oversize_is_not_exact(self):
        get, _, _, _ = self.get_contract()
        self.assertEqual(seed_usb.expected_actions(get), [('get-file', '/phoe-os.pnsc.tns')])
        path = self.root/'readback-0.tns'
        with path.open('wb') as f: f.truncate(self.value['seed']['bytes'])
        self.assertTrue(seed_usb.readback_receipts(get, self.root)[0]['exact'])
        with path.open('r+b') as f: f.truncate(self.value['seed']['bytes']-1)
        self.assertFalse(seed_usb.readback_receipts(get, self.root)[0]['exact'])
        with path.open('r+b') as f:
            f.truncate(self.value['seed']['bytes']); f.write(b'wrong')
        self.assertFalse(seed_usb.readback_receipts(get, self.root)[0]['exact'])
        with path.open('r+b') as f: f.truncate(self.value['seed']['bytes']+1)
        with self.assertRaises(ValueError): seed_usb.check_readback_bounds(get, self.root)
        self.assertFalse(seed_usb.readback_receipts(get, self.root)[0]['received'])

    def test_phase_budgets_cannot_be_lowered_or_expanded(self):
        for capacity in (32, 48, 64):
            for phase in ('put', 'verify-get'):
                contract = dict(mode='fixed-seed', capacity_mib=capacity, phase=phase)
                budget = seed_usb.execution_budget(contract)
                self.assertEqual(budget['nand_audit_max_sites'], 65536)
                self.assertGreaterEqual(budget['minimum_free_mib'], 1400)
                for wall in (budget['wall_seconds']-1, budget['wall_seconds']+1):
                    with self.assertRaises(ValueError):
                        seed_usb.execution_budget(contract, wall_seconds=wall)
        with self.assertRaises(ValueError): seed_usb.execution_budget(None, seconds=121)

    def test_historical_v3_still_rejects_fixed_schema_and_large_file(self):
        self.assertEqual(v3.MAX_USB_FILE_BYTES, 16799744)
        with self.assertRaises(ValueError): v3.validate_usb(self.value)
        with self.assertRaises(ValueError): v3.exact_input(self.value['seed'])


class AuditAndCliBoundaries(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='phoe-seed-audit-test-')
        self.root = Path(self.temp.name)
        self.audit = self.root/'nand.jsonl'
        self.rows = [dict(kind='audit-start',schema='legacy-cm-nand-audit/2-mva-runs'), dict(kind='mutation-intent'),
            dict(kind='mutation-committed'), dict(kind='delta-export-complete'),
            dict(kind='summary', program_attempts=1, erase_attempts=0),
            dict(kind='cp15-run-coverage',encoding='mva-u32-step1024-v1',observed_hooks=0,
                 compressed_hooks=0,run_records=0,pending_hooks=0,
                 scope='pre-effect-observations-not-confirmed-execution',guest_semantics_changed=False),
            dict(kind='audit-coverage', complete=True, overflow=False, maximum_sites_per_map=65536)]

    def tearDown(self): self.temp.cleanup()

    def write_audit(self, rows=None):
        self.audit.write_text(''.join(json.dumps(r)+'\n' for r in (self.rows if rows is None else rows)))

    def test_streaming_audit_requires_full_matching_coverage(self):
        self.write_audit()
        with mock.patch.object(Path, 'read_text', side_effect=AssertionError('whole-log read forbidden')):
            observed = seed_usb.scan_nand_audit(self.audit, 4096)
        self.assertTrue(observed['complete'])
        for rows in (self.rows[:-1], self.rows + [self.rows[-1]],
                     [r for r in self.rows if r['kind'] != 'mutation-committed'],
                     self.rows + [dict(kind='audit-capacity-exceeded')],
                     self.rows[:4]+[self.rows[5],self.rows[4],self.rows[6]],
                     self.rows[:4]+[dict(kind='summary', program_attempts=2, erase_attempts=0)]+self.rows[5:],
                     [r for r in self.rows if r['kind'] != 'summary'],
                     [r for r in self.rows if r['kind'] != 'cp15-run-coverage']):
            self.write_audit(rows)
            self.assertFalse(seed_usb.scan_nand_audit(self.audit, 4096)['complete'])

    def test_cp15_run_and_fallback_totals_are_complete(self):
        run = dict(kind='cp15-write-run',encoding='mva-u32-step1024-v1',count=4,
                   insn=0xee080f37,stride=1024,observation='pre-effect-hook')
        site = dict(kind='cp15-write-site',count=2)
        cp = dict(self.rows[5],observed_hooks=6,compressed_hooks=4,run_records=1)
        rows = self.rows[:1]+[run]+self.rows[1:5]+[site,cp,self.rows[6]]
        self.write_audit(rows)
        self.assertTrue(seed_usb.scan_nand_audit(self.audit,4096)['complete'])
        cp['compressed_hooks']=3
        self.write_audit(rows)
        self.assertFalse(seed_usb.scan_nand_audit(self.audit,4096)['complete'])

    def test_truncated_and_excessive_audit_is_not_admitted(self):
        self.write_audit()
        with self.assertRaises(ValueError): seed_usb.scan_nand_audit(self.audit, 1)
        self.audit.write_bytes(self.audit.read_bytes()[:-1])
        with self.assertRaises(ValueError): seed_usb.scan_nand_audit(self.audit, 4096)
        self.audit.write_bytes(b' '*65537+b'\n')
        with self.assertRaises(ValueError): seed_usb.scan_nand_audit(self.audit, 70000)

    def test_duplicate_json_keys_rejected(self):
        p = self.root/'duplicate.json'; p.write_text('{"phase":"put","phase":"verify-get"}')
        with self.assertRaises(ValueError): seed_usb.read_json(p)

    def test_invalid_cli_refuses_before_model_or_output(self):
        action = self.root/'actions.json'
        action.write_text(json.dumps(dict(schema=seed_usb.SCHEMA, phase='put', capacity_mib=128,
                                         binding={}, seed={}, put_result=None)))
        output = self.root/'execution-must-not-exist'
        argv = [sys.executable, str(TOOLS/'run_si34_wfi_stock_v4.py')]
        for option in ('binary', 'boot1', 'nand', 'fixed-time', 'parent'):
            argv += ['--'+option, str(self.root/('absent-'+option))]
        argv += ['--output', str(output), '--usb-actions', str(action)]
        result = subprocess.run(argv, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('fixed capacity and transfer phase required', result.stderr)
        self.assertFalse(output.exists())


if __name__ == '__main__':
    unittest.main()
