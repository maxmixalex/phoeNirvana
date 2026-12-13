"""Host-only product/parent boundaries; no firmware or model execution.

Temporary metadata and small byte fixtures replace only the fixed identity
tables. The real input, pairing, receipt and budget validators still run.
"""
import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
import si34_fixed_product_usb as product
from si34_fixed_seed_usb import seed_receipt, validate_usb as validate_v4_usb


class FixedProductBoundaries(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='phoe-fixed-product-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.value = dict(schema=product.USB_SCHEMA,
                          source_commit=product.PRODUCT_COMMIT, capacity_mib=32)
        self.docs = {}
        for role in ('payload', 'launcher', 'promoter'):
            p = self.root / (role + '.tns')
            p.write_bytes(('host-only ' + role).encode())
            self.value[role] = product.pin(p)
        runtime = self.blob('runtime.json', b'host-only runtime')
        image = self.blob('runtime.bin', b'host-only image')
        # This parent seed pin is metadata only. No sparse disk or CPU state
        # is manufactured, and the shared SNP/NAND byte parser is not called.
        self.seed = dict(path=str(self.root / 'seed.pnsc'),
                         bytes=32 * product.MIB + 22528, sha256='a' * 64)
        self.storage = dict(sectors=16384, sector_bytes=2048,
                            file_bytes=self.seed['bytes'], uuid='12' * 16,
                            initial_container_sha256=self.seed['sha256'])
        self.save('binding', dict(storage=self.storage,
                                  inputs=dict(container=self.seed)))
        self.save('build_identity', dict(source_commit=product.PRODUCT_COMMIT,
            artifacts=[runtime, image, self.value['payload']]))
        self.save('family', dict(schema='si34-common-runtime-capacity-family/1',
            runtime=runtime, image=image,
            capacities=[dict(binding=self.value['binding'], storage=self.storage)]))
        self.save('launcher_build', dict(capacity_family=self.value['family'],
            capacity_binding=self.value['binding'], storage_identity=self.storage,
            runtime=runtime, paired_payload=self.value['payload'],
            artifacts=[self.value['launcher']]))
        new = dict(bytes=self.storage['file_bytes'], sectors=self.storage['sectors'],
                   uuid=self.storage['uuid'], sha256=self.seed['sha256'])
        self.save('promotion_intent', dict(schema='si34-container-promotion-intent/1',
            binding_sha256=self.value['binding']['sha256'],
            launcher_sha256=self.value['launcher_build']['sha256'], new=new, old=None,
            stage='/documents/phoe-os.pnsc.tns', target='/phoe-os.pnsc',
            backup='/phoe-os.previous.pnsc.tns'))
        self.save('promoter_build', dict(inputs=dict(binding=self.value['binding'],
            launcher_build=self.value['launcher_build'], runtime=runtime,
            container=self.seed), artifact=self.value['promoter'],
            immutable_intent=self.value['promotion_intent'], new_container=new,
            expected_old_container=None))
        self.common = {k: self.pair(k) for k in product.COMMON_IDENTITIES}
        self.capacity = {k: self.pair(k) for k in product.CAPACITY_IDENTITIES[32]}
        for patcher in (mock.patch.dict(product.COMMON_IDENTITIES, self.common),
                        mock.patch.dict(product.CAPACITY_IDENTITIES, {32: self.capacity})):
            patcher.start()
            self.addCleanup(patcher.stop)

    def blob(self, name, contents):
        p = self.root / name
        p.write_bytes(contents)
        return product.pin(p)

    def pair(self, role):
        return self.value[role]['bytes'], self.value[role]['sha256']

    def save(self, role, document):
        self.docs[role] = copy.deepcopy(document)
        p = self.root / (role + '.json')
        p.write_text(json.dumps(document, sort_keys=True))
        self.value[role] = product.pin(p)
        if hasattr(self, 'capacity'):
            table = product.COMMON_IDENTITIES if role in self.common else self.capacity
            table[role] = self.pair(role)

    def contract(self):
        return product.validate_usb(self.value)

    def seed_parent(self):
        previous = dict(mode='fixed-seed', phase='verify-get', capacity_mib=32,
            binding=self.value['binding'], seed=self.seed,
            put_result=dict(path=str(self.root / 'put.json'), bytes=1, sha256='b' * 64))
        parent = dict(schema='si34-wfi-stock-segment/4', clean=True,
            paired_state=dict(snapshot={}, media={}),
            seed_transfer=seed_receipt(previous, True))
        return parent, dict(USB_contract=previous)

    def test_exact_context_derives_only_three_puts_and_matching_gets(self):
        c = self.contract()
        remotes = ['/phoenirvana/payload.pncz.tns',
                   '/phoenirvana/launcher-r32.tns', '/q34install.tns']
        self.assertEqual(product.expected_actions(c),
            [('put-file', r) for r in remotes] + [('get-file', r) for r in remotes])
        for role, send, get in zip(('payload', 'launcher', 'promoter'), c['send'], c['get']):
            self.assertEqual(send['local'], self.value[role]['path'])
            self.assertEqual(get['expected'], self.value[role])
            self.assertEqual(get['max_bytes'], self.value[role]['bytes'])
        self.assertFalse(product.product_receipt(c, False)['ordinary_continuation_allowed'])
        self.assertFalse(product.product_receipt(c, True)['filesystem_or_installation_qualified'])

    def test_caller_actions_old_candidate_and_other_capacity_are_rejected(self):
        for changes in ({'send': []}, {'get': []}, {'expected': {}},
                        {'source_commit': 'e0f46b4'}, {'capacity_mib': 48},
                        {'capacity_mib': True}, {'instructions': 12000000001}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                product.validate_usb(dict(self.value, **changes))
        with self.assertRaises(ValueError):
            validate_v4_usb(self.value)

    def test_changed_same_size_bytes_and_caller_repin_cannot_admit_old_payload(self):
        p = Path(self.value['payload']['path'])
        p.write_bytes(b'x' * self.value['payload']['bytes'])
        with self.assertRaises(ValueError): self.contract()
        self.value['payload'] = product.pin(p)
        with self.assertRaises(ValueError): self.contract()

    def test_symlink_does_not_preserve_an_admitted_product_path(self):
        alias = self.root / 'alias.tns'
        alias.symlink_to(self.value['payload']['path'])
        self.value['payload'] = dict(self.value['payload'], path=str(alias))
        with self.assertRaises(ValueError): self.contract()

    def test_fixed_metadata_still_requires_cross_pairing(self):
        launcher = copy.deepcopy(self.docs['launcher_build'])
        launcher['paired_payload'] = dict(self.value['payload'], sha256='0' * 64)
        self.save('launcher_build', launcher)
        with self.assertRaisesRegex(ValueError, 'Launcher/payload/capacity pairing'):
            self.contract()

    def test_promoter_intent_cannot_replace_existing_disk_or_change_paths(self):
        original = copy.deepcopy(self.docs['promotion_intent'])
        for changes in ({'old': {'uuid': '00' * 16}}, {'stage': '/phoe-os.pnsc'},
                        {'target': '/documents/unrelated.tns'},
                        {'launcher_sha256': '0' * 64}):
            self.save('promotion_intent', dict(original, **changes))
            promoter = dict(self.docs['promoter_build'],
                            immutable_intent=self.value['promotion_intent'])
            self.save('promoter_build', promoter)
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, 'promotion intent'):
                self.contract()

    def test_upload_requires_clean_verified_seed_with_same_binding_and_bytes(self):
        contract = self.contract()
        parent, plan = self.seed_parent()
        self.assertEqual(product.parent_context(parent, plan, contract), self.value)
        for changes in ({'clean': False}, {'schema': 'si34-wfi-stock-segment/3'},
                        {'paired_state': None}, {'seed_transfer': None}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                product.parent_context(dict(parent, **changes), plan, contract)
        for changes in ({'phase': 'put'}, {'capacity_mib': 48},
                        {'binding': dict(self.value['binding'], sha256='0' * 64)},
                        {'seed': dict(self.seed, sha256='0' * 64)}):
            previous = dict(plan['USB_contract'], **changes)
            changed = dict(parent, seed_transfer=seed_receipt(previous, True))
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                product.parent_context(changed, dict(USB_contract=previous), contract)

    def test_ui_requires_completed_product_and_preserves_its_identity(self):
        contract = self.contract()
        parent = dict(schema='si34-wfi-stock-segment/5', clean=True,
            paired_state=dict(snapshot={}, media={}), product_context=self.value,
            product_transfer=product.product_receipt(contract, True))
        plan = dict(USB_contract=contract, ordinary_USB_actions=self.value)
        self.assertEqual(product.parent_context(parent, plan, None), self.value)
        for changes in ({'clean': False}, {'paired_state': None},
                        {'product_transfer': product.product_receipt(contract, False)},
                        {'product_context': dict(self.value, capacity_mib=48)}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                product.parent_context(dict(parent, **changes), plan, None)
        shortened = copy.deepcopy(contract)
        shortened['get'].pop()
        with self.assertRaises(ValueError):
            product.parent_context(parent, dict(plan, USB_contract=shortened), None)
        ordinary = dict(parent, product_transfer=None)
        self.assertEqual(product.parent_context(ordinary, dict(USB_contract=None), None), self.value)

    def test_all_readbacks_are_full_independent_bytes(self):
        contract = self.contract()
        for row in contract['get']:
            shutil.copyfile(row['expected']['path'], self.root / row['name'])
        self.assertTrue(all(r['exact'] for r in product.readback_receipts(contract, self.root)))
        missing = self.root / contract['get'][2]['name']
        missing.unlink()
        self.assertFalse(all(r['exact'] for r in product.readback_receipts(contract, self.root)))
        shutil.copyfile(contract['get'][2]['expected']['path'], missing)
        partial = self.root / contract['get'][0]['name']
        partial.write_bytes(partial.read_bytes()[:-1])
        self.assertFalse(all(r['exact'] for r in product.readback_receipts(contract, self.root)))

    def test_only_fixed_product_gets_exact_larger_budget(self):
        c = self.contract()
        budget = product.execution_budget(c)
        self.assertEqual((budget['instructions'], budget['guest_seconds'], budget['wall_seconds']),
                         (12000000000, 120, 600))
        self.assertEqual((budget['rss_mib'], budget['minimum_free_mib'],
                          budget['minimum_mem_available_mib']), (768, 1536, 1536))
        for option, expected in (('seconds', 120), ('wall_seconds', 600), ('rss_mib', 768)):
            for value in (expected - 1, expected + 1, True):
                with self.subTest(option=option, value=value), self.assertRaises(ValueError):
                    product.execution_budget(c, **{option: value})
        self.assertEqual(product.execution_budget(None)['instructions'], 8000000000)
        with self.assertRaises(ValueError): product.execution_budget(dict(schema='paired'))


if __name__ == '__main__':
    unittest.main()
