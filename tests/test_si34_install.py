"""Offline staging uses the real native formatter and strict logical reader.

Only the firmware/catalog admission is replaced for small synthetic workflows;
unsupported platform admission is also exercised without that replacement.
"""
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import si34_install as install
from phoeplatform import example_request, PlatformError
from phoedisk import DiskError, VirtualDisk

UUID = '5133030405060708090a0b0c0d0e0f10'


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='si34-install-test-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.firmware = self.root/'synthetic-firmware'
        self.firmware.write_bytes(b'unit-workflow-only')
        self.stage = self.root/'stage'
        self.request = example_request()

    def admission(self, request, firmware):
        # This mock is never used to claim actual platform qualification.
        return dict(qualified_tuple_id='synthetic-workflow-only',
                    input_files={k: install.pin(v) for k,v in firmware.items()},
                    physical_launch_allowed=False)

    def prepare(self, **kwargs):
        return install.prepare(self.request, {'fixture': self.firmware}, self.stage,
                               sectors=5, uuid=UUID, **kwargs)

    def test_fixed_outer_budget_and_unmeasured_inner_free(self):
        a, b = install.capacity(15555), install.capacity(8192)
        self.assertEqual(a['container_file_bytes']-b['container_file_bytes'], 15079424)
        self.assertEqual(b['fixed_outer_logical_bytes'], 120848384)
        self.assertEqual(b['physical_NAND_bytes_recovered'], 0)
        self.assertIsNone(b['actual_inner_filesystem_free_bytes'])
        self.assertFalse(b['current_runtime_geometry_matches'])
        for args in [(59008, {}), (8192, {'outer_free_bytes': 16799744}),
                     (5, {'resource_bytes': 10241}), (True, {}), (-1, {})]:
            with self.assertRaises(ValueError): install.capacity(args[0], **args[1])

    def test_all_four_fixed_capacities_are_real_native_preallocated_files(self):
        with patch.object(install,'require_offline_build',self.admission):
            for size in install.FIXED_CAPACITIES_MIB:
                stage=self.root/f'fixed-{size}'
                plan=install.prepare(self.request,{'fixture':self.firmware},stage,
                                     capacity_mib=size,uuid=f'{size:032x}')
                self.assertEqual(plan['capacity']['fixed_capacity_mib'],size)
                self.assertEqual(plan['capacity']['sectors'],size*512)
                self.assertEqual(install.resume(stage)['state'],'ready')
                disk=stage/'disk.pnst';before=install.pin(disk)
                self.assertEqual(disk.stat().st_size,(size<<20)+install.OVERHEAD)
                self.assertGreaterEqual(disk.stat().st_blocks*512,disk.stat().st_size)
                self.assertEqual(install.resume(stage)['state'],'ready')
                self.assertEqual(install.pin(disk),before)
        self.assertEqual(install.selected_sectors(),8192)
        for size in (0,8,24,128,True):
            with self.assertRaises(ValueError):install.selected_sectors(capacity_mib=size)

    def test_workspace_space_counts_backups_and_native_check_copy(self):
        users=self.root/'users';users.mkdir();(users/'homework.tns').write_bytes(b'preserved')
        with patch.object(install,'require_offline_build',self.admission):
            with patch.object(install.shutil,'disk_usage',return_value=type('Space',(),{'free':1})()):
                with self.assertRaisesRegex(ValueError,'host workspace needs'):
                    self.prepare(user_files=users)
            self.assertFalse(self.stage.exists())
            plan=self.prepare(user_files=users)
            w=plan['host_workspace'];file_bytes=plan['capacity']['container_file_bytes']
            self.assertEqual(w['staged_payload_bytes'],file_bytes+9)
            self.assertEqual(w['required_free_bytes_for_new_stage'],2*file_bytes+9+install.HOST_WORK_MARGIN)
            with patch.object(install.shutil,'disk_usage',return_value=type('Space',(),{'free':1})()):
                with self.assertRaisesRegex(ValueError,'host workspace needs'):install.resume(self.stage)
            self.assertFalse((self.stage/'disk.pnst').exists())
            self.assertEqual((users/'homework.tns').read_bytes(),b'preserved')

    def test_blank_stage_cannot_be_bound_as_formatted_resources(self):
        with patch.object(install,'require_offline_build',self.admission):
            self.prepare()
            with self.assertRaisesRegex(ValueError,'formatted resource SQLite'):
                install.bind_storage(self.stage,self.root/'invented-proof.json',self.root/'binding.json')
        self.assertFalse((self.root/'binding.json').exists())

    def test_unsupported_platform_rejected_before_new_directory(self):
        for target in ('cm', 'cx', 'cx-cas', 'unknown'):
            request = copy.deepcopy(self.request);request['platform'] = target
            with self.assertRaises(PlatformError):
                install.prepare(request, {}, self.stage, uuid=UUID)
            self.assertFalse(self.stage.exists())

    def test_native_blank_stage_is_idempotent_and_not_formatted(self):
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare()
            self.assertEqual(install.inspect_stage(self.stage)['state'], 'staging')
            self.assertEqual(install.resume(self.stage)['state'], 'ready')
            original = install.pin(self.stage/'disk.pnst')
            install.resume(self.stage)
            self.assertEqual(install.pin(self.stage/'disk.pnst'), original)
            report = json.loads((self.stage/'READY.json').read_text())
            self.assertTrue(report['blank_container'])
            self.assertFalse(report['inner_filesystem_formatted_by_this_tool'])
            self.assertFalse(report['device_installation_allowed'])

    def test_interrupted_publication_resumes_exact_raw_and_preserves_users(self):
        raw = self.root/'logical.raw';raw.write_bytes(bytes(range(256))*40)
        users = self.root/'user-source';(users/'nested').mkdir(parents=True)
        source = users/'nested'/'homework.tns';source.write_bytes(b'user-owned\x00\xff')
        before = install.pin(source)
        publish = install.publish_bytes
        def interrupted(path, data):
            if path.name == 'READY.json': raise OSError('simulated interrupted receipt publication')
            return publish(path, data)
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare(logical_image=raw, user_files=users)
            with patch.object(install, 'publish_bytes', interrupted):
                with self.assertRaises(OSError): install.resume(self.stage)
            self.assertFalse((self.stage/'READY.json').exists())
            existing = install.pin(self.stage/'disk.pnst')
            install.resume(self.stage)
            self.assertEqual(install.pin(self.stage/'disk.pnst'), existing)
            self.assertEqual(install.logical_digest(self.stage/'disk.pnst', 10240),
                             hashlib.sha256(raw.read_bytes()).hexdigest())
            self.assertEqual(install.pin(source), before)
            self.assertEqual((self.stage/'user-files/nested/homework.tns').read_bytes(), source.read_bytes())
            plan = install.benchmark_plan([self.stage])
            self.assertEqual(plan['results'], [])
            self.assertFalse(plan['model_execution_authorized'])

    def test_strict_sqlite_import_keeps_source_unchanged(self):
        source = self.root/'resources.sqlite'
        with VirtualDisk(source, create=True, sectors=5) as disk:
            disk.write(1, b'R'*4096);disk.write(4, b'Z'*2048)
        before = install.pin(source)
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare(logical_sqlite=source)
            install.resume(self.stage)
            report = json.loads((self.stage/'READY.json').read_text())
            self.assertTrue(report['logical_import_byte_identical'])
            self.assertEqual((self.stage/'disk.pnst').read_bytes()[22528:],
                             bytes(2048)+b'R'*4096+bytes(2048)+b'Z'*2048)
        self.assertEqual(install.pin(source), before)

    def test_input_mutations_existing_destinations_and_symlinks_fail_closed(self):
        users = self.root/'users';users.mkdir();(users/'keep.tns').write_bytes(b'keep')
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare(user_files=users)
            with self.assertRaises(ValueError): self.prepare(user_files=users)
            (users/'new.tns').write_bytes(b'new')
            with self.assertRaises(ValueError): install.resume(self.stage)
            (users/'new.tns').unlink()
            (self.stage/'user-files').mkdir()
            target = self.stage/'user-files/keep.tns';target.write_bytes(b'other')
            with self.assertRaises(ValueError): install.resume(self.stage)
            self.assertEqual(target.read_bytes(), b'other')
            target.unlink();target.symlink_to(users/'keep.tns')
            with self.assertRaises(ValueError): install.resume(self.stage)
            self.assertEqual((users/'keep.tns').read_bytes(), b'keep')

    def test_stage_lock_and_ready_byte_tamper_fail_closed(self):
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare()
            with (self.stage/'.lock').open('wb') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError): install.resume(self.stage)
            install.resume(self.stage)
            target = self.stage/'disk.pnst'
            with target.open('r+b') as stream:
                stream.seek(22528);stream.write(b'changed')
            before = target.read_bytes()
            with self.assertRaises(ValueError): install.resume(self.stage)
            self.assertEqual(target.read_bytes(), before)

    def test_plan_cannot_drop_pins_or_forge_capacity(self):
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare()
            path = self.stage/'PLAN.json';plan = json.loads(path.read_text())
            for change in ('pins', 'capacity', 'permission'):
                wrong = copy.deepcopy(plan)
                if change == 'pins': wrong['source_files'] = []
                if change == 'capacity': wrong['capacity']['planned_resource_payload_bytes'] = 1
                if change == 'permission': wrong['device_installation_allowed'] = True
                path.write_bytes(install.canonical(wrong))
                with self.assertRaises(ValueError): install.resume(self.stage)
                self.assertFalse((self.stage/'disk.pnst').exists())

    def test_sqlite_corrupt_sector_and_wrong_geometry_fail_before_publication(self):
        source = self.root/'resources.sqlite'
        with VirtualDisk(source, create=True, sectors=5) as disk:
            disk.write(0, b'A'*2048)
        with patch.object(install, 'require_offline_build', self.admission):
            with self.assertRaises(DiskError):
                install.prepare(self.request, {'fixture': self.firmware}, self.stage,
                                sectors=6, uuid=UUID, logical_sqlite=source)
            self.assertFalse(self.stage.exists())
            with sqlite3.connect(source) as connection:
                connection.execute('UPDATE sectors SET data=? WHERE lba=0', (b'B'*2048,))
            before = install.pin(source)
            with self.assertRaises(DiskError): self.prepare(logical_sqlite=source)
            self.assertFalse(self.stage.exists())
            self.assertEqual(install.pin(source), before)

    def test_existing_wrong_uuid_container_is_rejected_without_rewrite(self):
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare();install.resume(self.stage)
            existing = (self.stage/'disk.pnst').read_bytes()
            second = self.root/'second'
            install.prepare(self.request, {'fixture': self.firmware}, second, sectors=5,
                            uuid='7133030405060708090a0b0c0d0e0f10')
            (second/'disk.pnst').write_bytes(existing)
            with self.assertRaises(ValueError): install.resume(second)
            self.assertEqual((second/'disk.pnst').read_bytes(), existing)
            self.assertFalse((second/'READY.json').exists())


    def synthetic_resource_profile(self):
        # Only the exact TI-profile admission is replaced for this tiny
        # host-copy contract fixture. PNST C build/create/recover are real.
        folder = self.root/'synthetic-profile';folder.mkdir()
        manifest = folder/'PROFILE.json';manifest.write_text('{"synthetic":true}\n')
        payload = folder/'phoe-os.tcc2';payload.write_bytes(b'host-resource-contract-only')
        def inventory(path):
            self.assertEqual(Path(path), manifest)
            resource = dict(manifest=install.pin(manifest), source=install.pin(payload),
                            name='synthetic-host-only', contract_sha256='a'*64)
            rows = [dict(destination='resources/phoe-os.tcc2', source=install.pin(payload),
                         role='resource-payload', inner_target='A:\\phoe-os.tcc2')]
            return resource, rows
        return manifest, inventory

    def repin_ready_file(self, path):
        ready = self.stage/'READY.json'
        report = json.loads(ready.read_text())
        rows = [r for r in report['files'] if r['path'] == str(path)]
        self.assertEqual(len(rows), 1)
        rows[0].update(install.pin(path))
        ready.write_bytes(install.canonical(report))
        return report

    def assert_rejected_without_stage_change(self):
        paths = [p for p in self.stage.rglob('*') if p.is_file() and p.name != '.lock']
        before = {str(p):p.read_bytes() for p in paths}
        with self.assertRaises(ValueError):
            install.inspect_stage(self.stage)
        with self.assertRaises(ValueError):
            install.resume(self.stage)
        self.assertEqual({str(p):p.read_bytes() for p in paths}, before)

    def test_ready_resource_repin_cannot_replace_plan_payload(self):
        manifest, inventory = self.synthetic_resource_profile()
        with patch.object(install, 'require_offline_build', self.admission), \
                patch.object(install, 'profile_inventory', inventory):
            self.prepare(profile=manifest)
            self.assertEqual(install.resume(self.stage)['state'], 'ready')
            target = self.stage/'resources/phoe-os.tcc2'
            target.write_bytes(b'synchronized-READY-hash-does-not-authorize-new-content')
            self.repin_ready_file(target)
            self.assert_rejected_without_stage_change()

    def test_ready_user_repin_cannot_replace_preserved_document(self):
        users = self.root/'users';users.mkdir()
        source = users/'homework.tns';source.write_bytes(b'original-owned-document')
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare(user_files=users);install.resume(self.stage)
            target = self.stage/'user-files/homework.tns';target.write_bytes(b'altered-copy')
            self.repin_ready_file(target);self.assert_rejected_without_stage_change()
            self.assertEqual(source.read_bytes(), b'original-owned-document')

    def test_ready_disk_repin_still_requires_plan_logical_bytes(self):
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare();install.resume(self.stage)
            target = self.stage/'disk.pnst'
            with target.open('r+b') as stream:
                stream.seek(install.OVERHEAD);stream.write(b'altered-logical-sector')
            self.repin_ready_file(target);self.assert_rejected_without_stage_change()

    def test_ready_semantic_claims_and_unknown_fields_are_recomputed(self):
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare();install.resume(self.stage)
            ready = self.stage/'READY.json';original = json.loads(ready.read_text())
            changes = [('resource_profile_matches_logical_filesystem_verified', True),
                       ('inner_filesystem_formatted_by_this_tool', True),
                       ('guest_executed', True), ('blank_container', False),
                       ('logical_import_byte_identical', True),
                       ('source_user_files_unchanged', 1),
                       ('logical_data_sha256', '0'*64), ('extra_qualification', True)]
            for key, value in changes:
                with self.subTest(key=key):
                    report = copy.deepcopy(original);report[key] = value
                    ready.write_bytes(install.canonical(report))
                    self.assert_rejected_without_stage_change()
            ready.write_bytes(install.canonical(original))
            self.assertTrue(install.inspect_stage(self.stage)['native_rechecked_on_private_copy'])

    def test_ready_false_native_receipt_is_not_authoritative(self):
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare();install.resume(self.stage)
            ready = self.stage/'READY.json';report = json.loads(ready.read_text())
            report['native_container_recovery']['last_txid'] += 1
            ready.write_bytes(install.canonical(report))
            self.assert_rejected_without_stage_change()

    def test_ready_wrong_uuid_repin_is_rejected_by_real_native_engine(self):
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare();install.resume(self.stage)
            second = self.root/'other-stage'
            install.prepare(self.request, {'fixture':self.firmware}, second, sectors=5,
                            uuid='7133030405060708090a0b0c0d0e0f10')
            install.resume(second)
            target = self.stage/'disk.pnst'
            target.write_bytes((second/'disk.pnst').read_bytes())
            self.repin_ready_file(target)
            self.assert_rejected_without_stage_change()

    def test_ready_corrupt_header_repin_cannot_hide_strict_C_failure(self):
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare();install.resume(self.stage)
            target = self.stage/'disk.pnst'
            with target.open('r+b') as stream:
                stream.write(b'BROKEN!!')
            self.repin_ready_file(target)
            self.assert_rejected_without_stage_change()


    def test_ready_replay_required_rejected_by_real_native_engine(self):
        users = self.root/'users';users.mkdir()
        user = users/'homework.tns';user.write_bytes(b'owned-document-must-survive')
        user_before = user.read_bytes()
        # Only firmware/catalog admission is synthetic; all PNST create, write
        # and private-copy recovery below execute the actual compiled C engine.
        with patch.object(install, 'require_offline_build', self.admission):
            self.prepare(user_files=users);install.resume(self.stage)
            plan = install.validate_plan(self.stage)
            target = self.stage/'disk.pnst'
            payload = self.root/'zero-sector.bin';payload.write_bytes(bytes(2048))
            with install.readiness_tool(plan) as executable:
                written = subprocess.run(
                    [str(executable), 'write', str(target), '2', '3', str(payload)],
                    capture_output=True, text=True, timeout=120)
                self.assertEqual(written.returncode, 0, written.stdout+written.stderr)
                native_write = json.loads(written.stdout)
                self.assertEqual(native_write['result'], 0)
                self.assertEqual(native_write['last_txid'], 2)
            # The committed journal contains the PLAN's zero sector. Simulate
            # incomplete replay solely in this test-owned tiny stage.
            with target.open('r+b') as stream:
                stream.seek(install.OVERHEAD+3*install.SECTOR)
                stream.write(b'Z'*install.SECTOR)
            unreplayed = target.read_bytes()
            inspected = install.management.inspect(target, UUID)['verification']
            self.assertTrue(inspected['replay_changes_captured_bytes'])
            self.assertNotEqual(inspected['captured_container'], inspected['container'])
            self.assertEqual(inspected['captured_container'],
                             dict(bytes=len(unreplayed),
                                  sha256=hashlib.sha256(unreplayed).hexdigest()))
            self.assertEqual(inspected['logical_data'],
                             dict(bytes=plan['capacity']['logical_capacity_bytes'],
                                  sha256=install.expected_logical_digest(plan)))
            self.assertEqual(inspected['native_strict']['uuid'], plan['uuid'])
            self.assertEqual(inspected['native_strict']['sectors'], 5)
            self.assertEqual(inspected['native_strict']['last_txid'], 2)
            self.assertEqual(target.read_bytes(), unreplayed)
            # Synchronize the captured-byte pin and actual recovered receipt:
            # neither a stale READY hash nor a false native receipt can be the
            # reason for either rejection below.
            report = self.repin_ready_file(target)
            report['native_container_recovery'] = inspected['native_strict']
            (self.stage/'READY.json').write_bytes(install.canonical(report))
            def stage_bytes():
                return {str(p.relative_to(self.stage)):p.read_bytes()
                        for p in self.stage.rglob('*') if p.is_file()}
            before = stage_bytes()
            reason = '^published READY container still needs journal replay; original retained$'
            observed = []
            for operation in (install.inspect_stage, install.resume):
                with self.assertRaisesRegex(ValueError, reason) as rejected:
                    operation(self.stage)
                observed.append(dict(operation=operation.__name__,
                                     error=str(rejected.exception)))
                self.assertEqual(stage_bytes(), before)
                self.assertEqual(user.read_bytes(), user_before)
            print(json.dumps(dict(control='READY_REPLAY_REQUIRED_REAL_C',
                native_write=native_write,
                private_replay=inspected,
                rejections=observed,
                all_original_stage_bytes_unchanged=True,
                original_stage_files={name:dict(bytes=len(data),
                    sha256=hashlib.sha256(data).hexdigest())
                    for name,data in sorted(before.items())},
                source_user_file_unchanged=True,
                source_user_file=dict(bytes=len(user_before),
                    sha256=hashlib.sha256(user_before).hexdigest()),
                synthetic_firmware_admission_only=True,
                C_engine_mocked=False, guest_executed=False), sort_keys=True))



if __name__ == '__main__': unittest.main()
