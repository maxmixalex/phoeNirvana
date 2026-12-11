"""Admission negative controls; synthetic rows never qualify an OS execution."""
import gzip
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import cx64_watchdog_evidence as e
import run_cx64_watchdog as runner


def configuration():
    return dict(kind='configuration', model='cx', product=0x100, features=5,
        asic_user_flags=0, ram_mib=64, sram_bytes=0x20000, bootrom_supplied=True,
        nand_supplied=True, nand_bytes=e.old.MEDIA_BYTES, initial_state='snapshot', entry=0)


def reset_events():
    return [dict(kind='cx-watchdog-reset-source', source=1, control=3, interrupt=1, load=3),
        dict(kind='cx-watchdog-reset-before', scope='offline-whole-machine', media_sha256='a'*64,
            controller_sha256='b'*64, dirty_blocks=17, raw_bytes=e.old.MEDIA_BYTES),
        dict(kind='cx-watchdog-reset-after', effect_executed=True, media_sha256='a'*64,
            controller_sha256='b'*64, dirty_blocks=17, all_64MiB_SDRAM_zero=True,
            Boot1_and_SRAM_preserved=True, NAND_and_dirty_bitmap_preserved=True,
            native_CPU_reset=True, physical_equivalence=False),
        dict(kind='cx-watchdog-reset-scheduler', phase_ticks=0, phase_ns=0,
            IRQ_controller_matches_native_reset=True,
            clock_rates=[90000000, 45000000, 22500000, 27000000, 12000000, 32768])]


class ResetEvidence(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = Path(self.temp.name)
    def tearDown(self): self.temp.cleanup()
    def trace(self, rows, **kwargs):
        path = self.root/'trace.jsonl'; path.write_text(''.join(json.dumps(r)+'\n' for r in rows))
        return e.trace(path, **kwargs)
    def test_ordered_complete_audit(self):
        result = self.trace([configuration(), *reset_events()], reset=True)
        self.assertTrue(result['complete_media_and_controller_preserved'])
    def test_reset_count_cannot_substitute_for_evidence(self):
        with self.assertRaises(ValueError): self.trace([configuration()], reset=True)
        with self.assertRaises(ValueError): self.trace([configuration(), *reset_events()])
    def test_missing_extra_and_reordered_reset(self):
        events = reset_events()
        for rows in (events[:-1], events*2, [events[0], events[2], events[1], events[3]]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.trace([configuration(), *rows], reset=True)
    def test_actual_source_and_preserved_bytes_required(self):
        changes = [(0, 'source', 2), (0, 'control', 1), (0, 'interrupt', 0), (0, 'load', 0),
            (1, 'scope', 'CPU-only'), (1, 'raw_bytes', 0), (1, 'media_sha256', 'A'*64),
            (2, 'media_sha256', 'c'*64), (2, 'controller_sha256', 'c'*64), (2, 'dirty_blocks', 18),
            (2, 'effect_executed', False), (2, 'all_64MiB_SDRAM_zero', False),
            (2, 'Boot1_and_SRAM_preserved', False), (2, 'NAND_and_dirty_bitmap_preserved', False),
            (2, 'native_CPU_reset', False), (2, 'physical_equivalence', True),
            (3, 'phase_ticks', 1), (3, 'phase_ns', 1), (3, 'IRQ_controller_matches_native_reset', False),
            (3, 'clock_rates', [0]*6)]
        for number, key, value in changes:
            rows = reset_events(); rows[number][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.trace([configuration(), *rows], reset=True)
    def test_wrong_machine_and_old_initial_state(self):
        for key, value in [('model','cm'), ('product',0), ('ram_mib',32), ('features',0),
                           ('asic_user_flags',1), ('sram_bytes',0x8000), ('initial_state','synthetic-reset')]:
            config = configuration(); config[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.trace([config, *reset_events()], reset=True)
    def test_forbidden_events_even_with_good_reset(self):
        for kind in ('bad-access','exception-fault','unsupported-cx-machine-reset',
                     'rejected-cx-watchdog-reset','cx-nonwatchdog-reset-source','injected-pc-redirection'):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.trace([configuration(), *reset_events(), dict(kind=kind)], reset=True)
    def test_cold_configuration_requires_entry_zero(self):
        config = dict(configuration(), initial_state='synthetic-reset')
        self.trace([config], cold=True)
        config['entry'] = 0x10000000
        with self.assertRaises(ValueError): self.trace([config], cold=True)
    def test_host_fixture_reset_cannot_be_os_trace(self):
        # The archived component harness intentionally uses zero clock rates.
        # It verifies the C policy but is not a full-machine OS observation.
        events = reset_events(); events[3]['clock_rates'] = [0]*6
        with self.assertRaises(ValueError): self.trace([configuration(), *events], reset=True)
    def test_old_snapshot_is_not_converted(self):
        path = self.root/'old.snp'
        with gzip.open(path, 'wb') as stream:
            stream.write(struct.pack('<II', 0xcafebee0, 0x504e0206)+bytes(1024))
        before = path.read_bytes()
        with self.assertRaisesRegex(ValueError, 'only original PN0406'):
            e.snapshot(path, 'media', 'boot', {}, {})
        self.assertEqual(before, path.read_bytes())
    def test_stop_only_is_not_return_candidate(self):
        runtime = {'native_return': {'modules': [], 'reset_request_enabled': False}}
        with self.assertRaisesRegex(ValueError, 'restart candidate'): e.candidate(runtime)
    def test_old_parent_cannot_enter_new_chain(self):
        p = self.root/'parent.json'; p.write_text(json.dumps(dict(schema='cx64-ordinary-runtime-segment/1',accepted=True)))
        with self.assertRaisesRegex(ValueError, 'PN0406 parent'):
            runner.parent_state(SimpleNamespace(parent=p), {}, [])


    def test_same_pn0406_parent_cannot_cross_model_identity(self):
        roles = {key: {'path': '/frozen/'+key, 'bytes': 1, 'sha256': 'a'*64}
                 for key in ('model_build', 'components', 'model', 'boot1', 'fixed_time',
                             'raw', 'runtime', 'launcher', 'promoter_build', 'source_mapping')}
        p = self.root/'parent.json'
        for key in roles:
            inputs = dict(roles, **{key: dict(roles[key], sha256='b'*64)})
            p.write_text(json.dumps(dict(schema=runner.SCHEMA, accepted=True,
                source_pins=[], physical_execution=False, CPU_RAM_or_device_injection=False,
                inputs=inputs)))
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'identity differs|source mapping differs'):
                runner.parent_state(SimpleNamespace(parent=p), roles, [])


class Actions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = Path(self.temp.name)
    def tearDown(self): self.temp.cleanup()
    def check(self, act, phase='return', parent=None):
        path = self.root/'actions.json'; path.write_text(json.dumps(act))
        args = SimpleNamespace(phase=phase, actions=path, media=None, parent=self.root/'parent.json')
        return runner.actions(args, {'parent_frame':{'sha256':'a'*64}}, {},
            parent or {'phase':'return-ready'})
    def base(self):
        return dict(seconds=30, purpose='Continue the previously observed native restart boundary',parent_frame_sha256='a'*64)
    def test_native_restart_has_no_inputs(self):
        self.check(self.base())
        for key,value in [('keys',[[10,0,0,1]]), ('touches',[[10,.5,.5,1,1]]), ('registers',{'pc':0})]:
            with self.subTest(key=key), self.assertRaises(ValueError): self.check(dict(self.base(), **{key:value}))
    def test_return_requires_shutdown_parent(self):
        with self.assertRaises(ValueError): self.check(self.base(), parent={'phase':'ordinary'})
    def test_shutdown_parent_cannot_resume_writable_ui(self):
        with self.assertRaises(ValueError): self.check(self.base(), phase='ordinary')
    def test_stale_frame_and_invalid_budget_rejected(self):
        for key,value in [('parent_frame_sha256','b'*64), ('seconds',91), ('seconds',True)]:
            with self.subTest(key=key), self.assertRaises(ValueError): self.check(dict(self.base(), **{key:value}))


class ExecutionAccounting(unittest.TestCase):
    def test_budget_failure_still_records_actual_guest_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory); (out/'summary.json').write_text(json.dumps(dict(instructions=1234)))
            result = dict(guest_executed=False, guest_execution_attempted=False, model_process_started=False)
            process = dict(returncode=-9, forced_stop='RSS bound', model_process_started=True)
            with patch.object(runner.controlled, 'run_process', return_value=process):
                with self.assertRaisesRegex(ValueError, 'budget failure'):
                    runner.record_execution(result, ['model'], {}, out)
            self.assertTrue(result['guest_execution_attempted'])
            self.assertTrue(result['model_process_started'])
            self.assertTrue(result['guest_executed'])
            self.assertEqual(result['summary']['instructions'], 1234)
    def test_started_without_summary_is_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            result = {}; process = dict(returncode=-9, forced_stop='wall bound', model_process_started=True)
            with patch.object(runner.controlled, 'run_process', return_value=process):
                with self.assertRaises(ValueError): runner.record_execution(result, ['model'], {}, Path(directory))
            self.assertIsNone(result['guest_executed'])
            self.assertTrue(result['model_process_started'])
    def test_usb_order_kind_path_and_index_are_binding(self):
        transfer = dict(operation='put-get', remote='/payload.pncz.tns')
        rows = [dict(action=i, kind=kind, remote=transfer['remote'], progress=100, finished=True, entries=[])
                for i,kind in enumerate(('put-file','get-file'))]
        runner.transfer_completed(dict(usb_actions=rows), transfer)
        for key,value in [('kind','get-file'), ('remote','/cx-readonly.tns'), ('action',1), ('progress',99), ('finished',False)]:
            altered = [dict(row) for row in rows]; altered[0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                runner.transfer_completed(dict(usb_actions=altered), transfer)
        with self.assertRaises(ValueError): runner.transfer_completed(dict(usb_actions=rows[::-1]), transfer)


if __name__ == '__main__': unittest.main()
