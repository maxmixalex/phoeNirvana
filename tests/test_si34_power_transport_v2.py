"""Host contracts only: no model, CPU, SNP decoding or native file operations."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import run_si34_wfi_stock_v2 as transport
import read_si34_power_endpoint as legacy
import read_si34_power_endpoint_v2 as reader
from si34_lifecycle_stock import pin


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='power-v2-host-')
        self.addCleanup(self.temporary.cleanup)
        self.out = Path(self.temporary.name)
        self.source = self.out/'input.tns'
        self.source.write_bytes(b'explicit-host-control')

    def paired(self):
        return dict(schema=transport.USB_SCHEMA, mode='paired',
            send=[dict(local=str(self.source), remote='/project.tns')],
            get=[dict(remote='/project.tns', name='readback-0.tns', expected=pin(self.source))])

    def readonly(self, expected=None):
        return dict(schema=transport.USB_SCHEMA, mode='readonly-get',
            get=[dict(remote='/archive/record.bin', name='readback-0.tns', max_bytes=96, expected=expected)])

    def records(self, actions=None, version=2):
        # Explicit synthetic admission records, not emitted model endpoints.
        contract = transport.validate_usb(actions) if actions else None
        inputs = dict(binary=dict(sha256=legacy.MODEL_SHA), boot1=dict(sha256=legacy.BOOT_SHA),
            fixed_time=dict(sha256=legacy.TIME_SHA), parent=dict(path='/host-test-only-parent'))
        if contract:
            action_file = self.out/'actions.json'
            action_file.write_text(json.dumps(actions))
            inputs.update(usb_actions=pin(action_file), **contract['inputs'])
        runner = pin(ROOT/'tools'/('run_si34_wfi_stock_v2.py' if version == 2 else 'run_si34_wfi_stock.py'))
        instructions = contract['instructions'] if contract else transport.DEFAULT_INSTRUCTIONS
        argv = ['model-host-fixture', '--max-instructions', str(instructions)]
        if contract:
            for item in contract['send']:
                argv += ['--send-file', item['local'], item['remote']]
            for item in contract['get']:
                argv += ['--get-file', item['remote'], str(self.out/item['name'])]
        plan = dict(schema='si34-wfi-stock-plan/'+str(version), inputs=inputs,
            runner=runner, preserved_runner=runner, argv=argv,
            environment=dict(PN_NAND_READONLY='1', PN_HISTORY_SPARSE_FLAGS='1'),
            CPU_only_reset=None, cold_boot1=False, device_controls_modified=False,
            snapshot_rewritten=False, RAM_or_register_injection=False, physical_execution=False,
            ordinary_USB_actions=actions, USB_contract=contract, instruction_limit=instructions)
        summary = dict(model='cm-cas', product=0x110, ram_mib=32, sram_bytes=0x20000,
            cm_identity_profile=dict(name='observed-cm-cas-20261205', asic_900a0000=0x10000101,
                user_hi_900a002c=0x8c001cc4, user_lo_900a0028=2),
            snapshot_write_version=0x504e0306,
            cm_power_functional=dict(profile='si34-cm-power-functional-v2', faults=0),
            unsupported_accesses=0, halted_exception=-1,
            fault_state=dict(address=0, data_status=0, instruction_status=0),
            stop_reason='usb-actions-complete' if contract else 'guest-time-limit',
            usb_actions=[dict(kind=kind, remote=remote, finished=True, progress=100)
                         for kind,remote in transport.expected_actions(contract)] if contract else [])
        result = dict(schema='si34-wfi-stock-segment/'+str(version), clean=True,
            inputs_unchanged=True, media_unchanged_during_guest=True, NAND_audit_complete=True,
            returncode=0, forced_stop=None, commits=0, mutation_intents=0,
            snapshot_rewritten=False, RAM_or_register_injection=False, physical_execution=False,
            paired_state=dict(snapshot={}, media={}), inputs=inputs, summary=summary,
            USB_readbacks=transport.readback_receipts(contract, self.out) if contract else [],
            USB_exact_backup_qualified=False)
        self.repin(result, plan)
        return result, plan

    def repin(self, result, plan):
        path = self.out/'PLAN.json'
        path.write_text(json.dumps(plan))
        result['plan'] = pin(path)

    def test_legacy_runner_bytes_and_schema_still_exact(self):
        self.assertEqual(pin(ROOT/'tools/run_si34_wfi_stock.py')['sha256'],
            'a2f05b910a778c5b8df9b10182b3ab715dce0a38c895982872c3be3232e20161')
        result, plan = self.records(version=1)
        legacy.gate(result, plan)
        with self.assertRaises(ValueError): reader.gate(result, plan)

    def test_explicit_new_non_USB_continuation_and_cross_schema_rejection(self):
        result, plan = self.records()
        reader.gate(result, plan)
        with self.assertRaises(ValueError): legacy.gate(result, plan)

    def test_paired_default_preserves_exact_expectation(self):
        action = self.paired(); contract = transport.validate_usb(action)
        self.assertEqual(contract['instructions'], 8000000000)
        (self.out/'readback-0.tns').write_bytes(self.source.read_bytes())
        result, plan = self.records(action); reader.gate(result, plan)
        self.assertTrue(result['USB_readbacks'][0]['exact'])
        (self.out/'readback-0.tns').write_bytes(b'different')
        with self.assertRaises(ValueError): reader.gate(result, plan)

    def test_unknown_GET_is_received_measured_never_exact(self):
        (self.out/'readback-0.tns').write_bytes(b'unknown-current-record')
        result, plan = self.records(self.readonly()); reader.gate(result, plan)
        receipt = result['USB_readbacks'][0]
        self.assertTrue(receipt['received']); self.assertFalse(receipt['exact'])
        self.assertEqual(receipt['comparison'], 'not-requested')
        self.assertIsNone(receipt['expected'])
        result['USB_readbacks'][0]['exact'] = True
        with self.assertRaises(ValueError): reader.gate(result, plan)

    def test_known_GET_requires_exact_and_preserves_source(self):
        expected = pin(self.source)
        (self.out/'readback-0.tns').write_bytes(self.source.read_bytes())
        result, plan = self.records(self.readonly(expected)); reader.gate(result, plan)
        self.assertTrue(result['USB_readbacks'][0]['exact'])
        self.assertEqual(pin(self.source), expected)
        (self.out/'readback-0.tns').write_bytes(b'wrong')
        with self.assertRaises(ValueError): reader.gate(result, plan)

    def test_GET_only_rejects_PUT_extra_mode_and_budget(self):
        for field,value in [('send', []), ('send', self.paired()['send']),
                            ('large_pair', dict(file_bytes=96, instructions=20000000000))]:
            with self.subTest(field=field, value=value):
                action = self.readonly(); action[field] = value
                with self.assertRaises(ValueError): transport.validate_usb(action)

    def test_GET_names_remote_count_and_sizes_are_bounded(self):
        for name in ['../x', '/x', 'PLAN.json', 'media.raw', 'readback-1.tns', '']:
            action = self.readonly(); action['get'][0]['name'] = name
            with self.subTest(name=name), self.assertRaises(ValueError): transport.validate_usb(action)
        for remote in ['relative', '/a/../b', '/a//b', '/a/./b', '/a\\b', '/a\x00b', '/a\nb',
                       '/'+'a'*240, '/'+'中'*80]:
            action = self.readonly(); action['get'][0]['remote'] = remote
            with self.subTest(remote=remote), self.assertRaises(ValueError): transport.validate_usb(action)
        for maximum in [0, -1, True, 16799745, 1.5]:
            action = self.readonly(); action['get'][0]['max_bytes'] = maximum
            with self.subTest(maximum=maximum), self.assertRaises(ValueError): transport.validate_usb(action)
        for count in [0, 5]:
            action = self.readonly(); action['get'] *= count
            with self.subTest(count=count), self.assertRaises(ValueError): transport.validate_usb(action)
        action = self.readonly(); action['get'] *= 2
        with self.assertRaises(ValueError): transport.validate_usb(action)

    def test_live_size_guard_and_no_unbounded_post_hash(self):
        contract = transport.validate_usb(self.readonly())
        path = self.out/'readback-0.tns'; path.write_bytes(bytes(97))
        with self.assertRaises(ValueError): transport.check_readback_bounds(contract, self.out)
        receipt = transport.readback_receipts(contract, self.out)[0]
        self.assertFalse(receipt['received']); self.assertIsNone(receipt['actual'])
        self.assertEqual(receipt['observed_bytes'], 97)
        path.unlink(); path.symlink_to(self.source)
        with self.assertRaises(ValueError): transport.check_readback_bounds(contract, self.out)
        self.assertFalse(transport.readback_receipts(contract, self.out)[0]['received'])

    def test_single_declared_large_pair_budget_and_ceiling(self):
        with self.source.open('wb') as stream: stream.truncate(16799744)
        action = self.paired()
        self.assertEqual(transport.validate_usb(action)['instructions'], 8000000000)
        action['large_pair'] = dict(file_bytes=16799744, instructions=20000000000)
        self.assertEqual(transport.validate_usb(action)['instructions'], 20000000000)
        for key,value in [('instructions',20000000001),('instructions',8000000000),
                          ('instructions',True),('file_bytes',16799743),('file_bytes',16799745)]:
            bad = copy.deepcopy(action); bad['large_pair'][key] = value
            with self.subTest(key=key,value=value), self.assertRaises(ValueError): transport.validate_usb(bad)
        bad = copy.deepcopy(action)
        bad['send'].append(dict(local=str(self.source),remote='/other.tns'))
        bad['get'].append(dict(remote='/other.tns',name='readback-1.tns',expected=pin(self.source)))
        with self.assertRaises(ValueError): transport.validate_usb(bad)

    def test_small_pair_cannot_opt_into_large_budget(self):
        action = self.paired()
        action['large_pair'] = dict(file_bytes=self.source.stat().st_size,instructions=20000000000)
        with self.assertRaises(ValueError): transport.validate_usb(action)

    def test_paired_source_and_expected_identity_reject(self):
        for mutate in [lambda x:x['get'][0].update(expected=None),
                       lambda x:x['get'][0]['expected'].update(sha256='0'*64),
                       lambda x:x['get'][0].update(remote='/other'),
                       lambda x:x['send'].clear()]:
            action=self.paired(); mutate(action)
            with self.assertRaises(ValueError): transport.validate_usb(action)
        alias=self.out/'alias.tns'; alias.symlink_to(self.source)
        action=self.paired();action['send'][0]['local']=str(alias)
        with self.assertRaises(ValueError): transport.validate_usb(action)

    def test_duplicate_nonfinite_and_oversize_action_json_reject(self):
        path=self.out/'bad.json'
        for data in ['{"get":[],"get":[]}', '{"x":NaN}', ' '*16385]:
            path.write_text(data)
            with self.subTest(data=data[:30]), self.assertRaises(ValueError): transport.read_json(path)

    def test_strict_model_clean_plan_runner_and_budget_gates(self):
        for mutation in [lambda r,p:r.update(clean=False), lambda r,p:r.update(commits=1),
                lambda r,p:r.update(USB_exact_backup_qualified=True),
                lambda r,p:r['summary'].update(snapshot_write_version=0x504e0106),
                lambda r,p:r['inputs']['binary'].update(sha256='0'*64),
                lambda r,p:p.update(CPU_only_reset='idle'), lambda r,p:p.update(cold_boot1=True),
                lambda r,p:p['runner'].update(sha256=legacy.RUNNER_SHA),
                lambda r,p:p.update(instruction_limit=20000000000),
                lambda r,p:p['argv'].__setitem__(2,'20000000000')]:
            result,plan=self.records();mutation(result,plan);self.repin(result,plan)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError): reader.gate(result,plan)

    def test_readonly_actual_action_order_and_completion_required(self):
        (self.out/'readback-0.tns').write_bytes(b'newdata')
        for mutation in [lambda r,p:r['summary']['usb_actions'][0].update(kind='put-file'),
                lambda r,p:r['summary']['usb_actions'][0].update(progress=99),
                lambda r,p:p['argv'].extend(['--send-file',str(self.source),'/forbidden']),
                lambda r,p:r['USB_readbacks'][0].update(max_bytes=100)]:
            result,plan=self.records(self.readonly());mutation(result,plan);self.repin(result,plan)
            with self.subTest(mutation=mutation), self.assertRaises(ValueError): reader.gate(result,plan)

    def test_no_cold_or_CPU_reset_dispatch(self):
        args = ['runner', '--binary', '/unused', '--boot1', '/unused', '--nand', '/unused',
                '--fixed-time', '/unused', '--output', str(self.out/'never-created')]
        with mock.patch.object(sys, 'argv', args), mock.patch('sys.stderr'), \
                mock.patch.object(transport.subprocess, 'Popen') as start:
            with self.assertRaises(SystemExit): transport.main()
            start.assert_not_called()
        with mock.patch.object(sys, 'argv', args+['--parent','/unused','--cpu-reset','idle']), \
                mock.patch.object(transport.subprocess, 'Popen') as start:
            with self.assertRaises(ValueError): transport.main()
            start.assert_not_called()
        self.assertFalse((self.out/'never-created').exists())

    def test_UI_dispatches_only_matching_schema_runner(self):
        import run_si34_cm_power_ui as ui
        for version, expected in [(1, 'run_si34_wfi_stock.py'), (2, 'run_si34_wfi_stock_v2.py')]:
            parent = self.out/'UI-parent.json'
            parent.write_text(json.dumps(dict(schema='si34-wfi-stock-segment/'+str(version), clean=True,
                paired_state=dict(media=dict(path='/declared-only-nand')),
                inputs={name:dict(path='/declared-only-'+name) for name in ('binary','boot1','fixed_time')})))
            plan = self.out/'UI-plan.json'; plan.write_text(json.dumps(dict(seconds=1,events=[])))
            with mock.patch.object(sys, 'argv', ['ui','--parent',str(parent),'--plan',str(plan),
                    '--output',str(self.out/'never-created')]), \
                    mock.patch.object(ui.subprocess, 'run', return_value=mock.Mock(returncode=0)) as run:
                with self.assertRaises(SystemExit) as stopped: ui.main()
                self.assertEqual(stopped.exception.code, 0)
                self.assertEqual(Path(run.call_args.args[0][1]).name, expected)
        self.assertFalse((self.out/'never-created').exists())

    def test_new_reader_uses_shared_parser_with_its_own_strict_gate(self):
        provenance = dict(reader=dict(path='shared-parser'))
        with mock.patch.object(reader, '_read_endpoint', return_value=(b'host-RAM', b'host-SRAM', provenance)) as parse:
            ram, sram, report = reader.read_endpoint('/explicit-host-fixture')
            parse.assert_called_once_with('/explicit-host-fixture', reader.gate)
            self.assertEqual((ram,sram), (b'host-RAM',b'host-SRAM'))
            self.assertEqual(report['shared_byte_parser']['path'], 'shared-parser')
            self.assertEqual(report['reader'], pin(ROOT/'tools/read_si34_power_endpoint_v2.py'))


if __name__ == '__main__': unittest.main()
