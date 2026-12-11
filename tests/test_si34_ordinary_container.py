"""Host admission regressions; these never run the model or upload bytes."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tools/si34_launcher_handoff')]
from ordinary_container import check_put_parent, stock_endpoint, transfer_argv, validate_plan, result_scope, prepare
from si34_launcher_manifest import read_json, file_pin, pinned


def receipt_fixture():
    pin = lambda name: dict(path='/fixture/' + name, bytes=32, sha256='a' * 64)
    expected = dict(build=pin('BUILD'), runtime=pin('runtime'), binding=dict(manifest=pin('binding')),
                    container=pin('container'), candidate=pin('candidate'), payload=pin('payload'), remote='/phoe-os.pnsc')
    inputs = {k: expected[k] for k in ('build', 'runtime', 'container', 'candidate', 'payload')}
    inputs.update(container_binding=expected['binding']['manifest'], plan=pin('PLAN'))
    plan = dict(schema='si34-live-launcher-execution-plan/2', phase='container-put',
                guest_executed=False, physical_execution_allowed=False, build=expected['build'],
                inputs=inputs, container_staging=copy.deepcopy(expected), expected_USB_actions=1,
                readbacks={}, run_directory='/fixture/put', environment={},
                argv=['model', *transfer_argv('container-put', expected['container'], Path('/fixture/put'))])
    invocation = dict(plan=pin('PLAN'), inputs=copy.deepcopy(inputs), argv=plan['argv'], environment={})
    parent = dict(schema='si34-live-launcher-model-result/2', plan=pin('PLAN'), returncode=0,
                  forced_stop=None, model_segment_accepted=True, source_inputs_unchanged=True,
                  clean_model_segment=True, child_unchanged_during_guest=True, NAND_audit_complete=True,
                  NAND_intent_commit_order_valid=True, USB_all_actions_complete=True,
                  paired_state=dict(NAND=pin('media')), materialized_media=dict(after=pin('media'),
                  applied_only_after_guest_terminated=True), summary=dict(stop_reason='usb-actions-complete',
                  usb_actions=[dict(kind='put-file', remote='/phoe-os.pnsc', finished=True, progress=100)]))
    parent['container_staging'] = dict(phase='container-put', remote='/phoe-os.pnsc',
        binding=expected['binding']['manifest'], container=expected['container'], build=expected['build'],
        PUT_transport_completed=True, GET_bytes_exact=False, staged_file_verified=False,
        launcher_dispatched=False, ordinary_stock3_1_code_verified=True)
    return parent, invocation, plan, expected


class ContainerReceiptTests(unittest.TestCase):
    def test_alias_put_receipt_cannot_be_canonical_evidence(self):
        parent, invocation, plan, expected = receipt_fixture()
        expected['remote'] = '/phoe-os.pnsc.tns'
        plan['phase'] = 'container-alias-put'
        plan['container_staging']['remote'] = expected['remote']
        plan['argv'] = ['model', *transfer_argv(plan['phase'], expected['container'], Path('/fixture/put'))]
        invocation['argv'] = plan['argv']
        parent['summary']['usb_actions'][0]['remote'] = expected['remote']
        parent['container_staging'] = result_scope(plan['phase'], expected, True)
        check_put_parent(parent, invocation, plan, expected)
        scope = result_scope('container-alias-get', expected, True)
        self.assertTrue(scope['staged_file_verified'])
        self.assertTrue(scope['staged_only'])
        self.assertFalse(scope['canonical_container_verified'])
        self.assertFalse(scope['promotion_executed'])
        for key in ('remote', 'canonical_container_verified', 'promotion_executed'):
            changed = copy.deepcopy(parent)
            changed['container_staging'][key] = '/phoe-os.pnsc' if key == 'remote' else True
            with self.assertRaises(ValueError):check_put_parent(changed, invocation, plan, expected)
        expected['remote'] = '/phoe-os.pnsc'
        with self.assertRaises(ValueError):check_put_parent(parent, invocation, plan, expected)

    def test_alias_commands_and_arbitrary_remote_rejection(self):
        container = dict(path='/input/disk.pnst')
        self.assertEqual(transfer_argv('container-alias-put', container, Path('/out'))[-2], '/phoe-os.pnsc.tns')
        self.assertEqual(transfer_argv('container-alias-get', container, Path('/out'))[-3:-1],
                         ['/phoe-os.pnsc.tns', '/out/readback-phoe-os.pnsc.tns'])
        parent, invocation, plan, expected = receipt_fixture()
        expected['remote'] = '/other.tns'
        with self.assertRaises(ValueError):check_put_parent(parent, invocation, plan, expected)

    def test_matching_put_receipt(self):
        check_put_parent(*receipt_fixture())

    def test_mixed_build_runtime_candidate_container_and_binding(self):
        for key in ('build', 'runtime', 'candidate', 'payload', 'container'):
            with self.subTest(key=key):
                parent, invocation, plan, expected = receipt_fixture()
                expected[key] = dict(expected[key], sha256='b' * 64)
                with self.assertRaises(ValueError):check_put_parent(parent, invocation, plan, expected)
        parent, invocation, plan, expected = receipt_fixture()
        expected['binding']['manifest']['sha256'] = 'b' * 64
        with self.assertRaises(ValueError):check_put_parent(parent, invocation, plan, expected)

    def test_failed_mixed_parent_or_unfinished_put(self):
        cases = [('model_segment_accepted', False), ('source_inputs_unchanged', False),
                 ('NAND_audit_complete', False), ('returncode', 1), ('forced_stop', 'wall bound')]
        for key, value in cases:
            with self.subTest(key=key):
                parent, invocation, plan, expected = receipt_fixture(); parent[key] = value
                with self.assertRaises(ValueError):check_put_parent(parent, invocation, plan, expected)
        for change in ('phase', 'plan', 'media', 'remote', 'unfinished', 'direction'):
            with self.subTest(change=change):
                parent, invocation, plan, expected = receipt_fixture()
                if change == 'phase':plan['phase'] = 'upload'
                elif change == 'plan':invocation['plan'] = dict(invocation['plan'], sha256='b' * 64)
                elif change == 'media':parent['paired_state']['NAND']['sha256'] = 'b' * 64
                elif change == 'remote':parent['summary']['usb_actions'][0]['remote'] = '/other.pnsc'
                elif change == 'unfinished':parent['summary']['usb_actions'][0]['finished'] = False
                elif change == 'direction':parent['summary']['usb_actions'][0]['kind'] = 'get-file'
                with self.assertRaises(ValueError):check_put_parent(parent, invocation, plan, expected)

    def test_independent_put_and_get_commands(self):
        container = dict(path='/input/disk.pnst')
        self.assertEqual(transfer_argv('container-put', container, Path('/out')),
                         ['--usb-after-us', '500000', '--send-file', '/input/disk.pnst', '/phoe-os.pnsc', '--stop-after-usb'])
        self.assertEqual(transfer_argv('container-get', container, Path('/out')),
                         ['--usb-after-us', '500000', '--get-file', '/phoe-os.pnsc', '/out/readback-phoe-os.pnsc', '--stop-after-usb'])


@unittest.skipUnless(os.environ.get('PHOE_CONTAINER_USB_RECOVERY'), 'requires exact restored native inputs')
class RestoredInputTests(unittest.TestCase):
    def setUp(self):
        self.recovery = Path(os.environ['PHOE_CONTAINER_USB_RECOVERY'])
        self.parent = self.recovery / 'ordinary-base/relocated-stock-dismiss-r4/parent-RESULT.json'
        self.build = self.recovery / 'geometry-build-validation-r1/launcher8192/BUILD.json'
        self.binding = self.recovery / 'STANDARD8192-BINDING.json'

    def command(self, directory, phase='container-put', parent=None, build=None, binding=None):
        return [sys.executable, str(ROOT / 'tools/si34_launcher_handoff/prepare_live_run.py'),
                '--phase', phase, '--parent', str(parent or self.parent), '--build', str(build or self.build),
                '--storage-binding', str(binding or self.binding), '--nand-child', str(directory / 'media.child.raw'),
                '--output', str(directory / 'run')]

    def test_actual_stock_parent_and_executor_readonly_revalidation(self):
        for phase in ('container-put', 'container-alias-put'):
          with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp); before = file_pin(read_json(self.parent)['paired_state']['NAND']['path'])
            result = subprocess.run(self.command(d, phase=phase), capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            plan = read_json(d / 'run/PLAN.json'); record = validate_plan(plan)
            self.assertEqual(len(record['stock_endpoint']['code_ranges']), 31)
            self.assertEqual(plan['expected_USB_actions'], 1)
            self.assertEqual(plan['readbacks'], {})
            self.assertFalse(plan['guest_executed'])
            self.assertFalse(plan['experimental_live_transition_possible'])
            self.assertEqual(file_pin(before['path']), before)
            self.assertFalse((d / 'run/EXECUTION.json').exists())

    def test_bad_metadata_and_non_put_parent_rejected_before_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            bad_binding = read_json(self.binding); bad_binding['storage']['sectors'] = 15555
            (d / 'bad-binding.json').write_text(json.dumps(bad_binding))
            bad_build = read_json(self.build); bad_build['identity_hex'] = '0' * 64
            (d / 'bad-build.json').write_text(json.dumps(bad_build))
            bad_ranges = read_json(self.build); bad_ranges['original_function_identity'] = []
            (d / 'bad-ranges.json').write_text(json.dumps(bad_ranges))
            for name, kwargs in [('binding', dict(binding=d / 'bad-binding.json')),
                                 ('build', dict(build=d / 'bad-build.json')),
                                 ('ranges', dict(build=d / 'bad-ranges.json')),
                                 ('parent', dict(phase='container-get'))]:
                with self.subTest(name=name):
                    target = d / name
                    result = subprocess.run(self.command(target, **kwargs), capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(target.exists(), result.stderr)

    def test_actual_os64_snapshot_cannot_supply_stock_endpoint(self):
        endpoint = self.recovery.parent / 'runs/integrated-system-r4/python-50000/segment/RESULT.json'
        if not endpoint.exists():self.skipTest('actual r4 failure endpoint not present')
        with self.assertRaisesRegex(ValueError, 'requires original3.1 code'):
            stock_endpoint(read_json(endpoint), read_json(self.build))

    def test_actual_completed_alias_put_admitted_without_output(self):
        endpoint = self.recovery.parent / 'runs/integrated-standard-r5/container-alias-put/segment/RESULT.json'
        if not endpoint.exists():self.skipTest('completed ordinary alias PUT receipt not present')
        parent = read_json(endpoint)
        invocation = read_json(pinned(parent['invocation'], 1024 * 1024))
        plan = read_json(pinned(parent['plan'], 1024 * 1024))
        self.assertEqual(parent['summary']['usb_actions'][0]['kind'], 'put-file')
        inputs = {k:invocation['inputs'][k] for k in ('model', 'boot1', 'fixed_time', 'candidate', 'payload')}
        inputs['snapshot'] = parent['paired_state']['snapshot']
        actual = prepare('container-alias-get', pinned(plan['inputs']['container_binding'], 1024 * 1024),
                         pinned(plan['build'], 1024 * 1024), endpoint, inputs, dict(seconds=90, events=[]))
        self.assertEqual(actual['accepted_put']['result'], file_pin(endpoint))
        self.assertEqual(actual['remote'], '/phoe-os.pnsc.tns')
        wrong = copy.deepcopy(parent)
        wrong['summary']['usb_actions'][0]['kind'] = 'send-file'
        with self.assertRaisesRegex(ValueError, 'did not finish the exact native USB action'):
            check_put_parent(wrong, invocation, plan, actual)


if __name__ == '__main__':unittest.main()
