#!/usr/bin/env python3
"""Cold-source policy boundaries with synthetic metadata; no model executes."""
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import si34_capacity_cold_product_v1 as cold_product
import run_si34_capacity_cold_product_v1 as runner


def pinned(path, size=1, char='a'):
    return dict(path=path, bytes=size, sha256=char * 64)


def ready():
    return dict(usb_protocol='navnet', usb_actions=[], usb_host_packet_queue=0,
        usb_host=dict(connected=False, sending=False, state=0, pending_actions=0),
        usbmode=[dict(base=0xb0000000, value=2, known=True), dict(base=0xb4000000, value=0, known=True)],
        usb_pmu=dict(controllers=[dict(base=0xb0000000, missing_mask=0, power_requested=True,
                    ready=True, core_enabled=True, bus_enabled=True), dict(base=0xb4000000, missing_mask=7)]),
        usb_device=dict(otg_status=0x0f20))


def fixtures():
    sources = {role: pinned('/unit/' + role) for role in ('binary', 'boot1', 'fixed_time')}
    origin = dict(qualified_NAND=pinned('/unit/seed/media.raw', 138412032), original_input_pins=sources)
    cold = dict(schema='si34-wfi-stock-segment/1', inputs=dict(sources, nand=origin['qualified_NAND']),
        plan=pinned('/unit/cold/PLAN.json'), paired_state=dict(snapshot=pinned('/unit/cold/final.snp'),
        media=pinned('/unit/cold/media.raw', 138412032)), summary=ready())
    plan = dict(cold_boot1=True, CPU_only_reset=None, ordinary_USB_actions=None,
        ordinary_key_events=[], ordinary_touch_events=[], ordinary_VBUS_events=[])
    plan['argv'] = cold_product.argv_for(cold['inputs'], '/unit/cold', 60, 600, 8000000000, cold=True)
    plan['environment'] = cold_product.environment_for(cold['inputs'], '/unit/cold')
    cold_pin = pinned('/unit/cold/RESULT.json')
    attached = dict(schema='si34-wfi-stock-segment/3', inputs=dict(sources, parent=cold_pin,
        snapshot=cold['paired_state']['snapshot'], nand=cold['paired_state']['media']),
        plan=pinned('/unit/attach/PLAN.json'), host_usb_protocol='native', summary=ready())
    attach_plan = dict(cold_boot1=False, CPU_only_reset=None, ordinary_USB_actions=None, USB_contract=None,
        ordinary_key_events=[], ordinary_touch_events=[], ordinary_VBUS_events=[[500000, 1]], host_usb_protocol='native')
    attach_plan['argv'] = cold_product.argv_for(attached['inputs'], '/unit/attach', 2, 60, 8000000000, attach=True)
    attach_plan['environment'] = cold_product.environment_for(attached['inputs'], '/unit/attach')
    attached['summary'].update(stop_reason='guest-time-limit', usb_vbus_profile='cm-b-device-vbus/1',
        usb_vbus_events_complete=True, usb_vbus_events=[dict(requested_ns=500000000, applied_ns=500000000,
        attempted=True, present=True, controller=0, known_modes=3, mode=2, missing_gates=0,
        status=0, guest_state_directly_written=False)])
    return origin, cold, plan, cold_pin, attached, attach_plan


class ColdProductTests(unittest.TestCase):
    def test_original_fixed_product_budget_is_not_enlarged(self):
        from si34_fixed_product_usb import execution_budget, USB_SCHEMA
        budget = execution_budget(dict(schema=USB_SCHEMA))
        self.assertEqual(budget, dict(guest_seconds=120, instructions=12000000000, wall_seconds=600,
            rss_mib=768, nand_audit_bytes=256 << 20, minimum_free_mib=1536, disk_floor_mib=1050,
            minimum_mem_available_mib=1536, runtime_mem_floor_mib=256, nand_audit_max_sites=65536))
        for kwargs in (dict(seconds=121), dict(wall_seconds=601), dict(rss_mib=769)):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                execution_budget(dict(schema=USB_SCHEMA), **kwargs)

    def test_cold_requires_exact_qualified_source_and_no_snapshot_or_ui(self):
        origin, cold, plan, *_ = fixtures()
        cold_product.cold_policy(cold, plan, origin)
        cases = []
        for field, value in (('cold_boot1', False), ('CPU_only_reset', 'idle'),
                             ('ordinary_USB_actions', {}), ('ordinary_key_events', [[1, 0, 1, 1]]),
                             ('ordinary_touch_events', [[1, .5, .5, 1, 1]]), ('ordinary_VBUS_events', [[1, 1]])):
            changed = copy.deepcopy(plan); changed[field] = value
            cases.append((cold, changed))
        for role in ('parent', 'snapshot'):
            changed = copy.deepcopy(cold); changed['inputs'][role] = pinned('/unit/old/' + role)
            cases.append((changed, plan))
        changed = copy.deepcopy(cold); changed['inputs']['nand']['sha256'] = 'b' * 64
        cases.append((changed, plan))
        for role in ('binary', 'boot1', 'fixed_time'):
            changed = copy.deepcopy(cold); changed['inputs'][role]['path'] += '-other'
            cases.append((changed, plan))
        for index, (result, candidate_plan) in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(ValueError):
                cold_product.cold_policy(result, candidate_plan, origin)

    def test_cold_argv_cannot_hide_redirect_injection_or_different_budget(self):
        origin, cold, plan, *_ = fixtures()
        for extra in (['--snapshot-in', '/unit/old.snp'], ['--entry', '0x10000000'],
                      ['--load', '/unit/payload'], ['--send-file', '/unit/os', '/os.tnc'],
                      ['--sample-at-us', '1000000'], ['--key-at-us', '1', '0', '1', '1']):
            changed = copy.deepcopy(plan); changed['argv'] += extra
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                cold_product.cold_policy(cold, changed, origin)
        for option, value in (('--max-instructions', '12000000000'), ('--max-guest-us', '121000000'),
                              ('--max-wall-seconds', '601'), ('--io-trace-limit', '1')):
            changed = copy.deepcopy(plan)
            changed['argv'][changed['argv'].index(option) + 1] = value
            with self.subTest(option=option), self.assertRaises(ValueError):
                cold_product.cold_policy(cold, changed, origin)
        for key, value in (('LD_PRELOAD', '/unit/other-clock.so'), ('PN_SI34_ACTION', 'cpu-only'),
                           ('PN_AUDIT_SNAPSHOT_FLASH', '/unit/other-media.raw')):
            changed = copy.deepcopy(plan); changed['environment'][key] = value
            with self.subTest(environment=key), self.assertRaises(ValueError):
                cold_product.cold_policy(cold, changed, origin)

    def test_only_one_direct_exact_attach_can_follow_the_real_cold_parent(self):
        _, cold, _, cold_pin, attached, plan = fixtures()
        cold_product.attach_policy(attached, plan, cold_pin, cold)
        for status in (0, 1):
            changed = copy.deepcopy(attached); changed['summary']['usb_vbus_events'][0]['status'] = status
            cold_product.attach_policy(changed, plan, cold_pin, cold)
        result_cases, plan_cases = [], []
        for role in ('parent', 'snapshot', 'nand', 'binary'):
            changed = copy.deepcopy(attached); changed['inputs'][role]['path'] += '-other'
            result_cases.append(changed)
        for key, value in (('status', 2), ('status', True), ('attempted', False), ('present', False),
                           ('requested_ns', 499999999), ('applied_ns', 510000001), ('missing_gates', 1),
                           ('controller', 1), ('mode', 3), ('known_modes', 1), ('guest_state_directly_written', True)):
            changed = copy.deepcopy(attached); changed['summary']['usb_vbus_events'][0][key] = value
            result_cases.append(changed)
        changed = copy.deepcopy(attached); changed['summary']['usb_vbus_events'] *= 2
        result_cases.append(changed)
        for key, value in (('ordinary_VBUS_events', [[500000, 1], [600000, 1]]),
                           ('ordinary_VBUS_events', [[400000, 1]]), ('ordinary_USB_actions', {}),
                           ('ordinary_key_events', [[1, 0, 1, 1]]), ('CPU_only_reset', 'idle')):
            changed = copy.deepcopy(plan); changed[key] = value
            plan_cases.append(changed)
        changed = copy.deepcopy(plan); changed['argv'] += ['--sample-at-us', '1000000']
        plan_cases.append(changed)
        for key, value in (('LD_PRELOAD', '/unit/other-clock.so'), ('PN_SI34_ACTION', 'cpu-only'),
                           ('PN_AUDIT_SNAPSHOT_FLASH', '/unit/other-media.raw')):
            changed = copy.deepcopy(plan); changed['environment'][key] = value
            plan_cases.append(changed)
        for index, result in enumerate(result_cases):
            with self.subTest(result_case=index), self.assertRaises(ValueError):
                cold_product.attach_policy(result, plan, cold_pin, cold)
        for index, candidate_plan in enumerate(plan_cases):
            with self.subTest(plan_case=index), self.assertRaises(ValueError):
                cold_product.attach_policy(attached, candidate_plan, cold_pin, cold)

    def test_actual_usb_readiness_not_cold_boot_label_controls_admission(self):
        baseline = ready()
        cold_product.native_ready(baseline)
        cases = []
        for key, value in (('connected', True), ('sending', True), ('state', 1), ('pending_actions', 1)):
            changed = copy.deepcopy(baseline); changed['usb_host'][key] = value
            cases.append(changed)
        for key, value in (('usb_protocol', 'nnse'), ('usb_actions', [dict(kind='get-file')]),
                           ('usb_host_packet_queue', 1)):
            changed = copy.deepcopy(baseline); changed[key] = value
            cases.append(changed)
        changed = copy.deepcopy(baseline); changed['usb_device']['otg_status'] = 0x1120
        cases.append(changed)
        changed = copy.deepcopy(baseline); changed['usbmode'][0]['known'] = False
        cases.append(changed)
        changed = copy.deepcopy(baseline); changed['usbmode'][1]['value'] = 2
        cases.append(changed)
        changed = copy.deepcopy(baseline); changed['usb_pmu']['controllers'][0]['missing_mask'] = 1
        cases.append(changed)
        for index, value in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(ValueError):
                cold_product.native_ready(value)

    def test_request_has_no_arbitrary_action_model_or_budget_fields(self):
        request = dict(schema=cold_product.REQUEST_SCHEMA, geometry_receipt={}, parent={}, product={})
        cold_product.request_shape(request)
        for key in ('send', 'get', 'model', 'nand', 'snapshot', 'seconds', 'instructions', 'wall_seconds', 'rss_mib'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                cold_product.request_shape(dict(request, **{key: 'override'}))
        with self.assertRaises(ValueError):
            cold_product.request_shape(dict(request, schema='si34-wfi-stock-segment/5'))

    def test_host_observer_failure_reaps_owned_process_without_reading_inputs(self):
        class FakeProcess:
            pid = -999999

            def __init__(self, ignores_term):
                self.ignores_term, self.returncode = ignores_term, None
                self.terminated, self.killed, self.waited = False, False, 0

            def poll(self):
                return self.returncode

            def terminate(self):
                self.terminated = True
                if not self.ignores_term:
                    self.returncode = -15

            def kill(self):
                self.killed, self.returncode = True, -9

            def wait(self, timeout=None):
                self.waited += 1
                if self.returncode is None:
                    raise subprocess.TimeoutExpired('fake-owned-process', timeout)
                return self.returncode

        for ignores_term in (False, True):
            with self.subTest(ignores_term=ignores_term), tempfile.TemporaryDirectory() as folder:
                process, output = FakeProcess(ignores_term), Path(folder)
                with mock.patch.object(runner, 'mem_available', side_effect=OSError('host status unavailable')):
                    returncode, peak, forced = runner.monitor_process(
                        process, output, {}, {}, 5, io.StringIO(), time.monotonic())
                self.assertTrue(process.terminated)
                self.assertEqual(process.killed, ignores_term)
                self.assertGreater(process.waited, 0)
                self.assertIsNotNone(process.poll())
                self.assertIn('OSError', forced)
                failure = json.loads((output / 'HOST-MONITOR-FAILURE.json').read_text())
                self.assertEqual(failure['returncode'], returncode)
                self.assertTrue(failure['owned_process_reaped'])
                self.assertFalse(failure['cold_boot1_NAND_input_qualified'])
                self.assertFalse(failure['snapshot_execution_resume_permitted'])


if __name__ == '__main__':
    unittest.main()
