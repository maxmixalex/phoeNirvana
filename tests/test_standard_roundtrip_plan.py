"""Host contracts only. Synthetic metadata never becomes execution evidence."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

spec = importlib.util.spec_from_file_location('roundtrip', Path(__file__).resolve().parents[1] / 'tools/plan_standard_roundtrip.py')
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


def ready_fixture():
    return dict(mounts=['A', 'E', 'H', 'J', 'L'], ZIPFS=3, logger_prepared=1,
        logger_backing=0x11700000, logger_created=1, documents_path='/documents/',
        pools=81, pools_consistent=True, gateway=dict(pnsg_ready=1, pnsg_busy=0, pnsg_fault=0, pnsg_closed=0),
        ttbr=0xa4004000, machine_resets=0, scheduler_resets=0)


class ReadinessTests(unittest.TestCase):
    def test_completed_fields_do_not_imply_visual_home(self):
        self.assertIsNone(p.ready(ready_fixture()))

    def test_incomplete_formatter_resources_and_pools_rejected(self):
        for key, value in [('mounts', ['A', 'E', 'H', 'J']), ('ZIPFS', 0), ('logger_prepared', 0),
                ('logger_backing', 0), ('pools', 79), ('pools_consistent', False)]:
            with self.subTest(key=key):
                fields = ready_fixture(); fields[key] = value
                with self.assertRaises(ValueError): p.ready(fields)

    def test_reset_private_address_space_and_busy_rejected(self):
        for key, value in [('machine_resets', 1), ('scheduler_resets', 1), ('ttbr', 0x1153c000)]:
            with self.subTest(key=key):
                fields = ready_fixture(); fields[key] = value
                with self.assertRaises(ValueError): p.ready(fields)
        for key in ('pnsg_ready', 'pnsg_busy', 'pnsg_fault', 'pnsg_closed'):
            fields = ready_fixture(); fields['gateway'][key] ^= 1
            with self.assertRaises(ValueError): p.ready(fields)


class PlanTests(unittest.TestCase):
    binding = dict(prepare_watches=[0x116c3000], restart_watches=[0x10339074], restart_stop=0x116c3100)

    def test_settings_only_one_reviewed_key(self):
        ui = dict(seconds=4, events=[dict(at=1, keys=['5'])], frames=[3])
        p.ui_shape('settings', ui, self.binding)
        for change in (dict(events=[dict(at=1, keys=['delete'])]), dict(events=ui['events'] * 2),
                       dict(get_candidate=True), dict(document_exports=[]), dict(stop_before_pc=0x10000000),
                       dict(seconds=91), dict(frames=[5])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                p.ui_shape('settings', dict(ui, **change), self.binding)

    def test_restart_stop_and_no_input_continuation(self):
        ui = dict(seconds=15, events=[dict(at=1, keys=['enter'])],
            watch_pc=self.binding['prepare_watches'], stop_before_pc=self.binding['restart_stop'])
        p.ui_shape('confirm-return', ui, self.binding)
        for change in (dict(watch_pc=[]), dict(stop_before_pc=0x10000000)):
            with self.assertRaises(ValueError): p.ui_shape('confirm-return', dict(ui, **change), self.binding)
        continuation = dict(seconds=90, events=[], watch_pc=self.binding['restart_watches'])
        p.ui_shape('native-restart', continuation, self.binding)
        with self.assertRaises(ValueError):
            p.ui_shape('native-restart', dict(continuation, events=[dict(at=1, keys=['enter'])]), self.binding)

    def test_warm_observation_watches_mandatory(self):
        ui = dict(seconds=90, events=[dict(at=1, keys=['enter'])],
            watch_pc=[0x114fa180, 0x114fa458, 0x116d4000])
        p.ui_shape('relaunch', ui, self.binding)
        with self.assertRaises(ValueError): p.ui_shape('relaunch', dict(ui, watch_pc=[]), self.binding)

    def test_stock_navigation_is_one_gesture(self):
        p.ui_shape('stock-browse', dict(seconds=4, events=[dict(at=1, keys=['2'])]), self.binding)
        p.ui_shape('stock-select', dict(seconds=4, events=[], touch=[[1, 0, 0, 0, 1], [1.1, 0, 0, 0, 0]]), self.binding)
        for events in ([], [dict(at=1, keys=['delete'])], [dict(at=1, keys=['2']), dict(at=2, keys=['enter'])]):
            with self.assertRaises(ValueError): p.ui_shape('stock-browse', dict(seconds=4, events=events), self.binding)

    def test_frame_review_exact_endpoint_ui_and_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); result = root / 'RESULT.json'; result.write_text('{}')
            (root / 'final.ppm').write_bytes(b'synthetic host fixture, not a real frame')
            snapshot = root / 'final.snp'; snapshot.write_bytes(b'synthetic')
            ui = root / 'UI.json'; ui.write_text('{}')
            parent = dict(paired_state=dict(snapshot=p.pin(snapshot)))
            review = dict(schema='si34-standard-roundtrip-frame-review/1', reviewer='/root',
                result=p.pin(result), snapshot=p.pin(snapshot), frame=p.pin(root / 'final.ppm'),
                state=p.STATES['settings'], requested_UI=p.pin(ui), actual_frame_viewed=True,
                no_unresolved_dialog=True, exact_current_selection_reviewed=True, no_guest_executed_by_review=True)
            path = root / 'REVIEW.json'; path.write_text(json.dumps(review))
            p.review_frame(path, result, parent, 'settings', p.pin(ui))
            for key, value in [('state', 'assumed-Home'), ('actual_frame_viewed', False),
                    ('requested_UI', {}), ('result', {}), ('reviewer', 'inferred')]:
                bad = dict(review); bad[key] = value; path.write_text(json.dumps(bad))
                with self.assertRaises(ValueError): p.review_frame(path, result, parent, 'settings', p.pin(ui))

    def test_chain_does_not_allow_old_or_skipped_steps(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            refs = {}
            for name in ('parent', 'ui', 'review', 'tool'):
                path = root / name; path.write_text('{}'); refs[name] = p.pin(path)
            step = dict(schema='si34-standard-roundtrip-step/1', phase='settings', session={'synthetic': 1},
                parent=refs['parent'], UI=refs['ui'], review=refs['review'], tool=refs['tool'])
            path = root / 'STEP.json'; path.write_text(json.dumps(step))
            plan = dict(source_result=refs['parent'], source_plan=refs['ui'], UI={})
            p.chain('return-dialog', root / 'new-result', plan, path, step['session'])
            for phase, change in [('confirm-return', {}), ('return-dialog', dict(source_result={})),
                                  ('return-dialog', dict(source_plan={}))]:
                with self.assertRaises(ValueError): p.chain(phase, root / 'new-result', dict(plan, **change), path, step['session'])


class IntegrityTests(unittest.TestCase):
    def fixture(self):
        before = [dict(path='A:\\phoe-os.pnsc', bytes=16799744, attr=0, sha256='old'),
            dict(path='A:\\old-backup.pnsc', bytes=31879168, attr=0, sha256='keep'),
            dict(path='A:\\documents\\user.tns', bytes=12, attr=0, sha256='user'),
            dict(path='A:\\documents\\payload.pncz.tns', bytes=30, attr=0, sha256='old-payload'),
            dict(path='A:\\documents\\si34-live-v2.tns', bytes=31, attr=0, sha256='old-launcher')]
        after = copy.deepcopy(before); after[0]['sha256'] = 'changed-canonical'
        after[3].update(bytes=40, sha256='r6-payload'); after[4].update(bytes=41, sha256='r6-launcher')
        build = dict(paired_payload=dict(bytes=40, sha256='r6-payload'),
            artifacts=[dict(path='/test/launcher-live-vfs-experimental.tns', bytes=41, sha256='r6-launcher')])
        return before, after, build

    def test_known_exact_uploads_and_canonical_write_are_separate(self):
        report = p.expected_files(*self.fixture())
        self.assertTrue(report['preupload_baseline_is_not_a_measured_postupload_inventory'])
        self.assertTrue(report['all_user_and_other_outer_files_unchanged'])

    def test_user_backup_upload_or_os_file_change_stops(self):
        for index in (1, 2, 3, 4):
            before, after, build = self.fixture(); after[index]['sha256'] = 'unexpected'
            with self.assertRaises(ValueError): p.expected_files(before, after, build)
        before, after, build = self.fixture(); after.append(dict(path='A:\\new-os-file', bytes=1, attr=0, sha256='x'))
        with self.assertRaises(ValueError): p.expected_files(before, after, build)

    def test_container_resize_or_removal_stops(self):
        before, after, build = self.fixture(); after[0]['bytes'] -= 2048
        with self.assertRaises(ValueError): p.expected_files(before, after, build)
        before, after, build = self.fixture(); del after[0]
        with self.assertRaises(ValueError): p.expected_files(before, after, build)

    def test_backup_must_exist_even_if_both_inventory_maps_agree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            refs = {}
            for name, content in [('promoter', dict(backup_native_path='/old-backup.pnsc',
                    expected_old_container=dict(bytes=31879168, sha256='keep'))),
                    ('before', {}), ('endpoint', {})]:
                path = root / name; path.write_text(json.dumps(content)); refs[name] = p.pin(path)
            completion = root / 'completion'; completion.write_text(json.dumps(dict(inputs=dict(
                after_inventory=refs['before'], final_result=refs['endpoint'], promoter=refs['promoter']))))
            before, after, build = self.fixture()
            build_path = root / 'build'; build_path.write_text(json.dumps(build))
            value = dict(installation_completion=p.pin(completion), build=p.pin(build_path), first_upload={}, revision={})
            loaded = dict(report_si34_return_inventory=SimpleNamespace(inventory=lambda source, endpoint:
                (before if Path(source).name == 'before' else after, {})))
            result = p.file_integrity(root / 'after', root / 'selected', value, loaded)
            self.assertTrue(result['original_backup_retained_byte_exact'])
            del before[1]; del after[1]
            with self.assertRaisesRegex(ValueError, 'original backup'):
                p.file_integrity(root / 'after', root / 'selected', value, loaded)


@unittest.skipUnless(os.environ.get('SI34_ROUNDTRIP_WORKSPACE'), 'private exact r6 fixture')
class ActualR6Tests(unittest.TestCase):
    def test_exact_8192_outer_binding_and_actual_boot_r2_not_ready(self):
        root = Path(os.environ['SI34_ROUNDTRIP_WORKSPACE'])
        parent = root / 'runs/integrated-standard-r6/installed-standard-boot-r2/segment/RESULT.json'
        value = p.session(root / 'builds/integrated-standard-r6/launcher/BUILD.json', parent)
        loaded = p.modules(value['tool_tree']['root'])
        actual, _ = p.parent_contract(parent, value, loaded)
        fields = p.home_fields(actual, value, loaded)
        self.assertTrue(value['final_runtime_outer_prefix_binding_verified'])
        self.assertEqual(fields['documents_path'], '')
        self.assertNotIn('L', fields['mounts'])
        with self.assertRaises(ValueError): p.ready(fields)
        self.assertFalse(value['Home_qualified'])
        # The real language-dialog endpoint has a path string and completed
        # mount prerequisites. Neither is a visual Home or filesystem test.
        language = json.loads((root / 'runs/integrated-standard-r6/installed-standard-boot-r3/segment/RESULT.json').read_text())
        fields = p.home_fields(language, value, loaded)
        self.assertEqual(fields['documents_path'], '/documents/')
        self.assertTrue(fields['documents_path_is_not_a_file_service_completion_flag'])
        p.ready(fields)


if __name__ == '__main__': unittest.main()
