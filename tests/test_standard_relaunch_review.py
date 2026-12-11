"""Host fixtures only: no model, ordinary planner, NAND or snapshot copy."""
import copy
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import validate_standard_relaunch as v
import run_standard_relaunch as r


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n')
    return path


@contextmanager
def fixture():
    """Use the real frozen STEP builder, UI rules, frame and ancestry checks.

    Only expensive actual session/stock/native inventory readers are mocked.
    Every file/media/frame here is a tiny labeled host fixture.
    """
    module, monitor = v.frozen()
    old = sys.modules['si34_standard_return_context'].frozen()
    with tempfile.TemporaryDirectory(prefix='relaunch-host-') as directory, ExitStack() as stack:
        d = Path(directory)
        paths = {name: write(d / (name + '.json'), {}) for name in v.NAMES}
        snapshot = d / 'snapshot'; snapshot.write_bytes(b'host snapshot fixture')
        media = d / 'media'; media.write_bytes(b'host media fixture'); media.chmod(0o444)
        frame = d / 'final.ppm'; frame.write_bytes(b'host frame fixture')
        endpoint = dict(paired_state=dict(snapshot=v.pin(snapshot), NAND=v.pin(media)))
        write(paths['parent'], endpoint)
        prior_parent = write(d / 'prior-parent.json', {})
        prior_UI = write(d / 'prior-UI.json', dict(seconds=4, events=[dict(at=1, keys=['down'])]))
        prior_review = write(d / 'prior-review.json', {})
        previous = dict(schema='si34-standard-roundtrip-step/1', phase='stock-select',
                        session=v.pin(paths['session']), parent=v.pin(prior_parent), UI=v.pin(prior_UI),
                        review=v.pin(prior_review), tool=v.pin(old.__file__), evidence=dict(boot=v.pin(paths['boot'])))
        write(paths['previous'], previous)
        ui = dict(seconds=4, events=[dict(at=1, keys=['enter'])], frames=[4],
                  watch_pc=[0x114fa180, 0x114fa458, 0x116d4000])
        write(paths['ui'], ui)
        visual = dict(schema='si34-standard-roundtrip-frame-review/1', reviewer='/root',
                      result=v.pin(paths['parent']), snapshot=endpoint['paired_state']['snapshot'],
                      frame=v.pin(frame), state=old.STATES['relaunch'], requested_UI=v.pin(paths['ui']),
                      actual_frame_viewed=True, no_unresolved_dialog=True,
                      exact_current_selection_reviewed=True, no_guest_executed_by_review=True)
        write(paths['review'], visual)
        # Existing helper paths are part of the fixture record, not executed.
        session = {k: v.pin(d / (k + '.json')) for k in ('session',)}
        for k in ('planner', 'executor', 'build', 'installation_completion', 'revision'):
            session[k] = v.pin(write(d / ('fake-' + k), {}))
        session['model_evidence'] = {k: v.pin(write(d / k, {})) for k in
                                     ('model_build', 'encoding_tests', 'source_comparison')}
        ctx = (old, session, {'run_si2_ui_step': SimpleNamespace(compile_plan=lambda value: [])})
        parent_plan = dict(source_result=previous['parent'], source_plan=previous['UI'], UI=v.read(prior_UI))
        stack.enter_context(patch.object(module, 'context', return_value=ctx))
        stack.enter_context(patch.object(module, 'current_stock', return_value=(endpoint, parent_plan, {'host_fixture': True})))
        stack.enter_context(patch.object(module, 'integrity', return_value={'host_fixture': True}))
        stack.enter_context(patch.object(module, 'recheck_context'))
        output = d / 'step'
        module.prepare(*(paths[n] for n in v.NAMES), output, d / 'future')
        yield SimpleNamespace(root=d, step=output / 'STEP.json', value=v.read(output / 'STEP.json'),
                              module=module, monitor=monitor, paths=paths, old=old,
                              ctx=ctx, endpoint=endpoint, parent_plan=parent_plan)


class BindingTests(unittest.TestCase):
    def test_positive_complete_reconstruction_uses_actual_frozen_builder(self):
        with fixture() as f:
            self.assertEqual(v.validate_step(f.step, require_unused=True), f.value)
            self.assertFalse((f.root / 'future').exists())

    def test_reject_legacy_schema(self):
        with fixture() as f:
            bad=copy.deepcopy(f.value); bad['schema']='si34-standard-roundtrip-step/1'; write(f.step,bad)
            with self.assertRaisesRegex(ValueError,'new relaunch STEP'): v.validate_step(f.step)

    def test_record_changes_do_not_become_authoritative(self):
        mutations = [lambda x:x['prepare_argv'].extend(['--entry','1']),
                     lambda x:x['execute_argv'].__setitem__(1,'/bin/true'),
                     lambda x:x.__setitem__('automatic_next_step_allowed',True),
                     lambda x:x.__setitem__('automatic_next_step_allowed',0),
                     lambda x:x['evidence'].__setitem__('outer_integrity',{}),
                     lambda x:x.__setitem__('unknown_field',True),
                     lambda x:x['sources'].pop(),
                     lambda x:x['parent_pair']['NAND'].__setitem__('sha256','0'*64)]
        for mutate in mutations:
            with self.subTest(mutate=mutate), fixture() as f:
                bad=copy.deepcopy(f.value); mutate(bad); write(f.step,bad)
                with self.assertRaisesRegex(ValueError,'complete frozen host reconstruction'): v.validate_step(f.step)

    def test_missing_input_role(self):
        with fixture() as f:
            bad=copy.deepcopy(f.value); del bad['input_pins']['inventory_result']; write(f.step,bad)
            with self.assertRaisesRegex(ValueError,'eight-input'): v.validate_step(f.step)

    def test_changed_input_pin(self):
        with fixture() as f:
            write(f.paths['inventory_result'], {'changed':True})
            with self.assertRaisesRegex(ValueError,'input pin'): v.validate_step(f.step)

    def test_existing_future_rejected_for_execution_but_host_review_allowed(self):
        with fixture() as f:
            (f.root/'future').mkdir()
            with self.assertRaisesRegex(ValueError,'unused future'): v.validate_step(f.step,require_unused=True)
            self.assertEqual(v.validate_step(f.step),f.value)

    def test_wrong_loaded_module_rejected(self):
        name='plan_standard_relaunch'
        with patch.dict(sys.modules,{name:SimpleNamespace(__file__='/wrong/plan_standard_relaunch.py')}):
            with self.assertRaisesRegex(ValueError,'already-loaded'):v.frozen()

    def test_frozen_previous_schema_cannot_be_new_schema(self):
        with fixture() as f:
            prev=v.read(f.paths['previous']);prev['schema']=v.SCHEMA;write(f.paths['previous'],prev)
            with self.assertRaisesRegex(ValueError,'preceding reviewed step'):
                f.module.prepare(*(f.paths[n]for n in v.NAMES),f.root/'bad',f.root/'bad-future')

    def test_frozen_frame_and_UI_reject_unreviewed_changes(self):
        for role in ('frame','ui'):
            with fixture() as f:
                if role=='frame':(f.root/'final.ppm').write_bytes(b'changed frame')
                else:write(f.paths['ui'],dict(seconds=4,events=[dict(at=1,keys=['esc'])]))
                with self.assertRaises(ValueError):
                    f.module.prepare(*(f.paths[n]for n in v.NAMES),f.root/'bad',f.root/'bad-future')

    def test_mutation_during_inventory_is_rejected_before_publish(self):
        with fixture() as f:
            def changing(*args):write(f.paths['ui'],{'changed':True});return {}
            with patch.object(f.module,'integrity',side_effect=changing):
                with self.assertRaisesRegex(ValueError,'inputs/source changed'):v.validate_step(f.step)

    def test_exact_root_review_and_changed_frame(self):
        with fixture() as f:
            review=dict(schema='si34-standard-return-relaunch-root-review/1',reviewer='/root',
                        step=v.pin(f.step),runner_sources=v.sources(),parent=f.value['parent'],
                        snapshot=f.endpoint['paired_state']['snapshot'],frame=v.pin(f.root/'final.ppm'),UI=f.value['UI'],
                        actual_frame_viewed=True,exact_Launcher_selection_reviewed=True,
                        approve_one_prepare_then_one_UI_segment=True,automatic_next_step=False,
                        new_STEP_schema_explicitly_reviewed=True,physical_execution=False)
            path=write(f.root/'execution-review.json',review)
            self.assertEqual(v.root_review(path,f.step,f.value),v.pin(path))
            for key,value in [('automatic_next_step',True),('physical_execution',True),
                              ('actual_frame_viewed',False),('actual_frame_viewed',1),
                              ('new_STEP_schema_explicitly_reviewed',False)]:
                bad=dict(review);bad[key]=value;write(path,bad)
                with self.assertRaisesRegex(ValueError,'root execution review'):v.root_review(path,f.step,f.value)
            write(path,review);(f.root/'final.ppm').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'root execution review'):v.root_review(path,f.step,f.value)


class ProcessTests(unittest.TestCase):
    def test_frozen_actual_native_Popen_inherits_group(self):
        session=v.read(v.WORK/'recovery/standard-r6-roundtrip-plan-r1/SESSION.json')
        report=r.inherited_native_group(session['executor'])
        self.assertEqual(report['Popen_line'],161);self.assertFalse(report['new_session'])

    def test_new_session_or_spawn_shape_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'fake.py'
            for code in ('p=subprocess.Popen(argv,env=env,stdout=out,stderr=err,start_new_session=True)',
                         'p=subprocess.Popen(argv,env=env,stdout=out,stderr=err,preexec_fn=setsid)',
                         'p=subprocess.Popen(other,env=env,stdout=out,stderr=err)',
                         'pass'):
                p.write_text(code)
                with self.assertRaises(ValueError):r.inherited_native_group(v.pin(p))

    def command(self,**changes):
        calls=[]
        class Fake:
            pid=999999999
            def poll(self):return 0
            def wait(self,timeout=None):return 0
        _,monitor=v.frozen()
        with tempfile.TemporaryDirectory() as d,ExitStack() as stack:
            stack.enter_context(patch.object(r.subprocess,'Popen',return_value=Fake()))
            stack.enter_context(patch.object(monitor,'group_rss',side_effect=changes.get('rss',lambda p:1000)))
            stack.enter_context(patch.object(r.shutil,'disk_usage',side_effect=changes.get('disk',lambda p:SimpleNamespace(free=2000*1024**2))))
            stack.enter_context(patch.object(monitor,'stop_group',side_effect=lambda p:calls.append(p.pid)))
            try:return r.command(['NOT EXECUTED'],'prepare_argv',Path(d),monitor),calls
            finally:self.assertEqual(calls,[999999999])

    def test_leader_exit_still_cleans_group(self):
        row,calls=self.command();self.assertEqual(row['returncode'],0)
        self.assertTrue(row['whole_process_group_cleanup_completed'])

    def test_monitor_exception_always_cleans_group(self):
        for error in (OSError('stat failure'),KeyboardInterrupt('interrupted')):
            def fail(p):raise error
            with self.assertRaises(type(error)):self.command(rss=fail)

    def test_resource_failures_still_cleanup(self):
        row,_=self.command(rss=lambda p:769*1024);self.assertEqual(row['forced_stop'],'process group RSS bound')
        row,_=self.command(disk=lambda p:SimpleNamespace(free=1049*1024**2));self.assertEqual(row['forced_stop'],'remaining disk bound')

    def test_final_host_timeout_does_not_claim_success(self):
        with patch.object(r,'HOST_COMMAND_SECONDS',-1):
            with self.assertRaisesRegex(ValueError,'final wall bound'):self.command()

    def test_cleanup_failure_is_not_success(self):
        _,monitor=v.frozen()
        class Fake:
            pid=999999999
            def poll(self):return 0
            def wait(self,timeout=None):return 0
        with tempfile.TemporaryDirectory()as d,patch.object(r.subprocess,'Popen',return_value=Fake()),\
             patch.object(monitor,'group_rss',return_value=1),\
             patch.object(r.shutil,'disk_usage',return_value=SimpleNamespace(free=2000*1024**2)),\
             patch.object(monitor,'stop_group',side_effect=RuntimeError('cleanup failed')):
            with self.assertRaisesRegex(RuntimeError,'cleanup failed'):
                r.command(['NOT EXECUTED'],'prepare_argv',Path(d),monitor)

    def test_two_commands_only_and_prepare_failure_stops(self):
        for failed in (False,True):
            with fixture() as f,ExitStack() as stack:
                review=write(f.root/'run-review.json',{})
                stack.enter_context(patch.object(r,'validate_step',return_value=f.value))
                stack.enter_context(patch.object(r,'root_review',return_value=v.pin(review)))
                stack.enter_context(patch.object(r,'inherited_native_group',return_value={'fixture':True}))
                stack.enter_context(patch.object(r.shutil,'disk_usage',return_value=SimpleNamespace(free=2000*1024**2)))
                # Session executor must be present even for a mocked group proof.
                write(f.paths['session'],{'executor':v.pin(f.root/'fake-executor')})
                f.value['session']=v.pin(f.paths['session'])
                stack.enter_context(patch.object(r,'prepared',return_value={'host_fixture_plan':True}))
                stack.enter_context(patch.object(r,'completed',return_value={'host_fixture_result':True}))
                stack.enter_context(patch.object(r,'final_pins'))
                calls=[]
                def command(argv,role,out,monitor):
                    calls.append(role);return dict(role=role,returncode=int(failed),forced_stop=None)
                stack.enter_context(patch.object(r,'command',side_effect=command))
                if failed:
                    with self.assertRaisesRegex(ValueError,'did not complete'):r.run(f.step,review,f.root/'runner')
                else:r.run(f.step,review,f.root/'runner')
                self.assertEqual(calls,['prepare_argv']if failed else['prepare_argv','execute_argv'])
                result=v.read(f.root/'runner/RESULT.json')
                self.assertEqual(result['status'],'failed'if failed else'completed')
                self.assertFalse(result['automatic_next_step'])
                with self.assertRaisesRegex(ValueError,'exclusive separate'):r.run(f.step,review,f.root/'runner')

    def test_final_reader_mutations_fail_before_success_publication(self):
        for target in ('step','review','source','frozen_source','input','plan','result'):
            with self.subTest(target=target),tempfile.TemporaryDirectory()as temporary,ExitStack()as stack:
                d=Path(temporary)
                paths={name:write(d/(name+'.json'),{})for name in ('step','review','source','frozen_source','input','plan','result')}
                refs={name:v.pin(path)for name,path in paths.items()}
                bound=dict(step=refs['step'],review=refs['review'],sources=[refs['source']],frozen_sources=[refs['frozen_source']])
                value=dict(input_pins=dict(input=refs['input']))
                stack.enter_context(patch.object(r,'sources',side_effect=lambda:[v.pin(paths['source'])]))
                stack.enter_context(patch.object(r,'frozen_pins',side_effect=lambda:[v.pin(paths['frozen_source'])]))
                stack.enter_context(patch.object(r,'root_review',side_effect=lambda *a:v.pin(paths['review'])))
                r.final_pins(bound,paths['step'],paths['review'],value,refs['plan'],refs['result'])
                write(paths[target],{'changed_during_completed':True})
                with self.assertRaises(ValueError):
                    r.final_pins(bound,paths['step'],paths['review'],value,refs['plan'],refs['result'])


class PreparedPlanTests(unittest.TestCase):
    @contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory(prefix='prepared-host-')as temporary:
            d=Path(temporary);future=d/'future';segment=future/'segment';segment.mkdir(parents=True)
            parent=d/'parent.raw';parent.write_bytes(b'tiny host data');parent.chmod(0o444)
            child=future/'media.child.raw';child.write_bytes(parent.read_bytes());child.chmod(0o444)
            snap=d/'parent.snp';snap.write_bytes(b'tiny host snapshot')
            ui=write(d/'UI.json',dict(seconds=4,events=[dict(at=1,keys=['enter'])]))
            session=write(d/'SESSION.json',{})
            value=dict(future_run_output=str(future),session=v.pin(session),parent={'fake_parent':True},UI=v.pin(ui),
                       parent_pair=dict(NAND=v.pin(parent),snapshot=v.pin(snap)))
            profile=dict(build={'fake_build':True},planner={'fake_planner':True},executor={'fake_executor':True})
            plan=dict(source_result=value['parent'],source_plan=value['UI'],UI=v.read(ui),build=profile['build'],
                      run_directory=str(segment),expected_task_child=v.pin(child),inputs=dict(snapshot=v.pin(snap)),
                      phase='ui',planner=profile['planner'],ordinary_input_validator=profile['executor'],
                      expected_USB_actions=0,document_exports=[],readbacks={},NAND_relocation=dict(
                          source=v.pin(parent),target=v.pin(child),snapshot_unchanged=v.pin(snap),source_unchanged=True,
                          independent_inode=True,host_copy_only=True,guest_state_or_flags_changed=False))
            path=write(segment/'PLAN.json',plan)
            module=SimpleNamespace(context=lambda p:(None,profile,{'installed_launcher':SimpleNamespace(validate_plan=lambda p:None)}),
                                   recheck_context=lambda c:None)
            yield SimpleNamespace(value=value,plan=plan,path=path,child=child,parent=parent,module=module)

    def test_exact_tiny_independent_child(self):
        with self.fixture()as f:self.assertEqual(r.prepared(f.value,f.module),v.pin(f.path))

    def test_wrong_parent_UI_model_and_output_roles(self):
        for key,bad in [('source_result',{}),('source_plan',{}),('expected_USB_actions',1),
                        ('document_exports',[{}]),('ordinary_input_validator',{}),('run_directory','/wrong')]:
            with self.subTest(key=key),self.fixture()as f:
                changed=copy.deepcopy(f.plan);changed[key]=bad;write(f.path,changed)
                with self.assertRaisesRegex(ValueError,'bound to this new STEP'):r.prepared(f.value,f.module)

    def test_hardlinked_child_refused_even_with_equal_bytes(self):
        with self.fixture()as f:
            f.child.unlink();os.link(f.parent,f.child)
            with self.assertRaisesRegex(ValueError,'independent readonly child'):r.prepared(f.value,f.module)

    def test_writable_child_refused(self):
        with self.fixture()as f:
            f.child.chmod(0o600)
            with self.assertRaisesRegex(ValueError,'independent readonly child'):r.prepared(f.value,f.module)

    def test_relocation_snapshot_or_injection_flags_refused(self):
        for key,bad in [('snapshot_unchanged',{}),('guest_state_or_flags_changed',True),('source',{})]:
            with self.subTest(key=key),self.fixture()as f:
                changed=copy.deepcopy(f.plan);changed['NAND_relocation'][key]=bad;write(f.path,changed)
                with self.assertRaisesRegex(ValueError,'exact independent parent copy'):r.prepared(f.value,f.module)


if __name__=='__main__':unittest.main()
