#!/usr/bin/env python3
"""Validate r6 application plan identities without prepare, copy, model or guest execution."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
sys.dont_write_bytecode = True
BUILD_SHA = '03c24ba2c2eeb9c6e8eff9596cce366f5b560f8cee0ed3d36ec5e7fe66585662'
REVISION_SHA = 'f835d62e42a3a2c8c574af3584772be6e0dd094677b021f62fa26a6c1bbc38a0'
COMMIT = '59eabac7f8d9b5081f3fcd257a24947be706f43e'
WRAPPER_SHA = '0301451a80034625a9c4cd7bdcd05150a3df9b27ab7e007aa41e0af6e87a7659'

def check(value, message):
    if not value:
        raise ValueError(message)

def pin(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())

def read_spec(spec):
    check(pin(spec['path']) == spec, 'file pin differs: ' + spec['path'])
    return json.loads(Path(spec['path']).read_text())

def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def validate(binding):
    check(binding['schema'] == 'si34-standard-r6-application-binding/1', 'schema')
    check(binding['build']['sha256'] == BUILD_SHA, 'r6 BUILD identity')
    check(binding['runtime_revision']['sha256'] == REVISION_SHA, 'r6 revision identity')
    check(binding['execution']['commit'] == COMMIT, 'frozen execution commit')
    check(binding['execution']['wrapper']['sha256'] == WRAPPER_SHA, 'wrapper identity')
    check(binding['status'] == 'host_binding_only_waiting_for_actual_Home', 'host-only status')
    for key in ('automatic_chained_execution', 'Full_results_inherited', 'Standard_application_qualified',
                'independent_Problem_qualified', 'guest_executed', 'new_NAND_created', 'hardware_execution'):
        check(binding[key] is False, 'unearned qualification/execution: ' + key)
    home = binding['actual_Home']
    check(home == dict(result=None, pair=None, frame_review=None, pools=None, owners=None, admitted=False),
          'host validation cannot manufacture Home admission')
    gates = binding['Home_requirements']
    required_gates = {
        'actual_RESULT_PLAN_EXECUTION_pins', 'same_r6_BUILD_revision_and_fresh_r6_upload_ancestry',
        'actual_paired_SNP_NAND', 'accepted_clean_zero_reset_fault_unsupported',
        'root_direct_actual_6_4_Home_frame_review', 'stock_3_1_Home_or_black_startup_not_accepted',
        'strict_native_pool_observer_pass_and_count', 'private_resident_PTEs_verified',
        'log_progress_common_page_exact_and_private_unmapped',
        'boot_recovery_completed_result_zero_and_lease_released',
        'actual_resource_mounts_documents_and_8192_geometry_verified',
        'zero_complete_Python_owners_before_first_Python',
        'actual_GUI_stack_sample_and_pool_baseline_recorded', 'initial_Home_pair_preserved'}
    check(set(gates) == required_gates, 'Home requirements must retain every gate')
    check(gates['strict_native_pool_observer_pass_and_count'] == 81 and
          gates['private_resident_PTEs_verified'] == 383 and
          all(value is True for key, value in gates.items() if key not in
              ('strict_native_pool_observer_pass_and_count', 'private_resident_PTEs_verified')), 'Home requirements')
    limits = binding['bounds']
    check(limits == dict(guards_MiB=[1400,1200,1050], guest_seconds_max=90,
        instructions_max=12000000000, wall_seconds_max=330, max_new_segments_before_checkpoint=3,
        independent_owned_media_per_actual_segment=True), 'ordinary execution limits')
    execution = binding['execution']; tree = Path(execution['tree'])
    check(subprocess.check_output(['git','-C',str(tree),'rev-parse','HEAD'], text=True).strip() == COMMIT,
          'actual frozen execution HEAD')
    check(subprocess.check_output(['git','-C',str(tree),'status','--porcelain'], text=True) == '',
          'frozen execution source must be clean')
    for key in ('wrapper','planner','executor','keyboard_compiler','document_exports'):
        check(pin(execution[key]['path']) == execution[key], 'execution source pin: ' + key)
    check(Path(execution['planner']['path']) == tree/'tools/si34_launcher_handoff/prepare_live_run.py' and
          Path(execution['executor']['path']) == tree/'tools/si34_launcher_handoff/execute_live_run.py',
          'execution paths must stay in the frozen tree')
    check(Path(binding['prior_plan_validation']['path']) ==
          tree/'evidence/si34-standard-apps/plan-r1/VALIDATION.json', 'original plan source')
    prior = read_spec(binding['prior_plan_validation']); build = read_spec(binding['build'])
    revision = read_spec(binding['runtime_revision']); candidate = read_spec(binding['candidate'])
    runtime = read_spec(binding['runtime']); read_spec(binding['log_module']); read_spec(binding['storage_binding'])
    check(revision['new_build'] == binding['build'] and revision['new_runtime'] == binding['runtime'],
          'revision/new BUILD pairing')
    check(build['runtime'] == binding['runtime'] and candidate['launcher_build'] == binding['build'] and
          candidate['payload'] == binding['payload'], 'candidate/BUILD payload pairing')
    check(pin(binding['payload']['path']) == binding['payload'], 'actual payload pin')
    check(runtime['storage_binding'] == binding['storage_binding'] and
          sum(bool(x['mapped']) for x in runtime['physical_pages']) == 383, 'runtime/storage identity')
    logs = [x for x in runtime['native_modules'] if x['id'] == 'native-log-progress-cm24-v1']
    check(len(runtime['native_modules']) == 8 and len(logs) == 1 and logs[0]['manifest'] == binding['log_module'],
          'r6 log progress module binding')
    startup = read_spec(binding['startup_boundary']['first90_summary'])
    check(startup['build'] == binding['build'] and startup['revision'] == binding['runtime_revision'] and
          startup['Standard_Home_qualified'] is False and binding['startup_boundary']['first90_does_not_admit_apps'],
          'early startup must not admit applications')
    compiler = load(execution['keyboard_compiler']['path'], 'frozen_r6_keyboard_compiler')
    sys.path.insert(0, str(tree/'tools'))
    exports = load(execution['document_exports']['path'], 'frozen_r6_document_exports')
    check(len(binding['plans']) == len(prior['plans']) == 10, 'exact ten existing plans')
    observations = []
    for step, (row, old) in enumerate(zip(binding['plans'], prior['plans']), 1):
        check(row['step'] == step and row['ui'] == old['plan'], 'UI pin/order differs')
        check(row['status'] == 'conditional_draft_unexecuted' and row['root_frame_review_required'] is True and
              row['menu_or_navigation_observed_on_Standard_r6'] is False and row['prerequisites'], 'unobserved UI draft')
        check(row['independent_Problem_route_requires_observation'] == (step >= 6), 'Problem/menu condition')
        ui = read_spec(row['ui']); keys = compiler.compile_plan(ui)
        check(1 <= ui['seconds'] <= 90 and ui['seconds'] == row['seconds'], 'UI duration')
        check(all(0 <= t < ui['seconds'] for t in ui.get('frames', [])), 'frame timing')
        check(all(0 <= t[0] < ui['seconds'] for t in ui.get('touch', [])), 'touch timing')
        document_rows = exports.prepare_exports(ui.get('document_exports', []),
            Path('/nonexistent-si34-r6-host-validation-output'), {})
        check(len(keys) == row['expected_expanded_keyboard_events'] == old['expanded_keyboard_events'] and
              len(ui.get('frames', [])) == row['expected_frames'] == old['frames'] and
              len(ui.get('touch', [])) == row['expected_touch_events'] == old['touch_events'] and
              document_rows == row['expected_document_exports'] == old['document_exports'], 'compiled UI differs')
        observations.append(dict(step=step, ui=row['ui'], keyboard_events=len(keys),
            frames=len(ui.get('frames', [])), touch_events=len(ui.get('touch', [])), document_exports=document_rows))
    return dict(schema='si34-standard-r6-application-host-validation/1', build=binding['build'],
        runtime_revision=binding['runtime_revision'], frozen_execution_commit=COMMIT,
        all_ten_exact_UI_pins_compiled=True, plans=observations, Home_admitted=False,
        Standard_applications_qualified=False, independent_Problem_qualified=False,
        wrapper_executed=False, planner_executed=False, guest_executed=False, new_NAND_created=False)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binding', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = validate(json.loads(args.binding.read_text()))
    result.update(binding=pin(args.binding), validator=pin(__file__))
    with args.output.open('x') as output:
        output.write(json.dumps(result, indent=2) + '\n')
    print(json.dumps(pin(args.output)))

if __name__ == '__main__':
    main()
