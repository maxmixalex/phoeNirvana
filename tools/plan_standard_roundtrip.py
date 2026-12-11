#!/usr/bin/env python3
"""Host-only, frame-bound Standard r6 return/relaunch planning.

No model, media copy, native component, or ordinary-run executor is launched.
The emitted command remains subject to the existing frozen planner/executor.
"""
import argparse
import hashlib
import importlib
import json
from pathlib import Path
import struct
import sys
import tempfile

BUILD_SHA = '03c24ba2c2eeb9c6e8eff9596cce366f5b560f8cee0ed3d36ec5e7fe66585662'
REVISION_SHA = 'f835d62e42a3a2c8c574af3584772be6e0dd094677b021f62fa26a6c1bbc38a0'
MODEL_SHA = '119a840670c477bd88eb1e5aa727c5396469691745212a8a474b90662810353a'
PHASES = ('settings', 'return-dialog', 'confirm-return', 'native-restart',
          'stock-browse', 'stock-select', 'relaunch')
STATES = dict(zip(PHASES, ('r6-home-settings5', 'r6-settings-return9',
    'r6-return-confirmation-yes', 'verified-native-restart-stop',
    'stock-home', 'stock-file-browser', 'stock-exact-r6-launcher-selected')))


def check(ok, message):
    if not ok:
        raise ValueError(message)


def pin(path):
    path = Path(path).resolve(strict=True)
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return dict(path=str(path), bytes=path.stat().st_size, sha256=digest.hexdigest())


def checked(ref):
    check(pin(ref['path']) == ref, 'changed pin: ' + ref['path'])
    return Path(ref['path'])


def read(path):
    return json.loads(Path(path).read_text())


def write(path, value):
    with Path(path).open('x') as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write('\n')


def tool_tree(root):
    root = Path(root).resolve(strict=True)
    rows = []
    for directory in (root / 'tools', root / 'host/phoeplatform'):
        for path in sorted(directory.rglob('*.py')):
            check(not path.is_symlink(), 'helper symlink')
            row = pin(path)
            rows.append(dict(relative=str(path.relative_to(root)),
                             bytes=row['bytes'], sha256=row['sha256']))
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return dict(root=str(root), files=len(rows), sha256=digest)


def modules(root):
    root = Path(root)
    sys.path[:0] = [str(root / 'tools/si34_launcher_handoff'), str(root / 'tools')]
    return {name: importlib.import_module(name) for name in (
        'installed_launcher', 'si34_cm24_outer_return', 'si34_cm24_inner_return',
        'si34_native_return_observe', 'read_stock_vfs', 'verify_si2_runtime_state',
        'report_si34_native_watch_sleep', 'run_si2_ui_step', 'report_si34_return_inventory',
        'si34_reset_memory', 'si34_memory_pressure')}


def session(build_path, parent_path):
    build = read(build_path)
    parent = read(parent_path)
    plan = read(checked(parent['plan']))
    check(pin(build_path)['sha256'] == BUILD_SHA, 'only exact current Standard r6 BUILD')
    revision = parent['installed_launcher']['runtime_revision']
    check(checked(revision) and revision['sha256'] == REVISION_SHA, 'exact r6 revision required')
    planner = checked(plan['planner'])
    root = planner.parents[2]
    chain = tool_tree(root)
    loaded = modules(root)
    loaded['installed_launcher'].validate_plan(plan)
    check(plan['build'] == pin(build_path), 'seed parent belongs to another BUILD')
    runtime = read(checked(build['runtime']))
    check(runtime['sectors'] == 8192 and runtime['container_format'] == 3,
          'Standard geometry differs')
    native = {row['id']: row for row in runtime['native_modules']}
    outer_pin = native['native-outer-return-cm24-v1']['manifest']
    outer, _, symbols = loaded['si34_cm24_outer_return'].load_outer(checked(outer_pin))
    loaded['si34_cm24_outer_return'].check_binding_image(
        checked(runtime['model_image']).read_bytes(), outer, True)
    check(outer['bindings']['macros']['PNOUT_SECTORS'] == 8192,
          'old Full outer shutdown cannot be substituted')
    check(outer['inner_module'] == native['native-inner-return-cm24-v1']['manifest'],
          'inner/outer candidate differs')
    inner, _, inner_symbols = loaded['si34_cm24_inner_return'].load_inner(checked(outer['inner_module']))
    check(inner['return_module'] == native['native-return-cm24-v1']['manifest'],
          'menu/inner candidate differs')
    resident = loaded['si34_cm24_outer_return'].symbols(checked(outer['bindings']['resident_elf']))
    macro = outer['bindings']['macros']
    prepare_watches = [symbols['pnret_cm24_outer_entry'], symbols['pnret_cm24_outer_close'],
        symbols['pnret_cm24_native_restart'], symbols['pnret_cm24_outer_failed'],
        macro['PNOUT_SHUTDOWN'], resident['pnr_physical31_release'], 0x103743e8,
        0x1037c6d4, 0x1037b094, 0x10385058, 0x10387784, 0x10390cc0,
        0x10395004, 0x10396164, resident['pnr_model_transport'], inner_symbols['pnret_cm24_inner_failed']]
    restart_watches = [symbols['pnret_cm24_native_restart'], symbols['pnret_cm24_outer_failed'],
        0x10339074, 0x10338fec, *[p['wrapper'] for p in outer['patches']],
        0x10339084, 0x10339098, 0x103390a0, 0x103390b0, 0x1042a624, 0x1042a850, 0x103a8eec]
    check(tool_tree(root) == chain, 'helper tree changed during binding')
    return dict(schema='si34-standard-roundtrip-session/1', tool=pin(__file__), build=pin(build_path),
        revision=revision, runtime=build['runtime'], seed_parent=pin(parent_path),
        installation_completion=parent['installed_launcher']['completion'],
        first_upload=parent['installed_launcher']['first_upload_result'],
        model_evidence=parent['installed_launcher']['model_evidence'], tool_tree=chain,
        planner=plan['planner'], executor=pin(root / 'tools/si34_launcher_handoff/execute_live_run.py'),
        modules={name: native[name]['manifest'] for name in (
            'native-return-cm24-v1', 'native-inner-return-cm24-v1', 'native-outer-return-cm24-v1')},
        prepare_watches=prepare_watches, restart_watches=restart_watches,
        restart_stop=symbols['pnret_cm24_native_restart'],
        original_stock_raw=parent['installed_launcher']['candidate_contract']['tuple']['inputs']['stock31_raw'],
        final_runtime_outer_prefix_binding_verified=True, Home_qualified=False,
        readiness_scope='Mount prerequisites, idle gateway and 81 consistent pool chains only; independent root Home/PTE/Python/boot-recovery review remains required.',
        prior_steps_recursively_readmitted=False, executor_admission_extended=False,
        guest_executed=False, NAND_copied=False, physical_execution_allowed=False,
        old_Full_return_acceptance_inherited=False)


def verify_session(path):
    value = read(path)
    check(value['schema'] == 'si34-standard-roundtrip-session/1', 'session schema')
    checked(value['tool'])
    check(tool_tree(value['tool_tree']['root']) == value['tool_tree'], 'frozen helper tree changed')
    check(session(checked(value['build']), checked(value['seed_parent'])) == value,
          'session build/source/revision binding changed')
    return value, modules(value['tool_tree']['root'])


def parent_contract(path, value, loaded):
    parent = read(path)
    check(parent['schema'] == 'si34-live-launcher-model-result/2' and
          all(parent[k] is True for k in ('model_segment_accepted', 'source_inputs_unchanged',
              'clean_model_segment', 'NAND_audit_complete', 'NAND_intent_commit_order_valid')) and
          parent['guest_registers_or_PC_changed'] is False and parent['physical_hardware'] is False,
          'clean accepted ordinary parent required')
    for row in parent['paired_state'].values():
        checked(row)
    plan = read(checked(parent['plan']))
    invocation = read(checked(parent['invocation']))
    check(plan['build'] == value['build'] and plan['installed_launcher'] == parent['installed_launcher'] == invocation['installed_launcher'] and
          invocation['plan'] == parent['plan'] and invocation['argv'] == plan['argv'] and
          invocation['environment'] == plan['environment'] and
          all(invocation['inputs'][k] == row for k, row in plan['inputs'].items()),
          'parent invocation/build binding differs')
    tag = parent['installed_launcher']
    check(tag['runtime_revision'] == value['revision'] and tag['completion'] == value['installation_completion'] and
          tag['first_upload_result'] == value['first_upload'] and tag['model_evidence'] == value['model_evidence'],
          'completion, first exact upload or revision changed')
    check(plan['inputs']['model']['sha256'] == MODEL_SHA, 'new model transition not authorized')
    check(all(e['applied'] for e in parent['summary']['timed_key_events']) and
          all(e['applied'] for e in parent['summary']['timed_touch_events']), 'pending normal input')
    loaded['installed_launcher'].validate_plan(plan)
    return parent, plan


def home_fields(parent, value, loaded):
    snapshot = checked(parent['paired_state']['snapshot'])
    runtime = read(checked(value['runtime']))
    ram, _ = loaded['read_stock_vfs'].read_ram(snapshot, parent['summary'])
    sn = loaded['verify_si2_runtime_state'].Snapshot(snapshot, dict(nand=4232, arm=204, cpu_events=4))
    sn.f.seek(sn.memory_offset + 0x80000 + (32 << 20))
    sram = sn.exact(65536) + sn.exact(65536)
    sn.finish()
    memory = loaded['report_si34_native_watch_sleep'].Common(ram, sram)
    documents_getter = memory.read(0x100219c0, 12)
    check(documents_getter == struct.pack('<3I', 0xe59f0000, 0xe12fff1e, 0x113cf3b4),
          'original path-buffer getter identity differs')
    path_buffer = memory.read(0x113cf3b4, 256)
    check(b'\0' in path_buffer, 'unbounded documents path buffer')
    documents_path = path_buffer.split(b'\0', 1)[0].decode('ascii')
    physical = loaded['si34_reset_memory'].RAM(ram)
    pools = loaded['verify_si2_runtime_state'].observe_pools(physical, max_pools=81)
    chains = [loaded['si34_memory_pressure'].pool_list(physical, row) for row in pools['pools']]
    mounts = []
    for index in range(20):
        raw = memory.read(0x114cc7d8 + 40 * index, 40)
        if struct.unpack_from('<I', raw, 12)[0] & 1:
            mounts.append(raw[32:40].split(b'\0', 1)[0].decode('ascii'))
    return dict(mounts=mounts, ZIPFS=memory.u32(0x114cc31c),
        logger_prepared=memory.u32(0x114fb640), logger_backing=memory.u32(0x114fb63c),
        logger_created=memory.u32(0x114fb644), documents_path=documents_path,
        documents_path_buffer_address=0x113cf3b4, documents_path_buffer_hex=path_buffer.hex(),
        documents_path_is_not_a_file_service_completion_flag=True,
        pools=len(chains), pools_consistent=all(p['free_list_consistent'] for p in chains),
        gateway={k: memory.u32(runtime['symbols'][k]) for k in
                 ('pnsg_ready', 'pnsg_busy', 'pnsg_fault', 'pnsg_closed')},
        ttbr=parent['summary']['ttbr'], machine_resets=parent['summary']['machine_resets'],
        scheduler_resets=parent['summary']['scheduler_resets'])


def ready(fields):
    check(fields['machine_resets'] == fields['scheduler_resets'] == 0 and fields['ttbr'] == 0xa4004000,
          'not the continuing new-OS common address space')
    check(set(fields['mounts']) >= {'A', 'E', 'H', 'J', 'L'} and fields['ZIPFS'] == 3 and
          fields['logger_prepared'] == 1 and fields['logger_backing'] != 0,
          'logger/LOGFS/resource mount prerequisites are incomplete')
    check(fields['gateway'] == dict(pnsg_ready=1, pnsg_busy=0, pnsg_fault=0, pnsg_closed=0),
          'gateway is busy, faulted or closed')
    check(fields['pools'] == 81 and fields['pools_consistent'], 'complete native pools required')


def review_frame(path, parent_path, parent, phase, ui_pin):
    review = read(path)
    expected = dict(schema='si34-standard-roundtrip-frame-review/1', reviewer='/root',
        result=pin(parent_path), snapshot=parent['paired_state']['snapshot'],
        frame=pin(Path(parent_path).parent / 'final.ppm'), state=STATES[phase],
        requested_UI=ui_pin, actual_frame_viewed=True, no_unresolved_dialog=True,
        exact_current_selection_reviewed=True, no_guest_executed_by_review=True)
    check(review == expected, 'actual final frame/selection/next UI review required')
    return pin(path)


def ui_shape(phase, ui, value):
    check(type(ui.get('seconds')) is int and 1 <= ui['seconds'] <= 90, 'UI time bound')
    check(set(ui) <= {'seconds', 'events', 'touch', 'frames', 'watch_pc', 'stop_before_pc'},
          'no USB, extra UI or hidden execution controls')
    check(all(type(t) in (int, float) and 0 < t <= ui['seconds'] for t in ui.get('frames', [])), 'frame bounds')
    keys = {'settings': '5', 'return-dialog': '9', 'confirm-return': 'enter', 'relaunch': 'enter'}
    if phase in keys:
        check(ui.get('events') == [dict(at=1, keys=[keys[phase]])] and not ui.get('touch'),
              'one separately reviewed ordinary selection only')
    elif phase == 'native-restart':
        check(ui.get('events') == [] and not ui.get('touch'), 'native return continuation has no input')
    else:
        # Native file navigation may depend on the actual locale/selection.
        events = ui.get('events', [])
        touch = ui.get('touch', [])
        check((len(events) == 1 and not touch) or (not events and len(touch) == 2),
              'one reviewed browse gesture per segment')
        if events:
            check(events[0].get('keys') in [['home'], ['2'], ['enter'], ['esc'], ['tab']] and
                  set(events[0]) == {'at', 'keys'} and events[0]['at'] == 1, 'unreviewed browser command')
        else:
            check(all(len(e) == 5 and 0 <= e[0] < ui['seconds'] for e in touch) and
                  touch[0][0] < touch[1][0], 'bounded reviewed touch pair required')
    if phase == 'confirm-return':
        check(ui.get('watch_pc') == value['prepare_watches'] and
              ui.get('stop_before_pc') == value['restart_stop'], 'exact pre-restart observation barrier required')
    elif phase == 'native-restart':
        check(ui.get('watch_pc') == value['restart_watches'] and 'stop_before_pc' not in ui,
              'original native restart watches required')
    elif phase == 'relaunch':
        check(ui.get('watch_pc') == [0x114fa180, 0x114fa458, 0x116d4000] and 'stop_before_pc' not in ui,
              'warm start must observe erase/format without altering control flow')
    else:
        check(not ui.get('watch_pc') and 'stop_before_pc' not in ui, 'navigation cannot add a stop')


def chain(phase, parent_path, parent_plan, previous_path, session_pin):
    if phase == 'settings':
        check(previous_path is None, 'first step does not inherit old Full plans')
        return None
    check(previous_path is not None, 'previous reviewed step required')
    previous = read(previous_path)
    allowed = {'return-dialog': ['settings'], 'confirm-return': ['return-dialog'],
        'native-restart': ['confirm-return'], 'stock-browse': ['native-restart'],
        'stock-select': ['stock-browse', 'stock-select'], 'relaunch': ['stock-select']}
    check(previous['schema'] == 'si34-standard-roundtrip-step/1' and previous['phase'] in allowed[phase] and
          previous['session'] == session_pin and parent_plan['source_result'] == previous['parent'] and
          parent_plan['source_plan'] == previous['UI'] and parent_plan['UI'] == read(checked(previous['UI'])),
          'actual ordinary parent is not the exact preceding reviewed step')
    checked(previous['parent']); checked(previous['review']); checked(previous['tool'])
    return pin(previous_path)


def recheck_native_report(path, kind, value, loaded):
    saved = read(path)
    check(saved['module'] == value['modules']['native-outer-return-cm24-v1'], 'old Full return report forbidden')
    observer = loaded['si34_native_return_observe']
    with tempfile.TemporaryDirectory(prefix='roundtrip-report-') as directory:
        output = Path(directory) / 'check.json'
        if kind == 'prepared':
            observer.prepared(checked(saved['module']), checked(saved['result']), output)
        else:
            recheck_native_report(checked(saved['prepared']), 'prepared', value, loaded)
            observer.boot(checked(saved['prepared']), checked(saved['result']), checked(value['original_stock_raw']), output)
        actual = read(output)
    for record in (saved, actual):
        spec = record['tool']; checked(spec) if record is saved else None
        record['tool'] = {k: spec[k] for k in ('bytes', 'sha256')}
    check(saved == actual, 'return evidence no longer reproduces')
    return saved


def expected_files(before, after, build):
    """A pre-upload observed baseline plus two *actual exact-GET* replacements.

    The caller has already revalidated the true installed upload receipt. This
    is an expected state derived from that receipt, not a new measured baseline.
    No OS-file exceptions or user-document changes are silently permitted.
    """
    expected = {row['path']: dict(row) for row in before}
    actual = {row['path']: row for row in after}
    check(len(expected) == len(before) and len(actual) == len(after), 'duplicate inventory path')
    candidate = next(row for row in build['artifacts'] if row['path'].endswith('/launcher-live-vfs-experimental.tns'))
    replacements = []
    for path, ref in [('A:\\documents\\payload.pncz.tns', build['paired_payload']),
                      ('A:\\documents\\si34-live-v2.tns', candidate)]:
        check(path in expected and not expected[path]['attr'] & 16, 'known transferred file absent in baseline')
        expected[path].update(bytes=ref['bytes'], sha256=ref['sha256'])
        replacements.append(dict(path=path, bytes=ref['bytes'], sha256=ref['sha256']))
    container = 'A:\\phoe-os.pnsc'
    check(container in expected and container in actual and
          expected[container]['bytes'] == actual[container]['bytes'] == 16799744 and
          expected[container]['attr'] == actual[container]['attr'], 'canonical container removed/resized/retyped')
    expected[container]['sha256'] = actual[container]['sha256']
    check(expected == actual, 'outside-container files differ from preserved baseline plus exact r6 PUT/GET')
    return dict(all_user_and_other_outer_files_unchanged=True, exact_uploaded_replacements=replacements,
        canonical_content_change_expected=True, canonical_bytes=16799744,
        preupload_baseline_is_not_a_measured_postupload_inventory=True)


def file_integrity(after_inventory, endpoint_path, value, loaded):
    check(after_inventory is not None, 'complete readonly stock inventory required before relaunch')
    completion = read(checked(value['installation_completion']))
    reader = loaded['report_si34_return_inventory']
    before, before_proof = reader.inventory(checked(completion['inputs']['after_inventory']),
        checked(completion['inputs']['final_result']))
    after, after_proof = reader.inventory(after_inventory, endpoint_path)
    promoter = read(checked(completion['inputs']['promoter']))
    backup_path = 'A:\\' + promoter['backup_native_path'].lstrip('/').replace('/', '\\')
    expected_old = promoter['expected_old_container']
    for rows in (before, after):
        matches = [row for row in rows if row['path'] == backup_path]
        check(len(matches) == 1 and not matches[0]['attr'] & 16 and
              all(matches[0][k] == expected_old[k] for k in ('bytes', 'sha256')),
              'exact original backup is not retained')
    result = expected_files(before, after, read(checked(value['build'])))
    return dict(result, before=before_proof, after=after_proof,
        original_backup_retained_byte_exact=True, backup_path=backup_path,
        exact_r6_upload=value['first_upload'], runtime_revision=value['revision'],
        original_baseline_verdict_unchanged=True, original_ARM_complete_reads_and_EOF_and_close=True,
        native_readonly_probe_writes=0, inner_LOGFS_reopen_qualified=False)


def prepare_step(session_path, parent_path, phase, review_path, ui_path, output, run_output,
                 previous_path=None, prepared_path=None, boot_path=None, after_inventory=None):
    value, loaded = verify_session(session_path)
    parent, plan = parent_contract(parent_path, value, loaded)
    ui = read(ui_path); ui_shape(phase, ui, value)
    loaded['run_si2_ui_step'].compile_plan(ui)
    review = review_frame(review_path, parent_path, parent, phase, pin(ui_path))
    prior = chain(phase, parent_path, plan, previous_path, pin(session_path))
    evidence = {}
    if phase in ('settings', 'return-dialog', 'confirm-return'):
        fields = home_fields(parent, value, loaded); ready(fields); evidence['readiness'] = fields
    if phase == 'native-restart':
        check(prepared_path is not None, 'complete native shutdown receipt required before restart')
        prepared = recheck_native_report(prepared_path, 'prepared', value, loaded)
        check(prepared['result'] == pin(parent_path), 'prepared receipt belongs to another endpoint')
        evidence['prepared'] = pin(prepared_path)
    if phase in ('stock-browse', 'stock-select', 'relaunch'):
        check(boot_path is not None, 'actual normal native return receipt required')
        boot = recheck_native_report(boot_path, 'boot', value, loaded)
        if phase == 'stock-browse':
            check(boot['result'] == pin(parent_path), 'stock browse must start at the actual returned endpoint')
        else:
            check(read(previous_path)['evidence']['boot'] == pin(boot_path), 'stock return anchor changed')
        ram, _ = loaded['read_stock_vfs'].read_ram(checked(parent['paired_state']['snapshot']), parent['summary'])
        fields = loaded['read_stock_vfs'].inspect(
            loaded['read_stock_vfs'].Memory(ram, parent['summary']['ttbr']), checked(value['original_stock_raw']).read_bytes())
        evidence.update(boot=pin(boot_path), stock_VFS=fields)
        if phase == 'relaunch':
            # An earlier return inventory can be reused only if its full media
            # hash still equals this selected endpoint. Otherwise the reader
            # demands a fresh exact current-media inventory, not a stale claim.
            evidence['outer_integrity'] = file_integrity(after_inventory, parent_path, value, loaded)
    if phase != 'native-restart':
        check(parent['summary']['machine_resets'] == parent['summary']['scheduler_resets'] == (1 if phase == 'stock-browse' else 0),
              'unexpected reset before ordinary navigation')
    out = Path(output).resolve(); future = Path(run_output).resolve()
    check(not out.exists() and not future.exists(), 'new plan and future run directories required')
    # Record an argv only: do not call prepare_live_run, whose --nand-child
    # option intentionally allocates the later independent 138 MiB child.
    command = [sys.executable, value['planner']['path'], '--parent', str(Path(parent_path).resolve()),
        '--build', value['build']['path'], '--phase', 'ui', '--ui', str(Path(ui_path).resolve()),
        '--output', str(future / 'segment'), '--nand-child', str(future / 'media.child.raw'),
        '--installation-completion', value['installation_completion']['path'],
        '--installation-revision', value['revision']['path']]
    for option, role in (('build', 'model_build'), ('tests', 'encoding_tests'), ('comparison', 'source_comparison')):
        command += ['--audit-model-' + option, value['model_evidence'][role]['path']]
    report = dict(schema='si34-standard-roundtrip-step/1', tool=pin(__file__), session=pin(session_path),
        phase=phase, parent=pin(parent_path), parent_pair=parent['paired_state'], previous=prior,
        review=review, UI=pin(ui_path), evidence=evidence, prepare_argv=command,
        execute_argv=[sys.executable, value['executor']['path'], '--plan', str(future / 'segment/PLAN.json')],
        automatic_next_step_allowed=False, guest_executed=False, NAND_copied=False,
        complete_Home_acceptance_asserted=False, prior_steps_recursively_readmitted=False,
        executor_admission_extended=False,
        future_run_output=str(future), data_integrity_accepted=False, performance_accepted=False,
        physical_execution_allowed=False, existing_space_time_and_model_gates_unchanged=True)
    # Recheck the immutable context before publishing a small host plan.
    checked(review); checked(report['UI']); checked(report['parent']); checked(value['tool'])
    check(tool_tree(value['tool_tree']['root']) == value['tool_tree'], 'helper changed during planning')
    out.mkdir(parents=True)
    write(out / 'STEP.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    bind = sub.add_parser('bind')
    for name in ('build', 'parent', 'output'): bind.add_argument('--' + name, type=Path, required=True)
    step = sub.add_parser('step')
    for name in ('session', 'parent', 'review', 'ui', 'output', 'run-output'):
        step.add_argument('--' + name, type=Path, required=True)
    step.add_argument('--phase', choices=PHASES, required=True)
    for name in ('previous', 'prepared', 'boot', 'after-inventory'): step.add_argument('--' + name, type=Path)
    args = parser.parse_args()
    if args.action == 'bind':
        value = session(args.build, args.parent)
        write(args.output, value)
        print(json.dumps(dict(session=pin(args.output), Home_qualified=False, guest_executed=False)))
    else:
        value = prepare_step(args.session, args.parent, args.phase, args.review, args.ui, args.output,
            args.run_output, args.previous, args.prepared, args.boot, args.after_inventory)
        print(json.dumps(dict(step=pin(args.output / 'STEP.json'), phase=value['phase'], guest_executed=False)))


if __name__ == '__main__':
    main()
