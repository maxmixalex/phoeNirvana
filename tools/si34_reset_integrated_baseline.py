#!/usr/bin/env python3
"""Fresh reset-model source identity and whole-state passive comparison.

Compare the accepted model, a freshly rebuilt identical source tree, and the
fresh model with the reset observer enabled but no event. No reset action gains
acceptance from this baseline; each action needs its own observed boundary.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
from types import SimpleNamespace

from compare_si34_usb_cable_baseline import run_one, compare_snapshots, clean_metadata, write
from si34_reset_run import plan as reset_plan, execute as reset_execute
from si34_usb_cable_profile import pin, SOURCE_TREE, BASE_BUILD
from validate_si34_usb_cable_model import check, exact, BASE_BINARY


def source_record(base, fresh):
    check(pin(base / 'build.json')['sha256'] == BASE_BUILD, 'accepted build manifest differs')
    check(pin(base / 'headless-usb-pmu-pl022-v2/phoe-harness')['sha256'] == BASE_BINARY,
          'accepted model binary differs')
    build_path = fresh / 'build.json'
    build = json.loads(build_path.read_text())
    check(build['schema'] == 'si34-reset-model-build/1' and
          build['command'] == ['make', '-j1', 'TRANSLATION_ENABLED=FALSE', 'SUPPORT_LINUX=TRUE', 'LFLAGS=-pie'],
          'fresh reset build command differs')
    exact(build['binary'])
    check(Path(build['binary']['path']) == fresh / 'headless-usb-pmu-pl022-v2/phoe-harness',
          'fresh binary is outside its build')
    for item in build['profile_inputs']:
        check(pin(item['path'])['sha256'] == item['sha256'], 'profile input changed')
    rows = []
    for directory in ('core-usb-pmu-pl022-v2', 'headless-usb-pmu-pl022-v2'):
        for p in sorted((base / directory).rglob('*')):
            check(not p.is_symlink(), 'unexpected source symlink')
            if p.is_file() and p.suffix not in ('.o', '.d') and p.name != 'phoe-harness':
                rows.append(dict(relative=str(p.relative_to(base)), **pin(p)))
    for name in ('model_profile.h', 'reset_frontend.inc', 'reset_flash.inc'):
        rows.append(dict(relative=name, **pin(base / name)))
    tree = [{k:r[k] for k in ('relative', 'bytes', 'sha256')} for r in rows]
    digest = hashlib.sha256(json.dumps(tree, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    check(digest == SOURCE_TREE, 'complete accepted source tree differs')
    for row in rows:
        actual = pin(fresh / row['relative'])
        check(all(actual[k] == row[k] for k in ('bytes', 'sha256')), 'rebuilt source differs: ' + row['relative'])
    allowed = {row['relative'] for row in rows}
    actual_sources = {str(p.relative_to(fresh)) for p in fresh.rglob('*') if p.is_file() and
                      (p.suffix in ('.c', '.cpp', '.h', '.inc', '.S') or p.name == 'Makefile')}
    check(actual_sources <= allowed, 'extra unreviewed source in fresh build')
    for row in build['changed_model_files']:
        check(pin(fresh / row['path'])['sha256'] == row['sha256'], 'fresh build source record differs')
    return dict(schema='si34-fresh-reset-model-source/1', accepted_source_root=str(base),
                fresh_build=pin(build_path), source_tree_SHA256=digest, all_source_bytes_equal=True,
                sources=rows, from_model=pin(base / 'headless-usb-pmu-pl022-v2/phoe-harness'),
                to_model=build['binary'], CPU_device_NAND_semantics_changed=False,
                snapshot_layout_changed=False, reset_actions_qualified=False)


def normalized(summary):
    result = dict(summary)
    result.pop('host_elapsed_ns', None)
    return result


def compare_stream(left, right, name):
    rows = []
    for root in (left, right):
        mapping = {str(root / 'media.child.raw'):'<child>', str(root / 'media.delta'):'<delta>'}
        rows.append([clean_metadata(json.loads(line), mapping) for line in (root / name).read_text().splitlines()])
    return dict(equal=rows[0] == rows[1], records=[len(x) for x in rows])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('parent', 'source-root', 'fresh-build', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--execute', action='store_true')
    a = parser.parse_args()
    transition = source_record(a.source_root.resolve(), a.fresh_build.resolve())
    parent = json.loads(a.parent.read_text())
    check(parent['model_segment_accepted'] and parent['source_inputs_unchanged'] and
          not parent['guest_registers_or_PC_changed'] and not parent['physical_hardware'], 'parent scope')
    exact(parent['plan'])
    pp = json.loads(Path(parent['plan']['path']).read_text())
    check(pp['inputs']['model'] == transition['from_model'], 'parent uses another model')
    check(all(e['applied'] for e in parent['summary']['timed_key_events']), 'pending parent key')
    inputs = dict(parent_result=pin(a.parent), parent_plan=parent['plan'],
                  snapshot=parent['paired_state']['snapshot'], NAND=parent['paired_state']['NAND'],
                  **{k:pp['inputs'][k] for k in ('boot1', 'fixed_time', 'candidate', 'payload')})
    for row in inputs.values():
        exact(row)
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    plan = dict(schema='si34-integrated-reset-passive-plan/1', inputs=inputs, transition=transition,
                runner=pin(__file__), passive_runner=pin(Path(run_one.__code__.co_filename)),
                reset_runner=pin(Path(reset_execute.__code__.co_filename)), seconds=2,
                guest_inputs=[], event='none', fresh_evidence_required=True, physical_hardware=False)
    write(out / 'PLAN.json', plan)
    if not a.execute:
        print(json.dumps(dict(plan=pin(out / 'PLAN.json'), guest_executed=False)))
        return
    runs = [run_one(name, transition[key], inputs, out / name)
            for name,key in (('accepted', 'from_model'), ('fresh', 'to_model'))]
    snapshot = compare_snapshots(*runs)
    streams = {name:compare_stream(out / 'accepted', out / 'fresh', name)
               for name in ('trace.jsonl', 'nand.jsonl')}
    equal = dict(snapshot=snapshot['equal'], summary=normalized(runs[0]['summary']) == normalized(runs[1]['summary']),
                 NAND=runs[0]['media']['sha256'] == runs[1]['media']['sha256'],
                 NAND_delta=runs[0]['NAND_delta']['sha256'] == runs[1]['NAND_delta']['sha256'],
                 frame=runs[0]['frame']['sha256'] == runs[1]['frame']['sha256'])
    write(out / 'REBUILD-COMPARISON.json', dict(equal=equal, snapshot=snapshot, streams=streams))
    check(all(equal.values()) and all(r['equal'] for r in streams.values()), 'fresh rebuild baseline differs')

    check(shutil.disk_usage(out).free >= 1800 * 1024 * 1024, 'observer capture disk bound')
    child = out / 'observer-media.raw'
    with Path(inputs['NAND']['path']).open('rb') as src, child.open('xb') as dst:
        shutil.copyfileobj(src, dst, 1024 * 1024)
    child.chmod(0o444)
    args = SimpleNamespace(action='none', trigger='none', nand=child,
        binary=Path(transition['to_model']['path']), boot1=Path(inputs['boot1']['path']),
        fixed_time=Path(inputs['fixed_time']['path']), snapshot=Path(inputs['snapshot']['path']),
        payload=None, entry=None, guest_us=2000000, max_instructions=1000000000,
        wall_seconds=90, rss_mib=768, watch_pc=[], key=[], value=0, occurrence=1)
    observer = out / 'observer'
    result = reset_execute(reset_plan(args, observer), observer)
    check(result['capture_complete'] and result['normal_guest_segment_clean'], 'observer baseline failed')
    check([p['observation']['phase'] for p in result['phases']] == ['initial', 'final'], 'observer phases differ')
    final = result['phases'][-1]
    observed = dict(snapshot=final['snapshot'], media=pin(child), model=transition['to_model'])
    observer_snapshot = compare_snapshots(runs[1], observed)
    observer_equal = dict(snapshot=observer_snapshot['equal'],
        summary=normalized(runs[1]['summary']) == normalized(result['summary']),
        NAND=runs[1]['media']['sha256'] == final['media']['sha256'],
        frame=runs[1]['frame']['sha256'] == pin(observer / 'frame.ppm')['sha256'])
    unchanged = all(pin(r['path']) == r for r in inputs.values())
    report = dict(schema='si34-integrated-reset-passive-result/1', plan=pin(out / 'PLAN.json'),
        passed=all(observer_equal.values()) and unchanged, rebuild_equal=equal, streams=streams,
        rebuild_snapshot=snapshot, observer_equal=observer_equal, observer_snapshot=observer_snapshot,
        runs=[pin(out / n / 'RESULT.json') for n in ('accepted', 'fresh')],
        observer_result=pin(observer / 'result.json'), source_inputs_unchanged=unchanged,
        excluded_guest_or_device_state=False, host_only_normalization='verified scheduler pointers and media paths; elapsed host time',
        guest_inputs=[], reset_actions_qualified=False, physical_hardware=False)
    write(out / 'RESULT.json', report)
    print(json.dumps(dict(result=pin(out / 'RESULT.json'), passed=report['passed'])))
    check(report['passed'], 'observer baseline differs')


if __name__ == '__main__':
    main()
