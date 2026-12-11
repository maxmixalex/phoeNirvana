#!/usr/bin/env python3
"""Derive one fixed-observer frontend from exact PN0406; never run a model.

The old binary must first be reproduced byte-for-byte from its existing objects.
Only main.cpp is then recompiled, with the new public argument gate. Every other
object and every device/serialization source remains an exact checked input.
"""
import argparse
import difflib
import json
import shlex
import shutil
import subprocess
from pathlib import Path
from verify_cx64_original_baseline import pin, require

ROOT = Path(__file__).resolve().parents[1]
PARENT_BUILD = 'de197600f7f521d8a2c55af2dbdb9fe3020ad21125587b509c4cc7d7b83eea9f'
PARENT_BINARY = '3046c01ea7138227712d916f36e2489cbf893f512b76724ab428b90d9a492515'
FRONT = Path('headless-usb-pmu-pl022-v2')
PROFILE = ROOT/'models/profiles/cx64-watchdog-observation/frontend_gate.inc'
MAKE = ['make', '-n', '-B', '-j1', 'TRANSLATION_ENABLED=FALSE', 'SUPPORT_LINUX=TRUE',
        'LFLAGS=-pie', 'CC=cc', 'CXX=g++']


def checked(row):
    require(pin(row['path']) == row, 'exact model input changed: '+row['path'])
    return Path(row['path'])


def prepare(parent, output):
    parent = parent.resolve(strict=True); oldroot = parent.parent
    require(pin(parent)['sha256'] == PARENT_BUILD, 'original PN0406 BUILD differs')
    old = json.loads(parent.read_text()); checked(old['binary'])
    require(old['binary']['sha256'] == PARENT_BINARY and old['snapshot_version'] == '0x504e0406',
            'original PN0406 binary/format differs')
    output.mkdir(parents=True, exist_ok=False)
    copied = []
    for row in old['derived_sources']:
        source = checked(row); rel = source.relative_to(oldroot)
        if rel == FRONT/'phoe-harness' or str(rel) == 'build.log':
            continue
        target = output/rel; target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target); copied.append(dict(original=row, target=pin(target), relative=str(rel)))
    before = (output/'frontend_gate.inc').read_text(); after = PROFILE.read_text()
    require(before == (ROOT/'models/profiles/cx64-original/frontend_gate.inc').read_text(),
            'old public gate source differs')
    (output/'frontend_gate.inc').write_text(after)
    diff = output/'OBSERVATION-SOURCE-DIFF.patch'
    diff.write_text(''.join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                    fromfile='original/frontend_gate.inc', tofile='observation/frontend_gate.inc')))
    dry = subprocess.run(MAKE, cwd=oldroot/FRONT, check=True, capture_output=True, text=True, timeout=15)
    commands = [shlex.split(line) for line in dry.stdout.splitlines() if line.startswith(('cc ', 'g++ '))]
    link = commands[-1]
    require(link[0] == 'g++' and link[-3:] == ['-lz', '-o', 'phoe-harness'] and
            '-pie' in link and all(x.startswith('-') or x.endswith('.o') or x == 'phoe-harness'
                                  for x in link[1:]), 'original Makefile link shape differs')
    originals = []
    for word in link:
        if word.endswith('.o'):
            source = (oldroot/FRONT/word).resolve(strict=True); rel = source.relative_to(oldroot)
            target = output/rel; target.parent.mkdir(parents=True, exist_ok=True)
            row = pin(source); shutil.copyfile(source, target); require(pin(target)['sha256'] == row['sha256'], 'object copy differs')
            originals.append(dict(original=row, copied=pin(target), relative=str(rel)))
    main = [c for c in commands if c[-3:] == ['main.cpp', '-o', 'main.o']]
    require(len(main) == 1, 'one original frontend compilation required')
    relink = [str((oldroot/FRONT/x).resolve()) if x.endswith('.o') else x for x in link]
    relink[-1] = str(output/'original-relink')
    newlink = list(link)
    plan = dict(schema='cx64-fixed-observation-build-plan/1', parent_build=pin(parent), parent_binary=old['binary'],
        builder=pin(__file__), profile=pin(PROFILE), source_diff=pin(diff), copied_sources=copied,
        objects=originals, dry_run_command=MAKE, original_relink=dict(argv=relink, cwd=str(oldroot/FRONT)),
        frontend_compile=dict(argv=main[0], cwd=str(output/FRONT)), new_link=dict(argv=newlink, cwd=str(output/FRONT)),
        copied_source_root=str(output), only_model_source_changed='frontend_gate.inc',
        PN0406_format_unchanged=True, model_or_guest_executed=False, cold_chain_required=True)
    path = output/'PREPARE.json'; path.write_text(json.dumps(plan, indent=2)+'\n'); return path


def compile_prepared(path):
    path = path.resolve(strict=True); out = path.parent; p = json.loads(path.read_text())
    require(p['schema'] == 'cx64-fixed-observation-build-plan/1' and p['builder'] == pin(__file__), 'build plan/source differs')
    checked(p['parent_build']); checked(p['parent_binary']); checked(p['profile']); checked(p['source_diff'])
    require(not (out/'BUILD.json').exists() and not (out/'original-relink').exists(), 'fresh compile outputs required')
    for row in p['copied_sources']:
        checked(row['original']); expected = p['profile'] if row['relative'] == 'frontend_gate.inc' else row['target']
        require(pin(out/row['relative'])['sha256'] == expected['sha256'], 'prepared source changed')
    for row in p['objects']:
        checked(row['original']); checked(row['copied'])
    executions = []
    for name in ('original_relink', 'frontend_compile', 'new_link'):
        task = p[name]
        with (out/(name+'.log')).open('x') as log:
            r = subprocess.run(task['argv'], cwd=task['cwd'], stdout=log, stderr=subprocess.STDOUT, timeout=60)
        require(r.returncode == 0, name+' failed; no model execution is permitted')
        executions.append(dict(name=name, command=task, returncode=r.returncode))
        if name == 'original_relink':
            require(pin(out/'original-relink')['sha256'] == PARENT_BINARY and
                    (out/'original-relink').read_bytes() == checked(p['parent_binary']).read_bytes(),
                    'old objects did not reproduce the original binary; do not reuse them')
    for row in p['objects']:
        checked(row['original'])
        if row['relative'] != str(FRONT/'main.o'): checked(row['copied'])
    sources = []
    for row in p['copied_sources']:
        checked(row['original']); current = pin(out/row['relative'])
        expected = p['profile'] if row['relative'] == 'frontend_gate.inc' else row['target']
        require((current['bytes'], current['sha256']) == (expected['bytes'], expected['sha256']), 'model source changed')
        sources.append(current)
    binary = pin(out/FRONT/'phoe-harness'); require(binary['sha256'] != PARENT_BINARY, 'new frontend did not change binary')
    old = json.loads(checked(p['parent_build']).read_text())
    result = dict(old, parent_build=p['parent_build'], parent_binary=p['parent_binary'], builder=pin(__file__),
        source_inputs=[r['original'] for r in p['copied_sources']]+[p['profile']], derived_sources=sources+[binary],
        source_diff=p['source_diff'], command=executions, binary=binary, guest_executed=False,
        fixed_public_observation_profile=dict(schema='cx64-fixed-return-observer/1', profile=p['profile'],
            original_relink=pin(out/'original-relink'), original_relink_exact=True, build_plan=pin(path),
            object_inputs=p['objects'], only_model_source_changed='frontend_gate.inc',
            native_core_and_serialization_source_bytes_unchanged=True, all_nonfrontend_objects_unchanged=True,
            ready_watch_PC=[304218376,304218176,304218288,304234496,304222208], ready_stop_PC=304224808,
            restart_watch_PC=[304224808,304222240,304222460,304222692,271814772], restart_stop_PC=None,
            snapshot_migration_admitted=False, fresh_cold_chain_required=True),
        old_model_unchanged=pin(p['parent_binary']['path'])==p['parent_binary'])
    require(result['old_model_unchanged'], 'old model changed')
    build = out/'BUILD.json'; build.write_text(json.dumps(result, indent=2)+'\n'); return pin(build)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='operation', required=True)
    new = commands.add_parser('prepare'); new.add_argument('--parent', type=Path, required=True); new.add_argument('--output', type=Path, required=True)
    build = commands.add_parser('compile'); build.add_argument('--plan', type=Path, required=True)
    args = parser.parse_args()
    result = pin(prepare(args.parent, args.output)) if args.operation == 'prepare' else compile_prepared(args.plan)
    print(json.dumps(result))


if __name__ == '__main__': main()
