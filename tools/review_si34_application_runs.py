#!/usr/bin/env python3
"""Bind an explicit visual review to completed physical application evidence.

Screenshots are reviewed by a person/agent, never classified by this program.
The program independently checks file bytes, USB completion, native pool chains,
paired inputs and the actual single-CPU physical backend. No model is executed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil

from si34_memory_pressure import inspect


def pin(path):
    path = Path(path).resolve(strict=True)
    before = path.stat()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    after = path.stat()
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
        raise ValueError('input changed while reading: ' + str(path))
    return dict(path=str(path), bytes=after.st_size, sha256=digest)


def same(actual, expected):
    return all(actual[k] == expected[k] for k in ('bytes', 'sha256'))


def require(value, message):
    if not value:
        raise ValueError(message)


def save(path, value):
    with path.open('x') as stream:
        stream.write(json.dumps(value, indent=2, ensure_ascii=False) + '\n')


def review(specification, output, source_plan):
    run = Path(specification['run']).resolve(strict=True)
    require(not output.exists(), 'new output directory required')
    result = json.loads((run / 'result.json').read_text())
    invocation = json.loads((run / 'invocation.json').read_text())
    summary = json.loads((run / 'summary.json').read_text())
    require(result['summary'] == summary, 'summary/result mismatch')
    require(same(pin(run / 'invocation.json'), result['invocation']), 'invocation changed')
    require(result['model_segment_accepted'] and result['physical_backend_verified'], 'unaccepted physical segment')
    require(result['inputs_unchanged'] and result['invocation_unchanged'], 'run input changed')
    backend = result['backend']
    require(backend['cpu_instances'] == 1 and backend['original_ARM_FlashFX_NTM'] is True and
            all(backend[k] is False for k in ('host_file_service', 'host_heap_service',
                                            'host_lock_service', 'host_storage_RPC')), 'wrong backend')
    memory = inspect(run)
    require(len(memory['pools']) == 7 and all(p['free_list_consistent'] for p in memory['pools']),
            'native pool chain inconsistency')
    artifacts = {Path(x['path']).name: x for x in result['artifacts']}
    visual = []
    selected = set()
    for observation in specification.get('visual_review', []):
        name = observation['file']
        require(Path(name).name == name and name in artifacts, 'unknown visual artifact')
        actual = pin(run / name)
        require(same(actual, artifacts[name]), 'visual artifact changed')
        visual.append(dict(frame=actual, reviewed_observation=observation['actual']))
        selected.add(name)
    files = []
    for expected in specification.get('files', []):
        name = expected['file']
        require(Path(name).name == name, 'nonlocal export filename')
        actual = pin(run / name)
        require(same(actual, expected), 'exported file content mismatch')
        completed = [a for a in summary['usb_actions'] if a['kind'] == 'get-file' and
                     a['remote'] == expected['remote'] and a['finished'] is True and a['progress'] == 100]
        require(len(completed) == 1, 'no unique completed native USB read')
        files.append(dict(actual=actual, remote=expected['remote'], completed_action=completed[0]))
        selected.add(name)
    psmem = next(p for p in memory['pools'] if p['descriptor']['name'] == 'PSMEM')
    report = dict(schema='si34-physical-application-review/1', name=specification['name'],
        assessment=specification['assessment'], assessment_is_explicit_visual_review=True,
        review_specification=source_plan, tool=pin(__file__), run_result=pin(run / 'result.json'),
        input_roles=invocation['input_roles'], backend=backend,
        resume_without_payload=result['resume_without_payload'],
        visual_review=visual, files=files, paired_state=result['paired_state'],
        guest_seconds=summary['guest_elapsed_ns'] / 1e9, instructions=summary['instructions'],
        host_seconds=result['seconds'], host_RSS_KiB=result['peak_RSS_KiB'],
        physical_mutation_completions=result['physical_media']['mutation_completions'],
        seven_native_pool_chains_valid=True,
        PSMEM=dict(free_payload=psmem['validated_total_free_payload'],
                   largest_contiguous_payload=psmem['validated_largest_free_payload']),
        resident=memory['resident'], post_run_outer_inventory_completed=False,
        electrical_power_loss_proven=False, complete_system_acceptance=False,
        physical_hardware_execution=False)
    output.mkdir(parents=True)
    for name in sorted(selected | {'result.json', 'summary.json', 'invocation.json', 'ui-plan.json'}):
        shutil.copy2(run / name, output / name)
    save(output / 'MEMORY.json', memory)
    save(output / 'REVIEW.json', report)
    return dict(name=specification['name'], review=pin(output / 'REVIEW.json'),
                assessment=specification['assessment'], PSMEM=report['PSMEM'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    source = pin(args.plan)
    plan = json.loads(args.plan.read_text())
    require(not args.output.exists(), 'output already exists')
    names = [row['name'] for row in plan['runs']]
    require(len(names) == len(set(names)) and all(Path(n).name == n and n not in ('.', '..') for n in names),
            'invalid review names')
    results = [review(row, args.output / row['name'], source) for row in plan['runs']]
    require(pin(args.plan) == source, 'review plan changed')
    save(args.output / 'RESULT.json', dict(schema='si34-physical-application-reviews/1',
        specification=source, results=results, hardware_execution=False, complete_system_acceptance=False))
    print(json.dumps(results))


if __name__ == '__main__':
    main()
