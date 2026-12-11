#!/usr/bin/env python3
"""Execute one reviewed, revalidated new-host request in a new owned directory.

This new schema does not rewrite old PLAN/RESULT records or reuse their run
permission. A fresh complete preparation and explicit root review precede any
copy. All outputs, including failures and partial children, are retained.
"""
import argparse
import hashlib
import importlib
import json
import os
import resource
from pathlib import Path
import shutil
import stat
import sys
import time

from host_evidence_resolver import FIELDS, exact, file_read, identity, parse_json, require
import prepare_host_installed_ui as planner
import host_owned_model_process as owned
import host_new_ui_outputs as outputs

ROOT = Path(__file__).resolve().parents[1]
MIB = 1024*1024
SCHEMA = 'si34-new-host-installed-UI-result/1'
REVIEW_SCHEMA = 'si34-new-host-installed-UI-root-execution-review/1'
EXECUTOR_FILES = ('execute_host_installed_ui.py', 'host_owned_model_process.py',
                  'host_new_ui_outputs.py', 'host_paired_snapshot.py')


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path, record):
    data = (json.dumps(record, indent=2, sort_keys=True, allow_nan=False)+'\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(data); stream.flush(); os.fsync(fd)
    finally:
        os.close(fd)
    sync_directory(Path(path).parent)


def checked_json(path, maximum=32*MIB):
    row = outputs.pin(Path(path).resolve(strict=True), maximum)
    _, data = file_read(row, maximum, True)
    return row, parse_json(data)


def executor_sources(request):
    rows = {x['path']:x for x in request['implementation_sources']}
    chosen = []
    for name in EXECUTOR_FILES:
        p = str(ROOT/'tools'/name)
        require(p in rows, 'executor must be frozen in request source closure: '+name)
        actual = file_read(rows[p], MIB)[0]
        require(exact(actual, rows[p]), 'executor source drift')
        chosen.append(actual)
    return chosen


def review_gate(review, request_pin, request, sources):
    require(type(review) is dict and set(review) == {'schema', 'request', 'executor_sources',
        'future', 'guest_seconds', 'execution_authorized', 'physical_execution_allowed', 'scope'},
        'explicit new-host execution review fields')
    require(review['schema'] == REVIEW_SCHEMA and review['execution_authorized'] is True and
            review['physical_execution_allowed'] is False and
            review['scope'] == 'one foreground ordinary UI model segment', 'new-host review scope')
    require(exact(identity(review['request']), identity(request_pin)) and
            exact(review['executor_sources'], [identity(x) for x in sources]) and
            exact(review['future'], request['future']) and
            type(review['guest_seconds']) is int and review['guest_seconds'] == request['UI']['seconds'],
            'review does not bind this request, executor, future and duration')


def protected_inputs(request, request_pin, review_pin):
    rows = [request_pin, review_pin, request['specification_file'], request['source_manifest']]
    rows += request['implementation_sources']
    if request.get('parent_admission') is not None:
        rows += request['parent_admission']['physical_closure']
    if request.get('parent_result_actual') is not None:
        rows.append(request['parent_result_actual'])
    readset = request['read_set']
    rows += [readset['catalog'], *readset['recovery_evidence']]
    rows += [x['actual'] for x in readset['inputs']]
    spec = request['specification']
    rows += [spec['host_profile'], spec['ui'], *spec['runtime_dependencies'].values()]
    rows += [x['pin'] for x in request['runtime_revision_observation']['host_dependencies']['files']]
    rows += list(request['host_profile']['snapshot']['files'].values())
    result = {}
    for row in rows:
        observed = file_read(row, max(row['bytes'], MIB))[0]
        if 'stat' in row and set(FIELDS) <= set(row['stat']):
            require(exact(observed, row), 'request pin/stat no longer current')
        if observed['path'] in result:
            require(exact(result[observed['path']], observed), 'conflicting protected identity')
        result[observed['path']] = observed
    return result


def recheck(protected, request):
    for row in protected.values():
        require(exact(file_read(row, row['bytes'])[0], row), 'protected input changed: '+row['path'])
    profile = importlib.import_module('host_runtime_profile')
    require(Path(profile.__file__).resolve() == ROOT/'tools/host_runtime_profile.py',
            'foreign profile module')
    profile.validate_profile(request['host_profile'])
    manifest = request['specification']['sources']
    planner.source_finish(manifest, request['source_manifest'],
                          {x['path']:x for x in request['implementation_sources']})


def copy_owned(source, child):
    """Byte copy only. No guest operation or shared writable inode."""
    require(source['bytes'] == planner.NAND_BYTES, 'parent NAND exact size')
    require(source['stat']['st_mode'] & 0o222 == 0, 'read-only parent NAND')
    require(not os.path.lexists(child), 'owned child path must be absent')
    require(exact(file_read(source, planner.NAND_BYTES)[0], source), 'parent drift before copy')
    src = os.open(source['path'], os.O_RDONLY | os.O_NOFOLLOW)
    dst = None
    try:
        require({k:getattr(os.fstat(src),k) for k in FIELDS} == source['stat'], 'parent replaced at open')
        dst = os.open(child, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        digest = hashlib.sha256(); count = 0
        while data := os.read(src, MIB):
            count += len(data); require(count <= planner.NAND_BYTES, 'parent grew during copy')
            digest.update(data)
            offset = 0
            while offset < len(data):
                n = os.write(dst, data[offset:]); require(n > 0, 'short child copy'); offset += n
        require(count == planner.NAND_BYTES and digest.hexdigest() == source['sha256'], 'parent copy bytes')
        st = os.fstat(dst)
        require(st.st_nlink == 1 and (st.st_dev,st.st_ino) !=
                (source['stat']['st_dev'],source['stat']['st_ino']), 'independent child inode')
        os.fsync(dst); os.fchmod(dst, 0o444); os.fsync(dst)
        require({k:getattr(os.fstat(src),k) for k in FIELDS} == source['stat'], 'parent changed during copy')
    finally:
        if dst is not None:
            os.close(dst)
        os.close(src)
    sync_directory(Path(child).parent)
    target = outputs.pin(child)
    require(all(target[k] == source[k] for k in ('bytes','sha256')), 'copy final content')
    require(exact(file_read(source, source['bytes'])[0], source), 'parent path changed during copy')
    return target


def artifact_closure(segment, frame_count, completed=False):
    expected = {'PLAN.json','EXECUTION.json','PROCESS.json','PROCESS-RESULT.json','model.log',
                'summary.json','trace.jsonl','nand.jsonl','media.delta','final.snp','final.ppm'}
    expected |= {'frame-%03d%s'%(i, suffix) for i in range(frame_count) for suffix in ('.ppm','.json')}
    allowed = expected | ({'RESULT.json'} if completed else set())
    require({x.name for x in segment.iterdir()} == allowed, 'exact completed output set')
    result = []
    for path in sorted(segment.iterdir()):
        if completed and path.name == 'RESULT.json':
            continue
        require(not path.is_symlink() and path.is_file(), 'unexpected output type')
        require(path.name not in ('RESULT.json', 'FAILURE.json'), 'preexisting outcome')
        result.append(outputs.pin(path, 160*MIB))
    return result


def execute_body(request_path, review_path, deadline, resources, state):
    request_pin, request = checked_json(request_path)
    review_pin, review = checked_json(review_path, MIB)
    require(request['schema'] == planner.REQUEST_SCHEMA and request['metadata_prepared'] is True and
            request['model_executed'] is False and request['child_created'] is False and
            request['physical_execution_allowed'] is False, 'metadata-only request required')
    spec_pin, data = file_read(request['specification_file'], 2*MIB, True)
    require(exact(parse_json(data), request['specification']), 'published specification differs')
    fresh = planner.prepare(request['specification'])
    expected = dict(request); expected.pop('specification_file')
    require(exact(fresh, expected) and exact(file_read(spec_pin, 2*MIB)[0], spec_pin),
            'entire request no longer reproduces')
    sources = executor_sources(request)
    review_gate(review, request_pin, request, sources)
    protected = protected_inputs(request, request_pin, review_pin)
    # All helpers, including the independent paired-state verifier, must
    # exist in the frozen closure before creating any future path.
    snapshot = importlib.import_module('host_paired_snapshot')
    require(Path(snapshot.__file__).resolve() == ROOT/'tools/host_paired_snapshot.py',
            'foreign paired-state verifier')
    snapshot.validate_sources(request)
    parent_snapshot = snapshot.inspect_parent(request)
    recheck(protected, request); deadline.check()
    future = planner.future_paths(request['specification']['future_parent'],
                                  request['specification']['future_name'])
    require(exact(future, request['future']), 'future path changed')
    parent = Path(request['specification']['future_parent'])
    require(shutil.disk_usage(parent).free > 1400*MIB, 'copy resource window')
    root = Path(future['root']); root.mkdir(mode=0o700)
    root_identity = root.stat().st_dev, root.stat().st_ino
    segment = Path(future['run'])
    segment.mkdir(mode=0o700); sync_directory(root)
    segment_identity = segment.stat().st_dev, segment.stat().st_ino
    state.update(root=root, segment=segment, root_identity=root_identity,
                 segment_identity=segment_identity, request=request_pin)
    def publish(name, value):
        require(root_identity == (root.lstat().st_dev,root.lstat().st_ino) and
                root.resolve(strict=True) == root and segment.resolve(strict=True) == segment and
                segment_identity == (segment.lstat().st_dev,segment.lstat().st_ino),
                'owned output directory replaced')
        require(Path(name).name == name, 'single output name')
        write_new(segment/name, value)
    child = copy_owned(request['bindings']['NAND']['actual'], Path(future['child']))
    require(shutil.disk_usage(root).free > 1200*MIB, 'execution resource window')
    recheck(protected, request); deadline.check()
    command = request['proposed_execution']
    plan = dict(schema='si34-new-host-installed-UI-execution-plan/1', request=request_pin,
        review=review_pin, future=future, owned_child_before=child,
        proposed_execution=command, original_parent=request['original_parent'],
        execution_sources=sources, guest_executed=False, physical_execution_allowed=False)
    publish('PLAN.json', plan)
    plan_pin = outputs.pin(segment/'PLAN.json', 32*MIB)
    publish('EXECUTION.json', dict(schema='si34-new-host-installed-UI-invocation/1',
        plan=plan_pin, request=request_pin, argv=command['launch_argv'],
        model_argv=command['model_argv'], environment=command['environment'],
        cwd=command['cwd'], owned_child_before=child, source_inputs=list(protected.values()),
        guest_state_injection=False, physical_execution_allowed=False))
    invocation = outputs.pin(segment/'EXECUTION.json', 32*MIB)
    process = owned.run_owned(command['launch_argv'], command['environment'], command['cwd'],
        segment/'model.log', deadline, lambda:shutil.disk_usage(root).free, publish, resources)
    recheck(protected, request)
    require(exact(file_read(child, child['bytes'])[0], child), 'child changed during model')
    summary_pin, summary = outputs.json_file(segment/'summary.json')
    clean = outputs.summary_gate(summary, request['UI']['seconds'])
    audit_pin, events = outputs.read_audit(segment/'nand.jsonl')
    delta, indices = outputs.delta_index(segment/'media.delta')
    installed = importlib.import_module('host_installed_parent_admission')
    storage = importlib.import_module('host_installation_storage')
    audit = outputs.mutation_gate(events, indices, parent_snapshot['dirty_indices'],
                                  installed.cp15_coverage, storage.committed_events)
    # This proves the entire final SNP and its overlay before writes;
    # the second media comparison closes the materialized pairing.
    pair = snapshot.inspect_final(segment/'final.snp', summary, request, delta, indices, parent_snapshot)
    require(pair['dirty_indices'] == list(indices), 'snapshot/delta dirty indices differ')
    recheck(protected, request); deadline.check(post=True)
    final_child = outputs.materialize_owned(Path(future['child']), child, delta, indices)
    media = outputs.media_compare(request['bindings']['NAND']['actual'], final_child, delta, indices)
    snapshot.compare_materialized(pair, final_child)
    output_proof = snapshot.validate_outputs(segment, summary, request)
    artifacts = artifact_closure(segment, len(request['expanded_inputs']['frames_us']))
    # Publication is last, after all source, authority and actual
    # artifact bytes have been rechecked. No accepted partial result.
    recheck(protected, request)
    for row in artifacts:
        require(exact(file_read(row, row['bytes'])[0], row), 'output changed before publication')
    require(exact(file_read(plan_pin, plan_pin['bytes'])[0], plan_pin) and
            exact(file_read(invocation, invocation['bytes'])[0], invocation) and
            exact(file_read(final_child, final_child['bytes'])[0], final_child), 'final identity drift')
    deadline.check(post=True)
    require(shutil.disk_usage(root).free >= 1050*MIB, 'publication disk floor')
    result = dict(schema=SCHEMA, request=request_pin, root_review=review_pin, plan=plan_pin,
        invocation=invocation, process=process, summary=summary, summary_file=summary_pin,
        audit_file=audit_pin, audit=audit, clean=clean,
        output_proof=output_proof, whole_command_resources=resources.record(),
        independent_snapshot_checks=pair, independent_media_checks=media,
        source_inputs_unchanged=True, original_inputs=list(protected.values()),
        child_unchanged_during_guest=True, model_segment_accepted=True,
        paired_state=dict(snapshot=pair['snapshot'], NAND=final_child), artifacts=artifacts,
        UI_visual_outcome='requires independent actual frame review',
        whole_handoff_qualified=False, physical_execution_allowed=False,
        future_request_admission_inherited=False)
    resources.check()
    publish('RESULT.json', result)
    state['result_published'] = True
    state['closed_result_pin'] = outputs.pin(segment/'RESULT.json', 32*MIB)
    return state['closed_result_pin']


def record_failure(state, exc, deadline):
    """Bounded diagnostic metadata under the original, never extended hard end.

    No candidate RESULT body is reread. An unclosed candidate identity remains
    explicitly incomplete. A failed/closed sampler cannot provide continuous
    RSS monitoring here; use hard wall end and disk/RSS boundary checks only.
    """
    if not state:
        return
    deadline.check(post=True)
    root, segment = state['root'], state['segment']
    require(root.resolve(strict=True) == root and segment.resolve(strict=True) == segment and
            state['root_identity'] == (root.lstat().st_dev,root.lstat().st_ino) and
            state['segment_identity'] == (segment.lstat().st_dev,segment.lstat().st_ino),
            'owned failure directory replaced')
    require(shutil.disk_usage(root).free >= 1050*MIB and
            max(owned.own_rss(),resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024) <= 768*MIB,
            'no resource headroom for bounded failure receipt')
    candidate = segment/'RESULT.json'
    published = os.path.lexists(candidate)
    name = 'POST-PUBLICATION-FAILURE.json' if published else 'FAILURE.json'
    require(not os.path.lexists(segment/name), 'outcome failure marker already exists')
    row = dict(schema='si34-new-host-installed-UI-failure/2', request=state['request'],
        error=(type(exc).__name__+': '+str(exc))[:4096], model_segment_accepted=False,
        paired_state=None, artifacts_retained=True, retry_automatically=False,
        published_candidate_is_not_admitted=published,
        failure_publication=dict(maximum_bytes=65536,absolute_deadline_monotonic=deadline.end,
            budget_extended=False,scope='best effort metadata; hard wall end and disk/RSS boundary checks',
            continuous_resource_sampling_claimed=False))
    if published:
        row['candidate_result'] = state.get('closed_result_pin')
        row['candidate_identity_complete'] = row['candidate_result'] is not None
        row['candidate_path'] = str(candidate)
    require(len(json.dumps(row,allow_nan=False).encode()) <= 65536, 'failure metadata size cap')
    deadline.check(post=True)
    write_new(segment/name, row)
    deadline.check(post=True)


def best_effort_failure(state, exc, deadline):
    if not state or state.get('failure_receipt_attempted'):
        return
    state['failure_receipt_attempted'] = True
    try:
        # A fired 250s alarm is replaced only by the already fixed 270s end.
        # An exhausted end forbids further I/O instead of extending the budget.
        deadline.cleanup_window()
        record_failure(state, exc, deadline)
    except BaseException as publication_error:
        exc.add_note('Bounded failure receipt incomplete: '+
                     (type(publication_error).__name__+': '+str(publication_error))[:1024])


def execute(request_path, review_path):
    state = {}
    with owned.Deadline() as deadline:
        try:
            with owned.ResourceGuard(Path(request_path).parent) as resources:
                try:
                    result = execute_body(request_path, review_path, deadline, resources, state)
                    resources.check(); deadline.check(post=True)
                except BaseException as exc:
                    best_effort_failure(state, exc, deadline)
                    raise
            return result
        except BaseException as exc:
            # Shutdown errors retain the same absolute hard end. No marker may
            # be writable after end/resource exhaustion, so a future parent
            # also requires separately captured successful command-exit closure.
            best_effort_failure(state, exc, deadline)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--review', type=Path, required=True)
    parser.add_argument('--execute', action='store_true')
    args = parser.parse_args()
    require(args.execute, 'explicit --execute required; no implicit run')
    print(json.dumps(dict(result=execute(args.request, args.review), completed=True)))


if __name__ == '__main__':
    main()
