#!/usr/bin/env python3
"""Prepare or execute one bounded Boot1 DMA observation, with one readonly raw.

No model changes, DMA emulation, snapshot resume, guest injections or UI input.
The default only creates a plan. Execution requires a separate explicit command.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import struct
import subprocess
import time

from si34_reset_integrated_baseline import source_record
from si34_reset_run import pin
from validate_si34_usb_cable_model import check, exact
from verify_si2_runtime_state import Snapshot

MIB = 1024 * 1024
FREE_GATE = 2200 * MIB
OUTPUT_BOUND = 768 * MIB
FILE_BOUND = 256 * MIB
GEOMETRY = (2112, 65536, 6)
RAW_BYTES = 138412032
BOOT2 = 0x11800000
BOOT1_SHA = '0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80'
HOME_SHA = '0906231e4bc36fdcb0336b5c8df99a3192b7be279469664fbea938e9af54a491'
MODEL_SHA = 'ec55244f4a56abfab0b864c12d36474b5296e195e109a8780479fce9345d34e6'
WATCHES = [0] + [a + b for b in (0, 0x40000) for a in
    (0xda88, 0xda90, 0xda9c, 0xdaa0, 0xdaa8, 0xdab8, 0xdabc, 0xdac4, 0xdad0)]


def write(path, value):
    with Path(path).open('x') as f:
        f.write(json.dumps(value, indent=2) + '\n')


def scan_delta(base, delta, geometry=GEOMETRY):
    """Read-only full-media SHA and exact byte differences; no reconstructed raw."""
    page, pages, log = geometry
    block_size, blocks = page << log, pages >> log
    check(base.seek(0, 2) == page * pages, 'base geometry differs')
    base.seek(0)
    check(delta.read(8) == b'PNDELTA1', 'delta magic differs')
    header = delta.read(16)
    check(len(header) == 16, 'truncated delta header')
    p, n, l, count = struct.unpack('<4I', header)
    check((p, n, l) == geometry and count <= blocks, 'delta geometry/count differs')
    expected_size = 24 + count * (4 + block_size)
    check(delta.seek(0, 2) == expected_size, 'delta size differs')
    delta.seek(24)
    indexes, hashes, changed, first = [], [], 0, []
    before, after = hashlib.sha256(), hashlib.sha256()
    next_index = None
    for block in range(blocks):
        if next_index is None and len(indexes) < count:
            next_index = struct.unpack('<I', delta.read(4))[0]
            check(next_index < blocks and (not indexes or next_index > indexes[-1]),
                  'delta index outside geometry or not strictly increasing')
        old = base.read(block_size)
        check(len(old) == block_size, 'truncated base block')
        new = old
        if next_index == block:
            new = delta.read(block_size)
            check(len(new) == block_size, 'truncated delta block')
            indexes.append(block); next_index = None
            hashes.append(dict(index=block, sha256=hashlib.sha256(new).hexdigest()))
        before.update(old); after.update(new)
        if old != new:
            for offset, (a, b) in enumerate(zip(old, new)):
                if a != b:
                    changed += 1
                    if len(first) < 32: first.append(block * block_size + offset)
    check(len(indexes) == count and not delta.read(1), 'unconsumed delta')
    return dict(geometry=list(geometry), compared_bytes=page * pages,
        before_SHA256=before.hexdigest(), final_SHA256=after.hexdigest(),
        changed_bytes=changed, first_changed_offsets=first, dirty_blocks=hashes,
        complete_raw_materialized=False, source_written=False)


def snapshot_delta_match(snapshot, child, delta_report, summary):
    snap = Snapshot(snapshot, {'nand': 4232, 'arm': 204, 'cpu_events': 4})
    snap.finish()
    check(snap.layout['snapshot_pc'] == summary['pc'], 'snapshot/summary PC differs')
    with gzip.open(snapshot, 'rb') as f:
        header = f.read(1032)
        check(header[520:1032].split(b'\0', 1)[0].decode() == str(child), 'snapshot media binding differs')
        f.read(32); nand = f.read(4232); f.read(16)
        indices = [i for i, v in enumerate(nand[49:49 + 2048]) if v]
        hashes = []
        for index in indices:
            data = f.read(135168)
            check(len(data) == 135168, 'snapshot dirty block truncated')
            hashes.append(dict(index=index, sha256=hashlib.sha256(data).hexdigest()))
    check(hashes == delta_report['dirty_blocks'], 'snapshot/delta complete dirty block bytes differ')
    return dict(layout=snap.layout, all_dirty_blocks_byte_hash_equal=True,
                final_snapshot_resume_qualified=False)


def trace_report(path, summary):
    counts = dict(mmio=0, bad=0); bad = []; first_bc = None; initial = None
    configuration = []; watches = []; gate_count = 0; gate_first = []; gate_last = None; last_io_step = -1
    with Path(path).open() as f:
        for line in f:
            e = json.loads(line); kind = e.get('kind')
            if kind == 'configuration': configuration.append(e)
            if kind == 'pc-watch':
                watches.append(e)
                if e['pc'] == 0 and e['step'] == 0: initial = e
            if kind in ('mmio', 'bad-access'):
                last_io_step = max(last_io_step, e['step'])
                counts['mmio' if kind == 'mmio' else 'bad'] += 1
                if 0xbc000000 <= e['address'] < 0xc0000000 and first_bc is None: first_bc = e
                if kind == 'bad-access': bad.append(e)
                if kind == 'mmio' and e['address'] == 0x900b0018:
                    gate_count += 1; gate_last = e
                    if len(gate_first) < 32: gate_first.append(e)
    check(len(configuration) == 1 and configuration[0]['initial_state'] == 'synthetic-reset'
          and configuration[0]['entry'] == 0, 'not a fresh cold model initialization')
    check(initial is not None, 'missing original step-zero reset-vector record')
    check(counts['mmio'] == summary['mmio_accesses'], 'MMIO trace incomplete: cap or lost records')
    check(counts['bad'] == summary['unsupported_accesses'], 'unsupported trace incomplete')
    check(not first_bc or (bad and first_bc['step'] == bad[0]['step'] and
          first_bc['address'] == bad[0]['address']), 'CM BC access did not stop as the first unsupported access')
    check(not bad or max(x['step'] for x in bad) == bad[0]['step'], 'continued after unsupported instruction')
    reason = summary['stop_reason']
    if bad:
        check(reason == 'bad-access', 'unsupported access did not remain the stop reason')
        check(last_io_step <= bad[0]['step'] and summary['instructions'] == bad[0]['step'] + 1,
              'executed beyond the first unsupported instruction')
        outcome = 'first-BC-unsupported' if first_bc else 'earlier-unsupported-before-BC'
    elif reason == 'stop-pc' and summary['pc'] == BOOT2:
        outcome = 'Boot2-handoff-before-first-BC'
    elif reason in ('instruction-limit', 'guest-time-limit'):
        outcome = 'bounded-window-no-BC'
    else:
        raise ValueError('unexpected observation stop: ' + reason)
    return dict(outcome=outcome, complete_mmio_records=counts['mmio'],
        complete_unsupported_records=counts['bad'], first_BC=first_bc, first_unsupported=bad[0] if bad else None,
        unsupported_return_values_are_hardware_evidence=False,
        last_instruction_may_complete_after_bad_access=bool(bad),
        initial_reset_vector=initial, static_query_PC_watches=watches,
        PMU_900b0018=dict(total=gate_count, first_records=gate_first, last_record=gate_last),
        no_BC_outside_this_window_proven=False, controller_subtype_established=False,
        physical_reset_defaults_verified=False)


def audit_report(path, delta):
    pending = None; intents = commits = 0; exports = []; summaries = []; cover = []
    with Path(path).open() as f:
        for line in f:
            e = json.loads(line); kind = e['kind']
            if kind == 'mutation-intent':
                check(pending is None, 'overlapping NAND mutation intents'); pending = e; intents += 1
            elif kind == 'mutation-committed':
                check(pending is not None and pending['row'] == e['row'], 'unordered NAND commit')
                pending = None; commits += 1
            elif kind == 'delta-export-complete': exports.append(e)
            elif kind == 'summary': summaries.append(e)
            elif kind == 'audit-coverage': cover.append(e)
            elif kind in ('audit-capacity-exceeded', 'invalid-mutation-range', 'host-bootorder-mutation'):
                raise ValueError('forbidden or incomplete audit event: ' + kind)
    check(pending is None and intents == commits, 'unfinished NAND mutation')
    check(len(exports) == len(summaries) == len(cover) == 1, 'missing/duplicate audit finalization')
    check(cover[0]['complete'] and not cover[0]['overflow'], 'NAND audit overflow')
    check(exports[0]['dirty_blocks'] == summaries[0]['dirty_blocks'] == len(delta['dirty_blocks'])
          and exports[0]['raw_block_bytes'] == 135168, 'delta/audit dirty geometry differs')
    check(summaries[0]['program_attempts'] + summaries[0]['erase_attempts'] == intents,
          'mutation totals disagree')
    return dict(complete=True, ordered_mutations=True, intents=intents, commits=commits,
                delta_export=exports[0], summary=summaries[0], coverage=cover[0])


def prepare(workspace, output):
    r = workspace.resolve(); out = output.resolve()
    source = source_record(r/'recovery/ordinary-base/cp15-model', r/'reset-checks/build-r1')
    check(source['to_model']['sha256'] == MODEL_SHA, 'fresh binary differs')
    parent = r/'runs/integrated-system-r4/open/segment/RESULT.json'
    p = json.loads(parent.read_text()); exact(p['plan'])
    check(p['model_segment_accepted'] and p['source_inputs_unchanged'] and
          not p['guest_registers_or_PC_changed'] and not p['physical_hardware'], 'source media provenance differs')
    roles = dict(model=source['to_model'], source_NAND=p['paired_state']['NAND'], parent=pin(parent),
        parent_plan=p['plan'], boot1=pin(r/'recovery/inputs/history-entry/history/inputs/boot1.img'),
        fixed_time=pin(r/'recovery/inputs/history-entry/history/inputs/fixed_time.so'))
    for role in roles.values(): exact(role)
    check(roles['boot1']['sha256'] == BOOT1_SHA and roles['source_NAND']['sha256'] == HOME_SHA
          and roles['source_NAND']['bytes'] == RAW_BYTES, 'frozen Boot1/Home inputs differ')
    check(not Path(roles['source_NAND']['path']).stat().st_mode & 0o222, 'protected source must be readonly')
    future = out/'future-execution'; child = future/'media.input.raw'
    argv = [roles['model']['path'], '--model', 'cm-cas', '--cm-identity-profile', 'observed-cm-cas-20261205',
        '--boot1', roles['boot1']['path'], '--flash', str(child), '--entry', '0',
        '--max-instructions', '200000000', '--max-guest-us', '10000000', '--max-wall-seconds', '90',
        '--stop-pc', hex(BOOT2), '--stop-on-bad', '--stop-on-fault', '--no-instruction-tail',
        '--trace-limit', '0', '--io-trace-limit', '1000000', '--watch-pc-limit', '8',
        '--trace', str(future/'trace.jsonl'), '--summary', str(future/'summary.json'),
        '--snapshot-out', str(future/'final.snp')]
    for pc in WATCHES: argv += ['--watch-pc', hex(pc)]
    env = dict(PN_HISTORY_SPARSE_FLAGS='1', PN_NAND_READONLY='1',
        PN_AUDIT_SNAPSHOT_FLASH=str(child), PN_AUDIT_SNAPSHOT_BOOT1=roles['boot1']['path'],
        PN_NAND_AUDIT=str(future/'nand.jsonl'), PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(future/'media.delta'), LD_PRELOAD=roles['fixed_time']['path'])
    return dict(schema='si34-cold-Boot1-DMA-plan/1', source_record=source, roles=roles,
        argv=argv, environment=env, future_output=str(future), child=str(child),
        resource_limits=dict(initial_free_bytes=FREE_GATE, output_tree_bytes=OUTPUT_BOUND,
            individual_file_bytes=FILE_BOUND, remaining_free_bytes=1050*MIB, rss_mib=768,
            external_wall_seconds=120, raw_copies=1, raw_bytes=RAW_BYTES,
            maximum_delta_bytes=24+1024*(4+135168)),
        phase_full_raw_exports_enabled=False, final_snapshot_and_complete_COW_required=True,
        initial_state_evidence='step0 PC/register trace plus exact cold-reset source; no initial all-device snapshot',
        reset_default_hardware_equivalence=False, physical_execution=False,
        model_semantics_changed=False, executed=False, new_full_media_created=False,
        broad_model_admission_modified=False, tools=[pin(__file__), pin(Path(source_record.__code__.co_filename)),
            pin(Path(Snapshot.__init__.__code__.co_filename))])


def execute(request_path, request):
    # Recreate the complete reviewed plan. Editing arbitrary argv/env/limits in
    # JSON cannot turn this entry point into another experiment.
    root = Path(request['source_record']['accepted_source_root']).parents[2]
    check(prepare(root, request_path.parent) == request, 'plan, inputs, source or tool changed')
    out = Path(request['future_output'])
    check(not out.exists(), 'execution directory already exists')
    check(shutil.disk_usage(request_path.parent).free >= FREE_GATE, '2200 MiB start gate')
    out.mkdir(); child = Path(request['child']); source = Path(request['roles']['source_NAND']['path'])
    with source.open('rb') as src, child.open('xb') as dst:
        shutil.copyfileobj(src, dst, MIB); dst.flush(); os.fsync(dst.fileno())
    child.chmod(0o444); before = pin(child)
    check(before['sha256'] == HOME_SHA and before['bytes'] == RAW_BYTES, 'independent child differs')
    check((source.stat().st_dev, source.stat().st_ino) != (child.stat().st_dev, child.stat().st_ino), 'raw inode alias')
    env = {k:v for k,v in os.environ.items() if not k.startswith(('PN_', 'PNR_')) and k != 'LD_PRELOAD'}
    env.update(request['environment'])
    start = time.monotonic(); peak = 0; forced = None
    def file_limit(): resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_BOUND, FILE_BOUND))
    with (out/'model.log').open('xb') as log:
        proc = subprocess.Popen(request['argv'], env=env, stdout=log, stderr=subprocess.STDOUT, preexec_fn=file_limit)
        while proc.poll() is None:
            try:
                rows = Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                peak = max(peak, next((int(x.split()[1]) for x in rows if x.startswith('VmRSS:')), 0))
            except FileNotFoundError: pass
            if peak > 768*1024: forced = 'RSS bound'
            if time.monotonic()-start > 120: forced = 'external wall bound'
            if shutil.disk_usage(out).free < 1050*MIB: forced = 'remaining disk bound'
            if sum(p.stat().st_size for p in out.iterdir() if p.is_file()) > OUTPUT_BOUND: forced = 'output size bound'
            if forced:
                proc.terminate()
                try: proc.wait(timeout=3)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
                break
            time.sleep(.1)
        rc = proc.wait()
    result = dict(schema='si34-cold-Boot1-DMA-observation/1', request=pin(request_path),
        returncode=rc, forced_stop=forced, peak_RSS_KiB=peak, wall_seconds=time.monotonic()-start,
        inputs_unchanged=all(pin(v['path']) == v for v in request['roles'].values()),
        child_unchanged=pin(child) == before, child=before,
        child_inode=[child.stat().st_dev, child.stat().st_ino], source_inode=[source.stat().st_dev, source.stat().st_ino],
        observation_complete=False, controller_subtype_established=False,
        final_snapshot_resume_qualified=False, whole_system_acceptance=False, physical_execution=False)
    try:
        check(rc == 0 and not forced and result['inputs_unchanged'] and result['child_unchanged'], 'execution/input contract failed')
        summary = json.loads((out/'summary.json').read_text()); result['summary'] = summary
        check(not summary['timed_key_events'] and not summary['timed_touch_events'] and
              not summary['usb_actions'] and not summary['usb_actions_started'], 'unexpected guest inputs')
        result['trace'] = trace_report(out/'trace.jsonl', summary)
        with child.open('rb') as src, (out/'media.delta').open('rb') as delta:
            result['media'] = scan_delta(src, delta)
        check(result['media']['before_SHA256'] == before['sha256'], 'base changed during diff')
        result['audit'] = audit_report(out/'nand.jsonl', result['media'])
        result['snapshot'] = snapshot_delta_match(out/'final.snp', child, result['media'], summary)
        result['observation_complete'] = True
    except (ValueError, OSError, KeyError, json.JSONDecodeError, struct.error) as e:
        result['failure'] = str(e)
    result['artifacts'] = [pin(p) for p in sorted(out.iterdir()) if p.is_file()]
    write(out/'RESULT.json', result)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--workspace', type=Path); p.add_argument('--output', type=Path)
    p.add_argument('--execute-plan', type=Path)
    a = p.parse_args()
    if a.execute_plan:
        check(a.workspace is None and a.output is None, 'execute accepts only its frozen plan')
        path = a.execute_plan.resolve(strict=True)
        result = execute(path, json.loads(path.read_text()))
        print(json.dumps(dict(result=str(path.parent/'future-execution/RESULT.json'),
                              observation_complete=result['observation_complete'])))
    else:
        check(a.workspace is not None and a.output is not None, 'workspace and output required')
        request = prepare(a.workspace, a.output); a.output.mkdir(parents=True, exist_ok=False)
        write(a.output/'REQUEST.json', request)
        print(json.dumps(dict(request=pin(a.output/'REQUEST.json'), guest_executed=False, new_full_media_created=False)))


if __name__ == '__main__': main()
