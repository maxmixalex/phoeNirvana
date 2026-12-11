#!/usr/bin/env python3
"""Ordinary CM32 runner with an independently verified cumulative NAND overlay.

Action validation, model binary, instruction/time budgets and the original
observation-space gate are unchanged from the ordinary runner. Only host media
representation changes: one immutable cold base plus original snapshot dirty
blocks, with a complete delta and logical full-media hash after every segment.
No snapshot, CPU, RAM or device state is rewritten; older schemas are untouched.
"""
import argparse
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import time

from si34_lifecycle_stock import pin, save
from si34_compact_pair import verify_pair,overlay_identity,snapshot_delta,SCHEMA

MODEL_SHA = '7c5bf98787eb91aba39dc672d95f33d0537c48d0309fea2e172e726002733867'
BOOT_SHA = '0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80'
TIME_SHA = '4dd13a0e6ef5fe0be45dfcd8a980b4eea3e85c1766109c753cd88018692b2428'


def require(value, message):
    if not value:
        raise ValueError(message)


def checked(row):
    require(pin(row['path']) == row, 'input bytes changed: '+row['path'])
    return Path(row['path'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('parent', 'actions', 'output','base'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--prepare-only',action='store_true',help='verify the exact parent and write a plan without executing a model')
    a = parser.parse_args()
    parent = json.loads(a.parent.read_text())
    parent_closure=verify_pair(a.parent,a.base)
    roles = {k: parent['inputs'][k] for k in ('binary', 'boot1', 'fixed_time')}
    roles.update(snapshot=parent['paired_state']['snapshot'],nand=parent_closure['base'],
                 parent=pin(a.parent),actions=pin(a.actions),parent_delta=parent_closure['delta'])
    require([roles[k]['sha256'] for k in ('binary', 'boot1', 'fixed_time')] ==
            [MODEL_SHA, BOOT_SHA, TIME_SHA], 'independently observed model/Boot1/time closure required')
    for row in roles.values(): checked(row)
    actions = json.loads(a.actions.read_text())
    allowed = {'seconds', 'wall_seconds', 'keys', 'touches', 'send', 'get', 'list', 'mkdir',
               'usb_after_us', 'stop_after_usb', 'frames_us', 'watch_pc', 'label', 'usb_protocol'}
    require(set(actions) <= allowed, 'unknown action or intervention')
    seconds, wall = actions.get('seconds', 30), actions.get('wall_seconds', 180)
    require(type(seconds) is int and 1 <= seconds <= 600 and type(wall) is int and 1 <= wall <= 900,
            'bounded guest/host time required')
    sends, gets, lists = actions.get('send', []), actions.get('get', []), actions.get('list', [])
    protocol = actions.get('usb_protocol', 'navnet')
    require(protocol in ('navnet', 'nnse'), 'explicit supported host USB protocol required')
    directories=actions.get('mkdir', [])
    require(len(sends)+len(gets)+len(lists)+len(directories) <= 12, 'bounded ordinary USB queue required')
    def remote(value):
        require(isinstance(value, str) and value.startswith('/') and '\x00' not in value and
                len(value) < 240 and '..' not in value.split('/'), 'invalid ordinary remote path')
        return value
    for i, item in enumerate(sends):
        require(set(item) == {'local', 'remote'}, 'send fields')
        roles['send_'+str(i)] = pin(item['local']); remote(item['remote'])
    for item in gets:
        require(set(item) <= {'remote', 'name', 'expected'} and {'remote', 'name'} <= set(item), 'get fields')
        remote(item['remote'])
        require(Path(item['name']).name == item['name'] and item['name'] not in ('', '.', '..'), 'get output basename')
        if 'expected' in item: checked(item['expected'])
    for item in lists: remote(item)
    for item in directories: remote(item)
    out = a.output.absolute();out.mkdir(parents=True, exist_ok=False)
    require(not any(p.is_symlink() for p in (out, *out.parents)), 'unmapped output directory required')
    require(a.prepare_only or shutil.disk_usage(out).free > 1200 << 20, 'unchanged execution observation-space guard')
    # Native flash_resume opens this base then restores every cumulative dirty
    # block from the untouched snapshot. The helper already compared those
    # bytes to the parent's delta and complete expected logical NAND hash.
    media=checked(roles['nand']);preimage=roles['nand']
    save(out/'PARENT-CLOSURE.json',parent_closure)
    argv = [roles['binary']['path'], '--model', 'cm-cas', '--cm-identity-profile', 'observed-cm-cas-20261205',
        '--snapshot-in', roles['snapshot']['path'], '--max-guest-us', str(seconds*1000000),
        '--max-instructions', '80000000000', '--max-wall-seconds', str(wall),
        '--no-instruction-tail', '--trace-limit', '0', '--io-trace-limit', '0',
        '--stop-on-bad', '--stop-on-fault', '--trace', str(out/'trace.jsonl'),
        '--summary', str(out/'summary.json'), '--frame', str(out/'frame.ppm'),
        '--snapshot-out', str(out/'final.snp'), '--watch-pc-limit', '1']
    for us, row, col, down in actions.get('keys', []):
        require(all(type(x) is int for x in (us, row, col, down)) and 0 <= us < seconds*1000000 and
                0 <= row < 16 and 0 <= col < 16 and down in (0, 1), 'ordinary keypad event bounds')
        argv += ['--key-at-us', str(us), str(row), str(col), str(down)]
    for us, x, y, contact, down in actions.get('touches', []):
        require(type(us) is int and 0 <= us < seconds*1000000 and 0 <= x <= 1 and 0 <= y <= 1 and
                contact in (0, 1) and down in (0, 1), 'ordinary touch event bounds')
        argv += ['--touch-at-us', *map(str, (us, x, y, contact, down))]
    for pc in actions.get('watch_pc', []):
        require(type(pc) is int and 0 <= pc <= 0xffffffff, 'observation address bounds')
        argv += ['--watch-pc', hex(pc)]
    if actions.get('frames_us'):
        (out/'frames').mkdir();argv += ['--frame-dir', str(out/'frames')]
        for us in actions['frames_us']:
            require(type(us) is int and 0 <= us < seconds*1000000, 'frame time bounds')
            argv += ['--frame-at-us', str(us)]
    if sends or gets or lists or directories:
        at = actions.get('usb_after_us', 500000)
        require(type(at) is int and 0 <= at < seconds*1000000, 'USB queue time bounds')
        argv += ['--usb-after-us', str(at)]
        if 'usb_protocol' in actions:
            argv += ['--usb-protocol', 'native' if protocol == 'navnet' else 'nnse']
        for item in directories: argv += ['--mkdir', item]
        for item in sends: argv += ['--send-file', item['local'], item['remote']]
        for item in gets: argv += ['--get-file', item['remote'], str(out/item['name'])]
        for item in lists: argv += ['--usb-list', item]
        if actions.get('stop_after_usb', False): argv += ['--stop-after-usb']
    environment = dict(PN_HISTORY_SPARSE_FLAGS='1', PN_NAND_READONLY='1',
        PN_AUDIT_SNAPSHOT_FLASH=str(media), PN_AUDIT_SNAPSHOT_BOOT1=roles['boot1']['path'],
        PN_NAND_AUDIT=str(out/'nand.jsonl'), PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(out/'final.delta'), LD_PRELOAD=roles['fixed_time']['path'])
    source_dir = out/'executed-source'; source_dir.mkdir()
    source_copy = source_dir/Path(__file__).name
    shutil.copyfile(__file__, source_copy)
    require(pin(source_copy)['sha256'] == pin(__file__)['sha256'], 'executed runner source copy')
    helper_sources=[]
    for name in ('si34_compact_pair.py','si34_compact_ordinary_media.py','si34_lifecycle_stock.py'):
        src=Path(__file__).with_name(name);dst=source_dir/name;shutil.copyfile(src,dst)
        require(pin(src)['sha256']==pin(dst)['sha256'],'helper source copy differs');helper_sources.append(pin(dst))
    save(out/'PLAN.json', dict(schema='si34-compact-ordinary-lifecycle-plan/1', inputs=roles,
        actions=actions, argv=argv, environment=environment, media_preimage=preimage, runner=pin(__file__),
        executed_source=pin(source_copy),helper_sources=helper_sources,parent_closure=pin(out/'PARENT-CLOSURE.json'),
        cumulative_snapshot_overlay=True,raw_NAND_created=False,logical_media_preimage=parent_closure['logical_media'],
        physical_execution=False, snapshot_modified=False, RAM_or_register_injection=False))
    if a.prepare_only:
        print(json.dumps(dict(prepared=True,accepted=False,model_executed=False,plan=pin(out/'PLAN.json'))));return 0
    env = {k:v for k,v in os.environ.items() if not k.startswith(('PN_', 'PNR_')) and k != 'LD_PRELOAD'}
    env.update(environment); started = time.monotonic(); forced = None
    with (out/'console.log').open('xb') as log:
        process = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            with (out/'HOST-OBSERVATIONS.jsonl').open('x') as observations:
                deadline = started+wall+30
                while True:
                    sample = dict(seconds=time.monotonic()-started, pid=process.pid)
                    try:
                        status = Path('/proc')/str(process.pid)/'status'
                        sample['process_memory'] = {line.split(':',1)[0]:line.split(':',1)[1].strip()
                            for line in status.read_text().splitlines()
                            if line.startswith(('VmRSS:', 'VmHWM:', 'VmSize:'))}
                    except OSError as e:
                        sample['process_memory_unavailable'] = type(e).__name__
                    sample['global_memory_kib']={line.split(':')[0]:int(line.split()[1])for line in Path('/proc/meminfo').read_text().splitlines()if line.startswith(('MemAvailable:','Shmem:'))}
                    sample['tmp_free_bytes'] = shutil.disk_usage('/tmp').free
                    sample['shm_free_bytes'] = shutil.disk_usage('/dev/shm').free
                    observations.write(json.dumps(sample)+'\n'); observations.flush()
                    remaining = deadline-time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(argv, wall+30)
                    try:
                        rc = process.wait(timeout=min(1,remaining)); break
                    except subprocess.TimeoutExpired:
                        continue
        except subprocess.TimeoutExpired:
            forced = 'host wall bound';process.terminate()
            try: process.wait(timeout=3)
            except subprocess.TimeoutExpired: process.kill();process.wait()
            rc = process.returncode
    summary = json.loads((out/'summary.json').read_text()) if (out/'summary.json').exists() else None
    unchanged = all(pin(r['path']) == r for r in roles.values())
    media_unchanged = pin(media) == preimage
    events = [json.loads(line) for line in (out/'nand.jsonl').read_text().splitlines()] if (out/'nand.jsonl').exists() else []
    pending, ordered, intents, commits = None, True, 0, 0
    for e in events:
        if e['kind'] == 'mutation-intent': ordered &= pending is None;pending=e;intents+=1
        elif e['kind'] == 'mutation-committed':
            ordered &= pending is not None and e['row'] == pending['row'];pending=None;commits+=1
    ordered &= pending is None and intents == commits
    covered = any(e['kind'] == 'audit-coverage' and e.get('complete') for e in events)
    stop = 'usb-actions-complete' if '--stop-after-usb' in argv else 'guest-time-limit'
    clean = bool(rc == 0 and not forced and summary and summary['stop_reason'] == stop and
        summary['unsupported_accesses'] == 0 and all(summary['fault_state'][k] == 0 for k in
        ('address', 'data_status', 'instruction_status')))
    usb = summary.get('usb_actions', []) if summary else []
    usb_ok = len(usb) == len(sends)+len(gets)+len(lists)+len(directories) and all(e['finished'] and e['progress'] == 100 for e in usb)
    readbacks=[]
    for item in gets:
        p=out/item['name'];r=pin(p) if p.is_file() else None
        exact=bool(r and ('expected' not in item or all(r[k] == item['expected'][k] for k in ('bytes','sha256'))))
        readbacks.append(dict(remote=item['remote'], actual=r, exact=exact))
    accepted = bool(clean and unchanged and media_unchanged and covered and ordered and usb_ok and
                    all(r['exact'] for r in readbacks))
    materialized = None;paired = None
    if accepted:
        require(sum(e['kind'] == 'delta-export-complete' for e in events) == 1, 'one complete NAND delta required')
        materialized=overlay_identity(media,out/'final.delta')
        state=snapshot_delta(out/'final.snp',summary,out/'final.delta',roles['boot1']['path'],media)
        paired=dict(snapshot=pin(out/'final.snp'),media_base=roles['nand'],media_delta=pin(out/'final.delta'),
                    reconstructed_media={k:materialized[k]for k in ('bytes','sha256')},snapshot_verification=state)
    result=dict(schema=SCHEMA, inputs=roles, plan=pin(out/'PLAN.json'),
        accepted=accepted, clean=clean, returncode=rc, forced_stop=forced, host_seconds=time.monotonic()-started,
        input_bytes_unchanged=unchanged, media_unchanged_during_guest=media_unchanged,
        NAND_audit_complete=covered, mutation_intents=intents, commits=commits, ordered=ordered,
        usb_complete=usb_ok, readbacks=readbacks, summary=summary, paired_state=paired,
        cumulative_overlay=materialized,raw_NAND_created=False,physical_execution=False, whole_system_qualified=False,
        UI_outcome='Independent frame/content review required; a clean segment alone is not feature acceptance.')
    result['host_observations'] = pin(out/'HOST-OBSERVATIONS.jsonl')
    result['terminated_children_peak_rss_kib'] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    save(out/'RESULT.json', result)
    print(json.dumps({k:result[k] for k in ('accepted','clean','returncode','host_seconds','mutation_intents','commits','usb_complete')}))
    return 0 if accepted else 1


if __name__ == '__main__':
    raise SystemExit(main())
