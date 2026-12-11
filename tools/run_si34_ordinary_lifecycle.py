#!/usr/bin/env python3
"""Bounded ordinary UI/USB qualification from an observed, paired CM stock boot.

The first parent must be the corrected WFI model's real stock cold boot. Later
parents must be accepted segments of this runner. Inputs remain immutable; the
existing NAND COW audit exports a delta to a new task-owned copy. There is no
RAM, register, boot-policy or device-state injection and no physical device.
"""
import argparse
import hashlib
import stat
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import time

from si34_lifecycle_stock import apply_delta, pin, save

MODEL_SHA = '7c5bf98787eb91aba39dc672d95f33d0537c48d0309fea2e172e726002733867'
BOOT_SHA = '0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80'
TIME_SHA = '4dd13a0e6ef5fe0be45dfcd8a980b4eea3e85c1766109c753cd88018692b2428'


def require(value, message):
    if not value:
        raise ValueError(message)


def checked(row):
    require(pin(row['path']) == row, 'input bytes changed: '+row['path'])
    return Path(row['path'])


def paired_exact_tuple(row):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'paired exact tuple shape')
    require(type(row['path']) is str and Path(row['path']).is_absolute() and
            str(Path(row['path'])) == row['path'] and '..' not in Path(row['path']).parts,
            'paired canonical absolute spelling')
    require(type(row['bytes']) is int and row['bytes'] > 0 and type(row['sha256']) is str and
            len(row['sha256']) == 64 and all(c in '0123456789abcdef' for c in row['sha256']),
            'paired typed content identity')
    return row


def paired_own_pin(path):
    p = Path(path).absolute()
    require(str(p) == str(path) and not any(q.is_symlink() for q in (p, *p.parents)),
            'paired input path/symlink')
    fields = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_nlink', 'st_mtime_ns', 'st_ctime_ns')
    before = p.stat()
    require(stat.S_ISREG(before.st_mode), 'paired input must be regular')
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        opened = os.fstat(f.fileno())
        require(all(getattr(before,k) == getattr(opened,k) for k in fields), 'paired opened identity')
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
        after = os.fstat(f.fileno())
    named = p.stat()
    require(all(getattr(before,k) == getattr(after,k) == getattr(named,k) for k in fields),
            'paired input changed while hashing')
    return dict(path=str(p),bytes=before.st_size,sha256=digest,
                stat={k:getattr(before,k) for k in fields})


def paired_record(path, maximum):
    before = paired_own_pin(path)
    require(before['bytes'] <= maximum, 'paired control record bound')
    def pairs(rows):
        result = {}
        for key,value in rows:
            require(key not in result, 'duplicate paired control field')
            result[key] = value
        return result
    value = json.loads(Path(path).read_bytes(),object_pairs_hook=pairs,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError('nonfinite paired JSON')))
    require(paired_own_pin(path) == before, 'paired control changed during read')
    return value,before


def paired_parent_schema(parent):
    schema = parent.get('schema')
    require(schema in ('si34-wfi-stock-segment/1','si34-ordinary-lifecycle-segment/1',
                       'si34-ordinary-lifecycle-segment/2'), 'paired parent schema')
    if schema.endswith('/2'):
        require(parent.get('parent_schema') in ('si34-wfi-stock-segment/1',
            'si34-ordinary-lifecycle-segment/1','si34-ordinary-lifecycle-segment/2'),
            'mapped parent ancestry schema')
        paired_exact_tuple(parent['inputs']['parent'])
        relocation = parent.get('paired_state_relocation')
        if relocation is None:
            require(parent['parent_schema'] == 'si34-ordinary-lifecycle-segment/2',
                    'unmapped /2 requires explicit /2 ancestry')
        else:
            require(type(relocation) is dict and set(relocation) == {'schema','parent','map',
                    'original','current','protected_inputs','only_snapshot_and_media_paths_relocated',
                    'content_identity_preserved','memory_or_register_intervention'} and
                    relocation.get('schema') == 'si34-ordinary-paired-state-relocation/1' and
                    relocation['parent'] == parent['inputs']['parent'] and
                    relocation['current']['snapshot'] == parent['inputs']['snapshot'] and
                    relocation['current']['media'] == parent['inputs']['nand'] and
                    relocation['map'] == parent['inputs']['paired_state_map'],
                    'mapped parent provenance/inputs differ')
            require(set(relocation['original']) == set(relocation['current']) == {'snapshot','media'} and
                    relocation['only_snapshot_and_media_paths_relocated'] is True and
                    relocation['content_identity_preserved'] is True and
                    relocation['memory_or_register_intervention'] is False,
                    'mapped parent has only exact two-role relocation')
            paired_exact_tuple(relocation['map'])
            for key in ('snapshot','media'):
                old=paired_exact_tuple(relocation['original'][key]);new=paired_exact_tuple(relocation['current'][key])
                require(all(old[k] == new[k] for k in ('bytes','sha256')), 'mapped parent content identity changed')
    return schema


def paired_state_inputs(parent, parent_pin, map_path=None):
    paired_parent_schema(parent)
    original = {key:paired_exact_tuple(parent['paired_state'][key]) for key in ('snapshot','media')}
    if map_path is None:
        return dict(snapshot=original['snapshot'],nand=original['media']),None
    parent_value,parent_identity = paired_record(parent_pin['path'],2*1024*1024)
    require(parent_value == parent and {k:parent_identity[k] for k in ('path','bytes','sha256')} == parent_pin,
            'exact original parent changed')
    value,map_identity = paired_record(str(Path(map_path).absolute()),16384)
    require(type(value) is dict and set(value) == {'schema','parent','snapshot','media'} and
            value['schema'] == 'si34-ordinary-paired-state-map/1' and value['parent'] == parent_pin,
            'paired-state map schema/parent')
    identities = [parent_identity,map_identity]
    current = {}
    for key in ('snapshot','media'):
        row=value[key]
        require(type(row) is dict and set(row) == {'original','current'}, 'exact paired role only')
        paired_exact_tuple(row['original']);paired_exact_tuple(row['current'])
        require(row['original'] == original[key] and all(row['current'][k] == original[key][k]
            for k in ('bytes','sha256')), 'paired original/current content differs')
        actual=paired_own_pin(row['current']['path'])
        require({k:actual[k] for k in ('path','bytes','sha256')} == row['current'], 'relocated bytes differ')
        identities.append(actual);current[key]=dict(row['current'])
    require((identities[2]['stat']['st_dev'],identities[2]['stat']['st_ino']) !=
            (identities[3]['stat']['st_dev'],identities[3]['stat']['st_ino']), 'snapshot/media inode conflict')
    relocation=dict(schema='si34-ordinary-paired-state-relocation/1',parent=parent_pin,
        map={k:map_identity[k] for k in ('path','bytes','sha256')},original=original,current=current,
        protected_inputs=identities,only_snapshot_and_media_paths_relocated=True,
        content_identity_preserved=True,memory_or_register_intervention=False)
    recheck_paired_state(relocation)
    return dict(snapshot=current['snapshot'],nand=current['media'],paired_state_map=relocation['map']),relocation


def recheck_paired_state(relocation):
    if relocation is not None:
        for row in relocation['protected_inputs']:
            require(paired_own_pin(row['path']) == row, 'relocated input/stat changed: '+row['path'])


def paired_version(parent, relocation):
    return 2 if relocation is not None or parent['schema'] == 'si34-ordinary-lifecycle-segment/2' else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('parent', 'actions', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--paired-state-map', type=Path, help='Exact snapshot/media relocation only; produces explicit /2 records')
    a = parser.parse_args()
    parent = json.loads(a.parent.read_text())
    if parent['schema'] == 'si34-wfi-stock-segment/1':
        require(parent['clean'] and parent['inputs_unchanged'] and parent['NAND_audit_complete'] and
                parent['paired_state'], 'verified real stock parent required')
        roles = {k: parent['inputs'][k] for k in ('binary', 'boot1', 'fixed_time')}
    else:
        require(parent['schema'] in ('si34-ordinary-lifecycle-segment/1', 'si34-ordinary-lifecycle-segment/2') and
                parent['accepted'] and parent['paired_state'], 'accepted paired ordinary parent required')
        roles = {k: parent['inputs'][k] for k in ('binary', 'boot1', 'fixed_time')}
    paired_roles, relocation = paired_state_inputs(parent, pin(a.parent), a.paired_state_map)
    version = paired_version(parent, relocation)
    roles.update(**paired_roles, parent=pin(a.parent), actions=pin(a.actions))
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
    recheck_paired_state(relocation)
    out = a.output.absolute();out.mkdir(parents=True, exist_ok=False)
    require(not any(p.is_symlink() for p in (out, *out.parents)), 'unmapped output directory required')
    require(shutil.disk_usage(out).free > 1200 << 20, 'independent media/observation space required')
    media = out/'media.raw'; shutil.copyfile(checked(roles['nand']), media)
    preimage = pin(media);media.chmod(0o444)
    require(preimage['sha256'] == roles['nand']['sha256'] and
            not os.path.samefile(media, roles['nand']['path']), 'independent exact media copy required')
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
    plan = dict(schema='si34-ordinary-lifecycle-plan/'+str(version), inputs=roles,
        actions=actions, argv=argv, environment=environment, media_preimage=preimage, runner=pin(__file__),
        executed_source=pin(source_copy),
        physical_execution=False, snapshot_modified=False, RAM_or_register_injection=False)
    if version == 2:
        plan.update(parent_schema=parent['schema'], paired_state_relocation=relocation)
    recheck_paired_state(relocation)
    save(out/'PLAN.json', plan)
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
    recheck_paired_state(relocation)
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
        media.chmod(0o644);materialized=apply_delta(media,out/'final.delta');media.chmod(0o444)
        paired=dict(snapshot=pin(out/'final.snp'),media=pin(media))
    result=dict(schema='si34-ordinary-lifecycle-segment/'+str(version), inputs=roles, plan=pin(out/'PLAN.json'),
        accepted=accepted, clean=clean, returncode=rc, forced_stop=forced, host_seconds=time.monotonic()-started,
        input_bytes_unchanged=unchanged, media_unchanged_during_guest=media_unchanged,
        NAND_audit_complete=covered, mutation_intents=intents, commits=commits, ordered=ordered,
        usb_complete=usb_ok, readbacks=readbacks, summary=summary, paired_state=paired,
        materialized_media=materialized, physical_execution=False, whole_system_qualified=False,
        UI_outcome='Independent frame/content review required; a clean segment alone is not feature acceptance.')
    result['host_observations'] = pin(out/'HOST-OBSERVATIONS.jsonl')
    result['terminated_children_peak_rss_kib'] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    if version == 2:
        result.update(parent_schema=parent['schema'], paired_state_relocation=relocation)
    recheck_paired_state(relocation)
    save(out/'RESULT.json', result)
    print(json.dumps({k:result[k] for k in ('accepted','clean','returncode','host_seconds','mutation_intents','commits','usb_complete')}))
    return 0 if accepted else 1


if __name__ == '__main__':
    raise SystemExit(main())
