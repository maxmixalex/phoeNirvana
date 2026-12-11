#!/usr/bin/env python3
"""Versioned ordinary PN0306 continuation and bounded USB transfers.

The original runner remains unchanged. This schema accepts exact ordinary
parents, isolated paired PUT/GET, or explicit read-only GET receipts. An unknown
GET digest is measured, never claimed as a verified backup. No cold boot, CPU
reset, model conversion, RAM edit or snapshot rewrite is supported here.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from si34_lifecycle_stock import apply_delta, pin, save


DEFAULT_INSTRUCTIONS = 8000000000
MAX_PAIR_INSTRUCTIONS = 20000000000
MAX_USB_FILE_BYTES = 16799744
LARGE_PAIR_MIN_BYTES = 8 * 1024 * 1024
USB_SCHEMA = 'si34-power-ordinary-USB/2'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_json(path):
    def unique(rows):
        result = {}
        for key, value in rows:
            require(key not in result, 'duplicate JSON field')
            result[key] = value
        return result
    require(Path(path).stat().st_size <= 16384, 'bounded USB action record')
    return json.loads(Path(path).read_text(), object_pairs_hook=unique,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError('nonfinite JSON')))


def exact_input(row):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'exact USB input pin')
    require(type(row['path']) is str and Path(row['path']).is_absolute() and
            type(row['bytes']) is int and 0 <= row['bytes'] <= MAX_USB_FILE_BYTES and
            type(row['sha256']) is str and len(row['sha256']) == 64 and
            all(c in '0123456789abcdef' for c in row['sha256']), 'bounded typed USB input')
    path = Path(row['path'])
    require(not any(p.is_symlink() for p in (path, *path.parents)) and path.is_file(),
            'regular non-symlink USB input')
    require(pin(path) == row, 'changed exact USB input')
    return row


def remote_path(remote):
    require(type(remote) is str and remote.startswith('/') and len(remote.encode('utf-8')) < 240 and
            all(ord(c) >= 32 and ord(c) != 127 for c in remote) and
            '\x00' not in remote and '\\' not in remote and
            all(x not in ('', '.', '..') for x in remote.split('/')[1:]),
            'bounded ordinary USB remote path')


def validate_usb(value):
    require(type(value) is dict and value.get('schema') == USB_SCHEMA, 'explicit USB v2 schema')
    mode = value.get('mode')
    require(mode in ('paired', 'readonly-get'), 'explicit USB mode')
    expected_keys = {'schema', 'mode', 'send', 'get'} if mode == 'paired' else {'schema', 'mode', 'get'}
    require(set(value) == expected_keys or
            mode == 'paired' and set(value) == expected_keys | {'large_pair'}, 'USB v2 fields')
    gets = value['get']; sends = value.get('send', [])
    require(type(gets) is list and 1 <= len(gets) <= 4 and type(sends) is list,
            'one to four bounded GETs')
    require(mode != 'paired' or len(sends) == len(gets), 'paired PUT/GET count')
    require(mode != 'readonly-get' or not sends, 'GET-only cannot PUT')
    inputs = {}; remotes = set(); normalized = []
    for index, get in enumerate(gets):
        fields = {'remote', 'name', 'expected'} | ({'max_bytes'} if mode == 'readonly-get' else set())
        require(type(get) is dict and set(get) == fields, 'GET fields')
        remote_path(get['remote'])
        require(get['remote'] not in remotes and get['name'] == 'readback-'+str(index)+'.tns',
                'unique remote and fixed bounded readback basename')
        remotes.add(get['remote'])
        expected = get['expected']
        if expected is not None:
            exact_input(expected); inputs['expected_'+str(index)] = expected
        if mode == 'paired':
            send = sends[index]
            require(type(send) is dict and set(send) == {'local', 'remote'} and
                    send['remote'] == get['remote'] and type(send['local']) is str,
                    'paired send fields and same remote')
            local = Path(send['local'])
            require(local.is_absolute() and not any(p.is_symlink() for p in (local, *local.parents)),
                    'paired input must be absolute and not a symlink')
            source = pin(local); exact_input(source)
            require(expected == source, 'paired full exact local expectation')
            inputs['send_'+str(index)] = source
            maximum = source['bytes']
        else:
            maximum = get['max_bytes']
            require(type(maximum) is int and 1 <= maximum <= MAX_USB_FILE_BYTES,
                    'bounded read-only GET bytes')
            require(expected is None or expected['bytes'] <= maximum, 'expected GET exceeds bound')
        normalized.append(dict(remote=get['remote'], name=get['name'], expected=expected, max_bytes=maximum))
    instructions = DEFAULT_INSTRUCTIONS
    if 'large_pair' in value:
        declared = value['large_pair']
        require(mode == 'paired' and len(sends) == 1 and type(declared) is dict and
                set(declared) == {'file_bytes', 'instructions'}, 'isolated declared large pair only')
        require(type(declared['file_bytes']) is int and
                declared['file_bytes'] == inputs['send_0']['bytes'] and
                LARGE_PAIR_MIN_BYTES < declared['file_bytes'] <= MAX_USB_FILE_BYTES,
                'large pair exact bounded file size')
        require(type(declared['instructions']) is int and
                DEFAULT_INSTRUCTIONS < declared['instructions'] <= MAX_PAIR_INSTRUCTIONS,
                'large pair bounded explicit instructions')
        instructions = declared['instructions']
    return dict(mode=mode, send=sends, get=normalized, inputs=inputs, instructions=instructions)


def readback_receipts(contract, out):
    receipts = []
    for item in contract['get']:
        path = Path(out)/item['name']
        regular = path.is_file() and not path.is_symlink()
        observed_bytes = path.stat().st_size if regular else None
        actual = pin(path) if regular and observed_bytes <= item['max_bytes'] else None
        received = actual is not None
        expected = item['expected']
        exact = bool(received and expected is not None and
                     all(actual[k] == expected[k] for k in ('bytes', 'sha256')))
        receipts.append(dict(remote=item['remote'], actual=actual, received=received, observed_bytes=observed_bytes,
            expected=expected, exact=exact, max_bytes=item['max_bytes'],
            comparison=('not-requested' if expected is None else 'matched' if exact else 'mismatch')))
    return receipts


def check_readback_bounds(contract, out):
    for item in contract['get']:
        path = Path(out)/item['name']
        require(not path.is_symlink(), 'readback output cannot be symlink')
        require(not path.exists() or path.is_file() and path.stat().st_size <= item['max_bytes'],
                'declared GET byte bound exceeded')


def expected_actions(contract):
    return [('put-file', x['remote']) for x in contract['send']] + [
        ('get-file', x['remote']) for x in contract['get']]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('binary', 'boot1', 'nand', 'fixed-time', 'output'):
        ap.add_argument('--'+name, type=Path, required=True)
    ap.add_argument('--parent', type=Path, required=True)
    ap.add_argument('--seconds', type=int, default=60)
    ap.add_argument('--wall-seconds', type=int, default=180)
    ap.add_argument('--rss-mib', type=int, default=768)
    ap.add_argument('--key', nargs=4, action='append', type=int, default=[],
                    metavar=('US', 'ROW', 'COL', 'DOWN'))
    ap.add_argument('--touch', nargs=5, action='append', default=[],
                    metavar=('US','X','Y','CONTACT','DOWN'))
    ap.add_argument('--sample-us', type=int, action='append', default=[])
    ap.add_argument('--cpu-reset', choices=('idle', 'scan-change'))
    ap.add_argument('--vbus', nargs=2, action='append', type=int, default=[],
                    metavar=('US', 'PRESENT'))
    ap.add_argument('--io-limit', type=int, default=0)
    ap.add_argument('--usb-protocol', choices=('native','nnse'), default='native',
                    help='explicit host protocol only; the model, controller and snapshot stay unchanged')
    ap.add_argument('--usb-actions', type=Path,
                    help='bounded ordinary PUT/GET with exact readback, on a clean parent')
    a = ap.parse_args()
    require(not a.cpu_reset, 'v3 permits ordinary continuation only; no CPU reset')
    if not 1 <= a.seconds <= 120 or not 1 <= a.wall_seconds <= 600:
        raise ValueError('bounded execution budget required')
    if not 256 <= a.rss_mib <= 1024:
        raise ValueError('bounded memory budget required')
    if not 0 <= a.io_limit <= 1200000:
        raise ValueError('bounded MMIO trace required')
    if a.vbus and (not a.parent or a.cpu_reset):
        raise ValueError('VBUS requires an unmodified clean continuation without reset')
    prior_us = -1
    for us, present in a.vbus:
        if not prior_us < us <= a.seconds*1000000 or present not in (0, 1):
            raise ValueError('invalid ordered VBUS input')
        prior_us = us
    for us, row, col, down in a.key:
        if not 0 <= us <= a.seconds*1000000 or not 0 <= row < 16 or not 0 <= col < 16 or down not in (0, 1):
            raise ValueError('invalid ordinary keypad input')
    touches=[]
    for us,x,y,contact,down in a.touch:
        us,contact,down=int(us),int(contact),int(down);x,y=float(x),float(y)
        if not 0<=us<=a.seconds*1000000 or not 0<=x<=1 or not 0<=y<=1 or contact not in (0,1) or down not in (0,1):
            raise ValueError('invalid ordinary touchpad input')
        touches.append((us,x,y,contact,down))
    if any(not 0 < us <= a.seconds*1000000 for us in a.sample_us):
        raise ValueError('sample outside segment')
    if a.cpu_reset and (not a.parent or (a.cpu_reset == 'scan-change' and not a.key)):
        raise ValueError('CPU reset requires a clean stock parent and scan-change requires ordinary key input')
    inputs = {name: pin(getattr(a, name)) for name in ('binary', 'boot1', 'nand', 'fixed_time')}
    usb = None; contract = None
    if a.usb_actions:
        if a.cpu_reset or a.vbus or a.key or touches or a.sample_us:
            raise ValueError('USB queue requires an isolated clean parent continuation')
        inputs['usb_actions'] = pin(a.usb_actions)
        usb = read_json(a.usb_actions)
        contract = validate_usb(usb)
        inputs.update(contract['inputs'])
    instructions = contract['instructions'] if contract else DEFAULT_INSTRUCTIONS
    if inputs['nand']['bytes'] != 138412032 or inputs['boot1']['bytes'] != 524288:
        raise ValueError('exact CM NAND/Boot1 geometry required')
    snapshot = None
    if a.parent:
        inputs['parent'] = pin(a.parent)
        parent = json.loads(a.parent.read_text())
        from read_si34_power_endpoint import checked, gate as old_gate
        from read_si34_power_endpoint_v2 import gate as new_gate
        from read_si34_power_endpoint_v3 import gate as protocol_gate
        require(parent.get('schema') in ('si34-wfi-stock-segment/1', 'si34-wfi-stock-segment/2', 'si34-wfi-stock-segment/3'),
                'explicit original, v2 or v3 ordinary parent')
        plan = json.loads(checked(parent['plan']).read_text())
        (old_gate if parent['schema'].endswith('/1') else new_gate if parent['schema'].endswith('/2') else protocol_gate)(parent, plan)
        for role in ('binary', 'boot1', 'fixed_time'):
            require(inputs[role] == parent['inputs'][role], 'exact parent model/Boot1/time required')
        snapshot = parent['paired_state']['snapshot']
        if pin(snapshot['path']) != snapshot or inputs['nand'] != parent['paired_state']['media']:
            raise ValueError('exact emitted snapshot/media pair required')
        if inputs['binary'] != parent['inputs']['binary']:
            raise ValueError('resume model differs from actual parent')
        inputs['snapshot'] = snapshot
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    minimum_mib = 2200 if a.cpu_reset else 1400
    if shutil.disk_usage(out).free < minimum_mib*1024*1024:
        raise ValueError(f'need {minimum_mib} MiB free for independent media and observations')
    media = out/'media.raw'
    with a.nand.open('rb') as src, media.open('xb') as dst:
        shutil.copyfileobj(src, dst, 1 << 20)
        dst.flush(); os.fsync(dst.fileno())
    preimage = pin(media)
    assert preimage['sha256'] == inputs['nand']['sha256']
    assert media.stat().st_ino != a.nand.stat().st_ino
    media.chmod(0o444)
    argv = [str(a.binary), '--model', 'cm-cas', '--cm-identity-profile', 'observed-cm-cas-20261205',
            '--max-guest-us', str(a.seconds*1000000), '--max-instructions', str(instructions),
            '--max-wall-seconds', str(a.wall_seconds), '--no-instruction-tail',
            '--trace-limit', '0', '--io-trace-limit', str(a.io_limit), '--watch-pc-limit', '1',
            '--stop-on-bad', '--stop-on-fault', '--trace', str(out/'trace.jsonl'),
            '--summary', str(out/'summary.json'), '--frame', str(out/'frame.ppm'),
            '--snapshot-out', str(out/'final.snp')]
    argv += ['--usb-protocol', a.usb_protocol]
    if snapshot:
        argv += ['--snapshot-in', snapshot['path']]
    else:
        argv += ['--boot1', str(a.boot1), '--flash', str(media), '--entry', '0']
    for pc in (0, 0x11800000, 0x10000000, 0x10001F5C, 0xA4009850,
               0x10587D50, 0x10056268, 0x100B5414, 0x100B3114, 0x100B58F8,
               0xA400985C, 0xA400987C, 0xA40098F8, 0xA4009A0C, 0xA4009A60,
               0xA4009714, 0xA40097F8, 0xA400984C, 0xA4009858,
               0xA4009878, 0xA40098F4,
               0x10107584,0x10107218,0x10107188,0x10104ba8,
               0x10002158,0x101072e4,0x101078a8,
               0x1000252c,0x10002400,0x10107a2c,0x10040454,
               0x10002480,0x100024a0,0x1010723c,0x10107250):
        argv += ['--watch-pc', hex(pc)]
    if a.sample_us:
        (out/'samples').mkdir()
        argv += ['--sample-dir', str(out/'samples')]
        for us in a.sample_us:
            argv += ['--sample-at-us', str(us)]
    for event in a.key:
        argv += ['--key-at-us', *map(str, event)]
    for event in touches:
        argv += ['--touch-at-us', *map(str,event)]
    for event in a.vbus:
        argv += ['--usb-vbus-at-us', *map(str, event)]
    if usb:
        argv += ['--usb-after-us', '500000', '--stop-after-usb']
        for item in contract['send']:
            argv += ['--send-file', item['local'], item['remote']]
        for item in contract['get']:
            argv += ['--get-file', item['remote'], str(out/item['name'])]
    environment = dict(PN_HISTORY_SPARSE_FLAGS='1', PN_NAND_READONLY='1',
                       PN_AUDIT_SNAPSHOT_FLASH=str(media), PN_AUDIT_SNAPSHOT_BOOT1=str(a.boot1),
                       PN_NAND_AUDIT=str(out/'nand.jsonl'), PN_NAND_AUDIT_MAX_SITES='65536',
                       PN_NAND_DELTA=str(out/'final.delta'), LD_PRELOAD=str(a.fixed_time))
    if a.cpu_reset:
        (out/'phases').mkdir()
        environment.update(PN_SI34_PHASE_DIR=str(out/'phases'), PN_SI34_ACTION='cpu-only',
                           PN_SI34_TRIGGER='step' if a.cpu_reset == 'idle' else 'pc',
                           PN_SI34_TRIGGER_VALUE='0' if a.cpu_reset == 'idle' else str(0x10056268),
                           PN_SI34_OCCURRENCE='1')
    shutil.copy2(__file__, out/'runner-source.py')
    save(out/'PLAN.json', dict(schema='si34-wfi-stock-plan/3', inputs=inputs, runner=pin(__file__),
                              argv=argv, environment=environment, media_preimage=preimage,
                              ordinary_key_events=a.key, cold_boot1=not snapshot,
                              ordinary_touch_events=touches,
                              ordinary_VBUS_events=a.vbus,
                              ordinary_USB_actions=usb, instruction_limit=instructions,
                              USB_contract=contract, host_usb_protocol=a.usb_protocol,
                              CPU_only_reset=a.cpu_reset, preserved_runner=pin(out/'runner-source.py'),
                              snapshot_rewritten=False, RAM_or_register_injection=False,
                              device_controls_modified=False, physical_execution=False))
    env = {k: v for k, v in os.environ.items() if not k.startswith(('PN_', 'PNR_')) and k != 'LD_PRELOAD'}
    env.update(environment)
    started = time.monotonic(); peak = 0; forced = None
    with (out/'console.log').open('xb') as log, (out/'HOST-OBSERVATIONS.jsonl').open('x') as hostlog:
        proc = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
        next_host_sample = 0
        while proc.poll() is None:
            try:
                rows = Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                peak = max(peak, next((int(x.split()[1]) for x in rows if x.startswith('VmRSS:')), 0))
            except FileNotFoundError:
                pass
            elapsed = time.monotonic()-started
            if elapsed >= next_host_sample:
                memory = {line.split(':',1)[0]:line.split(':',1)[1].strip()
                          for line in Path('/proc/meminfo').read_text().splitlines()
                          if line.startswith(('MemAvailable:', 'MemFree:', 'Shmem:'))}
                hostlog.write(json.dumps(dict(seconds=elapsed, peak_RSS_KiB=peak,
                                              memory=memory, output_free_bytes=shutil.disk_usage(out).free))+'\n')
                hostlog.flush(); next_host_sample = elapsed+1
            if contract:
                try: check_readback_bounds(contract, out)
                except ValueError as error: forced = str(error)
            if peak > a.rss_mib*1024: forced = 'RSS bound exceeded'
            if time.monotonic()-started > a.wall_seconds+30: forced = 'external wall bound exceeded'
            if shutil.disk_usage(out).free < 1050*1024*1024: forced = 'disk bound exceeded'
            if forced:
                proc.terminate()
                try: proc.wait(timeout=3)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
                break
            time.sleep(.1)
        rc = proc.wait()
    summary = json.loads((out/'summary.json').read_text()) if (out/'summary.json').exists() else None
    unchanged = all(pin(v['path']) == v for v in inputs.values())
    media_unchanged = pin(media) == preimage
    clean = bool(rc == 0 and not forced and unchanged and media_unchanged and summary and
                 summary['stop_reason'] == ('usb-actions-complete' if usb else 'guest-time-limit') and summary['unsupported_accesses'] == 0 and
                 all(summary['fault_state'][k] == 0 for k in ('address', 'data_status', 'instruction_status')))
    readbacks = []
    if contract:
        actions = summary.get('usb_actions', []) if summary else []
        clean = clean and [(x['kind'], x['remote']) for x in actions] == expected_actions(contract) and all(
            x['finished'] and x['progress'] == 100 for x in actions)
        readbacks = readback_receipts(contract, out)
        clean = clean and all(x['received'] and (x['expected'] is None or x['exact']) for x in readbacks)
    audit = [json.loads(line) for line in (out/'nand.jsonl').read_text().splitlines()] if (out/'nand.jsonl').exists() else []
    coverage = any(x['kind'] == 'audit-coverage' and x.get('complete') for x in audit)
    intents = sum(x['kind'] == 'mutation-intent' for x in audit)
    commits = sum(x['kind'] == 'mutation-committed' for x in audit)
    paired = None; materialized = None
    if clean and coverage and intents == commits and sum(x['kind'] == 'delta-export-complete' for x in audit) == 1:
        media.chmod(0o644)
        materialized = apply_delta(media, out/'final.delta')
        media.chmod(0o444)
        paired = dict(snapshot=pin(out/'final.snp'), media=pin(media))
    else:
        clean = False
    result = dict(schema='si34-wfi-stock-segment/3', inputs=inputs, plan=pin(out/'PLAN.json'),
                  clean=clean, returncode=rc, forced_stop=forced, peak_RSS_KiB=peak,
                  wall_seconds=time.monotonic()-started, inputs_unchanged=unchanged,
                  media_unchanged_during_guest=media_unchanged, summary=summary,
                  NAND_audit_complete=coverage, mutation_intents=intents, commits=commits,
                  materialized_media=materialized, paired_state=paired,
                  USB_readbacks=readbacks, USB_exact_backup_qualified=False,
                  host_usb_protocol=a.usb_protocol,
                  host_observations=pin(out/'HOST-OBSERVATIONS.jsonl'),
                  snapshot_rewritten=False, RAM_or_register_injection=False,
                  physical_execution=False, deep_sleep_qualified=False)
    if a.cpu_reset:
        result['reset_phases'] = [dict(metadata=pin(p), observation=json.loads(p.read_text()))
                                  for p in sorted((out/'phases').glob('*.json'))]
    save(out/'RESULT.json', result)
    print(json.dumps({k: result[k] for k in ('clean', 'returncode', 'forced_stop', 'peak_RSS_KiB', 'wall_seconds', 'mutation_intents', 'commits')}))


if __name__ == '__main__':
    main()
