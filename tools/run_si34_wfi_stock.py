#!/usr/bin/env python3
"""Bounded stock boot/idle observation on independent NAND, without RAM edits.

Cold mode starts the supplied Boot1 at its reset vector. Resume mode accepts
only the snapshot emitted by a completed run of this tool and its paired media.
Every input is pinned, readonly host NAND uses the existing model COW path, and
only complete exported blocks are materialized after clean process termination.
This runner does not grant physical or firmware-admission qualification.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from si34_lifecycle_stock import apply_delta, pin, save


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('binary', 'boot1', 'nand', 'fixed-time', 'output'):
        ap.add_argument('--'+name, type=Path, required=True)
    ap.add_argument('--parent', type=Path)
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
    ap.add_argument('--usb-actions', type=Path,
                    help='bounded ordinary PUT/GET with exact readback, on a clean parent')
    a = ap.parse_args()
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
    usb = None
    if a.usb_actions:
        if not a.parent or a.cpu_reset or a.vbus or a.key or touches:
            raise ValueError('USB queue requires an isolated clean parent continuation')
        inputs['usb_actions'] = pin(a.usb_actions)
        usb = json.loads(a.usb_actions.read_text())
        if set(usb) != {'send', 'get'} or not 1 <= len(usb['send']) == len(usb['get']) <= 4:
            raise ValueError('bounded paired ordinary USB PUT/GET required')
        remotes = set()
        for i, (send, get) in enumerate(zip(usb['send'], usb['get'])):
            if set(send) != {'local', 'remote'} or set(get) != {'remote', 'name', 'expected'}:
                raise ValueError('USB action fields')
            remote = send['remote']
            if not isinstance(remote, str) or not remote.startswith('/') or '\x00' in remote or len(remote) >= 240 or '..' in remote.split('/') or remote in remotes:
                raise ValueError('ordinary USB remote path')
            remotes.add(remote)
            if get['remote'] != remote or get['name'] != 'readback-'+str(i)+'.tns':
                raise ValueError('paired unique readback required')
            inputs['send_'+str(i)] = pin(send['local'])
            if get['expected'] != inputs['send_'+str(i)]:
                raise ValueError('exact local readback expectation required')
    if inputs['nand']['bytes'] != 138412032 or inputs['boot1']['bytes'] != 524288:
        raise ValueError('exact CM NAND/Boot1 geometry required')
    snapshot = None
    if a.parent:
        inputs['parent'] = pin(a.parent)
        parent = json.loads(a.parent.read_text())
        if parent['schema'] != 'si34-wfi-stock-segment/1' or not parent['clean']:
            raise ValueError('clean parent segment required')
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
            '--max-guest-us', str(a.seconds*1000000), '--max-instructions', '8000000000',
            '--max-wall-seconds', str(a.wall_seconds), '--no-instruction-tail',
            '--trace-limit', '0', '--io-trace-limit', str(a.io_limit), '--watch-pc-limit', '1',
            '--stop-on-bad', '--stop-on-fault', '--trace', str(out/'trace.jsonl'),
            '--summary', str(out/'summary.json'), '--frame', str(out/'frame.ppm'),
            '--snapshot-out', str(out/'final.snp')]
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
        for item in usb['send']:
            argv += ['--send-file', item['local'], item['remote']]
        for item in usb['get']:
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
    save(out/'PLAN.json', dict(schema='si34-wfi-stock-plan/1', inputs=inputs, runner=pin(__file__),
                              argv=argv, environment=environment, media_preimage=preimage,
                              ordinary_key_events=a.key, cold_boot1=not snapshot,
                              ordinary_touch_events=touches,
                              ordinary_VBUS_events=a.vbus,
                              ordinary_USB_actions=usb,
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
    if usb:
        actions = summary.get('usb_actions', []) if summary else []
        clean = clean and len(actions) == len(usb['send'])+len(usb['get']) and all(x['finished'] and x['progress'] == 100 for x in actions)
        for item in usb['get']:
            p = out/item['name']; actual = pin(p) if p.is_file() else None
            exact = bool(actual and all(actual[k] == item['expected'][k] for k in ('bytes', 'sha256')))
            readbacks.append(dict(remote=item['remote'], actual=actual, exact=exact))
        clean = clean and all(x['exact'] for x in readbacks)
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
    result = dict(schema='si34-wfi-stock-segment/1', inputs=inputs, plan=pin(out/'PLAN.json'),
                  clean=clean, returncode=rc, forced_stop=forced, peak_RSS_KiB=peak,
                  wall_seconds=time.monotonic()-started, inputs_unchanged=unchanged,
                  media_unchanged_during_guest=media_unchanged, summary=summary,
                  NAND_audit_complete=coverage, mutation_intents=intents, commits=commits,
                  materialized_media=materialized, paired_state=paired,
                  USB_readbacks=readbacks, host_observations=pin(out/'HOST-OBSERVATIONS.jsonl'),
                  snapshot_rewritten=False, RAM_or_register_injection=False,
                  physical_execution=False, deep_sleep_qualified=False)
    if a.cpu_reset:
        result['reset_phases'] = [dict(metadata=pin(p), observation=json.loads(p.read_text()))
                                  for p in sorted((out/'phases').glob('*.json'))]
    save(out/'RESULT.json', result)
    print(json.dumps({k: result[k] for k in ('clean', 'returncode', 'forced_stop', 'peak_RSS_KiB', 'wall_seconds', 'mutation_intents', 'commits')}))


if __name__ == '__main__':
    main()
