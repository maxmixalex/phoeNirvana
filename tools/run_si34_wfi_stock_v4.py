#!/usr/bin/env python3
"""Ordinary PN0306 v4 continuation and exact large fixed-seed PUT / full GET.

The historical v1/v2/v3 runners and readers remain unchanged. This explicit
version adds only the pinned 32/48/64 MiB retained seeds, phase-sized budgets,
and streaming NAND audit accounting. A completed PUT must be followed by its
exact independent full GET before ordinary Launcher/UI continuation.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from si34_lifecycle_stock import apply_delta, pin, save
from si34_fixed_seed_usb import (require, read_json, validate_usb, execution_budget,
    is_fixed, seed_receipt, check_parent_phase, scan_nand_audit,
    readback_receipts, check_readback_bounds, expected_actions)


def mem_available():
    for line in Path('/proc/meminfo').read_text().splitlines():
        if line.startswith('MemAvailable:'):
            return int(line.split()[1]) * 1024
    raise ValueError('host MemAvailable is unavailable')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('binary', 'boot1', 'nand', 'fixed-time', 'output'):
        ap.add_argument('--'+name, type=Path, required=True)
    ap.add_argument('--parent', type=Path, required=True)
    ap.add_argument('--seconds', type=int)
    ap.add_argument('--wall-seconds', type=int)
    ap.add_argument('--rss-mib', type=int)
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
    require(not a.cpu_reset, 'v4 permits ordinary continuation only; no CPU reset')
    usb = read_json(a.usb_actions) if a.usb_actions else None
    contract = validate_usb(usb) if usb is not None else None
    budget = execution_budget(contract, a.seconds, a.wall_seconds, a.rss_mib)
    a.seconds, a.wall_seconds, a.rss_mib = (budget[k] for k in
        ('guest_seconds', 'wall_seconds', 'rss_mib'))
    if is_fixed(contract):
        require(a.usb_protocol == 'native' and a.io_limit == 0,
                'fixed seed uses the original stock native USB protocol and no MMIO trace')
    from read_si34_power_endpoint_v4 import verify_sources
    verify_sources()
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
    if a.usb_actions and (a.vbus or a.key or touches or a.sample_us):
        raise ValueError('USB queue requires an isolated clean parent continuation')
    inputs = {name: pin(getattr(a, name)) for name in ('binary', 'boot1', 'nand', 'fixed_time')}
    for role in ('binary', 'boot1', 'nand', 'fixed_time'):
        setattr(a, role, Path(inputs[role]['path']))
    if a.usb_actions:
        inputs['usb_actions'] = pin(a.usb_actions)
        require(read_json(a.usb_actions) == usb, 'USB action record changed during preparation')
        inputs.update(contract['inputs'])
    instructions = budget['instructions']
    if inputs['nand']['bytes'] != 138412032 or inputs['boot1']['bytes'] != 524288:
        raise ValueError('exact CM NAND/Boot1 geometry required')
    snapshot = None
    if a.parent:
        inputs['parent'] = pin(a.parent)
        parent = json.loads(a.parent.read_text())
        from read_si34_power_endpoint import checked, gate as old_gate
        from read_si34_power_endpoint_v2 import gate as new_gate
        from read_si34_power_endpoint_v3 import gate as protocol_gate
        from read_si34_power_endpoint_v4 import gate as fixed_gate
        gates = {'si34-wfi-stock-segment/1': old_gate, 'si34-wfi-stock-segment/2': new_gate,
                 'si34-wfi-stock-segment/3': protocol_gate, 'si34-wfi-stock-segment/4': fixed_gate}
        require(parent.get('schema') in gates, 'explicit original, v2, v3 or v4 ordinary parent')
        plan = json.loads(checked(parent['plan']).read_text())
        gates[parent['schema']](parent, plan)
        check_parent_phase(parent, plan, inputs['parent'], contract)
        for role in ('binary', 'boot1', 'fixed_time'):
            require(inputs[role] == parent['inputs'][role], 'exact parent model/Boot1/time required')
        snapshot = parent['paired_state']['snapshot']
        if pin(snapshot['path']) != snapshot or inputs['nand'] != parent['paired_state']['media']:
            raise ValueError('exact emitted snapshot/media pair required')
        if inputs['binary'] != parent['inputs']['binary']:
            raise ValueError('resume model differs from actual parent')
        inputs['snapshot'] = snapshot
    out = a.output.resolve()
    require(not out.exists(), 'new independent output directory required')
    existing_parent = next(p for p in out.parents if p.exists())
    minimum_mib = budget['minimum_free_mib']
    if shutil.disk_usage(existing_parent).free < minimum_mib*1024*1024:
        raise ValueError(f'need {minimum_mib} MiB free for independent media and observations')
    require(mem_available() >= budget['minimum_mem_available_mib'] * 1024 * 1024,
            'insufficient host MemAvailable for the fixed transfer budget')
    out.mkdir(parents=True, exist_ok=False)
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
    argv += ['--snapshot-in', snapshot['path']]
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
                       PN_NAND_AUDIT=str(out/'nand.jsonl'), PN_NAND_AUDIT_MAX_SITES=str(budget['nand_audit_max_sites']),
                       PN_NAND_DELTA=str(out/'final.delta'), LD_PRELOAD=str(a.fixed_time))
    shutil.copy2(__file__, out/'runner-source.py')
    contracts = {}
    preserved_contracts = {}
    for name, filename in (('fixed_seed', 'si34_fixed_seed_usb.py'), ('small_usb', 'run_si34_wfi_stock_v3.py')):
        source = Path(__file__).with_name(filename)
        preserved = out/(name+'-contract-source.py')
        shutil.copy2(source, preserved)
        contracts[name] = pin(source); preserved_contracts[name] = pin(preserved)
    save(out/'PLAN.json', dict(schema='si34-wfi-stock-plan/4', inputs=inputs, runner=pin(__file__),
                              contract_sources=contracts, preserved_contract_sources=preserved_contracts,
                              resource_budget=budget,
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
            if shutil.disk_usage(out).free < budget['disk_floor_mib']*1024*1024:
                forced = 'disk bound exceeded'
            audit_path = out/'nand.jsonl'
            if audit_path.exists() and audit_path.stat().st_size > budget['nand_audit_bytes']:
                forced = 'NAND evidence byte bound exceeded'
            if mem_available() < budget['runtime_mem_floor_mib'] * 1024 * 1024:
                forced = 'host MemAvailable floor exceeded'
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
    try:
        audit = scan_nand_audit(out/'nand.jsonl', budget['nand_audit_bytes'])
        audit_error = None
    except (ValueError, OSError) as error:
        audit = None; audit_error = str(error)
    coverage = bool(audit and audit['complete'])
    intents = audit['mutation_intents'] if audit else 0
    commits = audit['commits'] if audit else 0
    paired = None; materialized = None
    if clean and coverage and intents == commits:
        media.chmod(0o644)
        materialized = apply_delta(media, out/'final.delta')
        media.chmod(0o444)
        paired = dict(snapshot=pin(out/'final.snp'), media=pin(media))
    else:
        clean = False
    result = dict(schema='si34-wfi-stock-segment/4', inputs=inputs, plan=pin(out/'PLAN.json'),
                  clean=clean, returncode=rc, forced_stop=forced, peak_RSS_KiB=peak,
                  wall_seconds=time.monotonic()-started, inputs_unchanged=unchanged,
                  media_unchanged_during_guest=media_unchanged, summary=summary,
                  NAND_audit_complete=coverage, NAND_audit=audit, NAND_audit_error=audit_error,
                  mutation_intents=intents, commits=commits, seed_transfer=seed_receipt(contract, clean),
                  materialized_media=materialized, paired_state=paired,
                  USB_readbacks=readbacks, USB_exact_backup_qualified=False,
                  host_usb_protocol=a.usb_protocol,
                  host_observations=pin(out/'HOST-OBSERVATIONS.jsonl'),
                  snapshot_rewritten=False, RAM_or_register_injection=False,
                  physical_execution=False, deep_sleep_qualified=False)
    save(out/'RESULT.json', result)
    print(json.dumps({k: result[k] for k in ('clean', 'returncode', 'forced_stop', 'peak_RSS_KiB', 'wall_seconds', 'mutation_intents', 'commits')}))


if __name__ == '__main__':
    main()
