#!/usr/bin/env python3
"""Read USB descriptors on an isolated, strictly admitted ordinary endpoint.

Uses the existing model's control-transfer path. The original v1/v2/v3
admission readers and runners are unchanged. This observation is not a v3
continuation, WebUSB connection, filesystem-capacity test, or device approval.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from si34_lifecycle_stock import apply_delta, pin, save
from read_si34_power_endpoint import checked, gate as gate_v1
from read_si34_power_endpoint_v2 import gate as gate_v2
from read_si34_power_endpoint_v3 import gate as gate_v3


def require(ok, message):
    if not ok:
        raise ValueError(message)


def parse_descriptors(summary):
    """Validate full observed descriptor bytes; never fill missing fields."""
    require(summary.get('usb_descriptors_complete') is True, 'descriptor enumeration incomplete')
    rows = summary.get('usb_descriptors')
    require(type(rows) is list and 3 <= len(rows) <= 6, 'expected device/configuration/string reads')
    expected = [0x100, 0x200, 0x300]
    raw = []
    for row in rows:
        require(type(row) is dict and row.get('complete') is True and
                type(row.get('hex')) is str and len(row['hex']) <= 510,
                'incomplete or oversized descriptor response')
        data = bytes.fromhex(row['hex'])
        require(data and len(data) >= 2 and data[0] >= 2, 'short descriptor header')
        raw.append(data)
    device, config, languages = raw[:3]
    require(len(device) == 18 and device[:2] == bytes((18, 1)), 'full device descriptor required')
    require(len(config) >= 9 and config[:2] == bytes((9, 2)) and
            int.from_bytes(config[2:4], 'little') == len(config),
            'full first configuration descriptor required')
    require(languages[1] == 3 and languages[0] == len(languages) and
            len(languages) >= 4 and len(languages) % 2 == 0, 'full USB language descriptor required')
    expected += [0x300 | index for index in device[14:17] if index]
    require([r.get('value') for r in rows] == expected, 'descriptor request order differs')
    language = int.from_bytes(languages[2:4], 'little')
    require(all(r.get('language') == 0 for r in rows[:3]) and
            all(r.get('language') == language for r in rows[3:]), 'descriptor language differs')
    strings = []
    for row, data in zip(rows[3:], raw[3:]):
        require(data[1] == 3 and data[0] == len(data) and len(data) % 2 == 0,
                'full USB string descriptor required')
        strings.append(dict(index=row['value'] & 255, language=language,
                            text=data[2:].decode('utf-16le'), hex=data.hex()))
    interfaces = []
    offset = 0
    current = None
    while offset < len(config):
        require(offset + 2 <= len(config), 'truncated configuration child header')
        length, kind = config[offset:offset+2]
        require(length >= 2 and offset + length <= len(config), 'truncated configuration child')
        part = config[offset:offset+length]
        if kind == 4:
            require(length >= 9, 'short interface descriptor')
            current = dict(number=part[2], alternate=part[3], declared_endpoints=part[4],
                           interface_class=part[5], subclass=part[6], protocol=part[7],
                           hex=part.hex(), endpoints=[])
            interfaces.append(current)
        elif kind == 5:
            require(current is not None and length >= 7, 'orphan or short endpoint descriptor')
            current['endpoints'].append(dict(address=part[2], number=part[2] & 15,
                direction='in' if part[2] & 128 else 'out', transfer_type=part[3] & 3,
                max_packet_size=int.from_bytes(part[4:6], 'little') & 0x7ff,
                interval=part[6], hex=part.hex()))
        offset += length
    require(all(i['declared_endpoints'] == len(i['endpoints']) for i in interfaces),
            'interface endpoint count differs')
    require(len({i['number'] for i in interfaces}) == config[4], 'configuration interface count differs')
    vid, pid = int.from_bytes(device[8:10], 'little'), int.from_bytes(device[10:12], 'little')
    default = 'nnse' if vid == 0x0451 and pid == 0xe022 else (
        'navnet' if vid == 0x0451 and pid in (0xe012, 0xe01c) else 'unknown')
    return dict(raw_requests=rows, device=dict(hex=device.hex(), vid=vid, pid=pid,
        usb_bcd=int.from_bytes(device[2:4], 'little'), ep0_packet_size=device[7],
        device_bcd=int.from_bytes(device[12:14], 'little'), configurations=device[17]),
        first_configuration=dict(hex=config.hex(), value=config[5], attributes=config[7],
            max_power_2mA=config[8], interfaces=interfaces), strings=strings,
        other_configurations_not_requested=max(0, device[17]-1),
        upstream_default_transport=default,
        transport_rule_source='adriweb/tilibs@1911d108fb9ac167739c7b430a505e7383c79b82',
        real_browser_connection_verified=False)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--parent', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--usb-protocol', choices=('native', 'nnse'), required=True)
    ap.add_argument('--seconds', type=int, default=12)
    ap.add_argument('--wall-seconds', type=int, default=180)
    ap.add_argument('--rss-mib', type=int, default=768)
    a = ap.parse_args()
    require(1 <= a.seconds <= 120 and 1 <= a.wall_seconds <= 600 and 256 <= a.rss_mib <= 1024,
            'bounded model execution required')
    parent = json.loads(a.parent.read_text())
    gates = {'si34-wfi-stock-segment/1': gate_v1, 'si34-wfi-stock-segment/2': gate_v2,
             'si34-wfi-stock-segment/3': gate_v3}
    require(parent.get('schema') in gates, 'existing ordinary parent required')
    plan = json.loads(checked(parent['plan']).read_text())
    gates[parent['schema']](parent, plan)
    inputs = {role: parent['inputs'][role] for role in ('binary', 'boot1', 'fixed_time')}
    inputs.update(parent=pin(a.parent), snapshot=parent['paired_state']['snapshot'],
                  nand=parent['paired_state']['media'])
    for row in inputs.values():
        checked(row)
    require(inputs['nand']['bytes'] == 138412032 and inputs['boot1']['bytes'] == 524288,
            'exact CM NAND/Boot1 geometry required')
    host = parent['summary']['usb_host']
    require(host['pending_actions'] == 0 and host['sending'] is False and
            parent['summary'].get('usb_host_packet_queue', 0) == 0,
            'parent has pending USB work')
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    require(shutil.disk_usage(out).free >= 1400*1024*1024, 'need 1400 MiB free for independent media')
    media = out/'media.raw'
    with Path(inputs['nand']['path']).open('rb') as src, media.open('xb') as dst:
        shutil.copyfileobj(src, dst, 1 << 20)
        dst.flush(); os.fsync(dst.fileno())
    preimage = pin(media)
    require(preimage['sha256'] == inputs['nand']['sha256'] and
            media.stat().st_ino != Path(inputs['nand']['path']).stat().st_ino,
            'independent exact media copy required')
    media.chmod(0o444)
    argv = [inputs['binary']['path'], '--model', 'cm-cas', '--cm-identity-profile',
        'observed-cm-cas-20261205', '--snapshot-in', inputs['snapshot']['path'],
        '--max-guest-us', str(a.seconds*1000000), '--max-instructions', '8000000000',
        '--max-wall-seconds', str(a.wall_seconds), '--no-instruction-tail',
        '--trace-limit', '0', '--io-trace-limit', '0', '--watch-pc-limit', '1',
        '--stop-on-bad', '--stop-on-fault', '--trace', str(out/'trace.jsonl'),
        '--summary', str(out/'summary.json'), '--frame', str(out/'frame.ppm'),
        '--snapshot-out', str(out/'final.snp'), '--usb-protocol', a.usb_protocol,
        '--usb-after-us', '500000', '--usb-descriptors', '--stop-after-usb']
    environment = dict(PN_HISTORY_SPARSE_FLAGS='1', PN_NAND_READONLY='1',
        PN_AUDIT_SNAPSHOT_FLASH=str(media), PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],
        PN_NAND_AUDIT=str(out/'nand.jsonl'), PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(out/'final.delta'), LD_PRELOAD=inputs['fixed_time']['path'])
    shutil.copy2(__file__, out/'runner-source.py')
    save(out/'PLAN.json', dict(schema='si34-usb-descriptor-plan/1', inputs=inputs,
        runner=pin(__file__), preserved_runner=pin(out/'runner-source.py'), argv=argv,
        environment=environment, media_preimage=preimage, CPU_reset=False,
        ordinary_USB_descriptor_reads=True, physical_execution=False,
        snapshot_rewritten=False, RAM_or_register_injection=False, device_controls_modified=False))
    env = {k:v for k,v in os.environ.items() if not k.startswith(('PN_', 'PNR_')) and k != 'LD_PRELOAD'}
    env.update(environment)
    started, peak, forced = time.monotonic(), 0, None
    with (out/'console.log').open('xb') as log:
        proc = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
        while proc.poll() is None:
            try:
                rows = Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                peak = max(peak, next((int(x.split()[1]) for x in rows if x.startswith('VmRSS:')), 0))
            except FileNotFoundError:
                pass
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
        summary['stop_reason'] == 'usb-actions-complete' and summary['unsupported_accesses'] == 0 and
        summary['halted_exception'] == -1 and summary['usb_actions'] == [] and
        all(summary['fault_state'][k] == 0 for k in ('address', 'data_status', 'instruction_status')))
    descriptors, descriptor_error = None, None
    try:
        if summary is not None: descriptors = parse_descriptors(summary)
    except (ValueError, KeyError, TypeError, UnicodeError) as error:
        descriptor_error = str(error)
    clean = clean and descriptors is not None
    audit = [json.loads(line) for line in (out/'nand.jsonl').read_text().splitlines()] if (out/'nand.jsonl').exists() else []
    coverage = any(x['kind'] == 'audit-coverage' and x.get('complete') for x in audit)
    intents = sum(x['kind'] == 'mutation-intent' for x in audit)
    commits = sum(x['kind'] == 'mutation-committed' for x in audit)
    paired = materialized = None
    if clean and coverage and intents == commits and sum(x['kind'] == 'delta-export-complete' for x in audit) == 1:
        media.chmod(0o644)
        materialized = apply_delta(media, out/'final.delta')
        media.chmod(0o444)
        paired = dict(snapshot=pin(out/'final.snp'), media=pin(media))
    else:
        clean = False
    result = dict(schema='si34-usb-descriptor-observation/1', inputs=inputs,
        plan=pin(out/'PLAN.json'), clean=clean, returncode=rc, forced_stop=forced,
        peak_RSS_KiB=peak, wall_seconds=time.monotonic()-started, summary=summary,
        inputs_unchanged=unchanged, media_unchanged_during_guest=media_unchanged,
        NAND_audit_complete=coverage, mutation_intents=intents, commits=commits,
        materialized_media=materialized, paired_state=paired, descriptors=descriptors,
        descriptor_error=descriptor_error, physical_execution=False,
        real_browser_connection_verified=False, filesystem_capacity_verified=False,
        snapshot_rewritten=False, RAM_or_register_injection=False)
    save(out/'RESULT.json', result)
    print(json.dumps({k: result[k] for k in ('clean', 'returncode', 'forced_stop', 'descriptor_error',
        'peak_RSS_KiB', 'wall_seconds', 'mutation_intents', 'commits')}))
    return 0 if clean else 1


if __name__ == '__main__':
    raise SystemExit(main())
