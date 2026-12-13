#!/usr/bin/env python3
"""Exact retained 32/48/64 MiB seed transfers over ordinary model USB.

This contract transports existing native-created bytes. It neither generates a
disk nor qualifies its filesystem, ordinary launch, recovery, or real hardware.
The immutable retained binding and seed hashes deliberately admit no arbitrary
large input. PUT and full independent GET are separate normal USB segments.
"""
import argparse
import json
from pathlib import Path

from si34_lifecycle_stock import pin
from run_si34_wfi_stock_v3 import (
    require, read_json, validate_usb as validate_small_usb,
    readback_receipts, check_readback_bounds, expected_actions)

SCHEMA = 'si34-fixed-capacity-seed-USB/1'
REMOTE = '/phoe-os.pnsc.tns'
MIB = 1024 * 1024
RETAINED_SCHEMA = 'si34-offline-retained-capacity-binding/1'
RESOURCE_SHA = '06b63602cdd5071b87714bae4f810b95270a0168ef4c841367c42168c378fefe'
FAMILY_SHA = 'de200e1ec57da0f28aec1afaa9a1413dce94a31128ca470be837c8e07ee1cf57'
FIXED = {
    32: dict(binding_bytes=2473,
        binding_sha256='1b03f3eabdc6cccbca603ecefd7305dcf7a4db791860c76490ff211e4d750a7a',
        seed_sha256='0fbfd5f4e8bb55901d2cc6870519b8fefce33f084ae12ecc6e377832ca1f16db',
        uuid='20261210000000000000000000000120'),
    48: dict(binding_bytes=2473,
        binding_sha256='363bdf06b3d9dc4e508381ba624ae27a44d9d63781fc5fb980d02fe9a6234539',
        seed_sha256='308c5897c354088904914f168b957044fea6db3c1bf7d032bc36b835f40278dd',
        uuid='20261210000000000000000000000130'),
    64: dict(binding_bytes=2473,
        binding_sha256='e2e8e7fd849e6b252e00a1d2504052f87721b637a4e4f6bb2d15d9f3536711ec',
        seed_sha256='7cb8a36968e2dc550b04075bbfab146d746227af924e22733ba8d22aea7c09e7',
        uuid='20261210000000000000000000000140'),
}


def exact_file(row, maximum):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'},
            'exact fixed-seed input pin required')
    require(type(row['path']) is str and Path(row['path']).is_absolute() and
            type(row['bytes']) is int and 0 < row['bytes'] <= maximum and
            type(row['sha256']) is str and len(row['sha256']) == 64 and
            all(c in '0123456789abcdef' for c in row['sha256']), 'typed fixed-seed input pin')
    p = Path(row['path'])
    require(p.is_file() and not any(q.is_symlink() for q in (p, *p.parents)),
            'regular non-symlink fixed-seed input')
    require(pin(p) == row, 'changed fixed-seed input: ' + str(p))
    return p


def fixed_budget(capacity_mib, phase):
    require(type(capacity_mib) is int and capacity_mib in FIXED and
            phase in ('put', 'verify-get'), 'fixed capacity and transfer phase required')
    units = capacity_mib // 16
    put = phase == 'put'
    # R6: 16 MiB paired transfer reached 120 model seconds with PUT complete,
    # GET 72%, 15.705B instructions. Its separate full GET used 6.035B. These
    # fixed budgets give bounded headroom, not a performance/pass prediction.
    return dict(guest_seconds=(180 if put else 90) * units,
        instructions=(20000000000 if put else 10000000000) * units,
        wall_seconds=(600 if put else 300) * units, rss_mib=768,
        nand_audit_bytes=(32 + 64 * units if put else 32) * MIB,
        minimum_free_mib=1400 + 128 * units, disk_floor_mib=1050,
        minimum_mem_available_mib=(1536 + 256 * units if put else 1536 + 128 * units),
        runtime_mem_floor_mib=256, nand_audit_max_sites=65536)


def validate_fixed_seed(value):
    require(type(value) is dict and value.get('schema') == SCHEMA and
            set(value) == {'schema', 'phase', 'capacity_mib', 'binding', 'seed', 'put_result'},
            'explicit fixed-seed USB fields required')
    capacity, phase = value['capacity_mib'], value['phase']
    budget = fixed_budget(capacity, phase)
    known = FIXED[capacity]
    binding, seed = value['binding'], value['seed']
    require(type(binding) is dict and binding.get('bytes') == known['binding_bytes'] and
            binding.get('sha256') == known['binding_sha256'],
            'exact retained STORAGE manifest identity required')
    record = read_json(exact_file(binding, 16384))
    storage = record.get('storage', {})
    file_bytes = capacity * MIB + 22528
    expected = dict(format=3, transaction_protocol=1, sector_bytes=2048,
        sectors=capacity * 512, file_bytes=file_bytes, outer_sectors=59008,
        uuid=known['uuid'], profile='Standard', resource_contract_sha256=RESOURCE_SHA,
        initial_container_sha256=known['seed_sha256'])
    require(record.get('schema') == RETAINED_SCHEMA and
            all(storage.get(k) == v for k, v in expected.items()) and
            record.get('basis', {}).get('native_family', {}).get('sha256') == FAMILY_SHA,
            'fixed retained capacity geometry or family differs')
    require(type(seed) is dict and seed == record.get('inputs', {}).get('container') and
            seed.get('bytes') == file_bytes and seed.get('sha256') == known['seed_sha256'],
            'fixed seed must match retained capacity, UUID and full digest')
    exact_file(seed, file_bytes)
    inputs = dict(fixed_seed_binding=binding, fixed_seed=seed)
    if phase == 'put':
        require(value['put_result'] is None, 'PUT has no prior PUT receipt')
    else:
        exact_file(value['put_result'], 1024 * 1024)
        inputs['fixed_seed_put_result'] = value['put_result']
    return dict(mode='fixed-seed', phase=phase, capacity_mib=capacity,
        binding=binding, seed=seed, put_result=value['put_result'],
        send=[dict(local=seed['path'], remote=REMOTE)] if phase == 'put' else [],
        get=[] if phase == 'put' else [dict(remote=REMOTE, name='readback-0.tns',
                                         expected=seed, max_bytes=file_bytes)],
        inputs=inputs, instructions=budget['instructions'], budget=budget)


def validate_usb(value):
    if type(value) is dict and value.get('schema') == SCHEMA:
        return validate_fixed_seed(value)
    return validate_small_usb(value)


def is_fixed(contract):
    return contract is not None and contract.get('mode') == 'fixed-seed'


def execution_budget(contract, seconds=None, wall_seconds=None, rss_mib=None):
    if is_fixed(contract):
        budget = fixed_budget(contract['capacity_mib'], contract['phase'])
        require(all(value is None or type(value) is int and value == budget[key]
            for key, value in (('guest_seconds', seconds), ('wall_seconds', wall_seconds),
                               ('rss_mib', rss_mib))), 'fixed seed requires its exact phase budget')
        return budget
    seconds = 60 if seconds is None else seconds
    wall_seconds = 180 if wall_seconds is None else wall_seconds
    rss_mib = 768 if rss_mib is None else rss_mib
    require(type(seconds) is int and 1 <= seconds <= 120 and
            type(wall_seconds) is int and 1 <= wall_seconds <= 600 and
            type(rss_mib) is int and 256 <= rss_mib <= 1024,
            'bounded ordinary v4 execution budget required')
    return dict(guest_seconds=seconds, instructions=contract['instructions'] if contract else 8000000000,
        wall_seconds=wall_seconds, rss_mib=rss_mib, nand_audit_bytes=256*MIB,
        minimum_free_mib=1400, disk_floor_mib=1050, minimum_mem_available_mib=0,
        runtime_mem_floor_mib=0, nand_audit_max_sites=65536)


def seed_receipt(contract, clean):
    if not is_fixed(contract):
        return None
    verified = bool(clean and contract['phase'] == 'verify-get')
    return dict(capacity_mib=contract['capacity_mib'], phase=contract['phase'],
        binding=contract['binding'], seed=contract['seed'], put_result=contract['put_result'],
        complete_full_readback_verified=verified,
        ordinary_continuation_allowed=verified,
        filesystem_or_installation_qualified=False, physical_execution=False)


def check_parent_phase(parent, parent_plan, parent_pin, contract):
    previous = parent_plan.get('USB_contract')
    pending = is_fixed(previous) and previous.get('phase') == 'put'
    get = is_fixed(contract) and contract['phase'] == 'verify-get'
    if pending or get:
        require(pending and get and parent.get('schema') == 'si34-wfi-stock-segment/4' and
                parent.get('clean') is True and parent.get('seed_transfer') == seed_receipt(previous, True),
                'pending fixed-seed PUT permits only its exact independent GET')
        require(contract['put_result'] == parent_pin and
                all(contract[k] == previous[k] for k in ('capacity_mib', 'binding', 'seed')),
                'GET must continue the same exact completed PUT endpoint and seed')


def scan_nand_audit(path, maximum):
    """Stream the complete audit; never load its mutation history as a list."""
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= maximum,
            'bounded complete NAND audit file required')
    before = pin(path)
    counts = dict(lines=0, starts=0, coverage_footers=0, complete_coverage_footers=0,
                  delta_exports=0, summaries=0, matching_summaries=0,
                  mutation_intents=0, commits=0, failures=0,
                  cp15_runs=0, compressed_hooks=0, fallback_hooks=0,
                  cp15_footers=0, matching_cp15_footers=0)
    stage = 0
    ordered = True
    with path.open('rb') as f:
        while True:
            line = f.readline(65537)
            if not line:
                break
            require(len(line) <= 65536 and line.endswith(b'\n'), 'bounded complete NAND audit line')
            row = json.loads(line)
            require(type(row) is dict and type(row.get('kind')) is str, 'typed NAND audit record')
            kind = row['kind']; counts['lines'] += 1
            if kind == 'audit-start':
                counts['starts'] += 1
                ordered = ordered and stage == 0 and counts['lines'] == 1 and \
                    row.get('schema') == 'legacy-cm-nand-audit/2-mva-runs'
                stage = 1
            elif kind == 'audit-coverage':
                ordered = ordered and stage == 4
                stage = 5
                counts['coverage_footers'] += 1
                counts['complete_coverage_footers'] += int(row.get('complete') is True and
                    row.get('overflow') is False and row.get('maximum_sites_per_map') == 65536)
            elif kind == 'delta-export-complete':
                ordered = ordered and stage == 1
                stage = 2
                counts['delta_exports'] += 1
            elif kind == 'summary':
                ordered = ordered and stage == 2
                stage = 3
                counts['summaries'] += 1
                attempts = [row.get(k) for k in ('program_attempts', 'erase_attempts')]
                counts['matching_summaries'] += int(all(type(n) is int and n >= 0 for n in attempts)
                    and sum(attempts) == counts['mutation_intents'])
            elif kind == 'cp15-write-run':
                n = row.get('count')
                valid = (type(n) is int and 0 < n <= 4194304 and
                    row.get('encoding') == 'mva-u32-step1024-v1' and
                    row.get('insn') == 0xee080f37 and row.get('stride') == 1024 and
                    row.get('observation') == 'pre-effect-hook')
                ordered = ordered and stage == 1 and valid
                counts['cp15_runs'] += 1
                counts['compressed_hooks'] += n if valid else 0
            elif kind == 'cp15-write-site':
                n = row.get('count')
                valid = type(n) is int and n > 0
                ordered = ordered and stage == 3 and valid
                counts['fallback_hooks'] += n if valid else 0
            elif kind == 'smc-write-site':
                ordered = ordered and stage == 3
            elif kind == 'cp15-run-coverage':
                ordered = ordered and stage == 3
                stage = 4
                counts['cp15_footers'] += 1
                counts['matching_cp15_footers'] += int(
                    row.get('encoding') == 'mva-u32-step1024-v1' and
                    row.get('observed_hooks') == counts['fallback_hooks'] + counts['compressed_hooks'] and
                    row.get('compressed_hooks') == counts['compressed_hooks'] and
                    row.get('run_records') == counts['cp15_runs'] and row.get('pending_hooks') == 0 and
                    row.get('scope') == 'pre-effect-observations-not-confirmed-execution' and
                    row.get('guest_semantics_changed') is False)
            else:
                ordered = ordered and stage == 1
                if kind == 'mutation-intent': counts['mutation_intents'] += 1
                elif kind == 'mutation-committed': counts['commits'] += 1
                elif kind in ('audit-capacity-exceeded', 'invalid-mutation-range'): counts['failures'] += 1
    require(pin(path) == before, 'NAND audit changed while streamed')
    complete = (counts['starts'] == counts['coverage_footers'] ==
        counts['complete_coverage_footers'] == counts['delta_exports'] ==
        counts['summaries'] == counts['matching_summaries'] == counts['cp15_footers'] ==
        counts['matching_cp15_footers'] == 1 and ordered and stage == 5 and
        counts['mutation_intents'] == counts['commits'] and counts['failures'] == 0)
    return dict(source=before, **counts, footer_order_verified=ordered, complete=complete)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binding', type=Path, required=True)
    p.add_argument('--phase', choices=('put', 'verify-get'), required=True)
    p.add_argument('--put-result', type=Path)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    record = read_json(a.binding)
    sectors = record.get('storage', {}).get('sectors')
    require(type(sectors) is int and sectors % 512 == 0, 'fixed retained capacity sectors')
    value = dict(schema=SCHEMA, phase=a.phase, capacity_mib=sectors // 512,
        binding=pin(a.binding), seed=record.get('inputs', {}).get('container'),
        put_result=pin(a.put_result) if a.put_result else None)
    contract = validate_fixed_seed(value)
    with a.output.open('x') as f:
        json.dump(value, f, indent=2); f.write('\n')
    print(json.dumps(dict(action_record=pin(a.output), remote=REMOTE,
        budget=contract['budget'], guest_executed=False)))


if __name__ == '__main__':
    main()
