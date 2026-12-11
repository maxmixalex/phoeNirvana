#!/usr/bin/env python3
"""Read native allocations in an accepted, ordinary SI34 CM endpoint.

This consumes the ordinary-runner schema directly. Historical evidence readers
retain their original schema and identity requirements. No guest executes, no
RAM is changed, and free extents are not treated as allocation successes.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent/'si34_launcher_handoff'))

from si34_lifecycle_stock import pin
from si34_launcher_handoff.read_stock_vfs import read_ram
from si34_launcher_handoff.inspect_native_pools import font_allocator
from si34_reset_memory import RAM
from verify_si2_runtime_state import observe_pools
from si34_memory_pressure import pool_list
from si3_memory_layout import BASE, LITERAL, FIXED_TABLE, layout
from si34_python_owner_inventory import inventory
from si34_python_gc_observe import inspect as inspect_gc
from si34_python_context_ownership import CODE
from build_si34_python_arena import (load_module, observation_image,
                                    verify_python_arena, counter_regions)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pinned(record):
    path = Path(record['path'])
    require(pin(path) == record, 'changed input: '+str(path))
    return path


def exact_range_lists(data, contexts, lengths):
    """Verify whole allocated list/array pairs, not arbitrary RAM occurrences.

    The Python variable name is deliberately not inferred. Independent native
    Shell output and switching establish the user-visible variable identity.
    """
    observed = []
    for context in contexts:
        gc = inspect_gc(data, context)
        extents = {x['address']: x['bytes'] for x in gc['GC']['allocations']}
        for address, size in extents.items():
            if size < 16:
                continue
            typ, capacity, length, items = struct.unpack_from('<4I', data, address-BASE)
            if length not in lengths or not length <= capacity <= 1000000:
                continue
            if not BASE <= typ < 0x1153c000 or items not in extents or capacity*4 > extents[items]:
                continue
            values = struct.unpack_from('<'+str(length)+'I', data, items-BASE)
            if not all(value == index*2+1 for index, value in enumerate(values)):
                continue
            observed.append(dict(context=context, backing=gc['backing']['pointer'],
                list_object=address, native_type_pointer=typ, capacity=capacity,
                length=length, items=items, item_allocation_bytes=extents[items],
                exact_small_integer_sequence=True, checked_integer_count=length,
                arithmetic_sum=length*(length-1)//2,
                item_bytes_sha256=hashlib.sha256(data[items-BASE:items-BASE+length*4]).hexdigest(),
                variable_name_inferred=False))
    return observed


def observe(run_path, runtime_path, lengths, *, compact_base=None):
    run = json.loads(run_path.read_text())
    admission = None
    power_endpoint = run['schema'] in ('si34-wfi-stock-segment/1', 'si34-wfi-stock-segment/2')
    compact_endpoint = run['schema'] == 'si34-compact-ordinary-lifecycle-segment/1'
    compact_proof = None
    compact_inputs = []
    require(compact_base is None or compact_endpoint, 'cold base is only valid for a compact endpoint')
    if compact_endpoint:
        from report_si34_ordinary_native_save import compact_gate
        from si34_compact_pair import read_compact_ram
        compact_gate(run)
        require(compact_base is not None, 'compact observation requires explicit cold base')
        data, serialized = read_compact_ram(run_path, compact_base)
        compact_proof = serialized['pair']
        require(run['cumulative_overlay'] == compact_proof['overlay'] and
                run['paired_state']['snapshot_verification'] == compact_proof['snapshot_verification'],
                'actual compact overlay/snapshot proof differs')
        plan = json.loads(pinned(run['plan']).read_text())
        compact_inputs = list(run['inputs'].values()) + [run['plan'], plan['runner']]
        compact_inputs += plan['helper_sources'] + [compact_proof['base'], compact_proof['delta']]
        for row in compact_inputs:
            pinned(row)
        snapshot = pinned(run['paired_state']['snapshot'])
    elif power_endpoint:
        if run['schema'].endswith('/2'):
            from read_si34_power_endpoint_v2 import read_endpoint
        else:
            from read_si34_power_endpoint import read_endpoint
        data, unused_sram, serialized = read_endpoint(run_path)
        snapshot = pinned(run['paired_state']['snapshot'])
    else:
        if run.get('schema') == 'si34-ordinary-lifecycle-segment/2':
            from si34_ordinary_endpoint_admission import admit_schema2
            admission = admit_schema2(run_path, run)
        require(run['schema'] in ('si34-ordinary-lifecycle-segment/1', 'si34-ordinary-lifecycle-segment/2') and
                run['accepted'] and run['clean'] and run['returncode'] == 0 and
                run['NAND_audit_complete'] and run['paired_state'], 'accepted ordinary endpoint required')
        pinned(run['plan'])
        snapshot = pinned(run['paired_state']['snapshot'])
        pinned(run['paired_state']['media'])
        data, serialized = read_ram(snapshot, run['summary'])
    runtime = json.loads(runtime_path.read_text())
    before = [pin(x) for x in (run_path, runtime_path, snapshot)]
    ram = RAM(data)
    require(ram.u32(LITERAL) == runtime['reserved_end'], 'runtime first-free mismatch')
    expected = layout(ram.u32(LITERAL))
    extra, font = font_allocator(runtime, ram)
    observed = observe_pools(ram, max_pools=7+len(extra))
    require(len(observed['pools']) == 7+len(extra), 'registered native pool count')
    for row in expected['dynamic_pools']+extra:
        matches = [p for p in observed['pools'] if p['name'] == row['name']]
        require(len(matches) == 1 and all(matches[0][k] == row[k] for k in ('start','bytes')),
                'derived native pool layout mismatch')
    pools = [pool_list(ram, p) for p in observed['pools']]
    require(all(p['free_list_consistent'] for p in pools), 'native free chain corruption')
    fixed = []
    for index, row in enumerate(expected['fixed_partition_pools']):
        address = FIXED_TABLE+index*0x58 if index < 5 else 0x1148263c
        raw = ram.physical(address, 88)
        w = struct.unpack('<22I', raw)
        require((w[3],raw[16:24].split(b'\0')[0].decode(),w[6],w[7],w[8]) ==
                (0x50415254,row['name'],int(row['start'],16),row['bytes'],row['partition_bytes']),
                'fixed partition layout mismatch')
        fixed.append(dict(row, available_partitions=w[9], allocated_partitions=w[10]))
    eligible = [p for p in pools if p['descriptor']['name']=='PSMEM' or
                p['descriptor']['address'] in {r['address'] for r in extra}]
    eligible_names = {p['descriptor']['name'] for p in eligible}
    require(not any(set(o['pools']) <= eligible_names for o in observed['overlaps']),
            'overlapping general allocator pools')
    hist = Counter()
    for p in eligible:
        for n in p['nodes']:
            size = n['payload_bytes']
            if not size:
                continue
            label = next((name for bound,name in ((4096,'below-4KiB'),(65536,'4-64KiB'),
                (262144,'64-256KiB'),(524288,'256-512KiB'),(1048576,'512KiB-1MiB'))
                if size < bound), 'at-least-1MiB')
            hist[label] += 1
    rows = [r for r in runtime['native_modules'] if r['id'].startswith('native-python-arena-cm24-')]
    require(len(rows) == 1, 'one Python module required')
    module = load_module(pinned(rows[0]['manifest']))
    verification = verify_python_arena(observation_image(data, module), module)
    canonical = pinned(module['raw']).read_bytes()
    for lo,hi in CODE.values():
        require(data[lo-BASE:hi-BASE] == canonical[lo-BASE:hi-BASE], 'original Python owner code changed')
    stats = {}
    for symbol, fields in counter_regions(module):
        values = struct.unpack_from('<'+str(len(fields))+'I', data, module['symbols'][symbol]-BASE)
        stats[symbol] = dict(zip(fields, values))
    owners = inventory(data, dict(fixed_pools=fixed,pools=pools))
    require(owners['inventory_valid'], 'native owner allocation inventory invalid')
    contexts = [c['context'] for o in owners['owners'] for c in o['contexts']]
    lists = exact_range_lists(data, contexts, lengths)
    require(before == [pin(x['path']) for x in before], 'read-only inputs changed')
    for row in compact_inputs:
        pinned(row)
    result = dict(schema=('si34-pn0306-native-memory/1' if power_endpoint else
                       'si34-compact-ordinary-native-memory/1' if compact_endpoint else
                       'si34-ordinary-native-memory/2' if admission is not None else
                       'si34-ordinary-native-memory/1'), passed=True,
        source_schema_verified=run['schema'], source_result_not_transformed=True,
        compact_pair_verification=compact_proof, compact_input_pins_checked=compact_inputs,
        inputs=before, tool=pin(__file__), runtime_module_binding='active Python code/hooks and font code/directory',
        full_runtime_image_identity_inferred=False, snapshot_layout=serialized,
        general_free_bytes=sum(p['validated_total_free_payload'] for p in eligible),
        general_largest_extent_bytes=max(p['validated_largest_free_payload'] for p in eligible),
        general_free_extent_histogram=dict(hist), pools=pools, fixed_pools=fixed,
        font_allocator=font, python_module_verified=verification, python_module_stats=stats,
        python_owners=owners, exact_allocated_range_lists=lists,
        requested_list_lengths=sorted(lengths),
        requested_lists_all_observed=all(any(x['length']==n for x in lists) for n in lengths),
        real_allocation_requests_performed=False, GC_live_high_water_measured=False,
        guest_execution=False, guest_memory_modified=False, physical_execution=False,
        whole_system_qualified=False)

    if admission is not None:
        result['endpoint_admission'] = admission.finish()
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('run','runtime','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--range-list',type=int,action='append',default=[])
    p.add_argument('--compact-base',type=Path,
        help='explicit exact cold NAND for a genuine compact ordinary endpoint')
    a=p.parse_args()
    require(all(1<=n<=100000 for n in a.range_list),'bounded expected list lengths')
    report=observe(a.run,a.runtime,set(a.range_list),compact_base=a.compact_base)
    with a.output.open('x') as f:
        json.dump(report,f,indent=2);f.write('\n')
    print(json.dumps(dict(output=pin(a.output),free=report['general_free_bytes'],
        largest=report['general_largest_extent_bytes'],
        owners=report['python_owners']['complete_owner_count'],
        arenas=report['python_owners']['independent_arena_count'],
        exact_lists=[x['length'] for x in report['exact_allocated_range_lists']])) )
    if not report['requested_lists_all_observed']:
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
