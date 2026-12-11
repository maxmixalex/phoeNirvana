#!/usr/bin/env python3
"""Inspect and reserve CM32 native memory without reclaiming address gaps.

The input is the exact SI-2 CM24 model runtime. This changes its first-free
literal before native pool initialization and fills the excluded range with a
canary. It does not rewrite a live heap or change the guest RAM capacity.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

BASE = 0x10000000
FIRST_FREE = 0x1153C000
INPUT_SHA = '4ac936b63cbcd52b3c122f11645809689c7b21b4a967ebe6d3efd63a84bf2c79'
LITERAL = 0x1042AE90
FIXED_TABLE = 0x1131BBD8


def pin(path):
    path = Path(path).resolve()
    return dict(path=str(path), bytes=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def layout(first_free):
    fixed = []
    start = first_free
    for number, size, item in [(1, 0x10000, 0x10), (2, 0x10000, 0x20),
                               (3, 0x10000, 0x40), (4, 0x20000, 0x100),
                               (5, 0x20000, 0x200)]:
        fixed.append(dict(name=f'FBSPool{number}', start=hex(start),
                          end=hex(start+size), bytes=size, partition_bytes=item))
        start += size
    fixed.append(dict(name='LogPart', start=hex(start), end=hex(start+0x40000),
                      bytes=0x40000, partition_bytes=0x100))
    start += 0x40000
    pools = []
    for name, size in [('SYSMEM', 0x180000), ('FSMEM', 0xC0000),
                       ('PSMEM', 0x11EF0000-start-0x240000)]:
        if size < 0x100000:
            if name == 'PSMEM':
                raise ValueError('reservation leaves less than 1 MiB PSMEM')
        pools.append(dict(name=name, start=hex(start), end=hex(start+size), bytes=size))
        start += size
    pools.append(dict(name='nocache', start='0x11f00000', end='0x12000000', bytes=0x100000))
    return dict(first_free=hex(first_free), fixed_partition_pools=fixed,
                dynamic_pools=pools,
                remaining_unclassified=[dict(start='0x11ef0000', end='0x11f00000', bytes=0x10000)],
                unclassified_bytes_treated_as_free=0)


def build(args):
    source = pin(args.image)
    if source['sha256'] != INPUT_SHA or source['bytes'] != FIRST_FREE-BASE:
        raise ValueError('not the pinned SI-2 runtime image')
    if args.reserve_bytes <= 0 or args.reserve_bytes % 0x4000:
        raise ValueError('reservation must be a positive multiple of 16 KiB')
    data = bytearray(args.image.read_bytes())
    if struct.unpack_from('<I', data, LITERAL-BASE)[0] != FIRST_FREE:
        raise ValueError('unexpected first-free literal')
    if struct.unpack_from('<I', data, 0x1042AF38-BASE)[0] != 0xE51F00B0:
        raise ValueError('unexpected first-free literal load')
    for i, size in enumerate([0x10000, 0x10000, 0x10000, 0x20000, 0x20000]):
        if struct.unpack_from('<I', data, FIXED_TABLE-BASE+i*0x58+0x50)[0] != size:
            raise ValueError('unexpected fixed pool descriptor')
    new_first = FIRST_FREE + args.reserve_bytes
    expected = layout(new_first)
    struct.pack_into('<I', data, LITERAL-BASE, new_first)
    data.extend(bytes([0xA5])*args.reserve_bytes)
    runtime = json.loads(args.runtime.read_text())
    if runtime['model_image']['sha256'] != source['sha256']:
        raise ValueError('runtime metadata does not bind the input image')
    args.output.mkdir(parents=True, exist_ok=False)
    image = args.output/'runtime.model.bin'
    image.write_bytes(data)
    runtime['model_image'] = pin(image)
    runtime['si3_reservation'] = dict(start=hex(FIRST_FREE), end=hex(new_first),
                                     bytes=args.reserve_bytes, canary_byte=0xA5,
                                     mechanism='first-free literal before original native initialization')
    runtime['patches'].append(dict(address=hex(LITERAL),
        before=struct.pack('<I', FIRST_FREE).hex(), after=struct.pack('<I', new_first).hex(),
        reason='exclude bounded SI-3 physical arena before all native fixed and dynamic pools'))
    (args.output/'runtime.json').write_text(json.dumps(runtime, indent=2)+'\n')
    report = dict(schema='si3-CM32-memory-reservation/1', input=source,
                  runtime_input=pin(args.runtime), tool=pin(__file__),
                  reservation=runtime['si3_reservation'], baseline=layout(FIRST_FREE),
                  expected=expected, changes=[dict(address=hex(LITERAL), before=hex(FIRST_FREE), after=hex(new_first))],
                  classified_prior_gap_bytes=0xB0000,
                  classification='five native fixed partition pools totaling 448 KiB plus 256 KiB LogPart',
                  guest_capacity_bytes=32*1024*1024, physical_execution=False,
                  live_native_validation=False, output=pin(image))
    (args.output/'PLAN.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


def observe(args):
    from verify_si2_runtime_state import Snapshot, observe_pools
    runtime = json.loads(args.runtime.read_text())
    reserve = runtime['si3_reservation']
    result = json.loads((args.run/'result.json').read_text())
    if result.get('model_segment_accepted') is not True:
        raise ValueError('refuse to qualify a rejected native model segment')
    snap = Snapshot(args.run/'final.snp', dict(nand=4232, arm=204, cpu_events=4))
    pool_result = observe_pools(snap)
    expected = layout(int(reserve['end'], 16))
    for pool in expected['dynamic_pools']:
        actual = next(x for x in pool_result['pools'] if x['name'] == pool['name'])
        if actual['start'] != pool['start'] or actual['bytes'] != pool['bytes']:
            raise ValueError(f'native pool differs from first-free derivation: {pool["name"]}')
    start, end = int(reserve['start'], 16), int(reserve['end'], 16)
    changed = 0
    for address in range(start, end, 65536):
        changed += sum(x != reserve['canary_byte'] for x in snap.physical(address, min(65536, end-address)))
    fixed = []
    for i, pool in enumerate(expected['fixed_partition_pools']):
        descriptor_address = FIXED_TABLE+i*0x58 if i<5 else 0x1148263C
        descriptor = snap.physical(descriptor_address, 0x58)
        words=struct.unpack('<22I',descriptor)
        name=descriptor[16:24].split(b'\0')[0].decode('ascii')
        if (words[3], name, words[6], words[7], words[8]) != (0x50415254,
                pool['name'], int(pool['start'],16),pool['bytes'],pool['partition_bytes']):
            raise ValueError('native PART metadata differs from derivation')
        if i<5:
            address, limit, size, part = words[18:22]
            if (address,limit,size,part)!=(int(pool['start'],16),int(pool['end'],16),pool['bytes'],pool['partition_bytes']):
                raise ValueError('native fixed pool descriptor differs from derivation')
        fixed.append(dict(**pool, native_descriptor_address=hex(descriptor_address),
                          endpoint_available_partitions=words[9], endpoint_allocated_partitions=words[10]))
    free_lists=[]
    for pool in pool_result['pools']:
        control=struct.unpack('<17I',bytes.fromhex(pool['raw_hex']))
        owner,base,size,head=int(pool['address'],16),control[8],control[9],control[13]
        nodes={}; pointer=head
        for _ in range(65536):
            if pointer in nodes or pointer%4 or not base<=pointer<=base+size-24:
                raise ValueError('invalid native free-list node')
            w=struct.unpack('<6I',snap.physical(pointer,24))
            if w[3]!=owner or w[2] not in (0,1):
                raise ValueError('invalid free-list owner/status')
            payload=w[0]-pointer-16 if w[2] else 0
            if payload<0 or (w[2] and w[0]>base+size):
                raise ValueError('invalid free-list payload extent')
            nodes[pointer]=(w[4],w[5],payload)
            pointer=w[4]
            if pointer==head:break
        else:raise ValueError('free list exceeds observation bound')
        for pointer,(nxt,prev,payload) in nodes.items():
            if nxt not in nodes or prev not in nodes or nodes[nxt][1]!=pointer or nodes[prev][0]!=pointer:
                raise ValueError('free-list reciprocal links disagree')
        total=sum(x[2] for x in nodes.values())
        if total!=control[11]:raise ValueError('free-list sum differs from available counter')
        free_lists.append(dict(name=pool['name'],nodes=len(nodes),total_free_payload_bytes=total,
                               largest_free_payload_bytes=max(x[2] for x in nodes.values())))
    snap.finish()
    report = dict(schema='si3-CM32-memory-observation/1', runtime=pin(args.runtime),
        run_result=pin(args.run/'result.json'), snapshot=pin(args.run/'final.snp'),
        expected_native_dynamic_layout_verified=True,
        expected_native_fixed_layout_verified=True, fixed_partition_pools=fixed,
        native_dynamic_pools=pool_result, reservation=reserve, changed_canary_bytes=changed,
        endpoint_free_lists=free_lists,
        reservation_canary_intact=changed==0, guest_capacity_bytes=32*1024*1024,
        unclassified_bytes_treated_as_free=0, physical_execution=False,
        true_allocator_highwater=False, service_executed_in_reservation=False)
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    sub=ap.add_subparsers(dest='command', required=True)
    p=sub.add_parser('build')
    for n in ('image','runtime','output'): p.add_argument('--'+n, type=Path,required=True)
    p.add_argument('--reserve-bytes',type=lambda s:int(s,0),default=0x200000)
    p=sub.add_parser('observe')
    for n in ('runtime','run','output'):p.add_argument('--'+n,type=Path,required=True)
    a=ap.parse_args()
    (build if a.command=='build' else observe)(a)


if __name__=='__main__':main()
