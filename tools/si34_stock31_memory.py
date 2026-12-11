#!/usr/bin/env python3
"""Observe original3.1 pool ownership with pinned native constructor evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tools/si34_launcher_handoff')]
from read_stock_vfs import read_ram, RAW_SHA, pin
from si34_reset_memory import RAM
from si34_memory_pressure import pool_list


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--result', type=Path, required=True)
    p.add_argument('--stock-raw', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    raw = a.stock_raw.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == RAW_SHA
    result = json.loads(a.result.read_text())
    assert result['model_segment_accepted'] and result['clean_model_segment']
    snapshot = Path(result['paired_state']['snapshot']['path'])
    assert pin(snapshot) == result['paired_state']['snapshot']
    data, layout = read_ram(snapshot, result['summary'])
    ram = RAM(data)
    base, limit = 0x10000000, 0x12000000
    # Original constructor writes DYNA at+20, links through these literals,
    # and increments the native count. Do not guess a list from RAM markers.
    constructor = (0x10272b4c, 0x10272c98)
    lo, hi = constructor
    assert data[lo-base:hi-base] == raw[lo-base:hi-base]
    def raw32(address):
        return struct.unpack_from('<I', raw, address-base)[0]
    head_address, count_address = raw32(0x10272c90), raw32(0x10272c94)
    assert (head_address, count_address) == (0x10b76640, 0x10b76634)
    count, head = ram.u32(count_address), ram.u32(head_address)
    assert 0 < count <= 16
    address, seen, rows = head, set(), []
    for _ in range(count):
        assert address % 4 == 0 and address not in seen
        seen.add(address)
        block = ram.physical(address, 68)
        w = struct.unpack('<17I', block)
        assert w[5] == 0x44594e41
        name = block[24:32].split(b'\0', 1)[0].decode('ascii')
        descriptor = {'address': hex(address), 'previous': hex(w[0]), 'next': hex(w[1]),
            'name': name, 'name_bytes_hex': block[24:32].hex(), 'start': hex(w[8]),
            'raw_word_at_36': w[9], 'raw_available_word_at_44': w[11],
            'minimum_allocation': w[10], 'waiting_tasks': w[15], 'raw_hex': block.hex()}
        if base <= w[8] < w[8]+w[9] <= limit and w[11] <= w[9]:
            descriptor.update(bytes=w[9], endpoint_available_bytes=w[11])
            row = pool_list(ram, descriptor)
            assert row['free_list_consistent']
            row['layout'] = 'verified-normal-DYNA-extent-and-free-list'
        else:
            assert name == 'FBSSYSM'
            row = {'descriptor': descriptor, 'layout': 'special-FBSSYSM-unclassified',
                'bytes': None, 'validated_total_free_payload': None,
                'validated_largest_free_payload': None,
                'reason': 'The size-position word is a RAM endpoint, not a normal pool byte count. '
                    'Its ownership and allocation interface need separate analysis; do not add it as a normal pool.'}
        rows.append(row)
        address = w[1]
    assert address == head
    for i, row in enumerate(rows):
        assert row['descriptor']['previous'] == rows[i-1]['descriptor']['address']
    report = {'schema': 'phoe-si34-original31-native-memory/1',
        'source_result': pin(a.result), 'snapshot': pin(snapshot), 'stock_raw': pin(a.stock_raw),
        'snapshot_layout': layout, 'constructor_address_range': [lo, hi],
        'constructor_SHA256': hashlib.sha256(raw[lo-base:hi-base]).hexdigest(),
        'original_constructor_bytes_equal_live_RAM': True,
        'native_head_global': hex(head_address), 'native_count_global': hex(count_address),
        'native_pool_count': count, 'forward_and_reverse_links_consistent': True,
        'pools': rows, 'pool_capacities_must_not_be_summed': True,
        'endpoint_only_no_allocation_highwater': True, 'guest_executed': False,
        'complete_memory_ownership_map': False, 'tool': pin(__file__)}
    with a.output.open('x') as f:
        json.dump(report, f, indent=2)
        f.write('\n')
    print(json.dumps({'pools': [(x['descriptor']['name'],
        x.get('validated_total_free_payload'), x.get('validated_largest_free_payload')) for x in rows]}, indent=2))


if __name__ == '__main__':
    main()
