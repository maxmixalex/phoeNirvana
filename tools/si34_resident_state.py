"""Independent reads of resident allocation chains, locks and immutable bytes."""
import hashlib
import struct


def walk_heap(data, base, stats):
    if not data or len(data) % 16 or base & 15:
        raise ValueError('heap arena alignment/size')
    offset, previous, live = 0, 0xffffffff, 0
    blocks, allocated, free_sizes = [], [], []
    while offset < len(data):
        if len(data) - offset < 16:
            raise ValueError('truncated heap header')
        magic, size, used, prev = struct.unpack_from('<4I', data, offset)
        if (magic != 0x314b4c42 or size < 16 or size & 15 or used > 1 or
                prev != previous or size > len(data) - offset - 16):
            raise ValueError('invalid heap block/header/backlink at ' + hex(base + offset))
        payload = base + offset + 16
        blocks.append(dict(header=base+offset, payload=payload, bytes=size, used=bool(used)))
        if used:
            live += size
            allocated.append(payload)
        else:
            free_sizes.append(size)
        previous, offset = offset, offset + 16 + size
    if offset != len(data) or live != stats['heap_live'] or len(blocks) != stats['heap_blocks']:
        raise ValueError('heap chain/accounting mismatch')
    if not live <= stats['heap_peak'] <= len(data) or len(blocks) > stats['heap_blocks_peak']:
        raise ValueError('heap high-water accounting mismatch')
    return dict(base=base, bytes=len(data), blocks=blocks, allocated_payload_starts=allocated,
                live_payload_bytes=live, free_payload_bytes=sum(free_sizes),
                largest_free_payload_bytes=max(free_sizes, default=0))


def inspect_private_state(runtime, private, service_bytes, stats):
    result = dict(schema='si34-resident-private-state/1', passed=False, failures=[])
    try:
        heap = runtime['heap']
        if (set(heap) != {'va','bytes','block_header_bytes','block_magic','alignment'} or
                heap['bytes'] != 786432 or heap['block_header_bytes'] != 16 or
                heap['block_magic'] != 0x314b4c42 or heap['alignment'] != 16):
            raise ValueError('heap ABI metadata differs')
        result['heap'] = walk_heap(service_bytes(heap['va'], heap['bytes']), heap['va'], stats)
        locks = runtime['locks']
        if set(locks) != {'va','entries','entry_bytes'} or locks['entries'] != 128 or locks['entry_bytes'] != 12:
            raise ValueError('lock ABI metadata differs')
        data = service_bytes(locks['va'], 128 * 12)
        keys = set()
        active = []
        for index in range(128):
            key, count, capacity = struct.unpack_from('<3I', data, index * 12)
            if not key:
                if count or capacity:
                    raise ValueError('unowned lock has nonzero state')
                continue
            if key in keys or not 1 <= capacity <= 128 or count > capacity:
                raise ValueError('lock key/token bounds differ')
            keys.add(key)
            active.append(dict(slot=index, key=key, count=count, capacity=capacity))
        if len(active) != stats['locks_live'] or not len(active) <= stats['locks_peak'] <= 128:
            raise ValueError('lock count/accounting mismatch')
        result['locks'] = active
        start = runtime['reserved_start']
        checked = 0
        for row in runtime['physical_pages']:
            if 'w' in row['permissions']:
                continue
            offset = row['pa'] - start
            data = private[offset:offset + 4096]
            if len(data) != 4096 or hashlib.sha256(data).hexdigest() != row['sha256']:
                raise ValueError('immutable resident page changed at ' + hex(row['va']))
            checked += 1
        result['immutable_pages_verified'] = checked
        offset = runtime['private_ttbr'] - start
        size = runtime['table_bytes']
        tables = private[offset:offset + size]
        if len(tables) != size or hashlib.sha256(tables).hexdigest() != runtime['table_sha256']:
            raise ValueError('private translation tables changed')
        result['translation_tables_unchanged'] = True
    except (KeyError, ValueError, TypeError, struct.error) as error:
        result['failures'].append(str(error))
    result['passed'] = not result['failures']
    return result
