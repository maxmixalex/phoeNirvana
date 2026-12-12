"""Independent reads of resident allocation chains, locks and immutable bytes."""
import hashlib
import struct


def allocation_layout_from_elf(elf):
    """Read the allocator objects, admitting only the two reviewed arenas.

    The protocol3 profile exchanges one private heap page for one code page.
    Both rounded segment ends and its native protocol marker must agree; an
    arbitrary smaller arena cannot acquire admission from a JSON byte count.
    """
    table = elf.get_section_by_name('.symtab')
    def object_symbol(name):
        symbols = table.get_symbol_by_name(name) if table else None
        if (not symbols or len(symbols) != 1 or
                symbols[0]['st_info']['type'] != 'STT_OBJECT'):
            raise ValueError('exact resident object symbol required: ' + name)
        return symbols[0]
    arena, locks = object_symbol('heap'), object_symbol('locks')
    base, size = arena['st_value'], arena['st_size']
    if size not in (768 * 1024, 764 * 1024) or base & 15:
        raise ValueError('unreviewed resident heap arena')
    if locks['st_size'] != 128 * 12:
        raise ValueError('resident lock object size differs')
    loads = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD' and s['p_memsz']]
    data = [s for s in loads if s['p_flags'] == 6 and s['p_vaddr'] == 0x11000000]
    if len(data) != 1:
        raise ValueError('exact private data segment required')
    end = data[0]['p_vaddr'] + data[0]['p_memsz']
    if not (0x11000000 <= base < base + size <= end <= 0x110fb000 and
            0x11000000 <= locks['st_value'] < locks['st_value'] + 1536 <= end and
            (locks['st_value'] + 1536 <= base or base + size <= locks['st_value'])):
        raise ValueError('resident allocator object extent or overlap')
    if size == 764 * 1024:
        code = [s for s in loads if s['p_flags'] == 5 and s['p_vaddr'] == 0x11e00000]
        if (len(code) != 1 or (end + 4095) & ~4095 != 0x110c5000 or
                (code[0]['p_vaddr'] + code[0]['p_memsz'] + 4095) & ~4095 != 0x11e0a000):
            raise ValueError('protocol3 internal page exchange differs')
        marker = object_symbol('pnr_nest_commit_protocol')
        offset = marker['st_value'] - code[0]['p_vaddr']
        if (marker['st_size'] != 4 or offset < 0 or offset + 4 > code[0]['p_filesz'] or
                struct.unpack_from('<I', code[0].data(), offset)[0] != 3):
            raise ValueError('764KiB arena requires actual protocol3 marker')
    return dict(heap=dict(va=base, bytes=size, block_header_bytes=16,
                         block_magic=0x314b4c42, alignment=16),
                locks=dict(va=locks['st_value'], entries=128, entry_bytes=12))


def check_compact_runtime_allocation(runtime):
    """Recheck the exact pinned ELF before reading the new compact arena."""
    import io
    import json
    from pathlib import Path
    from elftools.elf.elffile import ELFFile
    def checked(row):
        if set(row) != {'path', 'bytes', 'sha256'}:
            raise ValueError('exact compact allocation input pin required')
        data = Path(row['path']).read_bytes()
        if len(data) != row['bytes'] or hashlib.sha256(data).hexdigest() != row['sha256']:
            raise ValueError('compact allocation input identity differs')
        return data
    browser = [m for m in runtime.get('native_modules', [])
               if m.get('id') == 'native-bounded-browser-cm24-v1']
    if len(browser) > 1 or (browser and
            (browser[0].get('physical_start') != 0x1170b000 or browser[0].get('bytes') != 16384)):
        raise ValueError('compact allocator browser suffix differs')
    if (runtime.get('resident_reservation_kib') != (1868 if browser else 1852) or
            runtime.get('capsule_bytes') != 388 * 4096):
        raise ValueError('compact allocator requires the fixed 388-page banks and explicit suffix')
    from si34_nest_layout import verify_mapping, OVERFLOW_END
    verify_mapping(runtime['physical_pages'], runtime.get('capsule_page_banks'),
                   runtime['reserved_start'] + runtime['table_bytes'], OVERFLOW_END)
    capsule = json.loads(checked(runtime['capsule']))
    layout = allocation_layout_from_elf(ELFFile(io.BytesIO(checked(capsule['initial_elf']))))
    if any(runtime.get(key) != value or capsule.get(key) != value
           for key, value in layout.items()):
        raise ValueError('compact runtime allocation differs from exact ELF')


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
                heap['bytes'] not in (786432, 782336) or heap['block_header_bytes'] != 16 or
                heap['block_magic'] != 0x314b4c42 or heap['alignment'] != 16):
            raise ValueError('heap ABI metadata differs')
        if heap['bytes'] == 782336:
            check_compact_runtime_allocation(runtime)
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
