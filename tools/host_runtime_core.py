"""Full frozen r6 runtime byte/page/config verification with explicit evidence."""
import hashlib,struct
from host_runtime_revision_predicates import OLD_IDS
LOG_ID='native-log-progress-cm24-v1'
BASE,GATE,RESERVE=0x10000000,0x11538000,0x1153c000
OUTPUT_END=0x11800000
def check(ok,message):
 if not ok:raise ValueError(message)
def config_identity(binding):
 s=binding['storage'];return bytes.fromhex(s['uuid'])+struct.pack('<II',s['transaction_protocol'],s['sectors'])

PHYSICAL_DEVICE_REGIONS = ((2164260864, 16777216), (2415857664, 4096), (2416574464, 4096))

def device_regions(capsule):
    """Only the measured CM original3.1 device mapping can be admitted here."""
    physical = capsule.get('physical_backend') is True
    regions = capsule.get('device_regions', [])
    if not physical:
        if regions:
            raise ValueError('logical capsule cannot acquire physical device mappings')
        return []
    if capsule.get('container_format') != 3:
        raise ValueError('physical resident requires explicit format3 metadata')
    expected = [dict(va=va, pa=va, bytes=size, permissions='rw', kind='device') for va, size in PHYSICAL_DEVICE_REGIONS]
    if sorted(regions, key=lambda x: x.get('va', -1)) != expected:
        raise ValueError('unqualified original3.1 physical device region set')
    return expected

def verify_runtime(evidence, runtime, capsule, image, bound_blob, storage=None, *, storage_validator):
    """Verify actual initial bytes and exact private-table mapping semantics."""
    check([m['id'] for m in runtime.get('native_modules', [])] in (OLD_IDS, OLD_IDS + [LOG_ID]), 'only exact production seven/eight module order is supported')
    check(runtime.get('schema') == 'si3-native-resident-runtime/1', 'runtime schema')
    check(runtime.get('physical_execution_allowed') is False and runtime.get('physical_backend') is True and (runtime.get('cpu_instances') == 1) and (runtime.get('physical_admission_version') == 2), 'runtime scope/admission metadata')
    check(capsule.get('schema') == 'phoe-si3-resident-capsule/2', 'capsule schema')
    devices = device_regions(runtime)
    check(devices == device_regions(capsule), 'device map differs between runtime and capsule')
    start, end = (runtime['reserved_start'], runtime['reserved_end'])
    check(type(start) is int and type(end) is int and (start == RESERVE) and (runtime['resident_reservation_kib'] in (1792, 2048)) and (end == start + runtime['resident_reservation_kib'] * 1024) and (end < OUTPUT_END), 'resident reservation bounds')
    check(len(image) == end - BASE and runtime['private_ttbr'] == RESERVE, 'flat image or private TTBR bounds')
    check(struct.unpack_from('<I', image, 272805520 - BASE)[0] == end, 'native allocator first-free literal does not exclude the whole reserve')
    sectors = 15555
    if storage is not None:
        check(storage_validator(evidence.resolver, storage['manifest']) == storage and runtime.get('storage_binding') == capsule.get('storage_binding') == storage['manifest'] and (runtime.get('storage_identity') == capsule.get('storage_identity') == storage['storage']), 'explicit runtime/capsule storage binding differs')
        sectors = storage['storage']['sectors']
    else:
        check('storage_binding' not in runtime and 'storage_binding' not in capsule, 'new storage requires explicit platform admission')
    check(runtime['sector_bytes'] == 2048 and runtime['sectors'] == sectors and (runtime['outer_sectors'] == 59008) and (runtime['transaction_protocol'] == 1), 'unreviewed storage format or geometry')
    check(runtime['stack_guard'] == 286240768 and capsule['stack_top'] == 286261248, 'private stack/guard mismatch')
    check(capsule['shared'] == dict(lo=GATE, hi=RESERVE), 'shared gateway bounds')
    rows = runtime['physical_pages']
    check(isinstance(rows, list) and 1 <= len(rows) <= 512, 'resident page count')
    cpages = capsule['pages']
    check(len(cpages) == len(rows) and len(bound_blob) == len(rows) * 4096, 'bound capsule page/image lengths')
    by_va, used_pas = ({}, set())
    for row, source in zip(rows, cpages):
        va, pa = (row['va'], row['pa'])
        check(type(va) is int and type(pa) is int and (not (va | pa) & 4095) and (0 <= va <= 4294963200) and (start <= pa <= end - 4096) and (va not in by_va) and (pa not in used_pas), 'page alignment/uniqueness/range')
        check(row['bytes'] == 4096 and source['bytes'] == 4096 and (source['va'] == va) and (row['permissions'] in ('r', 'rx', 'rw')) and (source['permissions'] == row['permissions']), 'page permissions/metadata differ')
        check(type(row['mapped']) is bool and row['mapped'] == (va != 286240768), 'guard mapping differs')
        offset = source['offset']
        check(type(offset) is int and (not offset & 4095) and (0 <= offset <= len(bound_blob) - 4096), 'capsule source page offset')
        data = image[pa - BASE:pa - BASE + 4096]
        check(data == bound_blob[offset:offset + 4096] and hashlib.sha256(data).hexdigest() == row['sha256'] == source['sha256'], 'actual initial page bytes differ at ' + hex(va))
        by_va[va] = row
        used_pas.add(pa)
    check(286240768 not in by_va or not by_va[286240768]['mapped'], 'mapped stack guard')
    shared = [dict(va=x, pa=x) for x in range(GATE, RESERVE, 4096)]
    check(runtime['shared_pages'] == shared, 'shared identity mappings differ')
    small_devices = [r['va'] for r in devices if r['bytes'] == 4096]
    sections = sorted({x >> 20 for x in list(by_va) + [p['va'] for p in shared] + small_devices})
    table_bytes = 16384 + len(sections) * 1024 + 4095 & ~4095
    check(runtime['table_bytes'] == table_bytes and min(used_pas) == RESERVE + table_bytes, 'private table/page packing differs')
    tables = bytearray(table_bytes)
    coarse = {section: RESERVE + 16384 + i * 1024 for i, section in enumerate(sections)}
    for section, pa in coarse.items():
        struct.pack_into('<I', tables, section * 4, pa | 1)
    for region in devices:
        if region['bytes'] == 4096:
            continue
        for va in range(region['va'], region['va'] + region['bytes'], 1 << 20):
            check(va >> 20 not in coarse, 'MMIO section conflicts with coarse table')
            struct.pack_into('<I', tables, (va >> 20) * 4, va | 1026)

    def map_page(va, pa, writable):
        at = coarse[va >> 20] - RESERVE + (va >> 12 & 255) * 4
        check(struct.unpack_from('<I', tables, at)[0] == 0, 'duplicate private mapping')
        struct.pack_into('<I', tables, at, pa | 2 | (1360 if writable else 0))
    for row in rows:
        if row['mapped']:
            map_page(row['va'], row['pa'], 'w' in row['permissions'])
    for row in shared:
        map_page(row['va'], row['pa'], True)
    for va in small_devices:
        map_page(va, va, True)
    actual = image[RESERVE - BASE:RESERVE - BASE + table_bytes]
    check(actual == tables and hashlib.sha256(actual).hexdigest() == runtime['table_sha256'], 'actual TTBR/coarse tables do not match bounded privileged mappings')

    def service(address, size):
        row = by_va[address & ~4095]
        check(row['mapped'] and (address & 4095) + size <= 4096, 'service field crosses retained page')
        offset = row['pa'] - BASE + (address & 4095)
        return image[offset:offset + size]
    symbols = runtime['symbols']
    request, payload = (symbols['pnsg_request'], symbols['pnsg_payload'])
    check(GATE <= request <= RESERVE - 40 and GATE <= payload <= RESERVE - 8192 and (request + 40 <= payload or payload + 8192 <= request), 'gateway mailbox/payload bounds')
    cfg = struct.unpack('<14I', service(capsule['configuration'], 56))
    check(cfg[:6] == (861032016, 1, GATE, RESERVE, 59008, 83) and cfg[11:] == (sectors, request, payload), 'bound service configuration differs')
    if storage is not None:
        check(service(capsule['configuration'] + 24, 24) == config_identity(storage), 'compiled resident UUID/protocol/geometry differs')
    gcfg = struct.unpack_from('<6I', image, symbols['pnsg_config'] - BASE)
    check(gcfg == (860312400, RESERVE, 286261248, capsule['entry'], 83, sectors), 'gateway TTBR/entry/stack configuration differs')
    check('x' in by_va[capsule['entry'] & ~4095]['permissions'], 'service entry is not retained code')
    check(not any(service(capsule['stats'], 80)), 'resident stats are not initial cold state')
    for name in ('pnsg_ready', 'pnsg_busy', 'pnsg_fault', 'pnsg_closed', 'pnsg_calls'):
        check(struct.unpack_from('<I', image, symbols[name] - BASE)[0] == 0, 'gateway is not initial cold state')
    tail = runtime['tail_canary']
    used_end = max(used_pas) + 4096
    modules = runtime.get('native_modules', [])
    check(type(modules) is list and len(modules) <= 8, 'unsupported native module count')
    seen = set()
    return_manifest = None
    save_manifest = None
    inner_requested = False
    inner_rows = [m for m in modules if m.get('id') == 'native-inner-return-cm24-v1']
    check(len(inner_rows) <= 1, 'duplicate inner module')
    inner_manifest = inner_rows[0]['manifest']['path'] if inner_rows else None
    outer_requested = inner_rows[0].get('outer_return_probe', False) if inner_rows else False
    oom_rows = [m for m in modules if m.get('id') == 'native-OOM-pressure-diagnostic-cm24-v1']
    check(len(oom_rows) <= 1, 'duplicate native OOM diagnostic')
    check(not (oom_rows and any((m.get('id') == 'native-log-progress-cm24-v1' for m in modules))), 'log progress overlaps native OOM diagnostic reservation')
    oom_manifest = oom_rows[0]['manifest']['path'] if oom_rows else None
    check(runtime.get('diagnostic_only', False) == bool(oom_rows), 'diagnostic runtime scope differs')
    for module in modules:
        identifier = module.get('id')
        check(identifier not in seen, 'duplicate native module')
        seen.add(identifier)
        if identifier == 'native-return-cm24-v1':
            from host_runtime_modules.si34_cm24_return import verify_return_module
            used_end = verify_return_module(evidence, module, image, used_end, end)
            return_manifest = module['manifest']['path']
            inner_requested = module.get('inner_detach_probe', False)
        elif identifier == 'native-outer-return-cm24-v1':
            from host_runtime_modules.si34_cm24_outer_return import verify_outer
            check(return_manifest is not None and inner_requested and outer_requested, 'outer coordinator requires paired native menu and inner variant')
            used_end = verify_outer(evidence, module, image, used_end, end, inner_manifest)
        elif identifier in ('native-python-arena-cm24-v1', 'native-python-arena-cm24-v2'):
            from host_runtime_modules.si34_python_arena_runtime import verify_arena
            used_end = verify_arena(evidence, module, image, used_end, end)
        elif identifier == 'native-font-cache-cm24-v1':
            check('native-font-pages-cm24-v1' not in seen, 'multiple font implementations')
            raise ValueError('module is outside exact production seven-to-eight revision')
            used_end = verify_font_module(module, image, used_end, end)
        elif identifier == 'native-font-pages-cm24-v1':
            check('native-font-cache-cm24-v1' not in seen, 'multiple font implementations')
            from host_runtime_modules.si34_font_pages_runtime import verify_pages
            used_end = verify_pages(evidence, module, image, used_end, end)
        elif identifier == 'native-inner-return-cm24-v1':
            from host_runtime_modules.si34_cm24_inner_return import verify_inner
            check(return_manifest is not None and inner_requested, 'inner module needs paired diagnostic menu')
            used_end = verify_inner(evidence, module, image, used_end, end, return_manifest)
        elif identifier == 'native-save-publication-cm24-v1':
            check(return_manifest is not None, 'save module lacks preceding shared Return services')
            from host_runtime_modules.build_si34_save_publish import verify_save_module
            used_end = verify_save_module(evidence, module, image, used_end, end, return_manifest, oom_probe_manifest=oom_manifest)
            save_manifest = module['manifest']['path']
        elif identifier == 'native-boot-recovery-cm24-v1':
            check(save_manifest is not None, 'startup recovery lacks preceding shared save module')
            from host_runtime_modules.build_si34_boot_recovery import verify_module as verify_boot_recovery
            used_end = verify_boot_recovery(evidence, module, image, used_end, end, save_manifest)
        elif identifier == 'native-log-progress-cm24-v1':
            from host_runtime_modules.build_si34_log_progress import verify_module as verify_log_progress
            used_end = verify_log_progress(evidence, module, image, used_end, end)
        elif identifier == 'native-OOM-pressure-diagnostic-cm24-v1':
            check(save_manifest is not None, 'OOM diagnostic lacks preceding paired save module')
            raise ValueError('module is outside exact production seven-to-eight revision')
            used_end = verify_oom_probe(module, image, used_end, end, save_manifest)
        else:
            raise ValueError('unsupported native module: ' + str(identifier))
    check(inner_requested == ('native-inner-return-cm24-v1' in seen), 'inner menu/backend completeness differs')
    check(outer_requested == ('native-outer-return-cm24-v1' in seen), 'outer coordinator completeness differs')
    check(runtime['used_resident_bytes'] == used_end - RESERVE, 'used resident extent differs')
    check(tail['address'] == used_end and tail['bytes'] == end - tail['address'] and (image[tail['address'] - BASE:] == bytes([tail['value']]) * tail['bytes']), 'tail reservation differs')
    return dict(initial_flat_bytes_verified=True, pages=len(rows), private_tables_verified=True, table_bytes=table_bytes, shared_pages=len(shared), device_regions=devices, request=request, payload=payload, cold_gateway_and_service_stats=True, stack_guard_unmapped=True, storage_uuid=service(capsule['configuration'] + 24, 16).hex())
