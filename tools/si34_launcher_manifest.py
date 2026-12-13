#!/usr/bin/env python3
"""Bounded offline audit of a resident runtime and optional PNCZ payload.

No payload, launcher, firmware or media image is written. The existing platform
contract verifies source bytes; a diagnostic for a different resident layout
does not extend that contract. Every launch/execution permission remains false.
"""
import argparse
import hashlib
import importlib.util
import json
import lzma
from pathlib import Path
import stat
import struct
import sys
import time
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'host'))
from phoeplatform import PlatformError, require_offline_build, file_pin
from build_si3_runtime import device_regions

BASE, GATE, RESERVE = 0x10000000, 0x11538000, 0x1153c000
OUTPUT_END, INPUT_BASE, INPUT_END = 0x11800000, 0x11900000, 0x12000000
BINDING, BINDING_BYTES = 0x11536ee0, 32
JSON_LIMIT = 1024 * 1024


def check(condition, message):
    if not condition:
        raise ValueError(message)


def regular(path, maximum):
    path = Path(path).resolve(strict=True)
    info = path.stat()
    check(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum,
          'input is not a bounded regular file: ' + str(path))
    return path


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result, 'duplicate JSON field: ' + key)
        result[key] = value
    return result


def read_json(path):
    return json.loads(regular(path, JSON_LIMIT).read_text(), object_pairs_hook=unique_object)


def pinned(spec, maximum):
    check(isinstance(spec, dict) and set(spec) == {'path', 'bytes', 'sha256'}, 'invalid file pin')
    path = regular(spec['path'], maximum)
    actual = file_pin(path)
    check(actual == spec, 'file pin differs: ' + str(path))
    return path


def verify_source_admission(audit):
    """Re-read source bytes and the original request; never trust audit flags."""
    request = read_json(pinned(audit['source_request'], JSON_LIMIT))
    declared = audit['source_platform_tuple']
    specs = declared['inputs']
    check(set(specs) == {'stock31_raw', 'cm24_raw', 'cm24_captured_raw'},
          'source input set differs')
    inputs = {name: pinned(spec, OUTPUT_END-BASE) for name, spec in specs.items()}
    platform = require_offline_build(request, inputs)
    check(declared['id'] == platform['qualified_tuple_id'] and
          declared['catalog'] == platform['catalog'] and
          declared['inputs'] == platform['input_files'] and
          declared['declared_layout'] == platform['layout'],
          'source admission differs from current exact catalog/request/bytes')
    from phoeplatform.storage import STANDARD_TUPLE,CM_POWER_TUPLES,CM_NEST_TUPLES
    if platform['qualified_tuple_id'] in (STANDARD_TUPLE,*CM_POWER_TUPLES,*CM_NEST_TUPLES):
        check(audit.get('storage_binding_code')==file_pin(ROOT/'host/phoeplatform/storage.py'),
              'storage admission source differs')
    return platform


def compressed_module():
    path = ROOT / 'legacy/CM24/source/boot/tools/compressed_payload.py'
    spec = importlib.util.spec_from_file_location('si34_existing_pncz', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def normalized_chunks(image, chunk=65536):
    """Read an image while hypothetically replacing only the attempt binding."""
    start = BINDING - BASE
    with image.open('rb') as stream:
        offset = 0
        for source in iter(lambda: stream.read(chunk), b''):
            block = bytearray(source)
            left, right = max(offset, start), min(offset + len(block), start + BINDING_BYTES)
            if left < right:
                block[left-offset:right-offset] = bytes(right-left)
            yield bytes(block)
            offset += len(block)


def normalized_identity(image, measure=False):
    digest, crc, size, packed = hashlib.sha256(), 0, 0, 0
    module = compressed_module() if measure else None
    encoder = lzma.LZMACompressor(format=lzma.FORMAT_ALONE,
                                filters=[module.FILTER]) if measure else None
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=32 << 20) if measure else None
    prefix = bytearray()
    packed_hash, output_hash = hashlib.sha256(), hashlib.sha256()
    packed_crc, output_bytes = 0, 0
    started = time.monotonic()

    def emit(block):
        nonlocal packed, packed_crc, output_bytes
        if len(prefix) < 13:
            need = min(13-len(prefix), len(block))
            prefix.extend(block[:need])
            block = block[need:]
            if len(prefix) < 13:
                return
            block = bytes(prefix[:5]) + struct.pack('<Q', image.stat().st_size) + block
        packed += len(block)
        packed_hash.update(block)
        packed_crc = zlib.crc32(block, packed_crc)
        while True:
            decoded = decoder.decompress(block, max_length=65536)
            block = b''
            output_hash.update(decoded)
            output_bytes += len(decoded)
            check(output_bytes <= image.stat().st_size, 'bounded compression verification overflow')
            if decoder.needs_input or decoder.eof:
                break

    for block in normalized_chunks(image):
        digest.update(block)
        crc = zlib.crc32(block, crc)
        size += len(block)
        if encoder:
            emit(encoder.compress(block))
    result = dict(bytes=size, sha256=digest.hexdigest(), crc32=crc,
        modification=dict(address=BINDING, bytes=BINDING_BYTES, replacement='all zero'),
        image_written=False, payload_written=False)
    if encoder:
        emit(encoder.flush())
        check(decoder.eof and not decoder.unused_data and output_bytes == size and
              output_hash.hexdigest() == digest.hexdigest(), 'streaming independent decoder mismatch')
        header = module.HEADER.pack(b'PNCZ', 1, 128, 0, packed, size,
            BASE, 0, module.DICT_BYTES, crc, packed_crc, digest.digest(), packed_hash.digest(),
            0, 2, INPUT_END, BASE, INPUT_END-BASE, 0)
        header = header[:104] + struct.pack('<I', zlib.crc32(header)) + header[108:]
        result['compression_count_only'] = dict(stream_bytes=packed,
            complete_PNCZ_bytes=packed + 128, strict_limit=INPUT_END - INPUT_BASE,
            fits=packed + 128 < INPUT_END - INPUT_BASE,
            free_bytes=INPUT_END - INPUT_BASE - packed - 128,
            seconds=time.monotonic() - started,
            packed_sha256=packed_hash.hexdigest(), packed_crc32=packed_crc,
            paired_header_hex=header.hex(), decoder_roundtrip_performed=True,
            decoder_bytes=output_bytes, decoder_sha256=output_hash.hexdigest())
    return result


def verify_runtime(runtime, capsule, image, bound_blob, storage=None, *, experimental_resident_tail=False):
    """Verify actual initial bytes and exact private-table mapping semantics."""
    check(runtime.get('schema') == 'si3-native-resident-runtime/1', 'runtime schema')
    check(not runtime.get('nest_prefix_only'), 'unlaunchable Nest service prefix is not a full candidate')
    check(runtime.get('physical_execution_allowed') is False and
          runtime.get('physical_backend') is True and runtime.get('cpu_instances') == 1 and
          runtime.get('physical_admission_version') == 2, 'runtime scope/admission metadata')
    check(capsule.get('schema') == 'phoe-si3-resident-capsule/2', 'capsule schema')
    from si34_cm31_ecc_loop import verify_capsule as verify_cm31_ecc_capsule
    verify_cm31_ecc_capsule(capsule, bound_blob, bound=True, runtime=runtime)
    devices = device_regions(runtime)
    check(devices == device_regions(capsule), 'device map differs between runtime and capsule')
    start, end = runtime['reserved_start'], runtime['reserved_end']
    check(type(start) is int and type(end) is int and start == RESERVE and
          runtime['resident_reservation_kib'] in ((1648,1792,1800,1852,1868,2048)if experimental_resident_tail else (1792,1800,1852,1868,2048)) and
          end == start + runtime['resident_reservation_kib'] * 1024 and end < OUTPUT_END,
          'resident reservation bounds')
    if runtime['resident_reservation_kib']==1648:
        from si34_resident_tail_layout import verify_runtime_tail
        verify_runtime_tail(runtime,image)
    check(len(image) == end - BASE and runtime['private_ttbr'] == RESERVE,
          'flat image or private TTBR bounds')
    check(struct.unpack_from('<I', image, 0x1042ae90 - BASE)[0] == end,
          'native allocator first-free literal does not exclude the whole reserve')
    sectors=15555
    if storage is not None:
        from phoeplatform.storage import verify_binding,checked,config_identity
        check(verify_binding(checked(storage['manifest']))==storage and
              runtime.get('storage_binding')==capsule.get('storage_binding')==storage['manifest'] and
              runtime.get('storage_identity')==capsule.get('storage_identity')==storage['storage'],
              'explicit runtime/capsule storage binding differs')
        sectors=storage['storage']['sectors']
    else:
        check('storage_binding' not in runtime and 'storage_binding' not in capsule,
              'new storage requires explicit platform admission')
    check(runtime['sector_bytes'] == 2048 and runtime['sectors'] == sectors and
          runtime['outer_sectors'] == 59008 and runtime['transaction_protocol'] == 1,
          'unreviewed storage format or geometry')
    check(runtime['stack_guard'] == 0x110fb000 and capsule['stack_top'] == 0x11100000,
          'private stack/guard mismatch')
    check(capsule['shared'] == dict(lo=GATE, hi=RESERVE), 'shared gateway bounds')
    rows = runtime['physical_pages']
    check(isinstance(rows, list) and 1 <= len(rows) <= 512, 'resident page count')
    cpages = capsule['pages']
    check(len(cpages) == len(rows) and len(bound_blob) == len(rows) * 4096,
          'bound capsule page/image lengths')
    by_va, used_pas = {}, set()
    for row, source in zip(rows, cpages):
        va, pa = row['va'], row['pa']
        check(type(va) is int and type(pa) is int and not ((va | pa) & 4095) and
              0 <= va <= 0xfffff000 and start <= pa <= end - 4096 and
              va not in by_va and pa not in used_pas, 'page alignment/uniqueness/range')
        check(row['bytes'] == 4096 and source['bytes'] == 4096 and source['va'] == va and
              row['permissions'] in ('r', 'rx', 'rw') and source['permissions'] == row['permissions'],
              'page permissions/metadata differ')
        check(type(row['mapped']) is bool and row['mapped'] == (va != 0x110fb000),
              'guard mapping differs')
        offset = source['offset']
        check(type(offset) is int and not (offset & 4095) and 0 <= offset <= len(bound_blob)-4096,
              'capsule source page offset')
        data = image[pa-BASE:pa-BASE+4096]
        check(data == bound_blob[offset:offset+4096] and
              hashlib.sha256(data).hexdigest() == row['sha256'] == source['sha256'],
              'actual initial page bytes differ at ' + hex(va))
        by_va[va] = row
        used_pas.add(pa)
    check(0x110fb000 not in by_va or not by_va[0x110fb000]['mapped'], 'mapped stack guard')
    shared = [dict(va=x, pa=x) for x in range(GATE, RESERVE, 4096)]
    check(runtime['shared_pages'] == shared, 'shared identity mappings differ')
    small_devices = [r['va'] for r in devices if r['bytes'] == 4096]
    sections = sorted({x >> 20 for x in list(by_va) + [p['va'] for p in shared] + small_devices})
    table_bytes = (16384 + len(sections) * 1024 + 4095) & ~4095
    check(runtime['table_bytes'] == table_bytes and min(used_pas) == RESERVE + table_bytes,
          'private table/page packing differs')
    nest_primary_end=None
    if runtime['resident_reservation_kib'] in (1852,1868):
        from si34_nest_layout import verify_mapping, OVERFLOW_END
        nest_primary_end=verify_mapping(rows,runtime.get('capsule_page_banks'),
                                        RESERVE+table_bytes,OVERFLOW_END)
    else:
        check('capsule_page_banks' not in runtime,
              'other layouts cannot acquire Nest physical banks')
    tables = bytearray(table_bytes)
    coarse = {section: RESERVE + 16384 + i*1024 for i, section in enumerate(sections)}
    for section, pa in coarse.items():
        struct.pack_into('<I', tables, section*4, pa | 1)
    for region in devices:
        if region['bytes'] == 4096:
            continue
        for va in range(region['va'], region['va'] + region['bytes'], 1 << 20):
            check(va >> 20 not in coarse, 'MMIO section conflicts with coarse table')
            struct.pack_into('<I', tables, (va >> 20)*4, va | 0x402)

    def map_page(va, pa, writable):
        at = coarse[va >> 20] - RESERVE + ((va >> 12) & 255)*4
        check(struct.unpack_from('<I', tables, at)[0] == 0, 'duplicate private mapping')
        struct.pack_into('<I', tables, at, pa | 2 | (0x550 if writable else 0))

    for row in rows:
        if row['mapped']:
            map_page(row['va'], row['pa'], 'w' in row['permissions'])
    for row in shared:
        map_page(row['va'], row['pa'], True)
    for va in small_devices:
        map_page(va, va, True)
    actual = image[RESERVE-BASE:RESERVE-BASE+table_bytes]
    check(actual == tables and hashlib.sha256(actual).hexdigest() == runtime['table_sha256'],
          'actual TTBR/coarse tables do not match bounded privileged mappings')

    def service(address, size):
        row = by_va[address & ~4095]
        check(row['mapped'] and (address & 4095)+size <= 4096, 'service field crosses retained page')
        offset = row['pa'] - BASE + (address & 4095)
        return image[offset:offset+size]

    symbols = runtime['symbols']
    request, payload = symbols['pnsg_request'], symbols['pnsg_payload']
    check(GATE <= request <= RESERVE-40 and GATE <= payload <= RESERVE-8192 and
          (request+40 <= payload or payload+8192 <= request), 'gateway mailbox/payload bounds')
    cfg = struct.unpack('<14I', service(capsule['configuration'], 56))
    check(cfg[:6] == (0x33524e50, 1, GATE, RESERVE, 59008, 83) and
          cfg[11:] == (sectors, request, payload), 'bound service configuration differs')
    if storage is not None:
        check(service(capsule['configuration']+24,24)==config_identity(storage),
              'compiled resident UUID/protocol/geometry differs')
    gcfg = struct.unpack_from('<6I', image, symbols['pnsg_config'] - BASE)
    check(gcfg == (0x33475350, RESERVE, 0x11100000, capsule['entry'], 83, sectors),
          'gateway TTBR/entry/stack configuration differs')
    check('x' in by_va[capsule['entry'] & ~4095]['permissions'], 'service entry is not retained code')
    check(not any(service(capsule['stats'], 80)), 'resident stats are not initial cold state')
    for name in ('pnsg_ready', 'pnsg_busy', 'pnsg_fault', 'pnsg_closed', 'pnsg_calls'):
        check(struct.unpack_from('<I', image, symbols[name]-BASE)[0] == 0, 'gateway is not initial cold state')
    tail = runtime['tail_canary']
    used_end=nest_primary_end if nest_primary_end is not None else max(used_pas)+4096
    modules=runtime.get('native_modules',[])
    check(type(modules) is list and len(modules)<=12,'unsupported native module count')
    seen=set();return_manifest=None;save_manifest=None;inner_requested=False
    inner_rows=[m for m in modules if m.get('id')=='native-inner-return-cm24-v1']
    check(len(inner_rows)<=1,'duplicate inner module')
    inner_manifest=inner_rows[0]['manifest']['path'] if inner_rows else None
    outer_requested=inner_rows[0].get('outer_return_probe',False) if inner_rows else False
    oom_ids=('native-OOM-pressure-diagnostic-cm24-v1','native-OOM-pressure-diagnostic-cm24-v2')
    oom_rows=[m for m in modules if m.get('id') in oom_ids]
    check(len(oom_rows)<=1,'duplicate native OOM diagnostic')
    log_rows=[m for m in modules if m.get('id')=='native-log-progress-cm24-v1']
    check(len(log_rows)<=1,'duplicate native log progress module')
    display_rows=[m for m in modules if m.get('id')=='native-boot-display-cm24-v1']
    check(len(display_rows)<=1,'duplicate native boot display module')
    from build_si3_runtime import verify_gateway_boot_progress
    verify_gateway_boot_progress(runtime, image)
    power_rows=[m for m in modules if m.get('id')=='native-cm-power-adapter-v1']
    nest_rows=[m for m in modules if m.get('id')=='native-nest-cm24-v1']
    browser_rows=[m for m in modules if m.get('id')=='native-bounded-browser-cm24-v1']
    check(len(browser_rows)<=1 and bool(browser_rows)==(runtime['resident_reservation_kib']==1868),
          'bounded browser and its explicit 1868 KiB ownership must be paired')
    check(len(nest_rows)<=1 and bool(nest_rows)==(runtime['resident_reservation_kib'] in (1852,1868)),
          'Nest and its explicit 1852/1868 KiB ownership must be paired')
    check(bool(nest_rows)==runtime.get('nest_gateway',False)==('nest_authority' in runtime),
          'Nest candidate requires matched gateway, module and pre-guest private authority')
    if nest_rows:
        from si34_nest_authority import derive_authority
        check(runtime['nest_authority']==derive_authority(capsule['initial_elf'],rows,image,capsule['epoch']),
              'Nest authority differs from exact initial resident ELF/private mapping')
        check(len(modules)==(12 if browser_rows else 11) and modules[10] is nest_rows[0],
              'Nest must follow the complete ten-module candidate at its fixed address')
        nest_pin=nest_rows[0]['manifest']
        check(read_json(pinned(nest_pin,JSON_LIMIT)).get('native_capacity_preflight') is True,
              'current Nest candidate requires native capacity admission and gateway v3')
        for identifier in ('native-inner-return-cm24-v1','native-boot-recovery-cm24-v1'):
            matched=[m for m in modules if m.get('id')==identifier]
            check(len(matched)==1 and read_json(pinned(matched[0]['manifest'],JSON_LIMIT)).get('nest_module')==nest_pin,
                  'Nest lifecycle hook is absent or binds another module')
        matched=[m for m in modules if m.get('id')=='native-return-cm24-v1']
        check(len(matched)==1 and read_json(pinned(matched[0]['manifest'],JSON_LIMIT)).get('nest_enabled') is True,
              'Nest requires the matched normal Return caller')
    else:
        for m in modules:
            if m.get('id') in ('native-return-cm24-v1','native-inner-return-cm24-v1','native-boot-recovery-cm24-v1'):
                manifest=read_json(pinned(m['manifest'],JSON_LIMIT))
                check(not manifest.get('nest_enabled') and not manifest.get('nest_module'),
                      'Nest lifecycle caller cannot exist without its complete owned module')
    if browser_rows:
        check(modules[11] is browser_rows[0], 'bounded browser must be the twelfth module')
        browser_pin=browser_rows[0]['manifest']
        browser=read_json(pinned(browser_pin,JSON_LIMIT))
        saves=[m for m in modules if m.get('id')=='native-save-publication-cm24-v1']
        check(len(saves)==1 and browser['save_module']==saves[0]['manifest'] and
              browser['nest_module']==nest_rows[0]['manifest'], 'browser lifecycle imports differ')
    else:
        browser_pin=None
    for m in modules:
        if m.get('id')=='native-boot-recovery-cm24-v1':
            check(read_json(pinned(m['manifest'],JSON_LIMIT)).get('browser_module')==browser_pin,
                  'startup directory observer and browser must be exactly paired')
    check(len(power_rows)<=1 and bool(power_rows)==(runtime['resident_reservation_kib'] in (1800,1852,1868)),
          'CM power and its explicit 1800/1852/1868 KiB ownership must be paired')
    if power_rows:
        check(display_rows and modules[9] is power_rows[0] and len(modules)==(12 if browser_rows else 11 if nest_rows else 10),
              'CM power requires the exact complete production predecessor')
    if display_rows:
        ids=[m.get('id') for m in modules]
        check(not oom_rows and runtime['resident_reservation_kib']==(1868 if browser_rows else 1852 if nest_rows else 1800 if power_rows else 1792) and
              len(ids)==(12 if browser_rows else 11 if nest_rows else 10 if power_rows else 9) and
              ids[:2]==['native-return-cm24-v1','native-outer-return-cm24-v1'] and
              ids[2] in ('native-python-arena-cm24-v1','native-python-arena-cm24-v2','native-python-arena-cm24-v3') and
              ids[3:9]==['native-font-pages-cm24-v1','native-inner-return-cm24-v1',
                         'native-save-publication-cm24-v1','native-boot-recovery-cm24-v1',
                         'native-log-progress-cm24-v1','native-boot-display-cm24-v1'],
              'boot display requires its exact preceding production modules and unused tail')
    check(len(modules)<=8 or bool(oom_rows and log_rows) or bool(display_rows),
          'ninth module requires explicit diagnostic or production display contract')
    if oom_rows and log_rows:
        from build_si34_native_oom_probe import log_combination
        log_combination(oom_rows[0]['manifest']['path'],log_rows[0]['manifest']['path'])
    oom_manifest=oom_rows[0]['manifest']['path'] if oom_rows else None
    check(runtime.get('diagnostic_only',False)==bool(oom_rows),'diagnostic runtime scope differs')
    for module in modules:
        identifier=module.get('id')
        check(identifier not in seen,'duplicate native module')
        seen.add(identifier)
        if identifier=='native-return-cm24-v1':
            from si34_cm24_return import verify_return_module
            used_end=verify_return_module(module,image,used_end,end)
            return_manifest=module['manifest']['path']
            inner_requested=module.get('inner_detach_probe',False)
        elif identifier=='native-outer-return-cm24-v1':
            from si34_cm24_outer_return import verify_outer
            check(return_manifest is not None and inner_requested and outer_requested,
                  'outer coordinator requires paired native menu and inner variant')
            used_end=verify_outer(module,image,used_end,end,inner_manifest)
        elif identifier in ('native-python-arena-cm24-v1','native-python-arena-cm24-v2','native-python-arena-cm24-v3'):
            from si34_python_arena_runtime import verify_arena
            used_end=verify_arena(module,image,used_end,end)
        elif identifier=='native-font-cache-cm24-v1':
            check('native-font-pages-cm24-v1' not in seen, 'multiple font implementations')
            from build_si34_font_cache import verify_font_module
            used_end=verify_font_module(module,image,used_end,end)
        elif identifier=='native-font-pages-cm24-v1':
            check('native-font-cache-cm24-v1' not in seen, 'multiple font implementations')
            from si34_font_pages_runtime import verify_pages
            used_end=verify_pages(module,image,used_end,end)
        elif identifier=='native-inner-return-cm24-v1':
            from si34_cm24_inner_return import verify_inner
            check(return_manifest is not None and inner_requested,'inner module needs paired diagnostic menu')
            used_end=verify_inner(module,image,used_end,end,return_manifest)
        elif identifier=='native-save-publication-cm24-v1':
            check(return_manifest is not None,'save module lacks preceding shared Return services')
            from build_si34_save_publish import verify_save_module
            used_end=verify_save_module(module,image,used_end,end,return_manifest,
                                       oom_probe_manifest=oom_manifest)
            save_manifest=module['manifest']['path']
        elif identifier=='native-boot-recovery-cm24-v1':
            check(save_manifest is not None,'startup recovery lacks preceding shared save module')
            from build_si34_boot_recovery import verify_module as verify_boot_recovery
            used_end=verify_boot_recovery(module,image,used_end,end,save_manifest)
        elif identifier=='native-log-progress-cm24-v1':
            from build_si34_log_progress import verify_module as verify_log_progress
            used_end=verify_log_progress(module,image,used_end,end)
        elif identifier=='native-boot-display-cm24-v1':
            from build_si34_boot_display import verify_module as verify_boot_display
            used_end=verify_boot_display(module,image,used_end,end,
                nest_module=nest_rows[0]['manifest']['path'] if nest_rows else None)
        elif identifier=='native-cm-power-adapter-v1':
            from build_si34_cm_power_adapter import verify_module as verify_cm_power
            used_end=verify_cm_power(module,image,used_end,end)
        elif identifier=='native-nest-cm24-v1':
            from build_si34_nest import verify_module as verify_nest
            from si34_nest_layout import OVERFLOW_END
            used_end=verify_nest(module,image[:OVERFLOW_END-BASE],used_end,OVERFLOW_END)
            if module.get('fixed_queue_routes'):
                from build_si34_nest import resident_routes_binding
                route=module['fixed_queue_routes']
                marker=resident_routes_binding(capsule['initial_elf']['path'],route)
                check(service(marker,4)==struct.pack('<I',route) and
                      'w'not in by_va[marker&~4095]['permissions'],
                      'Nest fixed-route marker differs in retained resident pages')
            if module.get('ndless_boot'):
                from build_si34_nest import resident_ndless_binding
                marker=resident_ndless_binding(capsule['initial_elf']['path'])
                check(runtime['nest_authority'].get('authority_version')==2 and
                      runtime['nest_authority'].get('ndless_resource_protocol')==marker and
                      hashlib.sha256(service(marker['address'],marker['bytes'])).hexdigest()==marker['sha256'] and
                      'w'not in by_va[marker['address']&~4095]['permissions'],
                      'Ndless fixed resource authority/retained capability differs')
            if browser_rows:
                from si34_nest_layout import final_extent
                used_end=final_extent(used_end)
        elif identifier=='native-bounded-browser-cm24-v1':
            from build_si34_browser import verify_module as verify_browser
            used_end=verify_browser(module,image,used_end,end)
        elif identifier in oom_ids:
            check(save_manifest is not None,'OOM diagnostic lacks preceding paired save module')
            from build_si34_native_oom_probe import verify_oom_probe
            used_end=verify_oom_probe(module,image,used_end,end,save_manifest)
        else:
            raise ValueError('unsupported native module: '+str(identifier))
    check(inner_requested==('native-inner-return-cm24-v1' in seen),'inner menu/backend completeness differs')
    check(outer_requested==('native-outer-return-cm24-v1' in seen),'outer coordinator completeness differs')
    if nest_rows and not browser_rows:
        from si34_nest_layout import final_extent
        used_end=final_extent(used_end)
    check(runtime['used_resident_bytes']==used_end-RESERVE,'used resident extent differs')
    check(tail['address'] == used_end and tail['bytes'] == end-tail['address'] and
          image[tail['address']-BASE:] == bytes([tail['value']])*tail['bytes'], 'tail reservation differs')
    return dict(initial_flat_bytes_verified=True, pages=len(rows),
        private_tables_verified=True, table_bytes=table_bytes, shared_pages=len(shared),
        device_regions=devices, request=request, payload=payload,
        cold_gateway_and_service_stats=True, stack_guard_unmapped=True,
        storage_uuid=service(capsule['configuration']+24, 16).hex())


def verify_payload(path, expected):
    path = regular(path, INPUT_END-INPUT_BASE-1)
    module = compressed_module()
    blob = path.read_bytes()
    info = module.inspect_payload(blob)
    check(info['model_mask'] == 2 and info['raw_bytes'] == expected['bytes'] and
          info['raw_sha256'] == expected['sha256'] and info['raw_crc32'] == expected['crc32'],
          'PNCZ does not identify the exact zero-binding launcher candidate')
    raw = module.unpack_payload(blob)
    check(not any(raw[BINDING-BASE:BINDING-BASE+BINDING_BYTES]), 'PNCZ retains an old attempt binding')
    return dict(payload=file_pin(path), header=info, full_bounded_decode_verified=True,
                launcher_executability_verified=False, physical_launch_allowed=False)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('request', 'runtime', 'stock31-raw', 'cm24-raw', 'cm24-captured-raw', 'output'):
        ap.add_argument('--'+name, type=Path, required=True)
    ap.add_argument('--payload', type=Path)
    ap.add_argument('--measure-compressed', action='store_true', help='count compressed bytes; do not retain/write stream')
    args = ap.parse_args()
    try:
        request = read_json(args.request)
        inputs = {name.replace('-', '_'): regular(getattr(args, name.replace('-', '_')), OUTPUT_END-BASE)
                  for name in ('stock31-raw', 'cm24-raw', 'cm24-captured-raw')}
        platform = require_offline_build(request, inputs)
        runtime = read_json(args.runtime)
        check(runtime['stock_raw'] == platform['input_files']['cm24_raw'] and
              runtime['captured_raw'] == platform['input_files']['cm24_captured_raw'],
              'runtime source identities differ from platform-verified actual inputs')
        image_path = pinned(runtime['model_image'], OUTPUT_END-BASE-1)
        capsule_path = pinned(runtime['bound_capsule'], JSON_LIMIT)
        capsule = read_json(capsule_path)
        check(capsule['source_sha256'] == platform['input_files']['stock31_raw']['sha256'],
              'resident original3.1 identity differs')
        bound_path = pinned(runtime['bound_capsule_image'], 2*1024*1024)
        pinned(capsule['initial_elf'], 1024*1024)
        image = image_path.read_bytes()
        integrity = verify_runtime(runtime, capsule, image, bound_path.read_bytes())
        expected = normalized_identity(image_path, args.measure_compressed)
        check(file_pin(image_path) == runtime['model_image'], 'runtime image changed during audit')
        binding = image[BINDING-BASE:BINDING-BASE+BINDING_BYTES]
        layout = platform['layout']
        catalog_matches = (runtime['reserved_start'] == layout['resident_start'] and
                           runtime['reserved_end'] == layout['resident_end'] and
                           runtime['resident_reservation_kib']*1024 == layout['resident_reservation_bytes'])
        payload = verify_payload(args.payload, expected) if args.payload else None
        report = dict(schema='si34-launcher-offline-manifest/1', offline_audit_completed=True,
            source_request=file_pin(args.request),
            source_platform_tuple=dict(id=platform['qualified_tuple_id'], catalog=platform['catalog'],
                actual_input_bytes_verified=True, inputs=platform['input_files'], declared_layout=layout),
            runtime=file_pin(args.runtime), initial_image=file_pin(image_path),
            bound_capsule=file_pin(capsule_path), integrity=integrity,
            candidate_layout_matches_catalog=catalog_matches,
            candidate_storage_backend_matches_catalog=False,
            legacy_attempt_binding=dict(address=BINDING, bytes=BINDING_BYTES, actual_hex=binding.hex(),
                all_zero=not any(binding), legacy_bind_would_accept=not any(binding)),
            proposed_zero_binding_image=expected, payload_verification=payload,
            geometry=dict(output_base=BASE, output_end=BASE+len(image), output_limit=OUTPUT_END,
                output_gap_to_trampoline=OUTPUT_END-BASE-len(image),
                input_base=INPUT_BASE, input_end=INPUT_END, final_stack=INPUT_END,
                SRAM_work_base=0xa4000000, SRAM_work_bytes=0x13800,
                SRAM_probability_workspace=16256, SRAM_stack_bytes=8192,
                host_validation_scratch=10240,
                original_OS_contiguous_allocation_proven=False),
            blockers=[
                'Catalog does not register this physical backend/layout as a launcher tuple',
                'Legacy builder binds its old runtime-r1 manifest, source tags and resource package',
                'Current model image contains an old per-attempt binding; a separate zero-preimage launcher image is required',
                'Legacy resource preparation targets outer A:/phoe-os.tcc2 and A:/phoe-embed.zip; new launcher requires validated existing A:/phoe-os.pnsc',
                'Original3.1 whole-filesystem commit/exclusive handoff is not established by fclose plus NAND-ready',
                'Native ordinary PRG-to-SRAM-to-full-resident-runtime chain has not been executed for this candidate',
                'Complete static resident dependency closure and transaction protocol1 corruption qualification remain incomplete'],
            writes_performed='this JSON metadata only; no image, payload, launcher or device writes',
            offline_candidate_build_allowed=False, model_execution_authorized=False,
            physical_launch_allowed=False, launcher_package_ready=False,
            tool=file_pin(Path(__file__)))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x') as stream:
            stream.write(json.dumps(report, indent=2)+'\n')
        print(json.dumps(dict(report=file_pin(args.output), initial_bytes_verified=True,
            candidate_layout_matches_catalog=catalog_matches, launcher_package_ready=False,
            physical_launch_allowed=False)))
        return 0
    except (OSError, ValueError, TypeError, KeyError, struct.error, PlatformError) as error:
        print(json.dumps(dict(accepted=False, code=getattr(error, 'code', 'INVALID_INPUT'),
            error=str(error), physical_launch_allowed=False)), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
