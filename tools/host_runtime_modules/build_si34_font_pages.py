"""Ported frozen predicates. All file reads use the explicit evidence argument."""
import hashlib
import io
import json
from pathlib import Path
import struct
from host_runtime_modules.si34_memory_fontbanks import BASE, pin, require
from host_runtime_modules.si34_font_page_codec import make_plan
from host_runtime_modules.si34_font_pages_component import wrappers
MODULE_BASE, MODULE_BYTES = (292315136, 16384)
MALLOC_CALL = 272765280

def bound_file(evidence, binding):
    path = Path(binding['path'])
    require(evidence, pin(evidence, path) == binding, 'font page artifact binding')
    return evidence.read_bytes(path)

def pool_initialization(evidence, raw, plan, prefixes, fixed, retained):
    """Initialize only fully encoded final pool pages, not allocator capacity."""
    out = []
    excluded = [(r['address'], r['address'] + r['bytes']) for r in prefixes + fixed + retained]
    for f in plan['fonts']:
        address, count = (f['start'], f['bytes'])
        end = address + count
        require(evidence, address % 4096 == 0 and count > 0 and (count % 4096 == 0), 'pool initialization page alignment')
        require(evidence, f['complete_start'] <= address < end <= f['complete_end'], 'pool initialization leaves own bitmap')
        require(evidence, all((plan['page_map'][(p - plan['map_start']) // 4096] for p in range(address, end, 4096))), 'pool initialization overwrites unencoded original page')
        require(evidence, not any((address < b and a < end for a, b in excluded)), 'pool initialization overlaps retained/prefix/fixed/other pool')
        excluded.append((address, end))
        out.append(dict(font=f['font'], address=address, bytes=count, value=0, before_sha256=hashlib.sha256(raw[address - BASE:end - BASE]).hexdigest(), after_sha256=hashlib.sha256(bytes(count)).hexdigest()))
    return out

def contract(evidence, module):
    require(evidence, module['schema'] == 'si34-native-font-pages-module/1' and module['module_start'] == MODULE_BASE and (module['module_bytes'] == MODULE_BYTES) and (module['native_allocator_reclaimed_bytes'] == 0), 'font page module contract')
    blob = bound_file(evidence, module['binary'])
    streams = bound_file(evidence, module['streams'])
    require(evidence, len(blob) == MODULE_BYTES, 'module reservation length')
    require(evidence, len(module['hooks']) == 26 and len(module['font_prefixes']) == 74, 'pinned hook/prefix counts')
    source_root = Path(module['binary']['path']).parent / 'source'
    require(evidence, module.get('frozen_sources'), 'frozen source inventory required')
    for source in module['frozen_sources']:
        require(evidence, Path(source['path']).is_relative_to(source_root), 'unfrozen module source path')
        bound_file(evidence, source)
    frozen_paths = {x['path'] for x in module['frozen_sources']}
    for source in module['sources']:
        require(evidence, source['path'] in frozen_paths, 'compiled source missing from frozen inventory')
        bound_file(evidence, source)
    require(evidence, str(source_root / 'src/compat/cm24_font_bank.h') in frozen_paths, 'decoder header is not frozen')
    for name in ('raw', 'tool', 'generated_directory', 'linker'):
        require(evidence, Path(module[name]['path']).is_relative_to(source_root), 'unfrozen ' + name)
        bound_file(evidence, module[name])
    raw = bound_file(evidence, module['raw'])
    plan, writes = make_plan(evidence, raw)
    require(evidence, plan == json.loads(bound_file(evidence, module['plan'])), 'independent font ownership recomputation')
    require(evidence, streams == b''.join((data for _, data in writes)), 'independent compressed page recomputation')
    cursor = 0
    prefixes = []
    for address, data in writes:
        prefixes.append(dict(address=address, bytes=len(data), stream_offset=cursor, before_sha256=hashlib.sha256(raw[address - BASE:address - BASE + len(data)]).hexdigest(), after_sha256=hashlib.sha256(data).hexdigest()))
        cursor += len(data)
    require(evidence, module['font_prefixes'] == prefixes, 'font prefix ownership/order/hash differs')
    fixed = [dict(role=role, address=plan[role + '_address'], bytes=plan[role + '_bytes'], before_sha256=hashlib.sha256(raw[plan[role + '_address'] - BASE:plan[role + '_address'] - BASE + plan[role + '_bytes']]).hexdigest()) for role in ('controls', 'cache')]
    require(evidence, module['fixed_storage'] == fixed, 'fixed cache/control ownership differs')
    retained = []
    cursor = plan['map_start']
    for block in plan['blocks']:
        address = block['address']
        if address > cursor:
            retained.append((cursor, address - cursor))
        cursor = address + 4096
    if cursor < plan['map_end']:
        retained.append((cursor, plan['map_end'] - cursor))
    require(evidence, module['retained_regions'] == [dict(address=p, bytes=n, sha256=hashlib.sha256(raw[p - BASE:p - BASE + n]).hexdigest()) for p, n in retained], 'retained font/Chinese/edge inventory differs')
    require(evidence, module['pool_initialization'] == pool_initialization(evidence, raw, plan, prefixes, fixed, module['retained_regions']), 'pool startup initialization differs from final encoded ownership')
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(bound_file(evidence, module['elf'])))
    require(evidence, elf.elfclass == 32 and elf.little_endian and (elf['e_machine'] == 'EM_ARM'), 'ARM ELF identity')
    symbols = {s.name: s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    require(evidence, symbols == module['symbols'], 'ELF symbol table differs')
    rebuilt = bytearray(MODULE_BYTES)
    used = 0
    ranges = []
    for segment in elf.iter_segments():
        if segment['p_type'] != 'PT_LOAD' or not segment['p_memsz']:
            continue
        start = segment['p_vaddr']
        end = start + segment['p_memsz']
        count = segment['p_filesz']
        require(evidence, MODULE_BASE <= start < end <= MODULE_BASE + MODULE_BYTES and count <= segment['p_memsz'], 'ELF load ownership')
        require(evidence, not any((start < b and a < end for a, b in ranges)), 'ELF overlapping loads')
        ranges.append((start, end))
        rebuilt[start - MODULE_BASE:start - MODULE_BASE + count] = segment.data()
        used = max(used, end - MODULE_BASE)
    require(evidence, bytes(rebuilt) == blob and used == module['used_bytes'], 'ELF/binary/BSS disagreement')
    _, expected = wrappers(evidence, raw)
    expected.append(dict(address=MALLOC_CALL, before=3942645760 | 272274436 - MALLOC_CALL - 8 >> 2 & 16777215, symbol='pnv_malloc', link=True))
    for hook in expected:
        offset = symbols[hook['symbol']] - hook['address'] - 8
        require(evidence, offset % 4 == 0 and -(1 << 25) <= offset < 1 << 25, 'native branch encoding range')
        hook['after'] = hook['before'] & 4026531840 | 167772160 | offset >> 2 & 16777215
        if hook.get('link'):
            hook['after'] |= 16777216
        hook['target'] = symbols[hook['symbol']]
    require(evidence, module['hooks'] == expected, 'independently reconstructed 26 native hooks')
    return (blob, streams)

def verify_font_pages(evidence, data, module):
    blob, streams = contract(evidence, module)
    require(evidence, bytes(data[MODULE_BASE - BASE:MODULE_BASE - BASE + MODULE_BYTES]) == blob, 'font page module bytes differ')
    for patch in module['hooks']:
        require(evidence, struct.unpack_from('<I', data, patch['address'] - BASE)[0] == patch['after'], 'font page hook differs')
    for region in module['font_prefixes']:
        start = region['address'] - BASE
        count = region['bytes']
        offset = region['stream_offset']
        require(evidence, bytes(data[start:start + count]) == streams[offset:offset + count], 'font compressed prefix differs')
    for region in module['fixed_storage']:
        start = region['address'] - BASE
        count = region['bytes']
        require(evidence, bytes(data[start:start + count]) == bytes(count), 'font cache/control startup bytes differ')
    for region in module['pool_initialization']:
        start = region['address'] - BASE
        count = region['bytes']
        require(evidence, bytes(data[start:start + count]) == bytes(count), 'font pool startup bytes differ')
    for region in module['retained_regions']:
        start = region['address'] - BASE
        require(evidence, hashlib.sha256(data[start:start + region['bytes']]).hexdigest() == region['sha256'], 'retained font metadata/Chinese/edge changed')
    return dict(passed=True, module_start=MODULE_BASE, module_bytes=MODULE_BYTES, hooks_checked=len(module['hooks']), prefixes_checked=len(module['font_prefixes']), retained_regions_checked=len(module['retained_regions']), new_VA_mapping=False, initialized_pool_bytes=sum((x['bytes'] for x in module['pool_initialization'])), initialization_is_not_allocator_reclamation=True, pool_registration_enabled=module['pool_registration_enabled'], conditional_native_free_payload=module['conditional_native_free_payload'], largest_supplemental_payload=module['largest_supplemental_payload'], native_allocator_reclaimed_bytes=0, cold_boot_acceptance_required=True)
