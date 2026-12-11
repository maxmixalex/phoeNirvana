"""Ported frozen predicates. All file reads use the explicit evidence argument."""
import io
import json
from pathlib import Path
import struct
from host_runtime_modules.si34_memory_fontbanks import BASE, RAW_SHA, pin, require
MODULE_BASE, MODULE_BYTES = (292306944, 4096)
ALLOC_HOOK, SIZE_HOOK = (290451484, 272059032)
LEGACY_STATS = ['calls', 'preferred_attempts', 'preferred_successes', 'original_fallback_calls', 'original_fallback_successes', 'original_fallback_failures', 'last_preferred_status', 'last_pointer', 'last_selected_bytes', 'nondefault_size_bypasses', 'non_PSMEM_or_unready_bypasses']
STATS = LEGACY_STATS + ['tier0_attempts', 'tier0_successes', 'tier1_attempts', 'tier1_successes', 'tier2_attempts', 'tier2_successes', 'reserve_skips']
RESERVE_BYTES = 524288

def allocation_tiers(evidence, preferred):
    require(evidence, preferred % 4096 == 0 and 262144 <= preferred <= 1048576, 'preferred arena bound/alignment')
    return [n for n in dict.fromkeys([preferred, 786432, 524288]) if 262144 < n <= preferred]

def config_text(evidence, preferred, adaptive=True):
    require(evidence, preferred % 4096 == 0 and 262144 <= preferred <= 1048576, 'preferred arena bound/alignment')
    text = '#define PNPY_PREFERRED_BYTES ' + hex(preferred) + '\n'
    if not adaptive:
        return text
    tiers = allocation_tiers(evidence, preferred)
    text += '#define PNPY_RESERVE_BYTES ' + hex(RESERVE_BYTES) + '\n'
    text += '#define PNPY_TIER_COUNT ' + str(len(tiers)) + '\n'
    for i, n in enumerate(tiers + [0] * (3 - len(tiers))):
        text += '#define PNPY_TIER_' + str(i) + ' ' + hex(n) + '\n'
    return text

def linker_text(evidence):
    return 'ENTRY(pnpy_arena_alloc)\nSECTIONS {\n . = 0x116c4000;\n .text : { *(.text*) *(.rodata*) }\n . = ALIGN(4);\n .data : { *(.data*) } .bss : { *(.bss*) *(COMMON) }\n ASSERT(. <= 0x116c5000, "Python arena module exceeds reservation")\n}\n'

def decode_elf(evidence, data):
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(data))
    require(evidence, elf['e_machine'] == 'EM_ARM' and elf['e_entry'] == MODULE_BASE, 'ARM module entry')
    symbols = {s.name: s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    out = bytearray(MODULE_BYTES)
    used = 0
    occupied = []
    for seg in elf.iter_segments():
        if seg['p_type'] != 'PT_LOAD' or not seg['p_memsz']:
            continue
        start = seg['p_vaddr']
        end = start + seg['p_memsz']
        require(evidence, MODULE_BASE <= start < end <= MODULE_BASE + MODULE_BYTES, 'ELF module span')
        require(evidence, not any((start < hi and lo < end for lo, hi in occupied)), 'overlapping ELF load ranges')
        occupied.append((start, end))
        off = start - MODULE_BASE
        out[off:off + seg['p_filesz']] = seg.data()
        used = max(used, end - MODULE_BASE)
    require(evidence, symbols.get('pnpy_arena_alloc') == MODULE_BASE and MODULE_BASE <= symbols.get('pnpy_stats', 0) <= MODULE_BASE + MODULE_BYTES - 44, 'module symbols')
    return (bytes(out), symbols, used)

def hooks(evidence, raw, symbols):
    require(evidence, struct.unpack_from('<I', raw, ALLOC_HOOK - BASE)[0] == 3954747567, 'existing checked arena allocator call')
    require(evidence, struct.unpack_from('<I', raw, SIZE_HOOK - BASE)[0] == 3851685888, 'original arena-size load')
    offset = symbols['pnpy_arena_alloc'] - ALLOC_HOOK - 8
    require(evidence, offset % 4 == 0 and -(1 << 25) <= offset < 1 << 25, 'ARM BL range')
    return [dict(address=ALLOC_HOOK, before=3954747567, after=3942645760 | offset >> 2 & 16777215, target=symbols['pnpy_arena_alloc'], symbol='pnpy_arena_alloc', kind='BL'), dict(address=SIZE_HOOK, before=3851685888, after=3785363463, kind='mov r1,r7', local_selected_size=True)]

def contract(evidence, module):
    require(evidence, module['schema'] in ('si34-native-python-arena-module/1', 'si34-native-python-arena-module/2') and module['module_start'] == MODULE_BASE and (module['module_bytes'] == MODULE_BYTES), 'Python module identity/span')
    for item in module['frozen_sources']:
        require(evidence, pin(evidence, item['path']) == item, 'frozen source binding')
    require(evidence, pin(evidence, module['raw']['path']) == module['raw'] and module['raw']['sha256'] == RAW_SHA, 'exact raw binding')
    for key in ('object', 'elf', 'binary', 'config', 'linker'):
        require(evidence, pin(evidence, module[key]['path']) == module[key], key + ' binding')
    preferred = module['preferred_bytes']
    adaptive = module['schema'].endswith('/2')
    require(evidence, evidence.read_text(Path(module['config']['path'])) == config_text(evidence, preferred, adaptive), 'generated config')
    require(evidence, evidence.read_text(Path(module['linker']['path'])) == linker_text(evidence), 'generated linker')
    blob, symbols, used = decode_elf(evidence, evidence.read_bytes(Path(module['elf']['path'])))
    require(evidence, blob == evidence.read_bytes(Path(module['binary']['path'])) and symbols == module['symbols'] and (used == module['used_bytes']), 'ELF/binary/symbol reconstruction')
    require(evidence, module['hooks'] == hooks(evidence, evidence.read_bytes(Path(module['raw']['path'])), symbols), 'independent native hook reconstruction')
    require(evidence, module['original_fallback_bytes'] == 262144 and module['stats_fields'] == (STATS if adaptive else LEGACY_STATS) and (module['native_allocator_reclaimed_bytes'] == 0) and (module['global_heap_size_modified'] is False), 'Python allocation policy')
    if adaptive:
        require(evidence, module['allocation_tiers_bytes'] == allocation_tiers(evidence, preferred) and module['PSMEM_preferred_reserve_bytes'] == RESERVE_BYTES and (module['allocation_overhead_allowance_bytes'] == 64) and (module['reserve_is_contiguous_space_guarantee'] is False), 'bounded adaptive allocation policy')
    return blob

def load_module(evidence, path):
    module = json.loads(evidence.read_text(Path(path)))
    contract(evidence, module)
    return module

def verify_python_arena(evidence, data, module):
    blob = contract(evidence, module)
    require(evidence, bytes(data[MODULE_BASE - BASE:MODULE_BASE - BASE + len(blob)]) == blob, 'Python module bytes differ')
    for patch in module['hooks']:
        require(evidence, struct.unpack_from('<I', data, patch['address'] - BASE)[0] == patch['after'], 'Python hook differs')
    raw = evidence.read_bytes(Path(module['raw']['path']))
    for lo, hi in [(272057316, 272057380), (272078916, 272079068), (269723700, 269723740), (272055580, 272055588), (288535796, 288535800)]:
        require(evidence, bytes(data[lo - BASE:hi - BASE]) == raw[lo - BASE:hi - BASE], 'preserved Python ABI site differs')
    for lo, hi in [(272058964, 272059580), (290451468, 290451532)]:
        expected = bytearray(raw[lo - BASE:hi - BASE])
        for patch in module['hooks']:
            if lo <= patch['address'] < hi:
                struct.pack_into('<I', expected, patch['address'] - lo, patch['after'])
        require(evidence, bytes(data[lo - BASE:hi - BASE]) == expected, 'initializer or existing failure cleanup changed')
    return dict(passed=True, module_start=MODULE_BASE, module_bytes=MODULE_BYTES, hooks_checked=2, preferred_bytes=module['preferred_bytes'], fallback_bytes=262144, selected_size_local=True, original_gc_init_and_destructor_preserved=True, other_initializer_preserved=True, native_allocator_reclaimed_bytes=0, ordinary_UI_qualified=False)
