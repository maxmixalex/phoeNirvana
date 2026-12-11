"""Ported frozen predicates. All file reads use the explicit evidence argument."""
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile
from host_runtime_modules.si34_cm24_return import pin, checked_pin, check, sha, load_module
BASE, START, END = (268435456, 292331520, 292339712)
IMPORTS = ('pnlog_cm24_pause', 'pnlog_cm24_resume', 'pnlog_cm24_closes', 'pnfs_cm24_sync')

def elf_data(evidence, path):
    with evidence.open_read(Path(path), 'rb') as stream:
        elf = ELFFile(stream)
        check(evidence, elf.elfclass == 32 and elf.little_endian and (elf['e_machine'] == 'EM_ARM'), 'ARM32 LE ELF required')
        symbols = {s.name: s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
        data = bytearray(END - START)
        used = bytearray(END - START)
        loads = []
        for segment in elf.iter_segments():
            if segment['p_type'] != 'PT_LOAD' or not segment['p_memsz']:
                continue
            a, n, f = (segment[k] for k in ('p_vaddr', 'p_memsz', 'p_filesz'))
            check(evidence, START <= a < a + n <= END and 0 <= f <= n and (segment['p_flags'] in (5, 6)), 'inner module extent or permissions')
            off = a - START
            check(evidence, not any(used[off:off + n]), 'overlapping inner loads')
            used[off:off + n] = b'\x01' * n
            data[off:off + f] = segment.data()
            loads.append(dict(address=a, bytes=n, file_bytes=f, flags=segment['p_flags']))
        check(evidence, elf['e_entry'] == symbols['pnret_cm24_inner_probe'] == START and START < symbols['__pnret_inner_end'] <= END, 'inner entry/extent')
        return (data, symbols, loads)

def gateway_close(evidence, path):
    with evidence.open_read(Path(path), 'rb') as stream:
        elf = ELFFile(stream)
        symbol = next((s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name == 'disk_close'))
        a, n = (symbol['st_value'], symbol['st_size'])
        check(evidence, 290684928 <= a < a + n <= 290697216, 'gateway close bounds')
        section = elf.get_section(symbol['st_shndx'])
        off = a - section['sh_addr']
        data = section.data()[off:off + n]
        check(evidence, len(data) == n, 'gateway close bytes')
        return dict(address=a, bytes=n, sha256=sha(evidence, data))

def load_inner(evidence, path):
    m = json.loads(evidence.read_text(Path(path)))
    check(evidence, m['schema'] == 'si34-CM24-native-inner-build/1' and m['completed_exit'] is False and (m['physical_execution_allowed'] is False), 'unsupported inner module scope')
    for spec in (m['elf'], m['pages'], m['gateway_elf'], *m['sources']):
        checked_pin(evidence, spec)
    rm, _, rs = load_module(evidence, checked_pin(evidence, m['return_module']))
    check(evidence, rm.get('logger_pause_probe') and rm.get('inner_detach_probe'), 'paired inner diagnostic menu required')
    data, symbols, loads = elf_data(evidence, m['elf']['path'])
    check(evidence, symbols == m['symbols'] and loads == m['loads'] and (sha(evidence, data) == m['pages']['sha256']), 'inner ELF differs')
    check(evidence, m['gateway_close'] == gateway_close(evidence, m['gateway_elf']['path']), 'gateway close binding differs')
    check(evidence, m['imports'] == {n: rs[n] for n in IMPORTS} and all((symbols[n] == rs[n] for n in IMPORTS)), 'inner imports differ')
    if 'pnret_cm24_outer_enabled' in symbols:
        check(evidence, struct.unpack_from('<I', data, symbols['pnret_cm24_outer_enabled'] - START)[0] == int(m.get('outer_return_probe', False)), 'outer variant differs')
    else:
        check(evidence, not m.get('outer_return_probe', False), 'outer variant symbol missing')
    return (m, data, symbols)

def verify_inner(evidence, row, image, used_end, reserved_end, return_manifest):
    check(evidence, row['id'] == 'native-inner-return-cm24-v1' and row['physical_start'] == START and (row['bytes'] == END - START) and (row['entry'] == START) and (row['mapping'] == 'native-common-TTBR-identity') and (row['private_mapping'] is False) and (row['completed_exit'] is False) and (used_end <= START < END <= reserved_end), 'inner reservation differs')
    check(evidence, row['preceding_canary'] == dict(start=used_end, end=START, value=167) and image[used_end - BASE:START - BASE] == bytes([167]) * (START - used_end), 'inner preceding gap differs')
    m, data, s = load_inner(evidence, checked_pin(evidence, row['manifest']))
    check(evidence, m['return_module'] == pin(evidence, return_manifest) and row['pages'] == m['pages'] and (row['symbols'] == s), 'inner pairing metadata differs')
    check(evidence, row.get('outer_return_probe', False) == m.get('outer_return_probe', False), 'inner outer-return variant metadata differs')
    close = m['gateway_close']
    check(evidence, sha(evidence, image[close['address'] - BASE:close['address'] - BASE + close['bytes']]) == close['sha256'], 'gateway close bytes differ')
    check(evidence, image[START - BASE:END - BASE] == data, 'inner bytes differ')
    return END
