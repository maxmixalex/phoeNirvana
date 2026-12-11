"""Ported frozen predicates. All file reads use the explicit evidence argument."""
import io, json
from pathlib import Path
from elftools.elf.elffile import ELFFile
from host_runtime_modules.si34_cm24_return import pin, check, sha, RAW_SHA
from host_runtime_modules.si34_cm24_save_guard import branch
from host_runtime_modules.build_si34_save_publish import load_module as load_save
BASE, START, END = (268435456, 292364288, 292372480)
IMPORTS = ('pnns_cm24_acquire', 'pnns_cm24_release', 'pnfs_cm24_sync', 'cm24_file_owner_init', 'cm24_native_file_api', 'cm24_file_io', 'pnsv_recover')
SOURCES = ['src/save_service/' + x for x in ('pn_boot_recover.c', 'pn_boot_recover.h', 'cm24_boot_recover.c', 'cm24_boot_recover.h', 'cm24_boot_recover.ld', 'pn_save_replace.h', 'cm24_file_io.h', 'cm24_namespace.h')] + ['src/lifecycle/cm24_fs_sync.h']
GUARDS = ((268629108, 268629996), (273246288, 273246616), (273466592, 273468012), (273494288, 273495164), (273493152, 273494104), (273504956, 273505644), (273234552, 273234680), (273237488, 273238220), (271814372, 271814420))
SITES = ((268629284, 273234772, 'pnbr_cm24_startup'), (273466896, 273494288, 'pnbr_cm24_find_first_lower'), (273467476, 273494620, 'pnbr_cm24_find_next_lower'))

def elf_data(evidence, path):
    elf = ELFFile(io.BytesIO(evidence.read_bytes(Path(path))))
    check(evidence, elf.elfclass == 32 and elf.little_endian and (elf['e_machine'] == 'EM_ARM'), 'ARM32 LE ELF')
    symbols = {s.name: s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    end = symbols['__pnbr_end']
    check(evidence, START < end <= END, 'startup reservation bound')
    n = end - START + 4095 & ~4095
    blob = bytearray(n)
    used = bytearray(n)
    loads = []
    for s in elf.iter_segments():
        if s['p_type'] != 'PT_LOAD' or not s['p_memsz']:
            continue
        a, sz, fs = (s[k] for k in ('p_vaddr', 'p_memsz', 'p_filesz'))
        off = a - START
        check(evidence, START <= a < a + sz <= end and 0 <= fs <= sz and (s['p_flags'] in (5, 6)), 'startup load extent/permission')
        check(evidence, not any(used[off:off + sz]), 'overlapping startup loads')
        used[off:off + sz] = bytes([1]) * sz
        blob[off:off + fs] = s.data()
        loads.append(dict(address=a, bytes=sz, file_bytes=fs, flags=s['p_flags']))
    check(evidence, elf['e_entry'] == symbols['pnbr_cm24_startup'], 'startup entry differs')
    for name in ('pnbr_cm24_startup', 'pnbr_cm24_find_first_lower', 'pnbr_cm24_find_next_lower', 'pnbr_cm24_terminal'):
        a = symbols[name]
        check(evidence, a % 4 == 0 and any((x['flags'] == 5 and x['address'] <= a < x['address'] + x['bytes'] for x in loads)), 'startup hook outside RX')
    return (bytes(blob), symbols, loads)

def patches(evidence, raw, symbols):
    rows = []
    for site, callee, name in SITES:
        before = branch(evidence, site, callee, True)
        check(evidence, raw[site - BASE:site - BASE + 4] == before, 'original startup/directory call changed')
        rows.append(dict(address=site, before=before.hex(), after=branch(evidence, site, symbols[name], True).hex(), reason=name))
    return rows

def load_module(evidence, path):
    m = json.loads(evidence.read_text(Path(path)))
    check(evidence, m['schema'] == 'si34-native-boot-recovery-build/1' and m['experimental'] is True and (m['physical_execution_allowed'] is False) and (m['whole_system_qualified'] is False) and (m['native_error_UI_implemented'] is False), 'startup experimental scope')
    for spec in (m['elf'], m['pages'], m['original'], m['save_module'], *m['sources']):
        check(evidence, pin(evidence, spec['path']) == spec, 'changed startup input')
    sm, _, ss = load_save(evidence, m['save_module']['path'])
    check(evidence, 'pnq_cm24' in ss and 'pnft_cm24' in ss, 'startup requires actual native queue/temp-owner save module')
    blob, symbols, loads = elf_data(evidence, m['elf']['path'])
    raw = evidence.read_bytes(Path(m['original']['path']))
    check(evidence, sha(evidence, raw) == RAW_SHA and blob == evidence.read_bytes(Path(m['pages']['path'])), 'startup original or ELF differs')
    check(evidence, m['symbols'] == symbols and m['loads'] == loads and (m['patches'] == patches(evidence, raw, symbols)), 'startup metadata differs')
    check(evidence, m['imports'] == {n: ss[n] for n in IMPORTS} and all((symbols[n] == ss[n] for n in IMPORTS)), 'startup shared ABI binding')
    check(evidence, m['module_start'] == START and m['module_bytes'] == len(blob) and (m['reserved_end'] == START + len(blob)), 'startup reserved extent')
    return (m, blob, symbols)

def shared_binding(evidence, image, save_path):
    sm, blob, ss = load_save(evidence, save_path)
    a = sm['module_start'] - BASE
    check(evidence, image[a:a + len(blob)] == blob, 'startup shared save module bytes differ')
    for p in sm['patches']:
        a = p['address'] - BASE
        after = bytes.fromhex(p['after'])
        check(evidence, image[a:a + len(after)] == after, 'shared save hooks differ')
    return sm

def verify_module(evidence, row, image, used_end, reserved_end, save_path):
    check(evidence, row['id'] == 'native-boot-recovery-cm24-v1' and row['physical_start'] == START and (row['mapping'] == 'native-common-TTBR-identity') and (row['private_mapping'] is False) and (row['whole_system_qualified'] is False) and (row['native_error_UI_implemented'] is False), 'startup runtime scope')
    check(evidence, pin(evidence, row['manifest']['path']) == row['manifest'], 'startup manifest changed')
    m, blob, symbols = load_module(evidence, row['manifest']['path'])
    end = START + len(blob)
    check(evidence, m['save_module'] == pin(evidence, save_path) and row['pages'] == m['pages'] and (row['symbols'] == symbols) and (row['patches'] == m['patches']), 'startup runtime binding')
    shared_binding(evidence, image, save_path)
    check(evidence, row['bytes'] == len(blob) and used_end <= START < end <= reserved_end and (image[used_end - BASE:START - BASE] == bytes([167]) * (START - used_end)), 'startup preceding reservation')
    check(evidence, image[START - BASE:end - BASE] == blob, 'startup runtime image differs')
    for p in row['patches']:
        a = p['address'] - BASE
        after = bytes.fromhex(p['after'])
        check(evidence, image[a:a + len(after)] == after, 'startup call hook differs')
    return end
