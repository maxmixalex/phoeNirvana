"""Ported frozen predicates. All file reads use the explicit evidence argument."""
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile
from host_runtime_modules.si34_cm24_return import pin, checked_pin, check, sha
from host_runtime_modules.si34_cm24_inner_return import load_inner
BASE, START, END = (268435456, 292302848, 292306944)
PATCHES = ((271814720, 272803364, 'pnret_cm24_watchdog_terminate'), (271814728, 272803920, 'pnret_cm24_watchdog_delete'), (271814736, 272273132, 'pnret_cm24_watchdog_free'))

def symbols(evidence, path):
    with evidence.open_read(Path(path), 'rb') as stream:
        elf = ELFFile(stream)
        check(evidence, elf.elfclass == 32 and elf.little_endian and (elf['e_machine'] == 'EM_ARM'), 'ARM32 LE ELF required')
        return {s.name: s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}

def branch(evidence, site, target):
    delta = target - site - 8
    check(evidence, not delta & 3 and -(1 << 25) <= delta < 1 << 25, 'native BL range')
    return struct.pack('<I', 3942645760 | delta >> 2 & 16777215)

def bindings(evidence, runtime_path, inner_path):
    runtime = json.loads(evidence.read_text(Path(runtime_path)))
    check(evidence, runtime['physical_backend'] and runtime['container_format'] == 3 and (runtime['physical_execution_allowed'] is False), 'physical31 model runtime required')
    image = evidence.read_bytes(checked_pin(evidence, runtime['model_image']))
    capsule = json.loads(evidence.read_text(checked_pin(evidence, runtime['capsule'])))
    build = json.loads(evidence.read_text(checked_pin(evidence, capsule['build_receipt'])))
    elf = checked_pin(evidence, build['elf'])
    rs = symbols(evidence, elf)
    check(evidence, all((rs[k] == v for k, v in runtime['service_symbols'].items())), 'resident ELF bindings differ')
    pages = {p['va']: p for p in runtime['physical_pages']}

    def physical(name, size):
        address = rs[name]
        first = pages.get(address & ~4095)
        check(evidence, first is not None and first['mapped'], 'missing physical symbol ' + name)
        pa = first['pa'] + (address & 4095)
        for va in range(address & ~4095, address + size + 4095 & ~4095, 4096):
            p = pages.get(va)
            check(evidence, p and p['mapped'] and (p['pa'] - va == pa - address), 'noncontiguous physical binding ' + name)
        return pa
    g = runtime['symbols']
    config = struct.unpack_from('<6I', image, g['pnsg_config'] - BASE)
    check(evidence, config[:2] == (860312400, runtime['private_ttbr']) and config[3] == rs['pnr_service_entry'], 'gateway configuration differs')
    inner, _, inner_symbols = load_inner(evidence, inner_path)
    check(evidence, inner.get('outer_return_probe') is True, 'inner must explicitly require the outer coordinator')
    macros = dict(PNOUT_INNER_RECEIPT=inner_symbols['pnret_cm24_inner_receipt'], PNOUT_PRIVATE_TTBR=config[1], PNOUT_PRIVATE_STACK=config[2], PNOUT_SERVICE_ENTRY=config[3], PNOUT_EPOCH=config[4], PNOUT_SECTORS=config[5], PNOUT_HEAP_BYTES=runtime['heap']['bytes'])
    for key, symbol in dict(CONFIG='pnsg_config', BUSY='pnsg_busy', FAULT='pnsg_fault', CLOSED='pnsg_closed', READY='pnsg_ready', CALLS='pnsg_calls', REQUEST='pnsg_request', SHUTDOWN='pnsg_shutdown', HANDLES='registered_handles').items():
        macros['PNOUT_' + key] = g[symbol]
    for key, (name, size) in dict(STATS=('pnr_stats', 80), PHYSICAL=('pnr_physical31_stats', 36), RELEASE=('pnr_physical31_release_stats', 48), CONTROLLER=('pnr_physical31_last_controller', 4), NAND=('pnr_physical31_last_nand', 4), LIFECYCLE=('lifecycle', 4), HEAP=('heap', runtime['heap']['bytes']), LOCKS=('locks', 128 * 12)).items():
        macros['PNOUT_' + key] = physical(name, size)
    prefixes = []
    for start, size in ((290684928, runtime['gateway_end'] - 290684928), (runtime['reserved_start'], runtime['capsule_bytes'] + runtime['table_bytes'])):
        check(evidence, BASE <= start < start + size <= 292298752, 'binding prefix extent')
        prefixes.append(dict(address=start, bytes=size, sha256=sha(evidence, image[start - BASE:start - BASE + size])))
    raw_pin = runtime['stock_raw']
    raw = evidence.read_bytes(checked_pin(evidence, raw_pin))
    for site, target, _ in PATCHES:
        check(evidence, raw[site - BASE:site - BASE + 4] == image[site - BASE:site - BASE + 4] == branch(evidence, site, target), 'watchdog cleanup call differs')
    restart_range = dict(address=271814636, bytes=232, sha256=sha(evidence, raw[3379180:3379412]))
    check(evidence, image[3379180:3379412] == raw[3379180:3379412], 'native watchdog code differs')
    return dict(runtime=pin(evidence, runtime_path), resident_elf=pin(evidence, elf), capsule=runtime['capsule'], original_CM24=raw_pin, prefixes=prefixes, macros=macros, restart_code=restart_range, restart_entry=271814772, formal_direct_restart_branch=269467260, unused_uninitialized_event_route=269504208)

def elf_data(evidence, path):
    s = symbols(evidence, path)
    with evidence.open_read(Path(path), 'rb') as stream:
        elf = ELFFile(stream)
        data, used, loads = (bytearray(END - START), bytearray(END - START), [])
        for segment in elf.iter_segments():
            if segment['p_type'] != 'PT_LOAD' or not segment['p_memsz']:
                continue
            a, n, f = (segment[k] for k in ('p_vaddr', 'p_memsz', 'p_filesz'))
            check(evidence, START <= a < a + n <= END and 0 <= f <= n and (segment['p_flags'] in (5, 6)), 'outer load bounds')
            off = a - START
            check(evidence, not any(used[off:off + n]), 'outer loads overlap')
            used[off:off + n] = b'\x01' * n
            data[off:off + f] = segment.data()
            loads.append(dict(address=a, bytes=n, file_bytes=f, flags=segment['p_flags']))
        check(evidence, elf['e_entry'] == s['pnret_cm24_outer_entry'] == START and START < s['__pnret_outer_end'] <= END, 'outer entry/extent')
        return (data, s, loads)

def patches(evidence, symbols_):
    return [dict(address=a, before=branch(evidence, a, native).hex(), after=branch(evidence, a, symbols_[name]).hex(), original=native, wrapper=symbols_[name], symbol=name) for a, native, name in PATCHES]

def load_outer(evidence, path):
    m = json.loads(evidence.read_text(Path(path)))
    check(evidence, m['schema'] == 'si34-CM24-native-outer-build/1' and m['completed_exit'] is False and (m['physical_execution_allowed'] is False), 'unsupported outer module scope')
    for spec in (m['elf'], m['pages'], *m['sources']):
        checked_pin(evidence, spec)
    inner = checked_pin(evidence, m['inner_module'])
    expected = bindings(evidence, checked_pin(evidence, m['bindings']['runtime']), inner)
    check(evidence, m['bindings'] == expected, 'outer runtime bindings differ')
    data, s, loads = elf_data(evidence, m['elf']['path'])
    check(evidence, s == m['symbols'] and loads == m['loads'] and (sha(evidence, data) == m['pages']['sha256']), 'outer ELF differs')
    check(evidence, struct.unpack_from('<I', data, s['pnret_cm24_restart_enabled'] - START)[0] == int(m['restart_enabled']), 'outer restart variant differs')
    check(evidence, m['patches'] == patches(evidence, s), 'outer cleanup patches differ')
    return (m, data, s)

def check_binding_image(evidence, image, m, applied):
    for p in m['bindings']['prefixes']:
        check(evidence, sha(evidence, image[p['address'] - BASE:p['address'] - BASE + p['bytes']]) == p['sha256'], 'bound capsule/gateway bytes differ')
    p = m['bindings']['restart_code']
    code = bytearray(image[p['address'] - BASE:p['address'] - BASE + p['bytes']])
    for patch in m['patches']:
        off = patch['address'] - p['address']
        check(evidence, code[off:off + 4] == bytes.fromhex(patch['after' if applied else 'before']), 'native cleanup call patch differs')
        code[off:off + 4] = bytes.fromhex(patch['before'])
    check(evidence, sha(evidence, code) == p['sha256'], 'original watchdog code differs')

def verify_outer(evidence, row, image, used_end, reserved_end, inner_manifest):
    check(evidence, row['id'] == 'native-outer-return-cm24-v1' and row['physical_start'] == START and (row['bytes'] == END - START) and (row['entry'] == START) and (used_end <= START < END <= reserved_end) and (row['mapping'] == 'native-common-TTBR-identity') and (row['private_mapping'] is False) and (row['completed_exit'] is False), 'outer reservation differs')
    check(evidence, row['preceding_canary'] == dict(start=used_end, end=START, value=167) and image[used_end - BASE:START - BASE] == bytes([167]) * (START - used_end), 'outer preceding gap differs')
    m, data, s = load_outer(evidence, checked_pin(evidence, row['manifest']))
    check(evidence, m['inner_module'] == pin(evidence, inner_manifest) and row['pages'] == m['pages'] and (row['symbols'] == s) and (row['patches'] == m['patches']) and (row['restart_enabled'] == m['restart_enabled']), 'outer pairing metadata differs')
    check_binding_image(evidence, image, m, True)
    check(evidence, image[START - BASE:END - BASE] == data, 'outer bytes differ')
    _, inner_data, _ = load_inner(evidence, inner_manifest)
    check(evidence, image[23896064:23904256] == inner_data, 'paired inner bytes differ')
    return END
