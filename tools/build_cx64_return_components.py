#!/usr/bin/env python3
"""Build independent CX64 native Return UI/inner components without restart.

This does not install a payload, run a guest, or inherit CM acceptance. Native
function calls must be qualified separately on the actual CX ordinary task.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
from elftools.elf.elffile import ELFFile
from si34_lifecycle_stock import pin, save

ROOT = Path(__file__).resolve().parents[1]
BASE = 0x10000000
RANGES = {'menu': (0x12220000, 0x12221000), 'inner': (0x12224000, 0x12226000)}
IMPORTS = ('pnlog_cx64_pause', 'pnlog_cx64_resume', 'pnlog_cx64_closes', 'pnfs_cx64_sync')
ENTRY = {'menu': 'pnret_cx64_settings', 'inner': 'pnret_cx64_inner_probe'}


def check(value, message):
    if not value: raise ValueError(message)


def elf_data(path, kind):
    start, end = RANGES[kind]
    with Path(path).open('rb') as stream:
        elf = ELFFile(stream)
        check(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_ARM', 'independent ARM32 ELF required')
        symbols = {s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
        data, used, loads = bytearray(end-start), bytearray(end-start), []
        for seg in elf.iter_segments():
            if seg['p_type'] != 'PT_LOAD' or not seg['p_memsz']: continue
            a, n, f = (seg[k] for k in ('p_vaddr', 'p_memsz', 'p_filesz'))
            check(start <= a < a+n <= end and 0 <= f <= n and seg['p_flags'] in (5, 6), 'CX component load bounds')
            off = a-start; check(not any(used[off:off+n]), 'overlapping component loads')
            used[off:off+n] = b'\1'*n; data[off:off+f] = seg.data()
            loads.append(dict(address=a, bytes=n, file_bytes=f, flags=seg['p_flags']))
        check(elf['e_entry'] == symbols[ENTRY[kind]] and any(
              p['flags'] == 5 and p['address'] <= elf['e_entry'] < p['address']+p['bytes'] for p in loads), 'component entry')
        if kind == 'inner': check(elf['e_entry'] == start, 'inner entry placement')
    return data, symbols, loads


def load_component(path, kind):
    m = json.loads(Path(path).read_text())
    check(m['schema'] == 'cx64-native-return-'+kind+'-component/1' and m['kind'] == kind and
          not m['restart_enabled'] and not m['ordinary_UI_qualified'] and not m['physical_execution'], 'independent component scope required')
    for row in (m['elf'], m['pages'], *m['sources']):
        check(pin(row['path']) == row, 'component input changed')
    data, symbols, loads = elf_data(m['elf']['path'], kind)
    check(symbols == m['symbols'] and loads == m['loads'] and hashlib.sha256(data).hexdigest() == m['pages']['sha256'], 'component ELF differs')
    if kind == 'menu':
        check(struct.unpack_from('<I', data, symbols['pnret_cx64_backend_qualified']-RANGES[kind][0])[0] == 0,
              'unqualified UI backend changed')
        check(type(m['teardown_menu']) is bool, 'explicit teardown variant required')
        for name,expected in [('pnret_cx64_sync_probe',0),('pnret_cx64_log_probe',int(m['teardown_menu'])),
                              ('pnret_cx64_inner_probe_enabled',int(m['teardown_menu']))]:
            check(struct.unpack_from('<I',data,symbols[name]-RANGES[kind][0])[0]==expected,
                  'compiled CX menu variant differs')
    else:
        menu, _, ms = load_component(m['menu_manifest']['path'], 'menu')
        check(pin(m['menu_manifest']['path']) == m['menu_manifest'] and m['imports'] == {n:ms[n] for n in IMPORTS}, 'independent menu/inner binding')
        check(all(symbols[n] == ms[n] for n in IMPORTS), 'inner import addresses')
        check(struct.unpack_from('<I', data, symbols['pnret_cx64_outer_enabled']-RANGES[kind][0])[0] == int(m.get('outer_close_enabled', False)), 'outer variant differs')
    return m, data, symbols


def build(runtime_path, compiler, output, teardown_menu=False, outer_close=False):
    check(not outer_close or teardown_menu, 'outer close requires explicit teardown menu')
    runtime = json.loads(Path(runtime_path).read_text())
    check(runtime['schema'] == 'cx64-original-service-modern-runtime/1' and runtime['target'] == 'cx' and
          runtime['reserved_end'] == RANGES['menu'][0] and runtime['decoder_layout']['RAM_bytes'] == 64 << 20,
          'independent CX64 resident placement required')
    for key in ('model_image', 'elf', 'pristine6_4', 'capsule'):
        check(pin(runtime[key]['path']) == runtime[key], 'CX runtime dependency changed')
    check(runtime['pristine6_4']['sha256'] == 'e8c33d0dc1e2dd50ccba548122c2a90a2eff3c176b88220222e475d9a54abbe6', 'CAS6.4 original required')
    with Path(runtime['elf']['path']).open('rb') as f:
        elf = ELFFile(f); sym = next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name == 'disk_close')
        close = sym['st_value']; check(0x11538000 <= close < 0x1153b000, 'this CX gateway close required')
        section = elf.get_section(sym['st_shndx']); off = close-section['sh_addr']; code = section.data()[off:off+sym['st_size']]
    with Path(runtime['model_image']['path']).open('rb') as f:
        f.seek(close-BASE); check(f.read(len(code)) == code, 'actual CX gateway code differs')
    output.mkdir(parents=True, exist_ok=False); manifests = {}; modules = {}
    for kind in ('menu', 'inner'):
        out = output/kind; out.mkdir(); saved = out/'source/lifecycle/cx64'; saved.mkdir(parents=True)
        names = ['cx64_return_menu.c', 'cx64_return_menu.S', 'cx64_return_menu.ld', 'cx64_fs_sync.c', 'cx64_fs_sync.h',
                 'cx64_log_pause.c', 'cx64_log_pause.h'] if kind == 'menu' else [
                 'cx64_inner_return.c', 'cx64_inner_return.h', 'cx64_inner_return.ld', 'cx64_namespace.c',
                 'cx64_namespace.h', 'cx64_log_pause.h', 'cx64_fs_sync.h']
        headers = out/'source/save_service'
        headers.mkdir()
        sources = []
        for name in ('pn_guest_64.h', 'pn_guest_lifecycle64.h', 'pn_guest_ui64.h'):
            shutil.copyfile(ROOT/'src/save_service'/name, headers/name)
            sources.append(pin(headers/name))
        for name in names:
            dst = saved/name; shutil.copyfile(ROOT/'src/lifecycle/cx64'/name, dst); sources.append(pin(dst))
        common = ('guest_return_menu.inc', 'guest_settings_entry.inc', 'guest_fs_sync.inc',
                  'guest_log_pause.inc') if kind == 'menu' else ('guest_inner_return.inc',)
        for name in common:
            dst = saved.parent/name
            shutil.copyfile(ROOT/'src/lifecycle'/name, dst)
            sources.append(pin(dst))
        if kind == 'inner':
            shutil.copyfile(ROOT/'src/save_service/guest_namespace.inc', headers/'guest_namespace.inc')
            sources.append(pin(headers/'guest_namespace.inc'))
        if kind == 'menu':
            for name in ('native_return.c', 'native_return.h'):
                dst = saved/name; shutil.copyfile(ROOT/'src/lifecycle'/name, dst); sources.append(pin(dst)); names.append(name)
        dst = saved/Path(__file__).name; shutil.copyfile(__file__, dst); sources.append(pin(dst))
        binary = out/(kind+'.elf')
        command = [str(compiler), '-std=c11', '-Os', '-mcpu=arm926ej-s', '-marm', '-ffreestanding', '-fno-builtin',
            '-fno-stack-protector', '-fno-pic', '-fno-pie', '-fno-lto', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
            '-fstack-usage', '-Wall', '-Wextra', '-Werror', '-nostdlib', '-Wl,--build-id=none']
        imports = {}
        if kind == 'menu':
            command += ['-DPNRET_SYNC_PROBE=0', '-DPNRET_LOG_PROBE='+str(int(teardown_menu)),
                        '-DPNRET_INNER_PROBE='+str(int(teardown_menu)), '-Wl,-T,'+str(saved/'cx64_return_menu.ld')]
        else:
            imports = {n:modules['menu']['symbols'][n] for n in IMPORTS}
            command += ['-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections',
                        '-DPNRET_FX_CLOSE='+hex(close), '-DPNRET_OUTER_RETURN='+str(int(outer_close)), '-Wl,-T,'+str(saved/'cx64_inner_return.ld')]
            command += ['-Wl,--defsym='+n+'='+hex(v) for n,v in imports.items()]
        command += [str(saved/n) for n in names if n.endswith(('.c', '.S'))] + ['-o', str(binary)]
        done = subprocess.run(command, capture_output=True, text=True, timeout=60)
        (out/'build.log').write_text(done.stdout+done.stderr); check(done.returncode == 0, 'CX '+kind+' compile failed')
        data, symbols, loads = elf_data(binary, kind); pages = out/(kind+'.pages.bin'); pages.write_bytes(data)
        report = dict(schema='cx64-native-return-'+kind+'-component/1', kind=kind, runtime=pin(runtime_path),
            compiler=pin(compiler), command=command, sources=sources, elf=pin(binary), pages=pin(pages),
            symbols=symbols, loads=loads, RAM_bytes=64 << 20, native_reserved_range=list(RANGES[kind]),
            gateway_close=dict(address=close, bytes=len(code), sha256=hashlib.sha256(code).hexdigest()),
            imports=imports, teardown_menu=teardown_menu, outer_close_enabled=outer_close, restart_enabled=False, ordinary_UI_qualified=False,
            actual_native_OS_calls_executed=False, CM_execution_acceptance_inherited=False, physical_execution=False)
        if kind == 'inner': report['menu_manifest'] = pin(manifests['menu'])
        path = out/'BUILD.json'; save(path, report); manifests[kind] = path; modules[kind] = report
        load_component(path, kind)
    return dict(menu=pin(manifests['menu']), inner=pin(manifests['inner']), model_executed=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'compiler', 'output'): parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--teardown-menu', action='store_true', help='ordinary UI candidate may call the bounded inner component; never restart')
    parser.add_argument('--outer-close', action='store_true', help='bind inner success to the separately supplied outer coordinator at 0x12221000')
    args = parser.parse_args()
    print(json.dumps(build(args.runtime.resolve(), args.compiler.resolve(), args.output.resolve(), args.teardown_menu, args.outer_close)))


if __name__ == '__main__': main()
