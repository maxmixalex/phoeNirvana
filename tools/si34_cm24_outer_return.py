#!/usr/bin/env python3
"""Build an exact-paired outer shutdown / original watchdog return coordinator.

The existing gateway and every admitted resident capsule/table bank are bound
by bytes. Private state addresses are derived from that built ELF and actual
physical mappings, never from a prior capsule's symbol offsets.
"""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
from elftools.elf.elffile import ELFFile
from si34_cm24_return import pin, checked_pin, check, sha
from si34_cm24_inner_return import load_inner

ROOT = Path(__file__).resolve().parents[1]
BASE, START, END = 0x10000000, 0x116c3000, 0x116c4000
PATCHES = ((0x10339040, 0x1042a624, 'pnret_cm24_watchdog_terminate'),
           (0x10339048, 0x1042a850, 'pnret_cm24_watchdog_delete'),
           (0x10339050, 0x103a8eec, 'pnret_cm24_watchdog_free'))


def symbols(path):
    with Path(path).open('rb') as stream:
        elf = ELFFile(stream)
        check(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_ARM', 'ARM32 LE ELF required')
        return {s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}


def branch(site, target):
    delta = target-site-8
    check(not delta & 3 and -(1 << 25) <= delta < (1 << 25), 'native BL range')
    return struct.pack('<I', 0xeb000000 | ((delta >> 2) & 0xffffff))


def bindings(runtime_path, inner_path):
    runtime = json.loads(Path(runtime_path).read_text())
    check(runtime['physical_backend'] and runtime['container_format'] == 3 and
          runtime['physical_execution_allowed'] is False, 'physical31 model runtime required')
    image = checked_pin(runtime['model_image']).read_bytes()
    capsule = json.loads(checked_pin(runtime['capsule']).read_text())
    build = json.loads(checked_pin(capsule['build_receipt']).read_text())
    elf = checked_pin(build['elf'])
    rs = symbols(elf)
    check(all(rs[k] == v for k, v in runtime['service_symbols'].items()), 'resident ELF bindings differ')
    pages = {p['va']:p for p in runtime['physical_pages']}

    def physical(name, size):
        address = rs[name]
        first = pages.get(address & ~4095)
        check(first is not None and first['mapped'], 'missing physical symbol '+name)
        pa = first['pa'] + (address & 4095)
        for va in range(address & ~4095, (address+size+4095) & ~4095, 4096):
            p = pages.get(va)
            check(p and p['mapped'] and p['pa']-va == pa-address, 'noncontiguous physical binding '+name)
        return pa

    g = runtime['symbols']
    config = struct.unpack_from('<6I', image, g['pnsg_config']-BASE)
    check(config[:2] == (0x33475350, runtime['private_ttbr']) and config[3] == rs['pnr_service_entry'],
          'gateway configuration differs')
    inner, _, inner_symbols = load_inner(inner_path)
    check(inner.get('outer_return_probe') is True, 'inner must explicitly require the outer coordinator')
    macros = dict(PNOUT_INNER_RECEIPT=inner_symbols['pnret_cm24_inner_receipt'],
        PNOUT_PRIVATE_TTBR=config[1], PNOUT_PRIVATE_STACK=config[2], PNOUT_SERVICE_ENTRY=config[3],
        PNOUT_EPOCH=config[4], PNOUT_SECTORS=config[5], PNOUT_HEAP_BYTES=runtime['heap']['bytes'])
    for key, symbol in dict(CONFIG='pnsg_config', BUSY='pnsg_busy', FAULT='pnsg_fault', CLOSED='pnsg_closed',
        READY='pnsg_ready', CALLS='pnsg_calls', REQUEST='pnsg_request', SHUTDOWN='pnsg_shutdown',
        HANDLES='registered_handles').items():
        macros['PNOUT_'+key] = g[symbol]
    for key, (name, size) in dict(STATS=('pnr_stats',80), PHYSICAL=('pnr_physical31_stats',36),
        RELEASE=('pnr_physical31_release_stats',48), CONTROLLER=('pnr_physical31_last_controller',4),
        NAND=('pnr_physical31_last_nand',4), LIFECYCLE=('lifecycle',4), HEAP=('heap',runtime['heap']['bytes']),
        LOCKS=('locks',128*12)).items():
        macros['PNOUT_'+key] = physical(name, size)
    prefixes = []
    spans = [(0x11538000, runtime['gateway_end']-0x11538000)]
    banks = runtime.get('capsule_page_banks')
    if banks is not None:
        from si34_nest_layout import verify_mapping, PRIMARY_END, NEST_END, OVERFLOW_END
        browser_prefix=runtime['resident_reservation_kib']==1868
        expected_end=OVERFLOW_END+(16384 if browser_prefix else 0)
        check(runtime['resident_reservation_kib'] in (1852,1868) and runtime['nest_gateway'] is True and
              runtime['reserved_end']==expected_end and len(image)==expected_end-BASE and
              runtime['private_ttbr']==runtime['reserved_start']==0x1153c000,
              'outer requires the exact fixed Nest split-bank identity')
        if browser_prefix:
            check(runtime.get('nest_prefix_only') is True and runtime.get('diagnostic_only') is True and
                  runtime.get('native_modules')==[] and image[OVERFLOW_END-BASE:]==bytes([0xa7])*16384,
                  'browser outer binding requires the unlaunchable1868 prefix with untouched suffix')
        page_start=runtime['private_ttbr']+runtime['table_bytes']
        verify_mapping(runtime['physical_pages'],banks,page_start,OVERFLOW_END)
        check(runtime['capsule_bytes']==sum(bank['pages']*4096 for bank in banks),
              'outer split-bank capsule byte count differs')
        spans += [(runtime['reserved_start'],PRIMARY_END-runtime['reserved_start']),
                  (NEST_END,OVERFLOW_END-NEST_END)]
    else:
        spans.append((runtime['reserved_start'],runtime['capsule_bytes']+runtime['table_bytes']))
    for start, size in spans:
        primary=BASE<=start<start+size<=0x116c2000
        tail=banks is not None and start==0x11706000 and start+size==0x1170b000
        check(primary or tail, 'binding prefix/bank extent')
        prefixes.append(dict(address=start, bytes=size, sha256=sha(image[start-BASE:start-BASE+size])))
    raw_pin = runtime['stock_raw']
    raw = checked_pin(raw_pin).read_bytes()
    for site, target, _ in PATCHES:
        check(raw[site-BASE:site-BASE+4] == image[site-BASE:site-BASE+4] == branch(site,target),
              'watchdog cleanup call differs')
    restart_range = dict(address=0x10338fec, bytes=0xe8,
        sha256=sha(raw[0x338fec:0x3390d4]))
    check(image[0x338fec:0x3390d4] == raw[0x338fec:0x3390d4], 'native watchdog code differs')
    return dict(runtime=pin(runtime_path), resident_elf=pin(elf), capsule=runtime['capsule'],
        original_CM24=raw_pin, prefixes=prefixes, macros=macros,
        restart_code=restart_range, restart_entry=0x10339074,
        formal_direct_restart_branch=0x100fbe7c, unused_uninitialized_event_route=0x10104ed0)


def elf_data(path):
    s = symbols(path)
    with Path(path).open('rb') as stream:
        elf = ELFFile(stream)
        data, used, loads = bytearray(END-START), bytearray(END-START), []
        for segment in elf.iter_segments():
            if segment['p_type'] != 'PT_LOAD' or not segment['p_memsz']: continue
            a, n, f = (segment[k] for k in ('p_vaddr','p_memsz','p_filesz'))
            check(START <= a < a+n <= END and 0 <= f <= n and segment['p_flags'] in (5,6), 'outer load bounds')
            off = a-START
            check(not any(used[off:off+n]), 'outer loads overlap')
            used[off:off+n] = b'\1'*n
            data[off:off+f] = segment.data()
            loads.append(dict(address=a,bytes=n,file_bytes=f,flags=segment['p_flags']))
        check(elf['e_entry'] == s['pnret_cm24_outer_entry'] == START and
              START < s['__pnret_outer_end'] <= END, 'outer entry/extent')
        return data, s, loads


def patches(symbols_):
    return [dict(address=a, before=branch(a, native).hex(), after=branch(a, symbols_[name]).hex(),
                 original=native, wrapper=symbols_[name], symbol=name) for a,native,name in PATCHES]


def load_outer(path):
    m = json.loads(Path(path).read_text())
    check(m['schema'] == 'si34-CM24-native-outer-build/1' and m['completed_exit'] is False and
          m['physical_execution_allowed'] is False, 'unsupported outer module scope')
    for spec in (m['elf'], m['pages'], *m['sources']): checked_pin(spec)
    inner = checked_pin(m['inner_module'])
    expected = bindings(checked_pin(m['bindings']['runtime']), inner)
    check(m['bindings'] == expected, 'outer runtime bindings differ')
    data, s, loads = elf_data(m['elf']['path'])
    check(s == m['symbols'] and loads == m['loads'] and sha(data) == m['pages']['sha256'], 'outer ELF differs')
    check(struct.unpack_from('<I',data,s['pnret_cm24_restart_enabled']-START)[0] == int(m['restart_enabled']),
          'outer restart variant differs')
    if m.get('capacity_parameter') is not None:
        parameter=m['capacity_parameter']
        check(parameter==dict(symbol='pnret_cm24_outer_sectors',address=s['pnret_cm24_outer_sectors'],
                              bytes=4,template_sectors=8192) and
              m['bindings']['macros']['PNOUT_SECTORS']==8192 and
              struct.unpack_from('<I',data,parameter['address']-START)[0]==8192,
              'outer fixed-capacity data parameter differs')
    check(m['patches'] == patches(s), 'outer cleanup patches differ')
    return m, data, s


def check_binding_image(image, m, applied):
    for p in m['bindings']['prefixes']:
        check(sha(image[p['address']-BASE:p['address']-BASE+p['bytes']]) == p['sha256'], 'bound capsule/gateway bytes differ')
    p = m['bindings']['restart_code']
    code = bytearray(image[p['address']-BASE:p['address']-BASE+p['bytes']])
    for patch in m['patches']:
        off = patch['address']-p['address']
        check(code[off:off+4] == bytes.fromhex(patch['after' if applied else 'before']), 'native cleanup call patch differs')
        code[off:off+4] = bytes.fromhex(patch['before'])
    check(sha(code) == p['sha256'], 'original watchdog code differs')


def apply_outer(image, module_path, used_end, reserved_end, inner_manifest):
    check(used_end <= START < END <= reserved_end and len(image) == reserved_end-BASE, 'outer reservation overlap')
    check(image[START-BASE:END-BASE] == bytes([0xa7])*(END-START), 'outer page is not untouched canary')
    check(image[used_end-BASE:START-BASE] == bytes([0xa7])*(START-used_end), 'outer preceding gap is not untouched canary')
    m, data, s = load_outer(module_path)
    check(m['inner_module'] == pin(inner_manifest), 'outer/inner pairing differs')
    check_binding_image(image, m, False)
    image[START-BASE:END-BASE] = data
    for p in m['patches']: image[p['address']-BASE:p['address']-BASE+4] = bytes.fromhex(p['after'])
    return dict(id='native-outer-return-cm24-v1',physical_start=START,bytes=END-START,entry=START,
        manifest=pin(module_path),pages=m['pages'],symbols=s,patches=m['patches'],restart_enabled=m['restart_enabled'],
        preceding_canary=dict(start=used_end,end=START,value=0xa7),
        mapping='native-common-TTBR-identity',private_mapping=False,completed_exit=False)


def verify_outer(row, image, used_end, reserved_end, inner_manifest):
    check(row['id'] == 'native-outer-return-cm24-v1' and row['physical_start'] == START and row['bytes'] == END-START and
          row['entry'] == START and used_end <= START < END <= reserved_end and
          row['mapping'] == 'native-common-TTBR-identity' and row['private_mapping'] is False and
          row['completed_exit'] is False, 'outer reservation differs')
    check(row['preceding_canary']==dict(start=used_end,end=START,value=0xa7) and
          image[used_end-BASE:START-BASE]==bytes([0xa7])*(START-used_end), 'outer preceding gap differs')
    m, data, s = load_outer(checked_pin(row['manifest']))
    check(m['inner_module'] == pin(inner_manifest) and row['pages'] == m['pages'] and row['symbols'] == s and
          row['patches'] == m['patches'] and row['restart_enabled'] == m['restart_enabled'], 'outer pairing metadata differs')
    check_binding_image(image, m, True)
    check(image[START-BASE:END-BASE] == data, 'outer bytes differ')
    _, inner_data, _ = load_inner(inner_manifest)
    check(image[0x16ca000:0x16cc000] == inner_data, 'paired inner bytes differ')
    return END


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('inner-module','runtime','compiler','output'): p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--restart',action='store_true',help='after all concrete close checks call original 10339074; still model-only')
    p.add_argument('--capacity-parameter',action='store_true',
                   help='export one read-only sector-count datum for verified pre-OS binding; template must be16MiB')
    a = p.parse_args()
    out = a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    saved = out/'source';saved.mkdir()
    binding = bindings(a.runtime,a.inner_module)
    if a.capacity_parameter:
        check(binding['macros']['PNOUT_SECTORS']==8192,'capacity family requires the16MiB template')
    source_paths = [ROOT/'src/lifecycle'/n for n in ('cm24_outer_return.c','cm24_outer_return.h','cm24_outer_return.ld','guest_outer_return.inc',
        'cm24_inner_return.h','cm24_log_pause.h','cm24_fs_sync.h')]
    source_paths += [ROOT/'src/save_service/cm24_namespace.h',Path(__file__)]
    if len(binding['prefixes'])==3:source_paths.append(ROOT/'tools/si34_nest_layout.py')
    if a.capacity_parameter:source_paths.append(ROOT/'src/lifecycle/cm24_outer_config.c')
    sources = []
    headers = out/'save_service'
    headers.mkdir()
    for name in ('pn_guest_64.h','pn_guest_lifecycle64.h'):
        target=headers/name
        shutil.copyfile(ROOT/'src/save_service'/name,target)
        sources.append(pin(target))
    for source in source_paths:
        target=saved/source.name;shutil.copyfile(source,target);sources.append(pin(target))
    header = saved/'outer_bindings.h'
    header.write_text('/* Exact build-derived physical bindings. */\n'+''.join(
        '#define '+k+' '+hex(v)+'u\n' for k,v in sorted(binding['macros'].items())))
    sources.append(pin(header))
    elf = out/'native-outer.elf';compiler=Path(shutil.which(str(a.compiler))or a.compiler).resolve(strict=True)
    command=[str(compiler),'-std=c11','-Os','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin',
        '-fno-stack-protector','-fno-pic','-fno-pie','-fno-lto','-ffunction-sections','-fdata-sections',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fstack-usage','-Wall','-Wextra','-Werror','-nostdlib',
        '-DPNOUT_RESTART='+str(int(a.restart)),'-Wl,--build-id=none','-Wl,--gc-sections',
        '-Wl,-T,'+str(saved/'cm24_outer_return.ld'),str(saved/'cm24_outer_return.c'),
        *(['-DPNOUT_CAPACITY_BIND=1',str(saved/'cm24_outer_config.c')]if a.capacity_parameter else[]),
        '-o',str(elf)]
    built=subprocess.run(command,text=True,capture_output=True)
    (out/'build.log').write_text(built.stdout+built.stderr);built.check_returncode()
    data,s,loads=elf_data(elf);pages=out/'native-outer.pages.bin';pages.write_bytes(data)
    report=dict(schema='si34-CM24-native-outer-build/1',compiler=pin(compiler),command=command,sources=sources,
        elf=pin(elf),pages=pin(pages),symbols=s,loads=loads,inner_module=pin(a.inner_module),bindings=binding,
        patches=patches(s),restart_enabled=a.restart,native_reserved_range=[START,END],
        completed_exit=False,actual_outer_shutdown_observed=False,actual_native_restart_observed=False,
        physical_execution_allowed=False)
    if a.capacity_parameter:
        report['capacity_parameter']=dict(symbol='pnret_cm24_outer_sectors',
            address=s['pnret_cm24_outer_sectors'],bytes=4,template_sectors=8192)
    manifest=out/'native-outer.json';manifest.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(manifest=pin(manifest),used=s['__pnret_outer_end']-START)))


if __name__=='__main__': main()
