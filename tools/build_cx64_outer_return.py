#!/usr/bin/env python3
"""Bind CX64 outer shutdown to this capsule, gateway and native CAS6.4 code.

No CM runtime descriptor, physical mapping or execution qualification enters
this builder. Compilation never changes the existing model reset gate.
"""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import shutil
import struct
import subprocess
from elftools.elf.elffile import ELFFile
from build_cx64_return_components import check, load_component, ROOT, BASE
from si34_lifecycle_stock import pin, save

START, END = 0x12221000, 0x12222000
PATCHES = ((0x10339040, 0x1042a624, 'pnret_cx64_watchdog_terminate'),
           (0x10339048, 0x1042a850, 'pnret_cx64_watchdog_delete'),
           (0x10339050, 0x103a8eec, 'pnret_cx64_watchdog_free'))


def checked(row):
    check(pin(row['path']) == row, 'CX binding input changed'); return Path(row['path'])


def symbols(path):
    with Path(path).open('rb') as f:
        elf = ELFFile(f)
        check(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_ARM', 'ARM32 ELF required')
        return {s.name:dict(address=s['st_value'], bytes=s['st_size']) for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}


def branch(site, target):
    delta = target-site-8
    check(delta % 4 == 0 and -(1 << 25) <= delta < (1 << 25), 'CX native branch bounds')
    return struct.pack('<I', 0xeb000000 | ((delta >> 2) & 0xffffff))


def bindings(runtime_path, inner_path):
    runtime = json.loads(Path(runtime_path).read_text())
    check(runtime['schema'] == 'cx64-original-service-modern-runtime/1' and runtime['target'] == 'cx' and
          runtime['reserved_end'] == 0x12220000 and runtime['decoder_layout']['RAM_bytes'] == 64 << 20, 'independent CX64 runtime required')
    capsule = json.loads(checked(runtime['capsule']).read_text())
    check(capsule['schema'] == 'phoe-cx64-initial-resident-capsule/1' and capsule['target'] == 'cx' and
          capsule['epoch'] == 83 and capsule['physical_backend'] and capsule['container_format'] == 3, 'independent initial CX capsule required')
    rs = symbols(checked(capsule['initial_elf'])); checked(capsule['build_receipt'])
    inner, _, ins = load_component(inner_path, 'inner')
    check(inner['outer_close_enabled'] and inner['runtime'] == pin(runtime_path), 'explicit paired CX inner/outer chain required')
    check(rs['pnr_service_entry']['address'] == capsule['entry'] and rs['pnr_stats']['address'] == capsule['stats'], 'CX resident ELF identity')
    pages = {p['va']:p for p in runtime['mappings']}; derived = []
    def physical(name, size):
        symbol = rs[name]; a = symbol['address']; check(symbol['bytes'] == size, 'CX state symbol size differs: '+name)
        p = pages.get(a & ~4095); check(p and 'w' in p['permissions'], 'missing writable CX state mapping')
        pa = p['pa']+(a & 4095)
        for va in range(a & ~4095, (a+size+4095) & ~4095, 4096):
            row = pages.get(va)
            check(row and 'w' in row['permissions'] and row['pa']-va == pa-a, 'noncontiguous CX state: '+name)
        check(BASE <= pa < pa+size <= runtime['used_resident_end'], 'CX physical state bounds')
        derived.append(dict(symbol=name, va=a, pa=pa, bytes=size)); return pa
    g = runtime['symbols']; checked(runtime['elf']); image_path = checked(runtime['model_image'])
    with image_path.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as image:
        config = struct.unpack_from('<6I', image, g['pnsg_config']-BASE)
        check(config == (0x33475350, runtime['private_ttbr'], capsule['stack_top'], capsule['entry'], 83, 8192), 'CX gateway configuration differs')
        macros = dict(PNOUT_INNER_RECEIPT=ins['pnret_cx64_inner_receipt'], PNOUT_PRIVATE_TTBR=config[1],
            PNOUT_PRIVATE_STACK=config[2], PNOUT_SERVICE_ENTRY=config[3], PNOUT_EPOCH=config[4], PNOUT_SECTORS=config[5],
            PNOUT_HEAP_BYTES=capsule['heap']['bytes'])
        for key, name in dict(CONFIG='pnsg_config', BUSY='pnsg_busy', FAULT='pnsg_fault', CLOSED='pnsg_closed',
            READY='pnsg_ready', CALLS='pnsg_calls', REQUEST='pnsg_request', SHUTDOWN='pnsg_shutdown', HANDLES='registered_handles').items():
            macros['PNOUT_'+key] = g[name]
        for key, (name, size) in dict(STATS=('pnr_stats',80), PHYSICAL=('pnr_physical31_stats',36),
            RELEASE=('pnr_physical31_release_stats',48), CONTROLLER=('pnr_physical31_last_controller',4),
            NAND=('pnr_physical31_last_nand',4), LIFECYCLE=('lifecycle',4), HEAP=('heap',capsule['heap']['bytes']),
            LOCKS=('locks',128*12)).items(): macros['PNOUT_'+key] = physical(name,size)
        raw_path = checked(runtime['pristine6_4'])
        check(runtime['pristine6_4']['sha256'] == 'e8c33d0dc1e2dd50ccba548122c2a90a2eff3c176b88220222e475d9a54abbe6', 'original CAS6.4 required')
        with raw_path.open('rb') as raw:
            raw.seek(0x338fec); native = raw.read(0xe8)
            check(image[0x338fec:0x3390d4] == native, 'native watchdog service differs')
            for site, target, _ in PATCHES:
                check(image[site-BASE:site-BASE+4] == branch(site,target), 'original watchdog cleanup BL differs')
        prefixes = [dict(start=a, bytes=n, sha256=hashlib.sha256(image[a-BASE:a-BASE+n]).hexdigest())
            for a,n in ((0x11538000,0x4000), (runtime['reserved_start'],runtime['reserved_end']-runtime['reserved_start']))]
    return dict(runtime=pin(runtime_path), capsule=runtime['capsule'], resident_elf=capsule['initial_elf'],
        inner=pin(inner_path), original_CAS6_4=runtime['pristine6_4'], macros=macros, physical_state_symbols=derived,
        untouched_binding_prefixes=prefixes, native_watchdog=dict(start=0x10338fec,bytes=len(native),sha256=hashlib.sha256(native).hexdigest()),
        restart_entry=0x10339074, CM_runtime_bindings_used=False)


def elf_data(path):
    s = {n:x['address'] for n,x in symbols(path).items()}; data = bytearray(END-START); used = bytearray(END-START); loads = []
    with Path(path).open('rb') as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg['p_type'] != 'PT_LOAD' or not seg['p_memsz']: continue
            a,n,z = (seg[k] for k in ('p_vaddr','p_memsz','p_filesz'))
            check(START <= a < a+n <= END and 0 <= z <= n and seg['p_flags'] in (5,6), 'CX outer ELF extent')
            off=a-START; check(not any(used[off:off+n]), 'overlapping outer loads')
            used[off:off+n]=b'\1'*n; data[off:off+z]=seg.data(); loads.append(dict(address=a,bytes=n,file_bytes=z,flags=seg['p_flags']))
        check(elf['e_entry'] == s['pnret_cx64_outer_entry'] == START, 'CX outer entry differs')
    return data,s,loads


def load_outer(path):
    m=json.loads(Path(path).read_text())
    check(m['schema']=='cx64-native-outer-return-component/1' and not m['completed_return'] and not m['physical_execution'], 'CX outer scope')
    for row in (m['elf'],m['pages'],*m['sources']):checked(row)
    check(bindings(m['bindings']['runtime']['path'],m['bindings']['inner']['path'])==m['bindings'], 'CX outer dependency closure')
    data,s,loads=elf_data(m['elf']['path'])
    check(s==m['symbols'] and loads==m['loads'] and hashlib.sha256(data).hexdigest()==m['pages']['sha256'], 'CX outer compiled bytes')
    expected=[dict(address=a,before=branch(a,t).hex(),after=branch(a,s[n]).hex(),original=t,wrapper=s[n],symbol=n)for a,t,n in PATCHES]
    check(m['patches']==expected, 'CX native cleanup patch metadata differs')
    check(struct.unpack_from('<I',data,s['pnret_cx64_restart_enabled']-START)[0]==int(m['restart_enabled']), 'compiled restart variant')
    return m,data,s


def build(runtime,inner,compiler,out,restart=False):
    bound=bindings(runtime,inner);out.mkdir(parents=True,exist_ok=False);saved=out/'source/lifecycle/cx64';saved.mkdir(parents=True);sources=[]
    headers=out/'source/save_service'
    headers.mkdir()
    for name in ('pn_guest_64.h', 'pn_guest_lifecycle64.h'):
        shutil.copyfile(ROOT/'src/save_service'/name, headers/name)
        sources.append(pin(headers/name))
    common=saved.parent/'guest_outer_return.inc'
    shutil.copyfile(ROOT/'src/lifecycle/guest_outer_return.inc',common)
    sources.append(pin(common))
    names=('cx64_outer_return.c','cx64_outer_return.h','cx64_outer_return.ld','cx64_inner_return.h','cx64_namespace.h','cx64_log_pause.h','cx64_fs_sync.h')
    for name in names:
        target=saved/name;shutil.copyfile(ROOT/'src/lifecycle/cx64'/name,target);sources.append(pin(target))
    target=saved/Path(__file__).name;shutil.copyfile(__file__,target);sources.append(pin(target))
    header=saved/'outer_bindings.h'
    header.write_text('/* Independently derived CX64 capsule/gateway bindings. */\n'+''.join(
        '#define '+k+' '+hex(v)+'u\n'for k,v in sorted(bound['macros'].items()))+'#define PNOUT_RESTART '+str(int(restart))+'\n');sources.append(pin(header))
    elf=out/'outer.elf';command=[str(compiler),'-std=c11','-Os','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin',
        '-fno-stack-protector','-fno-pic','-fno-pie','-fno-lto','-ffunction-sections','-fdata-sections','-fno-unwind-tables',
        '-fno-asynchronous-unwind-tables','-fstack-usage','-Wall','-Wextra','-Werror','-nostdlib','-Wl,--build-id=none',
        '-Wl,--gc-sections','-Wl,-T,'+str(saved/'cx64_outer_return.ld'),str(saved/'cx64_outer_return.c'),'-o',str(elf)]
    done=subprocess.run(command,capture_output=True,text=True,timeout=60);(out/'build.log').write_text(done.stdout+done.stderr);check(done.returncode==0,'CX outer compilation failed')
    data,s,loads=elf_data(elf);pages=out/'outer.pages.bin';pages.write_bytes(data)
    patches=[dict(address=a,before=branch(a,t).hex(),after=branch(a,s[n]).hex(),original=t,wrapper=s[n],symbol=n)for a,t,n in PATCHES]
    report=dict(schema='cx64-native-outer-return-component/1',bindings=bound,compiler=pin(compiler),command=command,sources=sources,
        elf=pin(elf),pages=pin(pages),symbols=s,loads=loads,patches=patches,restart_enabled=restart,completed_return=False,
        original_OS_shutdown_executed=False,model_reset_gate_changed=False,physical_execution=False)
    path=out/'BUILD.json';save(path,report);load_outer(path);return pin(path)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('runtime','inner','compiler','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--restart',action='store_true',help='compile native watchdog request; does not qualify or change model reset behavior')
    a=p.parse_args();print(json.dumps(build(a.runtime.resolve(),a.inner.resolve(),a.compiler.resolve(),a.output.resolve(),a.restart)))
