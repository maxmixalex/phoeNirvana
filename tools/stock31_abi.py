#!/usr/bin/env python3
"""Extract distinct original CM-CAS/CX REL tables and build a selected adapter.

Descriptors are static component contracts. Neither a descriptor nor an ELF
changes platform build/execution admission or supplies a NAND backend.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from verify_cx64_original_baseline import pin, require

ROOT = Path(__file__).resolve().parents[1]
PROFILES = {
    'cm-cas': dict(raw_sha256='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d',
                   raw_bytes=11513568, signature=0x102dc6b0, ram_bytes=32 << 20,
                   product=0x110, constructor=0x10397a3c, table=0x10397b54),
    'cx': dict(raw_sha256='cb4d10edb676949d235758beeeea3432c79cf1e934c0868d78ad58937e7272b1',
               raw_bytes=11163876, signature=0x102f0a10, ram_bytes=64 << 20,
               product=0x100, constructor=0x103adf54, table=0x103ae06c),
}
FORMAL_TARGETS = ('cm', 'cm-cas', 'cx', 'cx-cas')
OPERATIONS = {'mount': 1, 'unmount': 2, 'open': 4, 'read': 5, 'write': 6,
              'seek': 7, 'close': 8, 'flush': 14}


def extract(raw_path, target):
    require(target in PROFILES, 'independent original image/ABI not recovered for '+str(target))
    profile = PROFILES[target]
    raw = Path(raw_path).read_bytes()
    require(len(raw) == profile['raw_bytes'] and hashlib.sha256(raw).hexdigest() == profile['raw_sha256'],
            'wrong exact original image for '+target)
    require(struct.unpack_from('<I', raw, 0x20)[0] == profile['signature'], 'original image signature differs')
    constructor, table = profile['constructor'], profile['table']
    loads, addresses = [], []
    # Both independently pinned original constructors write 27 actual loads to
    # consecutive words in their registration array; decode each actual load,
    # store and literal, rather than copying CM addresses or applying a delta.
    for index in range(27):
        pc = constructor+16+index*8
        instruction, store = struct.unpack_from('<2I', raw, pc-0x10000000)
        require(instruction & 0xfffff000 == 0xe59f3000, 'constructor is not expected literal load')
        literal = pc+8+(instruction & 4095)
        require(literal == table+index*4, 'constructor literal does not match table slot')
        require(store == 0xe50b3000 | (0x78-index*4), 'constructor stack array changed')
        value = struct.unpack_from('<I', raw, literal-0x10000000)[0]
        require(0x10000000 <= value < 0x10000000+len(raw)-64 and value % 4 == 0,
                'REL service outside exact original image')
        addresses.append(value)
        loads.append(dict(index=index, instruction=pc, instruction_word=instruction,
                          store_word=store, literal=literal, address=value))
    constructor_bytes = raw[constructor-0x10000000:table-0x10000000]
    return dict(schema='stock31-rel-ABI-descriptor/1', target=target, raw=pin(raw_path),
                signature=profile['signature'], product=profile['product'], RAM_bytes=profile['ram_bytes'],
                constructor=dict(address=constructor, bytes=len(constructor_bytes),
                                 sha256=hashlib.sha256(constructor_bytes).hexdigest()),
                table=dict(address=table, entries=addresses,
                           sha256=hashlib.sha256(struct.pack('<27I', *addresses)).hexdigest()),
                original_constructor_loads=loads,
                functions={name: dict(index=index, address=addresses[index],
                    entry_bytes=64, entry_sha256=hashlib.sha256(raw[addresses[index]-0x10000000:
                         addresses[index]-0x10000000+64]).hexdigest()) for name, index in OPERATIONS.items()},
                operation_index_basis='Pinned original REL registration ABI and VFS dispatch; individual native semantics remain separately qualified.',
                whole_filesystem_semantics_qualified=False, resident_closure_qualified=False,
                OS64_runtime_qualified=False, physical_execution_allowed=False)


def build(raw_path, target, compiler, output):
    from elftools.elf.elffile import ELFFile
    import io
    descriptor = extract(raw_path, target)
    out = Path(output).resolve()
    out.mkdir(parents=True, exist_ok=False)
    generated = out/'stock31_selected.h'
    generated.write_text('\n'.join([
        '#define PN_STOCK31_SIGNATURE '+hex(descriptor['signature'])+'u',
        '#define PN_STOCK31_PRODUCT '+hex(descriptor['product'])+'u',
        '#define PN_STOCK31_RAM '+str(descriptor['RAM_bytes'])+'u',
        *['#define PN_STOCK31_'+name.upper()+' '+hex(row['address'])+'u'
          for name, row in descriptor['functions'].items()], '']) )
    source = ROOT/'src/stock_container/stock31_selected.c'
    header = ROOT/'src/stock_container/stock31_selected.h'
    probe = ROOT/'src/app_probe/stock31_invalid_handle.c'
    shared_sources = [ROOT/'src/stock_container'/n for n in
                      ('rel31_file_service.c', 'pnst_rel31_io.c')]
    elf = out/'stock31-adapter.elf'
    command = [str(Path(compiler).resolve()), '-std=c11', '-mcpu=arm926ej-s', '-marm', '-Os',
               '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-fno-unwind-tables',
               '-fno-asynchronous-unwind-tables', '-ffunction-sections', '-fdata-sections',
               '-Wall', '-Wextra', '-Werror', '-nostdlib',
               '-I'+str(header.parent), '-I'+str(ROOT/'src/virtual_disk'), '-include', str(generated),
               '-Wl,-Ttext=0x20000000,--entry=pn_stock31_invalid_handle,--build-id=none,--gc-sections,--undefined=pn_stock31_identity,--undefined=pn_stock31_entry_points',
               str(source), str(probe), *map(str, shared_sources), '-o', str(elf)]
    c = subprocess.run(command, capture_output=True, timeout=60)
    (out/'compile.stdout').write_bytes(c.stdout)
    (out/'compile.stderr').write_bytes(c.stderr)
    require(c.returncode == 0, 'selected adapter compilation failed')
    shared = []
    for original in shared_sources:
        obj = out/(original.stem+'.o')
        argv = command[:next(i for i, a in enumerate(command) if a.startswith('-Wl,'))]
        argv += ['-c', str(original), '-o', str(obj)]
        compiled = subprocess.run(argv, capture_output=True, timeout=60)
        require(compiled.returncode == 0, 'shared adapter build failed: '+compiled.stderr.decode())
        object_elf = ELFFile(io.BytesIO(obj.read_bytes()))
        image = b''.join(s.data() for s in object_elf.iter_sections() if s['sh_flags'] & 4)
        names = OPERATIONS if original.stem == 'rel31_file_service' else ('seek', 'read', 'write')
        expected = {name: descriptor['functions'][name]['address'] for name in names}
        require(all(struct.pack('<I', address) in image for address in expected.values()),
                'selected entry missing from actual shared adapter text')
        # Presence of selected words is reported without inventing cross-image
        # semantic or complete-code qualification from absence alone.
        shared.append(dict(source=pin(original), object=pin(obj), compile_argv=argv,
                           text_bytes=len(image), text_sha256=hashlib.sha256(image).hexdigest(),
                           actual_selected_entry_literals=expected))
    result = dict(schema='stock31-selected-component-build/1', descriptor=descriptor,
                  elf=pin(elf), compiler=pin(compiler), compile_argv=command,
                  generated_header=pin(generated), sources=[pin(x) for x in (source, header, probe, Path(__file__),
                      ROOT/'src/stock_container/rel31_file_service.h',
                      ROOT/'src/stock_container/stock_container.h',
                      ROOT/'src/stock_container/pnst_rel31_io.h',
                      ROOT/'src/stock_container/pnsc_transaction.h',
                      ROOT/'src/virtual_disk/pnvb_block.h', *shared_sources)],
                  shared_adapters=shared,
                  ordinary_target_CPU_executed=False, model_execution_admitted=False,
                  resident_integration_complete=False, physical_execution_allowed=False)
    (out/'BUILD.json').write_text(json.dumps(result, indent=2)+'\n')
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--target', choices=FORMAL_TARGETS, required=True)
    for name in ('raw', 'compiler', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    a = p.parse_args()
    result = build(a.raw, a.target, a.compiler, a.output)
    print(json.dumps(dict(target=a.target, elf=result['elf'])))


if __name__ == '__main__':
    main()
