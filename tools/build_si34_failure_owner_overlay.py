#!/usr/bin/env python3
"""Build a test-only flush-owner overlay for a pinned accepted RAM fixture.

The full candidate C file is used. Only its two state definitions become
extern declarations, bound to the accepted fixture's existing objects. Dead
unrelated functions are removed by the linker. This ELF is not a capsule,
runtime image, or loader input; it is used only by the bounded ARM test.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

BASELINE_BUILD_SHA = '5eb6e426c3fb244c3582569a75af43023bf2fe0e38c4ae99524c431ab1b2ab90'
CANDIDATE_SHA = '7372287614e05dc61dc724be6fa190c3edee9585bcabc396980513a08d171392'


def pin(path):
    data = Path(path).read_bytes()
    return dict(path=str(Path(path).resolve()), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--baseline-build', type=Path, required=True)
    parser.add_argument('--include-root', type=Path, required=True,
                        help='frozen headers in resident/, stock_container/, virtual_disk/')
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert pin(args.source)['sha256'] == CANDIDATE_SHA, 'unexpected candidate source'
    assert pin(args.baseline_build)['sha256'] == BASELINE_BUILD_SHA, 'unexpected baseline build'
    build = json.loads(args.baseline_build.read_text())
    names = ('pnr_stats', 'pnr_physical31_stats', 'pnr_physical31_flush_stats')
    aliases = {name: build['symbols'][name] for name in names}
    out = args.output.resolve()
    out.mkdir(exist_ok=False, parents=True)
    unit = args.source.read_text()
    for kind in ('pnr_physical31_stats', 'pnr_physical31_flush_stats'):
        declaration = 'struct ' + kind + ' ' + kind + ';'
        assert unit.count(declaration) == 1
        unit = unit.replace(declaration, 'extern ' + declaration)
    source = out / 'overlay.c'
    source.write_text(unit)
    linker = out / 'overlay.ld'
    linker.write_text('ENTRY(pnr_physical31_flush_file)\nPHDRS { code PT_LOAD FLAGS(5); }\n' +
                      '\n'.join(name + ' = ' + hex(value) + ';' for name, value in aliases.items()) +
                      '\nSECTIONS { . = 0x11f00000; .text : { *(.text*) *(.rodata*) } :code '
                      '/DISCARD/ : { *(.comment*) *(.note*) } }\n')
    elf = out / 'overlay.elf'
    command = [str(args.compiler.resolve()), '-std=c11', '-mcpu=arm926ej-s', '-marm', '-Os',
               '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-fno-lto',
               '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-ffunction-sections',
               '-fdata-sections', '-fstack-usage', '-Wall', '-Wextra', '-Werror', '-nostdlib',
               '-DPN_RESIDENT_FORMAT3=1', '-DPNR_PHYSICAL31=1', '-DPNR_OUTER_SECTORS=59008',
               *['-I' + str((args.include_root / name).resolve()) for name in
                 ('resident', 'stock_container', 'virtual_disk')],
               '-Wl,--gc-sections', '-Wl,-T,' + str(linker), str(source), '-o', str(elf)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    log = out / 'compile.log'
    log.write_text(result.stdout + result.stderr)
    report = dict(schema='si34-failure-owner-overlay-build/2', returncode=result.returncode,
                  command=command, source=pin(args.source), baseline_build=pin(args.baseline_build),
                  compiler=pin(args.compiler), helper=pin(__file__), translation_unit=pin(source),
                  linker=pin(linker), headers=[pin(p) for p in sorted(args.include_root.rglob('*.h'))],
                  log=pin(log), elf=pin(elf) if result.returncode == 0 else None,
                  test_only_symbol_aliases=aliases, production_capsule=False)
    (out / 'BUILD.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(returncode=result.returncode, elf=report['elf'])))
    raise SystemExit(result.returncode)


if __name__ == '__main__':
    main()
