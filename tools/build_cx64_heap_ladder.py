#!/usr/bin/env python3
"""Build an ordinary r914 PRG. No model, installer or execution admission."""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from cx64_public_abi import inspect
from verify_cx64_original_baseline import checked, pin, require

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline', 'source', 'boot1', 'raw', 'compiler', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    p.add_argument('--maximum-allocation', type=int, choices=(65536, 131072, 262144, 524288),
                   default=65536)
    a = p.parse_args()
    require(not a.output.exists(), 'output exists')
    static = inspect(a.baseline, a.source, a.boot1, a.raw)
    out = a.output.resolve()
    out.mkdir(parents=True)
    (out/'STATIC.json').write_text(json.dumps(static, indent=2)+'\n')
    legacy = ROOT/'legacy/CM24/source/boot'
    linker, pic = legacy/'loader.ld', legacy/'tools/check_pic.py'
    sources = [ROOT/'src/app_probe'/n for n in
               ('r914_heap_start.S', 'r914_heap_ladder.c', 'r914_heap_main.c')]
    sources.append(legacy/'compressed/memory.c')
    helpers = [ROOT/'src/app_probe/r914_heap_ladder.h', linker, pic, Path(__file__),
               ROOT/'tools/cx64_public_abi.py', ROOT/'tools/verify_cx64_original_baseline.py']
    source_pins = [pin(x) for x in sources + helpers]
    compiler = a.compiler.resolve(strict=True)
    compiler_pin = pin(compiler)
    tool_pins = [pin(compiler.with_name(n)) for n in
                 ('arm-none-eabi-objcopy', 'arm-none-eabi-objdump')]
    flags = ['-Os', '-mcpu=arm926ej-s', '-marm', '-std=c11', '-ffreestanding',
        '-fno-builtin', '-fno-stack-protector', '-fno-jump-tables', '-fno-unwind-tables',
        '-fno-asynchronous-unwind-tables', '-fpie', '-ffunction-sections', '-fdata-sections',
        '-Wall', '-Wextra', '-Werror', '-fstack-usage',
        '-DPN_HEAP_LIMIT='+str(a.maximum_allocation)]
    commands = []

    def run(command):
        command = list(map(str, command)); commands.append(command)
        r = subprocess.run(command, cwd=out, text=True, capture_output=True)
        with (out/'build.log').open('a') as f:
            f.write(json.dumps(command)+'\n'+r.stdout+r.stderr)
        require(r.returncode == 0, 'build/audit failed; inspect build.log')
        return r.stdout

    objects = []
    for i, source in enumerate(sources):
        obj = out/(str(i)+'.o')
        run([compiler, *flags, '-c', source, '-o', obj]); objects.append(obj)
    elf, binary, prg = out/'heap.elf', out/'heap.bin', out/'cx-heap64.tns'
    if a.maximum_allocation != 65536:
        prg = out/('cx-heap'+str(a.maximum_allocation//1024)+'.tns')
    run([compiler, '-nostdlib', '-mcpu=arm926ej-s', '-marm',
         '-Wl,--gc-sections,--emit-relocs,-T,'+str(linker), *objects, '-lgcc', '-o', elf])
    (out/'pic-audit.txt').write_text(run([sys.executable, pic, elf]))
    run([compiler.with_name('arm-none-eabi-objcopy'), '-O', 'binary', elf, binary])
    prg.write_bytes(b'PRG\0'+binary.read_bytes())
    require(4 < prg.stat().st_size <= 65536, 'unexpected program size')
    disassembly = run([compiler.with_name('arm-none-eabi-objdump'), '-d', elf])
    svcs = [int(x, 16) for x in re.findall(r'\bsvc\s+0x([0-9a-f]+)\b', disassembly)]
    require(sorted(svcs) == [5, 6, 14, 30], 'unexpected public SVC set')
    (out/'heap.disassembly.txt').write_text(disassembly)
    # The program has only constant data; the old PRG entry does not promise BSS init.
    sections = run([compiler.with_name('arm-none-eabi-objdump'), '-h', elf])
    for name, size in re.findall(r'^\s*\d+\s+(\S+)\s+([0-9a-f]+)\s+', sections, re.M):
        require(name not in ('.bss', '.data') or int(size, 16) == 0,
                'legacy PRG must not depend on mutable data/BSS initialization')
    for item in source_pins + static['inputs'] + [compiler_pin] + tool_pins:
        checked(item['path'], item)
    report = dict(schema='cx64-public-heap-ladder-build/1', static=pin(out/'STATIC.json'),
        sources=source_pins, compiler=compiler_pin, tools=tool_pins, commands=commands,
        artifact=pin(prg), elf=pin(elf), binary=pin(binary),
        disassembly=pin(out/'heap.disassembly.txt'), pic_audit=pin(out/'pic-audit.txt'),
        suite=dict(sizes=[n for n in (1,7,8,31,1024,4096,16384,65536,131072,262144,524288)
                         if n <= a.maximum_allocation], maximum_live_payload=a.maximum_allocation,
                   maximum_simultaneous_allocations=1, stop_after_first_NULL=True,
                   frees_before_dialog=True, raw_malloc_alignment8_required=False,
                   entire_payload_written_and_read=True),
        only_public_SVC_numbers=svcs, creates_or_changes_files=False,
        pending_prerequisites=['Existing cx-readonly.tns must actually launch and return normally.',
            'Separate exact new PRG upload/readback and UI admission, never reuse the 1431-byte contract.',
            'Current CX stock/r914 pair and source audit; no CM address/pool qualification.',
            'Before/after file preservation and stock UI return; NULL is an observed capacity limit.',
            'Each larger tier needs its own reviewed source/build/parent and resource window.'],
        guest_executed=False, SDK_semantics_qualified=False, model_admitted=False,
        SI34_platform_admitted=False, hardware_admitted=False)
    (out/'BUILD.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(build=pin(out/'BUILD.json'), artifact=pin(prg))))


if __name__ == '__main__':
    main()
