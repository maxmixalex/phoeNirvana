#!/usr/bin/env python3
"""Compile a public-ABI read-only PRG; no guest or admission entry is provided."""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from cx64_public_abi import inspect
from verify_cx64_original_baseline import checked, pin, require

ROOT = Path(__file__).resolve().parents[1]


def fnv(data):
    value = 2166136261
    for byte in data:
        value = ((value ^ byte)*16777619) & 0xffffffff
    return value


def svc_audit(disassembly):
    numbers = [int(x, 16) for x in re.findall(r'\bsvc\s+0x([0-9a-f]+)\b', disassembly)]
    require(sorted(numbers) == [0, 1, 3, 5, 6, 14, 30, 74],
            'compiled probe has unexpected or missing public SVC instructions')
    return numbers


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline', 'source', 'boot1', 'raw', 'compiler', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    a = p.parse_args()
    require(not a.output.exists(), 'output exists')
    static = inspect(a.baseline, a.source, a.boot1, a.raw)
    out = a.output.resolve()
    out.mkdir(parents=True)
    (out/'STATIC.json').write_text(json.dumps(static, indent=2)+'\n')
    legacy = ROOT/'legacy/CM24/source/boot'
    # These two generic host tools encode no CM OS addresses or qualification.
    linker, pic = legacy/'loader.ld', legacy/'tools/check_pic.py'
    sources = [ROOT/'src/cx64_probe/start.S', ROOT/'src/cx64_probe/read_only.c',
               legacy/'compressed/memory.c']
    dependencies = sources + [linker, pic, Path(__file__), ROOT/'tools/cx64_public_abi.py',
                             ROOT/'tools/verify_cx64_original_baseline.py']
    source_pins = [pin(x) for x in dependencies]
    compiler = a.compiler.resolve(strict=True)
    flags = ['-Os', '-mcpu=arm926ej-s', '-marm', '-std=c11', '-ffreestanding',
        '-fno-builtin', '-fno-stack-protector', '-fno-jump-tables', '-fno-unwind-tables',
        '-fno-asynchronous-unwind-tables', '-fpie', '-ffunction-sections', '-fdata-sections',
        '-Wall', '-Wextra', '-Werror', '-fstack-usage']
    commands = []

    def run(command):
        command = list(map(str, command))
        commands.append(command)
        result = subprocess.run(command, cwd=out, text=True, capture_output=True)
        with (out/'build.log').open('a') as f:
            f.write(json.dumps(command)+'\n'+result.stdout+result.stderr)
        require(result.returncode == 0, 'compile/audit failed; inspect build.log')
        return result.stdout

    objects = []
    for i, source in enumerate(sources):
        obj = out/(str(i)+'.o')
        run([compiler, *flags, '-c', source, '-o', obj])
        objects.append(obj)
    elf, binary, prg = out/'readonly.elf', out/'readonly.bin', out/'cx-readonly.tns'
    run([compiler, '-nostdlib', '-mcpu=arm926ej-s', '-marm',
         '-Wl,--gc-sections,--emit-relocs,-T,'+str(linker), *objects, '-lgcc', '-o', elf])
    (out/'pic-audit.txt').write_text(run([sys.executable, pic, elf]))
    run([compiler.with_name('arm-none-eabi-objcopy'), '-O', 'binary', elf, binary])
    prg.write_bytes(b'PRG\0'+binary.read_bytes())
    require(4 < prg.stat().st_size <= 65536, 'probe exceeds its public file-read bound')
    disassembly = run([compiler.with_name('arm-none-eabi-objdump'), '-d', elf])
    observed_svcs = svc_audit(disassembly)
    (out/'readonly.disassembly.txt').write_text(disassembly)
    for item in source_pins + static['inputs']:
        checked(item['path'], item)
    report = dict(schema='cx64-public-readonly-probe-build/1',
        static=pin(out/'STATIC.json'), sources=source_pins, compiler=pin(compiler),
        commands=commands, artifact=pin(prg), elf=pin(elf),
        disassembly=pin(out/'readonly.disassembly.txt'), pic_audit=pin(out/'pic-audit.txt'),
        expected_self_read=dict(bytes=prg.stat().st_size, fnv1a32=f'{fnv(prg.read_bytes()):08x}',
            sha256=pin(prg)['sha256'], mode='rb', maximum_file_bytes=65536,
            maximum_read_calls=257, heap_allocation_bytes=256,
            must_observe_EOF=True, ferror=0, fclose=0),
        only_public_SVC_numbers=observed_svcs,
        no_file_write_or_rename_or_unlink=True, user_file_preservation_required=True,
        future_execution_requirements=[
            'Independent CX model provenance and controller-state admission; no CM identity substitution.',
            'Exact reconstructed historical endpoint NAND, then separately reviewed fresh Boot1 run.',
            'Prove the already-installed r914 PRG loader remains usable without another installation.',
            'Real ordinary USB PUT and exact GET on that endpoint, then ordinary file-browser launch.',
            'Compare displayed byte count/FNV with BUILD, close the dialog and observe stock return.',
            'Preserve full before/after file inventory and zero probe-created files; OS housekeeping is separate.'],
        guest_executed=False, SDK_semantics_qualified=False, model_admitted=False,
        SI34_platform_admitted=False, hardware_admitted=False)
    (out/'BUILD.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(build=pin(out/'BUILD.json'), artifact=pin(prg))))


if __name__ == '__main__':
    main()
