#!/usr/bin/env python3
"""Build bounded ordinary app diagnostics; only host mode may execute here."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/app_probe/si34_app_probe.c'


def pin(path):
    path = Path(path).resolve(strict=True)
    return dict(path=str(path), bytes=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n')


def run(command, env, out, name, timeout=120):
    result = subprocess.run([str(x) for x in command], env=env, cwd=out,
                            capture_output=True, timeout=timeout)
    (out / (name + '.stdout')).write_bytes(result.stdout)
    (out / (name + '.stderr')).write_bytes(result.stderr)
    record = dict(argv=[str(x) for x in command], returncode=result.returncode,
                  stdout=pin(out / (name + '.stdout')), stderr=pin(out / (name + '.stderr')))
    if result.returncode:
        raise RuntimeError(f'{name} exited {result.returncode}; see {out / (name + ".stderr")}')
    return record


def read_report(path, target, suite='core'):
    """Require complete lifecycle markers; a process exit code alone is insufficient."""
    rows = [json.loads(line) for line in Path(path).read_text().splitlines()]
    if not rows or rows[0] != dict(case='report_schema', status='OBSERVED', value=1):
        raise ValueError('missing report schema marker')
    if any(set(row) != {'case', 'status', 'value'} or
           not isinstance(row['case'], str) or
           row['status'] not in {'PASS', 'FAIL', 'SKIP', 'OBSERVED'} or
           type(row['value']) is not int or row['value'] < 0 for row in rows):
        raise ValueError('malformed probe event')
    if rows[-1] != dict(case='normal_exit_callback', status='PASS', value=0):
        raise ValueError('normal exit callback did not complete without errors')
    by_name = {}
    for row in rows:
        by_name.setdefault(row['case'], []).append(row)
    for name in ('main_owned_allocations', 'main_owned_data_files',
                 'exit_owned_allocations', 'exit_owned_data_files', 'main_return'):
        if by_name.get(name) != [dict(case=name, status='PASS', value=0)]:
            raise ValueError(f'missing or failed lifecycle marker: {name}')
    if by_name.get('target_' + target) != [dict(case='target_' + target, status='OBSERVED', value=1)]:
        raise ValueError('report target mismatch')
    if by_name.get('ndless_installation_verification') != [
            dict(case='ndless_installation_verification', status='SKIP', value=0)]:
        raise ValueError('probe does not verify installation')
    if any(row['status'] == 'FAIL' for row in rows):
        raise ValueError('probe check failed')
    if suite == 'core':
        required = dict(initialized_data=1, zero_bss=1, little_endian=1,
                        integer_call=1, uint64_arithmetic=1, variadic_format=1,
                        malloc_success=8, malloc_alignment8=8, malloc_pattern=8,
                        calloc_success=1, calloc_zero=1, realloc_initial=1,
                        realloc_growth=1, realloc_growth_prefix=1,
                        realloc_shrink=1, realloc_shrink_prefix=1,
                        fragment_initial=8, fragment_replacement=4,
                        fragment_retained_pattern=4, fragment_new_pattern=4,
                        heap_owned_released=1, file_create=1, file_write=16,
                        file_flush=1, file_close=2, file_reopen=1, file_read=16,
                        file_content=16, file_eof=1, file_seek=1, file_seek_content=1,
                        file_rename_new_target=1, directory_open=1,
                        directory_list_own_file=1, directory_close=1,
                        file_missing_rejected=1, file_remove_renamed_owned=1,
                        time_before=1, time_after=1, time_nondecreasing=1)
        if any(len(by_name.get(name, [])) != count or
               any(row['status'] != 'PASS' for row in by_name.get(name, []))
               for name, count in required.items()):
            raise ValueError('core workload checks are missing, repeated or skipped')
    elif suite in ('graphics', 'input'):
        if target == 'host_libc' and by_name.get(suite + '_target_required') != [
                dict(case=suite + '_target_required', status='SKIP', value=0)]:
            raise ValueError('host result must skip target-only services')
    else:
        raise ValueError('unknown report suite')
    return dict(report=pin(path), checks_passed=sum(r['status'] == 'PASS' for r in rows),
                observations=sum(r['status'] == 'OBSERVED' for r in rows),
                skipped=[r['case'] for r in rows if r['status'] == 'SKIP'])


def sdk_files(root):
    files = []
    for directory in ('bin', 'include', 'lib', 'system'):
        path = root / directory
        if not path.is_dir():
            raise ValueError(f'SDK directory is missing: {path}')
        files += [pin(p) for p in sorted(path.rglob('*')) if p.is_file()]
    return files


def build(args):
    out = args.output.resolve()
    if args.target != 'host' and args.run_host:
        raise ValueError('--run-host is only valid for the host build')
    if args.target in ('ndless', 'ndless-c') and not args.sdk_root:
        raise ValueError('--sdk-root is required for the Ndless SDK build')
    if args.target == 'ndless-c' and not args.newlib_root:
        raise ValueError('--newlib-root is required for the recovered C SDK components')
    if not 1 <= args.repeats <= 20:
        raise ValueError('--repeats must be between 1 and 20')
    out.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ)
    source = out / SOURCE.name
    shutil.copyfile(SOURCE, source)
    receipt = dict(schema='si34-ordinary-app-probe-build/1', target=args.target,
                   suite=args.suite, source=pin(SOURCE), frozen_source=pin(source),
                   builder=pin(__file__), upstream_reference='ndless-nspire/Ndless@r2023',
                   sdk_release_verified=False, commands=[], build_completed=False,
                   native_application_executed=False, ndless_installation_verified=False,
                   patched_OS64_on_CM_CX_qualified=False, physical_execution_allowed=False)
    try:
        flags = ['-std=c11', '-Os', '-Wall', '-Wextra', '-Werror',
                 '-DPN_PROBE_SUITE="' + args.suite + '"']
        if args.target == 'host':
            compiler_path = shutil.which(str(args.compiler))
            if not compiler_path:
                raise ValueError('host compiler is not available')
            compiler = Path(compiler_path).resolve()
            executable = out / 'si34-app-probe'
            receipt['compiler'] = pin(compiler)
            receipt['commands'].append(run([compiler, '--version'], env, out, 'compiler-version'))
            receipt['commands'].append(run([compiler, *flags, source, '-o', executable], env, out, 'compile'))
            receipt['artifacts'] = [pin(executable)]
        elif args.target == 'ndless-c':
            # Use upstream crt/ldscript and unmodified SDK libraries explicitly.
            # The default nspire-gcc linker also asks for optional nspireio and
            # C++ libraries, which are not part of this recovered C-only profile.
            sdk = args.sdk_root.resolve(strict=True)
            newlib = args.newlib_root.resolve(strict=True)
            compiler_path = shutil.which(str(args.compiler))
            if not compiler_path:
                raise ValueError('ARM compiler is not available')
            compiler = Path(compiler_path).resolve()
            receipt['compiler_driver'] = pin(compiler)
            receipt['sdk_files_before'] = sdk_files(sdk)
            receipt['newlib_files'] = [pin(p) for d in ('include', 'lib')
                                      for p in sorted((newlib / d).rglob('*')) if p.is_file()]
            receipt['profile'] = 'C-only original SDK crt + libndls/libsyscalls + newlib + libgcc'
            receipt['PRG_backward_compatibility_wrapper_built'] = False
            receipt['CXX_runtime_verified'] = False
            receipt['commands'].append(run([compiler, '--version'], env, out, 'compiler-version'))
            common = [compiler, '-mcpu=arm926ej-s', '-marm',
                      '-I' + str(sdk / 'include'), '-I' + str(newlib / 'include')]
            objects = []
            for name in ('crt0', 'crti', 'crtn'):
                frozen = out / (name + '.S')
                shutil.copyfile(sdk / 'system' / (name + '.S'), frozen)
                obj = out / (name + '.o')
                receipt['commands'].append(run([*common, '-D', 'GNU_AS', '-c', frozen,
                                                '-o', obj], env, out, name))
                objects.append(obj)
            app_object = out / 'app.o'
            receipt['commands'].append(run([*common, *flags, '-D_TINSPIRE', '-DPN_PROBE_NDLESS=1',
                                            '-c', source, '-o', app_object], env, out, 'compile'))
            elf = out / ('si34-probe-' + args.suite + '.elf')
            zehn = elf.with_suffix('.zehn')
            receipt['commands'].append(run([*common, '-nostdlib', '-static',
                '-Wl,--pic-veneer,--emit-relocs,-T,' + str(sdk / 'system/ldscript'),
                objects[0], objects[1], app_object, '-Wl,--start-group',
                sdk / 'lib/libndls.a', sdk / 'lib/libsyscalls.a',
                newlib / 'lib/libm.a', newlib / 'lib/libc.a', '-Wl,--end-group',
                '-lgcc', objects[2], '-o', elf], env, out, 'link'))
            header = elf.read_bytes()[:64]
            if len(header) < 52 or header[:6] != b'\x7fELF\x01\x01' or struct.unpack_from('<H', header, 18)[0] != 40:
                raise ValueError('SDK output is not little-endian ELF32 ARM')
            genzehn = sdk / 'bin/genzehn'
            receipt['commands'].append(run([genzehn, '--input', elf, '--output', zehn,
                '--name', 'SI34 ' + args.suite + ' probe', '--uses-lcd-blit', '1'], env, out, 'genzehn'))
            receipt['commands'].append(run([genzehn, '--info', '--input', zehn], env, out, 'zehn-info'))
            receipt['sdk_files_after'] = sdk_files(sdk)
            if receipt['sdk_files_before'] != receipt['sdk_files_after']:
                raise ValueError('C component build unexpectedly modified its SDK inputs')
            receipt['artifacts'] = [pin(p) for p in (elf, zehn)]
        else:
            sdk = args.sdk_root.resolve(strict=True)
            env['PATH'] = str(sdk / 'bin') + os.pathsep + env.get('PATH', '')
            compiler, genzehn, make_prg = [sdk / 'bin' / name for name in ('nspire-gcc', 'genzehn', 'make-prg')]
            for tool in (compiler, genzehn, make_prg):
                if not tool.is_file():
                    raise ValueError(f'built SDK tool is missing: {tool}')
            receipt['sdk_files_before'] = sdk_files(sdk)
            receipt['compiler_wrapper'] = pin(compiler)
            receipt['commands'].append(run([compiler, '--version'], env, out, 'compiler-version'))
            elf = out / ('si34-probe-' + args.suite + '.elf')
            zehn = elf.with_suffix('.zehn')
            tns = elf.with_suffix('.tns')
            receipt['commands'].append(run([compiler, *flags, '-marm', '-DPN_PROBE_NDLESS=1',
                                           source, '-o', elf], env, out, 'compile'))
            header = elf.read_bytes()[:64]
            if len(header) < 52 or header[:6] != b'\x7fELF\x01\x01' or struct.unpack_from('<H', header, 18)[0] != 40:
                raise ValueError('SDK output is not little-endian ELF32 ARM')
            receipt['commands'].append(run([genzehn, '--input', elf, '--output', zehn,
                                           '--name', 'SI34 ' + args.suite + ' probe'], env, out, 'genzehn'))
            receipt['commands'].append(run([make_prg, zehn, tns], env, out, 'make-prg'))
            receipt['sdk_files_after'] = sdk_files(sdk)
            receipt['artifacts'] = [pin(p) for p in (elf, zehn, tns)]
        receipt['build_completed'] = True
        write_json(out / 'BUILD.json', receipt)
        if args.run_host:
            runs = []
            for i in range(args.repeats):
                root = out / f'host-run-{i:02d}'
                root.mkdir()
                command = run([executable, root, args.suite], env, out, f'run-{i:02d}', timeout=15)
                result = read_report(root / 'si34-probe-000/results.jsonl', 'host_libc', args.suite)
                runs.append(dict(command=command, **result))
            write_json(out / 'HOST-RESULT.json', dict(schema='si34-app-probe-host-result/1',
                       host_checks_passed=True, runs=runs, build=pin(out / 'BUILD.json'),
                       native_application_executed=False, ARM_ABI_verified=False,
                       ndless_installation_verified=False, patched_OS64_on_CM_CX_qualified=False))
        return receipt
    except Exception as error:
        receipt.update(error_type=type(error).__name__, error=str(error))
        write_json(out / 'BUILD.json', receipt)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--target', choices=['host', 'ndless', 'ndless-c'], default='host')
    parser.add_argument('--suite', choices=['core', 'graphics', 'input'], default='core')
    parser.add_argument('--compiler', default='gcc')
    parser.add_argument('--sdk-root', type=Path)
    parser.add_argument('--newlib-root', type=Path,
                        help='arm-none-eabi prefix containing include/ and lib/ for --target ndless-c')
    parser.add_argument('--run-host', action='store_true')
    parser.add_argument('--repeats', type=int, default=3)
    args = parser.parse_args()
    try:
        result = build(args)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(dict(build_completed=result['build_completed'], output=str(args.output.resolve()),
                          native_application_executed=False)))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
