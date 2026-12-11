#!/usr/bin/env python3
"""Execute original CM24 allocator ARM code on a private captured-RAM copy.

This is a component caller at an idle endpoint, not an ordinary UI application
launch. No allocator, scheduler, syscall or memory service is replaced.
"""
import argparse
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import time

from verify_si2_runtime_state import Snapshot, observe_pools, pin, same_pin
from si34_memory_pressure import pool_list
from si3_memory_layout import FIXED_TABLE

ROOT = Path(__file__).resolve().parents[1]
RAW_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
BASE, RAM_BYTES = 0x10000000, 32 << 20
CALLER, REPORT, STACK, STOP = 0x20000000, 0x20008000, 0x2000f000, 0x21000000
MALLOC, FREE = 0x10421120, 0x104210e8
FORBIDDEN = {0x103a3704: 'native fatal path', 0x1042c340: 'scheduler contention',
             0x1042c090: 'scheduler wake', 0x1042a014: 'task suspend'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + '\n')


class MemoryView:
    def __init__(self, machine):
        self.machine = machine

    def physical(self, address, size):
        require(BASE <= address < address + size <= BASE + RAM_BYTES, 'outside original CM32 RAM')
        return bytes(self.machine.mem_read(address, size))

    def u32(self, address):
        return struct.unpack('<I', self.physical(address, 4))[0]


def pools(view):
    rows = [pool_list(view, p) for p in observe_pools(view)['pools']]
    require(len(rows) == 7 and all(p['free_list_consistent'] for p in rows), 'native pool chain invalid')
    return [dict(name=p['descriptor']['name'], address=p['descriptor']['address'],
                 free_payload=p['validated_total_free_payload'],
                 largest_free_payload=p['validated_largest_free_payload'],
                 free_blocks=sum(n['payload_bytes'] > 0 for n in p['nodes'])) for p in rows]


def fixed_pools(view):
    rows = []
    for i in range(6):
        address = FIXED_TABLE + i * 0x58 if i < 5 else 0x1148263c
        data = view.physical(address, 88)
        w = struct.unpack('<22I', data)
        require(w[3] == 0x50415254, 'fixed partition pool identity differs')
        rows.append(dict(name=data[16:24].split(b'\0')[0].decode('ascii'),
                         available=w[9], allocated=w[10], partition_bytes=w[8]))
    return rows


def execute(args):
    from elftools.elf.elffile import ELFFile
    import unicorn as uc
    import unicorn.arm_const as ar

    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    raw_pin, snapshot_pin = pin(args.raw), pin(args.snapshot)
    require(raw_pin['sha256'] == RAW_SHA, 'requires exact original CM24 raw')
    result = json.loads(args.parent_result.read_text())
    require(result.get('model_segment_accepted') is True and result.get('returncode') == 0,
            'requires accepted captured endpoint')
    expected = result.get('paired_state', {}).get('snapshot')
    require(expected and same_pin(snapshot_pin, expected), 'snapshot is not the accepted paired endpoint')
    require(result.get('summary', {}).get('ram_mib') == 32, 'requires CM32 parent')
    original_pins = [raw_pin, snapshot_pin, pin(args.parent_result)]
    snapshot = Snapshot(args.snapshot, {'nand': 4232, 'arm': 204, 'cpu_events': 4})
    memory = b''.join(snapshot.physical(BASE + i, 65536) for i in range(0, RAM_BYTES, 65536))
    snapshot.finish()
    raw = args.raw.read_bytes()
    source = ROOT / 'src/app_probe/native_heap_probe.c'
    frozen = out / source.name
    frozen.write_bytes(source.read_bytes())
    elf_path = out / 'native-heap-probe.elf'
    command = [str(args.compiler.resolve()), '-std=c11', '-mcpu=arm926ej-s', '-marm', '-Os',
               '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-fno-unwind-tables',
               '-fno-asynchronous-unwind-tables', '-fno-tree-loop-distribute-patterns',
               '-Wall', '-Wextra', '-Werror', '-nostdlib',
               '-Wl,-Ttext=0x20000000,--entry=pn_native_heap_probe,--build-id=none',
               str(frozen), '-o', str(elf_path)]
    compiled = subprocess.run(command, capture_output=True, timeout=60)
    (out / 'compile.stdout').write_bytes(compiled.stdout)
    (out / 'compile.stderr').write_bytes(compiled.stderr)
    require(compiled.returncode == 0, 'ARM caller compilation failed; see compile.stderr')
    elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    require(elf['e_machine'] == 'EM_ARM' and elf.elfclass == 32 and elf.little_endian, 'caller is not ARM32LE')
    symbols = {s.name: s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    machine = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    machine.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    machine.mem_map(BASE, RAM_BYTES)
    machine.mem_write(BASE, memory)
    machine.mem_map(CALLER, 65536)
    machine.mem_map(STOP, 4096)
    caller_ranges = []
    for segment in elf.iter_segments():
        if segment['p_type'] == 'PT_LOAD' and segment['p_filesz']:
            address, data = segment['p_vaddr'], segment.data()
            require(CALLER <= address < address + len(data) < REPORT, 'caller overlaps report/stack')
            machine.mem_write(address, data)
            if segment['p_flags'] & 1:
                caller_ranges.append((address, address + len(data)))
    view = MemoryView(machine)
    # The copied endpoint is idle. Do not manufacture or patch task state.
    require(view.u32(0x1149a060) == view.u32(0x1149a068) == 0, 'requires captured idle native task pointers')
    baseline, baseline_fixed = pools(view), fixed_pools(view)
    default_pool = view.u32(0x11330390)
    require(any(int(p['address'], 16) == default_pool and p['name'] == 'PSMEM' for p in baseline),
            'malloc default pool is not the observed PSMEM')
    largest = next(p['largest_free_payload'] for p in baseline if p['name'] == 'PSMEM')
    require(largest > 524288 + 65536, 'insufficient baseline headroom for bounded 512-KiB case')
    visited, counts, events, errors = {}, Counter(), [], []
    executed = 0
    registers = [getattr(ar, 'UC_ARM_REG_R' + str(i)) for i in range(4)]
    preserved = [getattr(ar, 'UC_ARM_REG_R' + str(i)) for i in range(4, 12)]

    def code(cpu, pc, size, unused):
        nonlocal executed
        executed += 1
        try:
            require(pc not in FORBIDDEN, FORBIDDEN.get(pc, ''))
            if any(start <= pc < end for start, end in caller_ranges):
                if pc == symbols['pn_heap_observe']:
                    events.append(dict(stage=cpu.reg_read(ar.UC_ARM_REG_R0),
                                       pools=pools(view), fixed_pools=fixed_pools(view)))
                return
            require(BASE <= pc < pc + size <= BASE + len(raw), f'unclassified execution at {pc:#x}')
            original = raw[pc - BASE:pc - BASE + size]
            require(memory[pc - BASE:pc - BASE + size] == original and
                    bytes(cpu.mem_read(pc, size)) == original, f'original instruction differs at {pc:#x}')
            visited[pc] = size
            counts[hex(pc)] += 1
        except (ValueError, uc.UcError) as error:
            errors.append(str(error))
            cpu.emu_stop()

    machine.hook_add(uc.UC_HOOK_CODE, code)
    cases = []
    all_passed = True
    started = time.monotonic()
    for mode, request in ((0, 0), (1, 0), (2, 524288), (3, largest + 4)):
        report_words = [0] * 11
        report_words[3] = request
        machine.mem_write(REPORT, struct.pack('<11I', *report_words))
        machine.reg_write(ar.UC_ARM_REG_CPSR, 0x13)
        machine.reg_write(ar.UC_ARM_REG_SP, STACK)
        machine.reg_write(ar.UC_ARM_REG_LR, STOP)
        for register, value in zip(preserved, range(0xabb00000, 0xabb00008)):
            machine.reg_write(register, value)
        for register, value in zip(registers, (REPORT, MALLOC, FREE, mode)):
            machine.reg_write(register, value)
        first_event, before_instructions = len(events), executed
        error = None
        try:
            machine.emu_start(symbols['pn_native_heap_probe'], STOP, count=10000000, timeout=10000000)
        except uc.UcError as exception:
            error = str(exception)
        returned = machine.reg_read(ar.UC_ARM_REG_PC) == STOP
        values = struct.unpack('<11I', machine.mem_read(REPORT, 44))
        report_data = dict(zip(('magic', 'version', 'mode', 'request_bytes', 'failures',
                               'allocations', 'frees', 'live', 'alignment4_only', 'probe_pointer', 'returned'), values))
        abi = returned and machine.reg_read(ar.UC_ARM_REG_SP) == STACK and all(
            machine.reg_read(r) == v for r, v in zip(preserved, range(0xabb00000, 0xabb00008)))
        abi = abi and machine.reg_read(ar.UC_ARM_REG_CPSR) & 0xff == 0x13
        after, after_fixed = pools(view), fixed_pools(view)
        restored = after == baseline and after_fixed == baseline_fixed
        passed = returned and abi and restored and not errors and not error and values[0] == 0x504e4850
        passed = passed and values[1] == 1 and values[4] == values[7] == 0 and values[10] == 1
        passed = passed and machine.reg_read(ar.UC_ARM_REG_R0) == 0
        cases.append(dict(mode=mode, passed=bool(passed), report=report_data,
                          completed=returned, ABI_preserved=abi, pools_restored=restored,
                          instructions=executed - before_instructions, error=error,
                          observations=events[first_event:]))
        all_passed &= bool(passed)
        if not passed:
            break
    ranges = []
    for address, size in sorted(visited.items()):
        if ranges and ranges[-1][1] == address:
            ranges[-1][1] += size
        else:
            ranges.append([address, address + size])
    observed_code = [dict(start=hex(a), bytes=b - a,
                         sha256=hashlib.sha256(raw[a - BASE:b - BASE]).hexdigest()) for a, b in ranges]
    unchanged = original_pins == [pin(args.raw), pin(args.snapshot), pin(args.parent_result)]
    receipt = dict(schema='si34-original-native-heap-component/1', passed=all_passed and unchanged,
                   source=pin(source), frozen_source=pin(frozen), caller_elf=pin(elf_path), tool=pin(__file__),
                   helpers=[pin(ROOT / 'tools' / name) for name in
                            ('verify_si2_runtime_state.py', 'si34_memory_pressure.py', 'si3_memory_layout.py')],
                   inputs=original_pins, sources_unchanged=unchanged, compiler=pin(args.compiler),
                   compiler_version=subprocess.check_output([str(args.compiler), '--version'], text=True).splitlines()[0],
                   compile_argv=command, unicorn_version=uc.__version__, native_malloc=hex(MALLOC),
                   native_free=hex(FREE), native_default_pool=hex(default_pool),
                   native_code_ranges=observed_code, native_instruction_hits=dict(counts),
                   all_executed_OS_instructions_match_original=not errors,
                   allocator_service_replacements=0, scheduler_service_replacements=0,
                   original_task_state_modified_by_harness=False,
                   native_RAM_bytes=RAM_BYTES, test_only_caller_and_stack_bytes=65536,
                   baseline_pools=baseline, baseline_fixed_pools=baseline_fixed, cases=cases,
                   errors=errors, elapsed_seconds=time.monotonic() - started,
                   native_application_UI_launch=False, ndless_installation_verified=False,
                   complete_SDK_compatibility=False, scheduler_concurrency_tested=False,
                   physical_hardware_execution=False,
                   scope='Original allocator instructions on an isolated accepted CM32 idle RAM copy; synthetic ARM caller and stack; no MMU, interrupts, NAND or whole-OS scheduling execution')
    write_json(out / 'RESULT.json', receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot', type=Path, required=True)
    parser.add_argument('--parent-result', type=Path, required=True)
    parser.add_argument('--raw', type=Path, required=True)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = execute(args)
    print(json.dumps(dict(passed=result['passed'], cases=len(result['cases']),
                          output=str(args.output.resolve()), ndless_installation_verified=False)))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
