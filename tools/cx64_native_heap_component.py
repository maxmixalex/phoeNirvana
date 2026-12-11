#!/usr/bin/env python3
"""Call the original CX3.1 allocator on a private copy of the trusted cold RAM.

This is a bounded ARM component, not a model resume, ordinary PRG launch or an
OS6.4 port. Original OS instructions and task state are never patched.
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

import cx64_cold_evidence as evidence
from verify_cx64_original_baseline import pin, require

ROOT = Path(__file__).resolve().parents[1]
BASE, RAM_BYTES = 0x10000000, 64 << 20
CALLER, REPORT, STACK, STOP = 0x20000000, 0x20008000, 0x2000f000, 0x21000000
MALLOC, FREE = 0x103721b8, 0x10372180
COLD = '909e5944b5caedbfea0f41918e132f09df11a89527e6ff783a3901ef23a3dbb7'
SNAP = 'ed847bdabdba3cd7b9a2acb561ac329858ef440b157d75bc30fe2a919d8415f2'
FORBIDDEN = {0x102735ac: 'native fatal', 0x102f1ea8: 'scheduler contention',
             0x102f1bf8: 'scheduler wake', 0x102efb1c: 'task suspend'}


def same_bytes(actual, expected):
    return all(actual[k] == expected[k] for k in ('bytes', 'sha256'))


class View:
    def __init__(self, read):
        self.read = read

    def physical(self, address, size):
        require(0 < size <= RAM_BYTES and BASE <= address < address + size <= BASE + RAM_BYTES,
                'outside independent CX64 RAM')
        return bytes(self.read(address, size))

    def word(self, address):
        return struct.unpack('<I', self.physical(address, 4))[0]


def derive(raw, view):
    """Decode the actual CX PC-relative loads; no CM global is imported."""
    rows = []

    def literal(role, pc, expected_instruction):
        word = struct.unpack_from('<I', raw, pc - BASE)[0]
        require(word == expected_instruction and view.word(pc) == word, role + ' instruction changed')
        offset = word & 4095
        address = pc + 8 + (offset if word & (1 << 23) else -offset)
        value = struct.unpack_from('<I', raw, address - BASE)[0]
        require(view.word(address) == value, role + ' literal changed')
        rows.append(dict(role=role, instruction=pc, instruction_hex=hex(word),
                         literal=address, value=value))
        return value

    config = literal('small_allocation_configuration', 0x103721c8, 0xe59f30b4)
    default = literal('variable_pool_descriptor', 0x103721e8, 0xe59f0098)
    task = literal('native_current_task', 0x102f1ab8, 0xe51f0210)
    owner = literal('native_protection_owner', 0x102f1cf0, 0xe51f1448)
    require(task == owner and view.word(task) == 0, 'requires unchanged captured idle context')
    require(view.word(config) == 1 and view.word(config + 8) == 128,
            'unexpected native small-allocation routing')
    return dict(literals=rows, default=default, fixed=view.word(config + 4),
                current_task_slot=task, small_allocation_maximum=view.word(config + 8))


def observe(view, config):
    """CX structures: native allocation/free derive offsets below from CX code.

    Variable allocate 0x102778f8..0x10277a90 uses descriptor +0x34 head,
    node +0/+8/+12/+16/+20 end/status/owner/next/prev and descriptor +0x2c
    payload count. Fixed allocate/free 0x10277dd8..0x10277e54 uses +0x30
    table start and +0x34 cursor. No CM memory/pool reader is used.
    """
    chain, address = [], config['default']
    while address not in [x['address'] for x in chain]:
        require(len(chain) < 16, 'pool registry not bounded')
        words = struct.unpack('<17I', view.physical(address, 68))
        require(words[5] == 0x44594e41, 'CX allocator descriptor identity changed')
        require(words[3] == words[4] == words[15] == words[16] == 0,
                'native pool has owner, waiter or suspended request')
        name = view.physical(address + 24, 8).split(b'\0')[0].decode('ascii')
        row = dict(address=address, name=name, next=words[0], previous=words[1])
        if address == config['fixed']:
            start, cursor = words[12:14]
            require(start <= cursor and (cursor-start) % 4 == 0 and cursor-start <= 2 << 20,
                    'fixed free-pointer stack bounds')
            pointers = list(struct.unpack('<' + str((cursor-start)//4) + 'I',
                                         view.physical(start, cursor-start)))
            require(len(set(pointers)) == len(pointers), 'fixed free pointers overlap')
            require(all(words[8] <= p and p + words[10] <= words[9] and
                        (p-words[8]) % words[10] == 0 for p in pointers), 'fixed pointer out of pool')
            row.update(kind='fixed', partition_bytes=words[10], free_partitions=len(pointers),
                       free_payload=len(pointers)*words[10],
                       sorted_free_pointers_sha256=hashlib.sha256(
                           b''.join(struct.pack('<I', p) for p in sorted(pointers))).hexdigest())
        else:
            base, size, head = words[8], words[9], words[13]
            nodes, a = {}, head
            while a not in nodes:
                require(len(nodes) < 65536 and a % 4 == 0 and base <= a <= base+size-24,
                        'variable free-list bounds/cycle')
                n = struct.unpack('<6I', view.physical(a, 24))
                require(n[3] == address and n[2] in (0, 1), 'variable node identity')
                payload = n[0]-a-16 if n[2] else 0
                require(0 <= payload and (not n[2] or n[0] <= base+size), 'variable extent bounds')
                nodes[a] = dict(address=a, end=n[0], status=n[2], payload=payload,
                                next=n[4], previous=n[5])
                a = n[4]
            require(a == head, 'variable list has non-head cycle')
            for a, n in nodes.items():
                require(n['next'] in nodes and n['previous'] in nodes and
                        nodes[n['next']]['previous'] == a and nodes[n['previous']]['next'] == a,
                        'nonreciprocal variable free list')
            extents = sorted((n['address']+16, n['end']) for n in nodes.values() if n['payload'])
            require(all(a[1] <= b[0] for a, b in zip(extents, extents[1:])), 'overlapping free extents')
            total = sum(n['payload'] for n in nodes.values())
            require(total == words[11], 'native count differs from observed free list')
            row.update(kind='variable', base=base, bytes=size, free_payload=total,
                       largest_free_payload=max(n['payload'] for n in nodes.values()),
                       free_extents=extents)
        chain.append(row)
        address = words[0]
    require(address == config['default'], 'registry cycle does not return to default')
    by_address = {x['address']: x for x in chain}
    require(all(by_address[x['next']]['previous'] == x['address'] and
                by_address[x['previous']]['next'] == x['address'] for x in chain), 'registry links differ')
    return sorted(chain, key=lambda x: x['address'])


def execute(args):
    from elftools.elf.elffile import ELFFile
    import unicorn as uc
    import unicorn.arm_const as ar

    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    directory = args.cold.resolve(strict=True)
    files = [directory/name for name in ('RESULT.json', 'final.snp', 'summary.json', 'media.delta')]
    inputs = [pin(p) for p in files] + [pin(args.raw)]
    require(inputs[0]['sha256'] == COLD and inputs[1]['sha256'] == SNAP,
            'requires the independently observed CX cold endpoint')
    require(inputs[-1]['sha256'] == evidence.RAW_SHA, 'requires exact original CX3.1 raw')
    parent, summary = json.loads(files[0].read_text()), json.loads(files[2].read_text())
    require(parent['summary'] == summary and parent['clean_model_segment'] and parent['returncode'] == 0,
            'cold summary differs')
    require(same_bytes(inputs[1], parent['checked_candidate_state']['snapshot']), 'cold snapshot changed')
    with files[3].open('rb') as stream:
        delta = dict(dirty_blocks=[dict(index=i, sha256=evidence.digest(b))
                                  for i, b in evidence.delta_records(stream)])
    import gzip
    with gzip.open(files[1], 'rb') as stream:
        header = stream.read(1032)
    memory, snapshot_receipt = evidence.snapshot(files[1], header[520:].split(b'\0')[0].decode(),
        header[8:520].split(b'\0')[0].decode(), summary, delta)
    raw = args.raw.read_bytes()
    image = memory.data[0x80000:0x4080000]
    require(len(image) == RAM_BYTES, 'CX RAM length changed')
    source = ROOT/'src/app_probe/native_heap_probe.c'
    (out/source.name).write_bytes(source.read_bytes())
    elf_path = out/'caller.elf'
    command = [str(args.compiler.resolve()), '-std=c11', '-mcpu=arm926ej-s', '-marm', '-Os',
               '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-fno-unwind-tables',
               '-fno-asynchronous-unwind-tables', '-fno-tree-loop-distribute-patterns',
               '-Wall', '-Wextra', '-Werror', '-nostdlib',
               '-Wl,-Ttext=0x20000000,--entry=pn_native_heap_probe,--build-id=none',
               str(out/source.name), '-o', str(elf_path)]
    compiled = subprocess.run(command, capture_output=True, timeout=60)
    (out/'compile.stdout').write_bytes(compiled.stdout)
    (out/'compile.stderr').write_bytes(compiled.stderr)
    require(compiled.returncode == 0, 'caller build failed')
    elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    require(elf['e_machine'] == 'EM_ARM', 'wrong caller machine')
    symbols = {s.name: s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    machine = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    machine.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    machine.mem_map(BASE, RAM_BYTES)
    machine.mem_write(BASE, image)
    machine.mem_map(CALLER, 65536)
    machine.mem_map(STOP, 4096)
    caller_ranges = []
    for segment in elf.iter_segments():
        if segment['p_type'] == 'PT_LOAD' and segment['p_filesz']:
            address, data = segment['p_vaddr'], segment.data()
            require(CALLER <= address < address+len(data) < REPORT, 'caller overlaps report or stack')
            machine.mem_write(address, data)
            if segment['p_flags'] & 1:
                caller_ranges.append((address, address+len(data)))
    view = View(machine.mem_read)
    config = derive(raw, view)
    baseline = observe(view, config)
    default = next(x for x in baseline if x['address'] == config['default'])
    require(default['name'] == 'SYSMEM' and default['largest_free_payload'] > (32 << 20),
            'CX baseline has insufficient independently observed contiguous memory')
    counts, errors, events = Counter(), [], []
    executed = 0

    def code(cpu, pc, size, unused):
        nonlocal executed
        executed += 1
        try:
            require(pc not in FORBIDDEN, FORBIDDEN.get(pc, ''))
            if any(lo <= pc < hi for lo, hi in caller_ranges):
                if pc == symbols['pn_heap_observe']:
                    events.append(dict(stage=cpu.reg_read(ar.UC_ARM_REG_R0), pools=observe(view, config)))
                return
            require(BASE <= pc < pc+size <= BASE+len(raw), 'unclassified OS execution '+hex(pc))
            require(image[pc-BASE:pc-BASE+size] == raw[pc-BASE:pc-BASE+size] ==
                    bytes(cpu.mem_read(pc, size)), 'OS instruction changed '+hex(pc))
            counts[pc] += 1
        except (ValueError, uc.UcError) as error:
            errors.append(str(error))
            cpu.emu_stop()

    machine.hook_add(uc.UC_HOOK_CODE, code)
    preserved = [getattr(ar, 'UC_ARM_REG_R'+str(i)) for i in range(4, 12)]
    arguments = [getattr(ar, 'UC_ARM_REG_R'+str(i)) for i in range(4)]
    cases, started = [], time.monotonic()
    requests = [(0, 0), (1, 0)] + [(2, n << 20) for n in (1, 4, 16, 32)]
    requests.insert(2, (2, 524288))
    requests.append((3, default['largest_free_payload']+4))
    for mode, request in requests:
        values = [0]*11
        values[3] = request
        machine.mem_write(REPORT, struct.pack('<11I', *values))
        machine.reg_write(ar.UC_ARM_REG_CPSR, 0x13)
        machine.reg_write(ar.UC_ARM_REG_SP, STACK)
        machine.reg_write(ar.UC_ARM_REG_LR, STOP)
        for reg, val in zip(preserved, range(0xabb00000, 0xabb00008)):
            machine.reg_write(reg, val)
        for reg, val in zip(arguments, (REPORT, MALLOC, FREE, mode)):
            machine.reg_write(reg, val)
        before, event_start, error = executed, len(events), None
        try:
            machine.emu_start(symbols['pn_native_heap_probe'], STOP, count=10000000, timeout=10000000)
        except uc.UcError as exc:
            error = str(exc)
        values = struct.unpack('<11I', machine.mem_read(REPORT, 44))
        report = dict(zip(('magic', 'version', 'mode', 'request_bytes', 'failures', 'allocations',
                          'frees', 'live', 'alignment4_only', 'probe_pointer', 'returned'), values))
        returned = machine.reg_read(ar.UC_ARM_REG_PC) == STOP
        abi = returned and machine.reg_read(ar.UC_ARM_REG_SP) == STACK and all(
            machine.reg_read(r) == v for r, v in zip(preserved, range(0xabb00000, 0xabb00008)))
        abi = abi and machine.reg_read(ar.UC_ARM_REG_CPSR) & 0xff == 0x13
        after = observe(view, config)
        restored = after == baseline
        passed = returned and abi and restored and not errors and not error and values[0] == 0x504e4850
        passed = passed and values[1] == 1 and values[4] == values[7] == 0 and values[10] == 1
        passed = passed and machine.reg_read(ar.UC_ARM_REG_R0) == 0 and view.word(config['current_task_slot']) == 0
        cases.append(dict(mode=mode, passed=bool(passed), report=report, ABI_preserved=abi,
                          pools_restored=restored, instructions=executed-before, error=error,
                          crosses_CM32_end=bool(values[9] and values[9]+request > 0x12000000),
                          observations=events[event_start:]))
        if not passed:
            break
    unchanged = inputs == [pin(p) for p in files] + [pin(args.raw)]
    ranges = []
    for pc in sorted(counts):
        if ranges and ranges[-1][1] == pc:
            ranges[-1][1] += 4
        else:
            ranges.append([pc, pc+4])
    result = dict(schema='cx64-original-native-heap-component/1', passed=all(x['passed'] for x in cases)
                  and len(cases) == len(requests) and unchanged, inputs=inputs,
                  snapshot_structure=snapshot_receipt, input_bytes_unchanged=unchanged,
                  caller_source=pin(source), caller_elf=pin(elf_path), tool=pin(__file__),
                  compiler=pin(args.compiler), compile_argv=command, unicorn_version=uc.__version__,
                  helpers=[pin(ROOT/'tools'/n) for n in ('cx64_cold_evidence.py', 'cx64_public_abi.py',
                                                       'verify_cx64_original_baseline.py')],
                  platform='CX non-CAS', stock_OS='3.1.0.392', RAM_bytes=RAM_BYTES,
                  native_malloc=MALLOC, native_free=FREE, CX_instruction_derived_config=config,
                  baseline_pools=baseline, cases=cases, errors=errors,
                  native_instruction_hits={hex(k): v for k, v in sorted(counts.items())},
                  native_code_ranges=[dict(start=lo, bytes=hi-lo,
                    sha256=hashlib.sha256(raw[lo-BASE:hi-BASE]).hexdigest()) for lo, hi in ranges],
                  all_executed_OS_instructions_match_original=not errors,
                  allocator_service_replacements=0, scheduler_service_replacements=0,
                  original_task_state_modified_by_harness=False, original_result_modified=False,
                  original_model_segment_accepted=parent['model_segment_accepted'],
                  original_paired_state=parent['paired_state'], elapsed_seconds=time.monotonic()-started,
                  large_case_touch_policy='First and last 4096 bytes only; not a full-payload stress test.',
                  whole_OS_model_resume=False, ordinary_PRG_launch=False, OS64_runtime_qualified=False,
                  Ndless_installation_qualified=False, complete_SDK_compatibility=False,
                  NAND_access=False, physical_execution=False,
                  scope='Synthetic SVC-mode caller/stack on independent CX64 captured RAM. Original native allocator and protection services execute; no MMU, IRQ or concurrent scheduler execution.')
    (out/'RESULT.json').write_text(json.dumps(result, indent=2)+'\n')
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('cold', 'raw', 'compiler', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    a = p.parse_args()
    result = execute(a)
    print(json.dumps(dict(passed=result['passed'], cases=len(result['cases']), output=str(a.output))))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
