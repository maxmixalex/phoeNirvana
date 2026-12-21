#!/usr/bin/env python3
"""Execute native/public SDK allocation on the strictly admitted source97 PN0306 heap.

Version 3 changes only endpoint admission to the explicit PN0306 v3 reader.
The allocator, native ABI, SDK dispatch and exact pool restoration checks remain
identical to the retained component; this is not an installed application.
The optional recovery exercise adds a real rejected contiguous allocation and
a smaller retry, then three bounded mixed-size cycles on the same copied heap.

This isolated ARM component retains the captured heap, scheduler state and
runtime instructions. It supplies a component stack and the explicit public
malloc/free SVC dispatcher, not a new installer or installed Ndless runtime.
No guest file, snapshot or source endpoint is changed or made resumable.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct

from read_si34_power_endpoint_v3 import read_endpoint, checked, require
from si34_lifecycle_stock import pin
from si34_memory_pressure import pool_list
from verify_si2_runtime_state import POOL_COUNT, POOL_HEAD

BASE, MALLOC, FREE = 0x10000000, 0x10421120, 0x104210e8
STACK, STOP = 0x24000000, 0x25000000
REQUESTS = (256 << 10, 512 << 10, 768 << 10, 1 << 20)
FORBIDDEN = {0x103a3704, 0x1042c340, 0x1042c090, 0x1042a014}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('result', 'runtime', 'sdk-elf', 'sdk-build', 'sdk-syscalls', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--exercise-recovery', action='store_true',
        help='run only real 2 MiB failure/256 KiB fallback and three same-heap mixed cycles')
    args = parser.parse_args()
    require(not args.output.exists(), 'new output required')
    inputs = [pin(getattr(args, name)) for name in ('result', 'runtime', 'sdk_elf', 'sdk_build', 'sdk_syscalls')]
    ram, unused_sram, provenance = read_endpoint(args.result)
    runtime = json.loads(args.runtime.read_text())
    image_pin = runtime['model_image']
    image = checked(image_pin).read_bytes()
    require(struct.unpack_from('<I', ram, 0x1042ae90 - BASE)[0] == runtime['reserved_end'],
            'actual runtime first-free mismatch')
    word = lambda address: struct.unpack_from('<I', ram, address - BASE)[0]
    require(word(0x1149a060) == word(0x1149a068) == 0,
            'actual idle native scheduler required; do not fabricate a task state')
    build = json.loads(args.sdk_build.read_text())
    same = lambda a, b: all(a[k] == b[k] for k in ('bytes', 'sha256'))
    require(build['build_completed'] and build['target'] == 'ndless-c' and
            any(same(pin(args.sdk_elf), x) for x in build['artifacts']) and
            any(same(pin(args.sdk_syscalls), x) for x in build['sdk_files_before']),
            'original SDK build identity required')
    header = args.sdk_syscalls.read_text()
    require('#define e_malloc 5' in header and '#define e_free 6' in header,
            'public malloc/free SVC identity differs')
    from elftools.elf.elffile import ELFFile
    import unicorn as un
    from unicorn import arm_const as ar
    sdk = ELFFile(io.BytesIO(args.sdk_elf.read_bytes()))
    symbols = {s.name: s['st_value'] for s in sdk.get_section_by_name('.symtab').iter_symbols()}
    segments = [s for s in sdk.iter_segments() if s['p_type'] == 'PT_LOAD' and s['p_memsz']]
    require(len(segments) == 1 and segments[0]['p_vaddr'] == 0 and segments[0]['p_memsz'] < 1 << 20,
            'bounded actual SDK ELF required')
    sdk_code, sdk_size = segments[0].data(), (segments[0]['p_memsz'] + 4095) & ~4095
    cases, executed, svc_calls = [], set(), []
    registers = [getattr(ar, 'UC_ARM_REG_R' + str(i)) for i in range(12)]

    class Memory:
        def __init__(self, machine): self.machine = machine
        def physical(self, address, size): return bytes(self.machine.mem_read(address, size))

    def pools(machine):
        word = lambda a: struct.unpack('<I', machine.mem_read(a, 4))[0]
        head, count = word(POOL_HEAD), word(POOL_COUNT)
        require(7 <= count <= 128, 'bounded native pool count')
        address, result, seen = head, {}, set()
        for _ in range(count):
            require(address not in seen, 'native pool cycle')
            seen.add(address)
            raw = bytes(machine.mem_read(address, 68))
            fields = struct.unpack('<17I', raw)
            require(fields[5] == 0x44594e41, 'native DYNA descriptor')
            name = raw[24:32].split(b'\0')[0].decode()
            observed = pool_list(Memory(machine), dict(address=hex(address), name=name,
                start=hex(fields[8]), bytes=fields[9], raw_hex=raw.hex()))
            require(observed['free_list_consistent'], 'native reciprocal free chain differs')
            result[name] = dict(free=observed['validated_total_free_payload'],
                largest=observed['validated_largest_free_payload'],
                extents=sorted((n['address'], n['end'], n['status'], n['payload_bytes']) for n in observed['nodes']))
            address = fields[1]
        require(address == head, 'complete native pool list required')
        return result

    if args.exercise_recovery:
        scenarios = [('failed-contiguous-then-fallback', ((2 << 20, False), (256 << 10, True))),
            ('three-mixed-size-cycles', tuple((size, True) for _ in range(3)
                for size in (256 << 10, 768 << 10, 512 << 10, 1 << 20)))]
    else:
        scenarios = [('independent-request', ((size, None),)) for size in REQUESTS]
    heap_instances = 0
    for api in ('native-libc', 'public-SDK-libsyscalls'):
        for scenario, requests in scenarios:
            heap_instances += 1
            machine = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
            machine.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
            regions = ((BASE, len(ram)), (STACK, 65536), (STOP, 4096), (0, sdk_size))
            handles, errors = [], []
            try:
                for address, size in regions: machine.mem_map(address, size)
                machine.mem_write(BASE, ram)
                machine.mem_write(0, sdk_code)
                def code(m, pc, size, _):
                    if 0 <= pc < pc + size <= len(sdk_code): expected = sdk_code[pc:pc + size]
                    elif BASE <= pc < pc + size <= BASE + len(image): expected = image[pc - BASE:pc - BASE + size]
                    else: expected = None
                    if pc in FORBIDDEN or expected is None or bytes(m.mem_read(pc, size)) != expected:
                        errors.append(dict(pc=pc, reason='code identity or forbidden scheduler path'))
                        m.emu_stop()
                    executed.add(pc)
                def invalid(m, access, address, size, value, _):
                    errors.append(dict(pc=m.reg_read(ar.UC_ARM_REG_PC), address=address, bytes=size))
                    return False
                def svc(m, interrupt, _):
                    resume = m.reg_read(ar.UC_ARM_REG_PC)
                    instruction = struct.unpack('<I', m.mem_read(resume - 4, 4))[0]
                    require(interrupt == 2 and instruction in (0xef000005, 0xef000006),
                            'only explicit public malloc/free SVC component dispatch')
                    target = MALLOC if instruction == 0xef000005 else FREE
                    svc_calls.append(dict(svc=instruction & 0xffffff, native_entry=target))
                    m.reg_write(ar.UC_ARM_REG_LR, resume)
                    m.reg_write(ar.UC_ARM_REG_PC, target)
                handles = [machine.hook_add(un.UC_HOOK_CODE, code),
                           machine.hook_add(un.UC_HOOK_MEM_INVALID, invalid),
                           machine.hook_add(un.UC_HOOK_INTR, svc)]
                def call(entry, value):
                    stack = STACK + 0xff00
                    machine.reg_write(ar.UC_ARM_REG_CPSR, 0x13)
                    machine.reg_write(ar.UC_ARM_REG_SP, stack)
                    machine.reg_write(ar.UC_ARM_REG_LR, STOP)
                    machine.reg_write(registers[0], value)
                    preserved = list(range(0xacc00004, 0xacc0000c))
                    for register, content in zip(registers[4:], preserved): machine.reg_write(register, content)
                    machine.emu_start(entry, STOP, count=3000000, timeout=10000000)
                    require(not errors and machine.reg_read(ar.UC_ARM_REG_PC) == STOP and
                            machine.reg_read(ar.UC_ARM_REG_SP) == stack and
                            machine.reg_read(ar.UC_ARM_REG_CPSR) & 0xff == 0x13 and
                            [machine.reg_read(r) for r in registers[4:]] == preserved,
                            'native/SDK instruction identity and ABI return: ' + repr(errors))
                    return machine.reg_read(registers[0])
                before = pools(machine)
                use_sdk = api.startswith('public')
                if scenario == 'failed-contiguous-then-fallback':
                    require(before['PSMEM']['largest'] < 2 << 20 < before['PSMEM']['free'],
                            '2 MiB must exceed actual contiguous extent but fit total PSMEM free bytes')
                for index, (requested, expected_success) in enumerate(requests):
                    pointer = call(symbols['malloc'] if use_sdk else MALLOC, requested)
                    if expected_success is not None:
                        require(bool(pointer) == expected_success,
                                'actual allocation outcome differs: ' + scenario + ':' + str(index))
                    owner, native_pointer, prefix = None, None, 0
                    if pointer:
                        prefix = machine.mem_read(pointer - 1, 1)[0] if use_sdk else 0
                        require(not use_sdk or 1 <= prefix <= 8 and pointer % 8 == 0, 'SDK aligned allocation prefix')
                        native_pointer = pointer - prefix
                        end, previous, status, owner = struct.unpack('<4I', machine.mem_read(native_pointer - 16, 16))
                        require(status == 0 and owner == 0x11482568 and end >= pointer + requested,
                                'actual PSMEM ownership and complete requested payload')
                        payload = bytes([0x67]) * requested
                        machine.mem_write(pointer, payload)
                        require(bytes(machine.mem_read(pointer, requested)) == payload, 'actual allocation payload')
                        call(symbols['free'] if use_sdk else FREE, pointer)
                    require(pools(machine) == before, 'every native pool extent must be restored')
                    cases.append(dict(api=api, requested_bytes=requested, success=bool(pointer),
                        scenario=scenario, copied_heap_instance=heap_instances, step_index=index,
                        cycle_index=index // 4 + 1 if scenario == 'three-mixed-size-cycles' else None,
                        expected_success=expected_success, same_heap_between_scenario_steps=True,
                        returned_pointer=pointer, native_pointer=native_pointer, SDK_alignment_prefix_bytes=prefix,
                        owner_descriptor=owner, PSMEM_before=before['PSMEM'],
                        every_original_pool_restored=True, actual_payload_written_and_read=bool(pointer)))
            finally:
                for handle in handles: machine.hook_del(handle)
                for address, size in reversed(regions): machine.mem_unmap(address, size)
                machine = None
    require(inputs == [pin(row['path']) for row in inputs] and pin(image_pin['path']) == image_pin,
            'original input changed')
    report = dict(schema=('si34-pn0306-native-SDK-allocation-component/4' if args.exercise_recovery
        else 'si34-pn0306-native-SDK-allocation-component/3'), passed=True,
        inputs=inputs, runtime_image=image_pin, endpoint=provenance, cases=cases,
        executed_instruction_addresses=sorted(executed), SDK_syscalls=svc_calls,
        actual_native_and_SDK_ARM_executed=True, actual_captured_heap=True,
        native_scheduler_state_fabricated=False, captured_runtime_code_replaced=False,
        supplied_component_stack=STACK, explicit_SVC_test_dispatch={'5': MALLOC, '6': FREE},
        exercise_recovery=args.exercise_recovery, copied_heap_instances=heap_instances,
        same_heap_mixed_cycles_per_API=3 if args.exercise_recovery else 0,
        contiguous_failure_and_fallback_per_API=1 if args.exercise_recovery else 0,
        sample_count_per_request_and_API=None if args.exercise_recovery else 1,
        statistical_success_rate_measured=False,
        live_task_contention_tested=False, Ndless_installed=False, ordinary_application_qualified=False,
        input_files_unchanged=True, physical_execution=False, tool=pin(__file__))
    with args.output.open('x') as f: json.dump(report, f, indent=2); f.write('\n')
    print(json.dumps(dict(output=pin(args.output), cases=len(cases),
                         successful=sum(row['success'] for row in cases))))


if __name__ == '__main__':
    main()
