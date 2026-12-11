#!/usr/bin/env python3
"""Execute exact CM24 XML constructor/destructor failure control flow as ARM.

The allocation and free boundaries are explicit host fixtures. This proves
which partial objects the original instructions release, not that a native
allocator returned NULL or that a GUI recovered from actual memory pressure.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
import unicorn.arm_const as ar
from build_si34_save_publish import RAW_SHA, check, pin

BASE, STACK, SLOT, STOP = 0x10000000, 0x1800f000, 0x18000100, 0x20000000
ALLOC, FREE, CTOR, DTOR = 0x103292e0, 0x1032905c, 0x1019ea9c, 0x1019e964


def exercise(raw, fail_index):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    cpu.mem_map(BASE, 32 << 20)
    cpu.mem_write(BASE, raw)
    cpu.mem_map(0x18000000, 65536)
    cpu.mem_map(STOP, 4096)
    calls, live, releases = [], {}, []
    allocation_count, instructions = 0, 0

    def word(a):
        return struct.unpack('<I', cpu.mem_read(a, 4))[0]

    def hook(machine, pc, size, unused):
        nonlocal allocation_count, instructions
        instructions += 1
        if pc in (ALLOC, FREE):
            check(machine.reg_read(ar.UC_ARM_REG_SP) % 8 == 0, 'native boundary stack alignment')
            value = machine.reg_read(ar.UC_ARM_REG_R0)
            if pc == ALLOC:
                allocation_count += 1
                result = 0 if allocation_count == fail_index else 0x11900000+allocation_count*4096
                if result:
                    live[result] = value
                calls.append(dict(boundary='allocation-host-fixture', requested_bytes=value,
                                  returned=result, original_call_return=machine.reg_read(ar.UC_ARM_REG_LR)))
            else:
                check(value in live, 'original cleanup freed an unknown/already released object')
                releases.append(dict(address=value, bytes=live.pop(value)))
                result = 0
                calls.append(dict(boundary='free-host-fixture', argument=value,
                                  original_call_return=machine.reg_read(ar.UC_ARM_REG_LR)))
            machine.reg_write(ar.UC_ARM_REG_R0, result)
            machine.reg_write(ar.UC_ARM_REG_PC, machine.reg_read(ar.UC_ARM_REG_LR))
        else:
            check(BASE <= pc < pc+size <= BASE+len(raw), 'unexpected non-original code')
            check(bytes(machine.mem_read(pc, size)) == raw[pc-BASE:pc-BASE+size], 'original instruction changed')

    cpu.hook_add(UC_HOOK_CODE, hook)

    def call(entry, value=0):
        seeds = [0xabc00000+i for i in range(4, 12)]
        for i, v in zip(range(4, 12), seeds):
            cpu.reg_write(getattr(ar, 'UC_ARM_REG_R'+str(i)), v)
        cpu.reg_write(ar.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(ar.UC_ARM_REG_SP, STACK)
        cpu.reg_write(ar.UC_ARM_REG_LR, STOP)
        cpu.reg_write(ar.UC_ARM_REG_R0, value)
        cpu.emu_start(entry, STOP, count=100000)
        check(cpu.reg_read(ar.UC_ARM_REG_PC) == STOP and cpu.reg_read(ar.UC_ARM_REG_SP) == STACK,
              'native constructor/destructor did not return')
        check([cpu.reg_read(getattr(ar, 'UC_ARM_REG_R'+str(i))) for i in range(4, 12)] == seeds,
              'original constructor/destructor ABI changed')
        return cpu.reg_read(ar.UC_ARM_REG_R0)

    result = call(CTOR)
    constructor_live = dict(live)
    if fail_index:
        check(result == 0 and not live and len(releases) == fail_index-1,
              'partial XML allocation cleanup incomplete')
    else:
        check(result == 0x11902000 and len(live) == 3 and word(result+8) == 0x11903000 and
              word(result+12) == 0x11903000 and word(0x11903000) == 0x11901000,
              'actual constructor object chain differs')
        cpu.mem_write(SLOT, struct.pack('<I', result))
        call(DTOR, SLOT)
        check(not live and word(SLOT) == 0, 'original destructor did not release/clear the complete object')
    sizes = [row['requested_bytes'] for row in calls if row['boundary'] == 'allocation-host-fixture']
    check(sizes == [1024, 36, 64][:fail_index or 3], 'unexpected allocation sequence')
    return dict(failed_allocation_index=fail_index, constructor_result=result,
                allocations_after_constructor=constructor_live, releases=releases, boundaries=calls,
                live_allocations_after_cleanup=len(live), instructions=instructions, passed=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    source = pin(args.raw)
    raw = args.raw.read_bytes()
    check(source['sha256'] == RAW_SHA, 'exact original CM24 required')
    ranges = [('XML_constructor', CTOR, 0x1019eb30), ('XML_destructor', DTOR, CTOR),
              ('XML_flatten', 0x1019e51c, 0x1019e938),
              ('UI_allocation_wrapper', 0x10329064, 0x10329108),
              ('archive_destructor', 0x10361940, 0x10361984)]
    report = dict(schema='si34-original-XML-partial-cleanup-ARM-fixtures/1', original=source,
        cases=[exercise(raw, n) for n in (1, 2, 3, 0)],
        original_ranges=[dict(name=name, address=lo, bytes=hi-lo,
            sha256=hashlib.sha256(raw[lo-BASE:hi-BASE]).hexdigest()) for name, lo, hi in ranges],
        actual_original_constructor_destructor_memset_instructions_executed=True,
        native_malloc_and_free_are_explicit_host_substitutes=True,
        actual_native_allocator_NULL_observed=False, actual_GUI_OOM_recovery_proved=False,
        native_FILES_or_NAND_access=False, source_unchanged=pin(args.raw) == source,
        tool=pin(__file__))
    with args.output.open('x') as stream:
        stream.write(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(report=pin(args.output), cases=4, passed=True,
                          actual_native_allocator_NULL_observed=False)))


if __name__ == '__main__':
    main()
