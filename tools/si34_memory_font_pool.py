#!/usr/bin/env python3
"""Test original Nucleus pool ownership for a conditional font-free extent.

This is an isolated component fixture: font lifetime/relocation is deliberately
not claimed. The candidate extent is overwritten only in a copied snapshot and
no font code is executed afterwards. Zero bytes are reclaimed in the product.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE, font_records, pin, require
from si34_memory_font_render import ENDPOINT_SHA
from si34_memory_pressure import pool_list
from verify_si2_runtime_state import Snapshot, observe_pools

POOL_BASE, POOL_END = 0x110C2000, 0x1130C000
CONTROL, STACK, STOP = 0x110C1000, 0x24000000, 0x25000000
CREATE, ALLOCATE, DEALLOCATE, FREE = 0x103A92B8, 0x103A9404, 0x103A8EEC, 0x104210E8


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('raw', 'snapshot', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    a = parser.parse_args()
    import unicorn as un
    from unicorn import arm_const as ar
    raw = a.raw.read_bytes()
    fonts = font_records(raw)
    require(fonts[0]['address'] < CONTROL < POOL_BASE < POOL_END <
        fonts[-1]['address'] + fonts[-1]['bytes'], 'fixture extent not entirely font data')
    source = pin(a.snapshot)
    require(source['sha256'] == ENDPOINT_SHA, 'exact accepted owner Home endpoint required')
    snap = Snapshot(a.snapshot, dict(nand=4232, arm=204, cpu_events=4))
    ram = b''.join(snap.physical(BASE + off, 65536) for off in range(0, 32 << 20, 65536))
    snap.finish()
    uc = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    uc.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    uc.mem_map(BASE, len(ram)); uc.mem_write(BASE, ram)
    uc.mem_map(STACK, 0x10000); uc.mem_map(STOP, 0x1000)
    registers = [getattr(ar, 'UC_ARM_REG_R' + str(i)) for i in range(12)]
    invalid, calls = [], []
    def bad(machine, access, address, size, value, ignored):
        invalid.append(dict(pc=machine.reg_read(ar.UC_ARM_REG_PC),
            access=access, address=address, bytes=size))
        return False
    uc.hook_add(un.UC_HOOK_MEM_INVALID, bad)
    class LiveRAM:
        def physical(self, address, size):
            require(BASE <= address < address + size <= BASE + len(ram), 'outside CM32')
            return bytes(uc.mem_read(address, size))
    live = LiveRAM()
    def word(address):
        return struct.unpack('<I', uc.mem_read(address, 4))[0]
    def pools():
        return [pool_list(live, p) for p in observe_pools(live)['pools']]
    def call(address, *args):
        sp = STACK + 0xff00
        uc.reg_write(ar.UC_ARM_REG_CPSR, 0x13)
        uc.reg_write(ar.UC_ARM_REG_SP, sp); uc.reg_write(ar.UC_ARM_REG_LR, STOP)
        for reg, value in zip(registers[4:], range(0xaca00004, 0xaca0000c)):
            uc.reg_write(reg, value)
        for i, value in enumerate(args):
            if i < 4: uc.reg_write(registers[i], value)
            else: uc.mem_write(sp + 4 * (i - 4), struct.pack('<I', value))
        uc.emu_start(address, STOP, count=1000000, timeout=5000000)
        require(uc.reg_read(ar.UC_ARM_REG_PC) == STOP, 'native call did not return')
        require(uc.reg_read(ar.UC_ARM_REG_SP) == sp and
            [uc.reg_read(r) for r in registers[4:]] == list(range(0xaca00004, 0xaca0000c)), 'native ABI')
        result = uc.reg_read(ar.UC_ARM_REG_R0)
        calls.append(dict(address=address, arguments=args, result=result))
        return result
    initial = pools()
    require(len(initial) == 7 and all(p['free_list_consistent'] for p in initial), 'baseline pools')
    uc.mem_write(CONTROL, bytes(4096))
    uc.mem_write(CONTROL + 128, b'PNFONT\0\0')
    # The contents of the released candidate extent are intentionally not used
    # after pool creation. This assumption is the unclosed integration gate.
    require(call(CREATE, CONTROL, CONTROL + 128, POOL_BASE, POOL_END - POOL_BASE, 16, 6) == 0,
        'original create memory pool')
    created = pools()
    require(len(created) == 8 and all(p['free_list_consistent'] for p in created), 'created pool list')
    new = next(p for p in created if p['descriptor']['name'] == 'PNFONT')
    require(new['validated_total_free_payload'] == POOL_END - POOL_BASE - 40, 'new free payload')
    sizes, pointers = (1, 4, 64, 131072, 2 << 20), []
    for i, size in enumerate(sizes):
        uc.mem_write(CONTROL + 256, bytes(4))
        require(call(ALLOCATE, CONTROL, CONTROL + 256, size, 0) == 0, 'native allocation')
        pointer = word(CONTROL + 256)
        require(POOL_BASE + 16 <= pointer < pointer + size <= POOL_END, 'allocation extent')
        require(not any(max(pointer, p) < min(pointer + size, p + n) for p, n, _ in pointers), 'allocation overlap')
        data = bytes(((i * 71 + j) & 255) for j in range(size))
        uc.mem_write(pointer, data)
        pointers.append((pointer, size, hashlib.sha256(data).hexdigest()))
    allocated = pools()
    require(all(p['free_list_consistent'] for p in allocated), 'allocated free-list')
    # An oversized non-suspending request must fail and leave free ownership intact.
    before_failure = next(p for p in allocated if p['descriptor']['name'] == 'PNFONT')
    failure = call(ALLOCATE, CONTROL, CONTROL + 256, POOL_END - POOL_BASE, 0)
    require(failure != 0, 'oversized native request unexpectedly succeeded')
    after_failure = next(p for p in pools() if p['descriptor']['name'] == 'PNFONT')
    require(before_failure == after_failure, 'allocation failure changed free-list')
    for pointer, size, digest in pointers:
        require(hashlib.sha256(uc.mem_read(pointer, size)).hexdigest() == digest, 'live allocation corruption')
    # Ordinary libc free must recognize the block-owner descriptor even when the
    # new pool is lower than the original first-free boundary. Also exercise the
    # direct native pool API, in mixed order, to check coalescing.
    for index in (1, 3, 0, 4, 2):
        pointer = pointers[index][0]
        result = call(FREE if index & 1 else DEALLOCATE, pointer)
        if not index & 1: require(result == 0, 'native deallocation')
        require(all(p['free_list_consistent'] for p in pools()), 'deallocation free-list')
    final = pools()
    restored = next(p for p in final if p['descriptor']['name'] == 'PNFONT')
    require(restored == new, 'new pool did not restore/coalesce exactly')
    def originals(rows):
        # The circular global list links necessarily change when adding a pool.
        # Compare ownership, free nodes and counters independently of those links.
        return {p['descriptor']['name']:(p['nodes'], p['validated_total_free_payload'],
            p['validated_largest_free_payload']) for p in rows if p['descriptor']['name'] != 'PNFONT'}
    require(originals(initial) == originals(final), 'original native pool ownership changed')
    require(not invalid and pin(a.snapshot) == source, 'invalid access or input changed')
    entry_pins = []
    for address, size in ((CREATE,332), (ALLOCATE,720), (DEALLOCATE,368), (FREE,56)):
        data = ram[address - BASE:address - BASE + size]
        require(data == raw[address - BASE:address - BASE + size], 'native entry changed from original CM24')
        entry_pins.append(dict(address=address, bytes=size, sha256=hashlib.sha256(data).hexdigest()))
    report = dict(schema='si34-conditional-font-native-pool-component/1', passed=True,
        raw=pin(a.raw), snapshot=source, snapshot_layout=snap.layout, tool=pin(__file__),
        original_entry_pins=entry_pins, calls=calls, initial_pools=initial,
        created_pool=new, allocated_pool=before_failure, final_pool=restored,
        allocated_blocks=[dict(address=p, bytes=n, sha256=s) for p,n,s in pointers],
        allocation_failure_status=failure, oversized_failure_preserved_free_list=True,
        original_seven_pools_free_ownership_unchanged=True,
        ordinary_libc_free_accepted_new_pool_blocks=True,
        native_pool_owned_and_allocated_bytes=sum(sizes),
        conditional_new_pool_free_payload_bytes=new['validated_total_free_payload'],
        conditional_largest_free_payload_bytes=new['validated_largest_free_payload'],
        invalid_memory_accesses=invalid, service_shims=False,
        fixture_assumption='This font extent has already been relocated and has no live consumers; NOT proven.',
        actual_font_relocation_or_lifetime_closure=False, full_guest_boot=False,
        runtime_modified=False, physical_hardware=False, native_allocator_reclaimed_bytes=0,
        old_font_bytes_overwritten_only_in_isolated_snapshot_copy=True)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    with a.output.open('x') as stream: stream.write(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k:report[k] for k in ('passed','native_pool_owned_and_allocated_bytes',
        'conditional_new_pool_free_payload_bytes','native_allocator_reclaimed_bytes')}))


if __name__ == '__main__':
    main()
