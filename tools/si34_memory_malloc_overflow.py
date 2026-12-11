#!/usr/bin/env python3
"""Exercise real CM24 malloc/free and SDK malloc/free with an overflow pool.

Only the malloc's DMC_Allocate BL is patched in isolated copied RAM. SDK SVC 5/6
are dispatched to real original ARM malloc/free by an explicit test adapter;
there is no host allocation service or claim of an installed SDK/Ndless runtime.
The font-release precondition remains unproved, so product reclaimed bytes = 0.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess

from si34_memory_fontbanks import BASE, font_records, pin, require
from si34_memory_font_render import ENDPOINT_SHA
from si34_memory_font_pool import POOL_BASE, POOL_END, STACK, STOP
from si34_memory_pressure import pool_list
from verify_si2_runtime_state import Snapshot, observe_pools

ROOT = Path(__file__).resolve().parents[1]
CODE, MALLOC, FREE, CALLSITE = 0x110C1000, 0x10421120, 0x104210E8, 0x10421160


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('raw', 'snapshot', 'compiler', 'sdk-elf', 'sdk-syscalls', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    a = parser.parse_args()
    from elftools.elf.elffile import ELFFile
    import unicorn as un
    from unicorn import arm_const as ar
    font_records(a.raw.read_bytes())
    snapshot_pin = pin(a.snapshot)
    require(snapshot_pin['sha256'] == ENDPOINT_SHA, 'exact accepted Home endpoint required')
    source = ROOT / 'src/compat/cm24_memory_overflow.c'
    a.output.mkdir(parents=True, exist_ok=False)
    linker = a.output / 'overflow.ld'
    linker.write_text('ENTRY(pnmp_overflow_allocate)\nSECTIONS {\n'
        ' . = 0x110c1000; .text : { *(.text*) *(.rodata*) }\n'
        ' . = ALIGN(4); .data : { *(.data*) } .bss : { *(.bss*) *(COMMON) }\n'
        ' ASSERT(. <= 0x110c2000, "overflow module exceeds reserved page")\n}\n')
    elf_path = a.output / 'overflow.elf'
    command = [str(a.compiler), '-mcpu=arm926ej-s', '-marm', '-Os', '-ffreestanding',
        '-fno-builtin', '-fno-common', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
        '-fstack-usage', '-Wall', '-Wextra', '-Werror', '-nostdlib',
        '-Wl,-T,' + str(linker), '-Wl,--build-id=none', str(source), '-o', str(elf_path)]
    built = subprocess.run(command, capture_output=True, text=True)
    (a.output / 'build.log').write_text(built.stdout + built.stderr)
    require(built.returncode == 0, 'overflow component compilation')
    elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbols = {s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    sdk = ELFFile(io.BytesIO(a.sdk_elf.read_bytes()))
    sdk_symbols = {s.name:s['st_value'] for s in sdk.get_section_by_name('.symtab').iter_symbols()}
    require('#define e_malloc 5' in a.sdk_syscalls.read_text() and
        '#define e_free 6' in a.sdk_syscalls.read_text(), 'SDK syscall number binding')
    snap = Snapshot(a.snapshot, dict(nand=4232, arm=204, cpu_events=4))
    ram = b''.join(snap.physical(BASE + off, 65536) for off in range(0, 32 << 20, 65536)); snap.finish()
    uc = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM); uc.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    uc.mem_map(BASE, len(ram)); uc.mem_write(BASE, ram)
    uc.mem_map(STACK, 0x10000); uc.mem_map(STOP, 0x1000)
    for segment in elf.iter_segments():
        if segment['p_type'] != 'PT_LOAD' or not segment['p_memsz']: continue
        start, count = segment['p_vaddr'], segment['p_memsz']
        require(CODE <= start < start + count <= POOL_BASE, 'module leaves reserved page')
        uc.mem_write(start, bytes(count)); uc.mem_write(start, segment.data())
    sdk_segments = [s for s in sdk.iter_segments() if s['p_type'] == 'PT_LOAD' and s['p_memsz']]
    require(len(sdk_segments) == 1 and sdk_segments[0]['p_vaddr'] == 0 and
        sdk_segments[0]['p_memsz'] < 0x100000, 'bounded SDK fixture image')
    uc.mem_map(0, (sdk_segments[0]['p_memsz'] + 4095) & ~4095)
    uc.mem_write(0, sdk_segments[0].data())
    invalid, calls, syscalls = [], [], []
    regs = [getattr(ar, 'UC_ARM_REG_R' + str(i)) for i in range(12)]
    def bad(machine, access, address, size, value, ignored):
        invalid.append(dict(pc=machine.reg_read(ar.UC_ARM_REG_PC), access=access, address=address, bytes=size))
        return False
    uc.hook_add(un.UC_HOOK_MEM_INVALID, bad)
    def syscall(machine, interrupt, ignored):
        resume = machine.reg_read(ar.UC_ARM_REG_PC)
        word = struct.unpack('<I', machine.mem_read(resume - 4, 4))[0]
        require(interrupt == 2 and word in (0xef000005, 0xef000006), 'unexpected SDK interrupt')
        destination = MALLOC if word == 0xef000005 else FREE
        syscalls.append(dict(svc=word & 0xffffff, original_native_entry=destination))
        machine.reg_write(ar.UC_ARM_REG_LR, resume)
        machine.reg_write(ar.UC_ARM_REG_PC, destination)
    uc.hook_add(un.UC_HOOK_INTR, syscall)
    class Live:
        def physical(self, address, size):
            require(BASE <= address < address + size <= BASE + len(ram), 'outside CM32')
            return bytes(uc.mem_read(address, size))
    live = Live()
    def pool_state():
        rows = [pool_list(live, p) for p in observe_pools(live)['pools']]
        require(all(p['free_list_consistent'] for p in rows), 'native free-list corruption')
        return rows
    def ownership(rows):
        return {p['descriptor']['name']:(sorted(p['nodes'], key=lambda n:n['address']), p['validated_total_free_payload'],
            p['validated_largest_free_payload']) for p in rows}
    def word(address): return struct.unpack('<I', uc.mem_read(address, 4))[0]
    def call(address, *args):
        sp = STACK + 0xff00
        uc.reg_write(ar.UC_ARM_REG_CPSR, 0x13)
        uc.reg_write(ar.UC_ARM_REG_SP, sp); uc.reg_write(ar.UC_ARM_REG_LR, STOP)
        for r,v in zip(regs[4:], range(0xaca00004, 0xaca0000c)): uc.reg_write(r,v)
        for i,v in enumerate(args):
            if i < 4: uc.reg_write(regs[i], v)
            else: uc.mem_write(sp + 4*(i-4), struct.pack('<I',v))
        uc.emu_start(address, STOP, count=3000000, timeout=5000000)
        require(uc.reg_read(ar.UC_ARM_REG_PC) == STOP and uc.reg_read(ar.UC_ARM_REG_SP) == sp and
            [uc.reg_read(r) for r in regs[4:]] == list(range(0xaca00004,0xaca0000c)), 'return/ABI')
        result = uc.reg_read(ar.UC_ARM_REG_R0)
        calls.append(dict(address=address, args=args, result=result))
        return result
    original = pool_state()
    require(call(MALLOC, 2 << 20) == 0, 'baseline unexpectedly serves 2 MiB contiguous request')
    require(ownership(original) == ownership(pool_state()), 'baseline failed malloc altered pool ownership')
    require(call(symbols['pnmp_init'], POOL_BASE, POOL_END - POOL_BASE) == 0, 'pool initialization')
    initialized = pool_state()
    require(call(symbols['pnmp_init'], POOL_BASE, POOL_END - POOL_BASE) != 0, 'double install admitted')
    require(ownership(initialized) == ownership(pool_state()), 'double install changed pools')
    old_word = word(CALLSITE)
    require(old_word == struct.unpack_from('<I', a.raw.read_bytes(), CALLSITE - BASE)[0], 'malloc already patched')
    offset = symbols['pnmp_overflow_allocate'] - CALLSITE - 8
    require(offset % 4 == 0 and -(1 << 25) <= offset < (1 << 25), 'hook branch range')
    new_word = 0xeb000000 | ((offset >> 2) & 0xffffff)
    uc.mem_write(CALLSITE, struct.pack('<I',new_word))
    # Flush the translated original malloc block after modifying one instruction.
    uc.ctl_remove_cache(MALLOC, MALLOC + 0x84)
    outcomes = []
    for label, allocate, release in (('native-libc',MALLOC,FREE),
                                     ('exact-SDK-libsyscalls',sdk_symbols['malloc'],sdk_symbols['free'])):
        before = ownership(pool_state())
        small = call(allocate, 65536)
        require(small and not POOL_BASE <= small < POOL_END, 'default small-object preference changed')
        large = call(allocate, 2 << 20)
        require(POOL_BASE <= large < large + (2 << 20) <= POOL_END, 'ordinary malloc did not reach overflow pool')
        if label.startswith('exact'): require(large % 8 == 0 and small % 8 == 0, 'SDK alignment')
        pattern = bytes(range(256)) * 8192
        uc.mem_write(large, pattern)
        failed_before = ownership(pool_state())
        require(call(allocate, 3 << 20) == 0, 'both-pools exhaustion should return NULL')
        require(failed_before == ownership(pool_state()), 'both-pools failure changed ownership')
        require(bytes(uc.mem_read(large,len(pattern))) == pattern, 'failure corrupted live allocation')
        call(release,small); call(release,large)
        if before != ownership(pool_state()):
            (a.output / 'FAILURE.json').write_text(json.dumps(dict(api=label, before=before,
                after=ownership(pool_state()), calls=calls, sdk_syscalls=syscalls,
                scope='isolated copied RAM component; not runtime acceptance'),indent=2)+'\n')
        require(before == ownership(pool_state()), 'ordinary free did not restore all pool nodes/counters')
        outcomes.append(dict(api=label, small_pointer=small, large_pointer=large,
            large_request_bytes=2<<20, default_pool_preferred=True, eight_byte_aligned=large%8==0,
            both_pools_exhaustion_returned_NULL=True, live_bytes_preserved=True,
            exact_pool_ownership_restored=True))
    require(not invalid and snapshot_pin == pin(a.snapshot), 'invalid access or source changed')
    counters = {n:word(symbols['pnmp_' + n]) for n in
        ('default_successes','overflow_successes','overflow_failures')}
    require(counters['default_successes'] >= 2 and counters['overflow_successes'] == 2 and
        counters['overflow_failures'] == 2, 'retry accounting')
    report = dict(schema='si34-native-malloc-overflow-component/1', passed=True,
        raw=pin(a.raw), snapshot=snapshot_pin, snapshot_layout=snap.layout, tool=pin(__file__),
        source=pin(source), elf=pin(elf_path), linker=pin(linker), compiler=pin(a.compiler),
        compile_command=command, sdk_elf=pin(a.sdk_elf), sdk_syscalls=pin(a.sdk_syscalls),
        SDK_malloc_and_free_are_actual_libsyscalls_ARM=True,
        SDK_SVC_test_adapter={'5':hex(MALLOC),'6':hex(FREE)}, host_allocation_service=False,
        hook=dict(address=CALLSITE, original_instruction=hex(old_word), replacement_instruction=hex(new_word),
            destination=symbols['pnmp_overflow_allocate']),
        cases=outcomes, calls=calls, sdk_syscalls_executed=syscalls, counters=counters,
        baseline_original_malloc_2MiB_returned_NULL=True, original_pools=original,
        conditional_pools_after_register=initialized, final_pools=pool_state(),
        invalid_memory_accesses=invalid, original_malloc_and_free_bodies_executed=True,
        original_fixed_partition_path_preserved=True, retry_only_non_suspending_NU_NO_MEMORY=True,
        original_free_unmodified=True, static_font_lifetime_closure=False,
        fixture_assumption='Font extent no longer has live consumers; NOT proven.',
        full_guest_boot=False, runtime_modified=False, physical_hardware=False,
        native_allocator_reclaimed_bytes=0)
    (a.output / 'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=len(outcomes),counters=counters,
        native_allocator_reclaimed_bytes=0)))


if __name__ == '__main__': main()
