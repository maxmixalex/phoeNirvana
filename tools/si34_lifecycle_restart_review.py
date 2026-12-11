#!/usr/bin/env python3
"""Read-only CLOSED/restart evidence and bounded original UI dispatch check.

No reset, shutdown, storage, firmware deployment, or full model is executed.
The ARM check constructs an event and stops BEFORE the common restart entry.
Two preliminary UI utility calls are explicit stubs, not a live UI session.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct


def pin(path):
    data = Path(path).read_bytes()
    return dict(path=str(Path(path).resolve()), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def dispatch_check(raw):
    import unicorn as un
    import unicorn.arm_const as ar
    u = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    u.mem_map(0x10000000, 32 * 1024 * 1024)
    u.mem_write(0x10000000, raw)
    event, stack = 0x11c00000, 0x11fff000
    u.mem_write(event + 4, b'\x20')
    u.mem_write(event + 0x14, struct.pack('<H', 0x1b6f))
    u.reg_write(ar.UC_ARM_REG_CPSR, 0xd3)
    u.reg_write(ar.UC_ARM_REG_SP, stack)
    u.reg_write(ar.UC_ARM_REG_R0, event)
    rows, reached = [], []
    instructions = 0
    def hook(uc, pc, size, unused):
        nonlocal instructions
        instructions += 1
        if pc == 0x100fbddc:
            reached.append(dict(pc=pc, r0_r3=[uc.reg_read(getattr(ar, 'UC_ARM_REG_R' + str(i))) for i in range(4)]))
            uc.emu_stop()
        elif pc in (0x104067b8, 0x103e053c):
            rows.append(dict(pc=pc, explicit_stub=True, result=0))
            uc.reg_write(ar.UC_ARM_REG_R0, 0)
            uc.reg_write(ar.UC_ARM_REG_PC, uc.reg_read(ar.UC_ARM_REG_LR))
        else:
            assert 0x103000c0 <= pc < 0x10300520, 'unexpected call outside bounded dispatcher'
    def memory(uc, access, address, size, value, unused):
        assert address < 0x80000000, 'MMIO forbidden'
        if access == un.UC_MEM_WRITE:
            assert stack - 128 <= address < stack, 'unexpected dispatcher write'
    u.hook_add(un.UC_HOOK_CODE, hook)
    u.hook_add(un.UC_HOOK_MEM_READ | un.UC_HOOK_MEM_WRITE, memory)
    u.emu_start(0x103000c0, 0xffffffff, count=2000)
    assert reached == [dict(pc=0x100fbddc, r0_r3=[0x10b83e3c, 0x401, 0, 0])]
    assert len(rows) == 2
    return dict(constructed_event=dict(type=0x20, subtype=0x1b6f), original_dispatcher=0x103000c0,
                instructions=instructions, preliminary_calls=rows, stop_before_restart=reached,
                restart_entry_executed=False, native_UI_session=False, menu_selection_qualified=False,
                storage_or_MMIO_executed=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cm24', required=True, type=Path)
    parser.add_argument('--source-root', required=True, type=Path)
    parser.add_argument('--close-run', required=True, type=Path, action='append')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    raw = args.cm24.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
    ranges = []
    for name, start, end in [('common restart and wrapper', 0x100fbddc, 0x100fbeb4),
                              ('UI dispatch restart case', 0x103004ac, 0x103004c8),
                              ('special key event producer', 0x1000eca8, 0x1000ece0),
                              ('Phoenix restart event producer', 0x1002c0f0, 0x1002c15c),
                              ('normal-path terminal helper', 0x10104ed0, 0x10104ee4),
                              ('watchdog terminal helper', 0x10339074, 0x103390d4)]:
        data = raw[start - 0x10000000:end - 0x10000000]
        ranges.append(dict(name=name, start=start, end_exclusive=end, sha256=hashlib.sha256(data).hexdigest(), bytes_hex=data.hex()))
    closed = []
    for directory in args.close_run:
        result = json.loads((directory / 'RESULT.json').read_text())
        stats = list(struct.unpack('<20I', (directory / 'stats.bin').read_bytes()))
        physical = list(struct.unpack('<9I', (directory / 'physical-stats.bin').read_bytes()))
        native = list(struct.unpack('<16I', (directory / 'report.bin').read_bytes()))
        assert stats == result['resident_stats_words'] and physical == result['physical_stats_words']
        assert native == result['native_report']
        assert native[:2] == [0x33545250, 2] and native[2:4] == [4, 0] and native[11] == 4
        assert stats[:4] == [0, 0, 0, 0] and physical[:2] == [1, 0]
        closed.append(dict(result=pin(directory / 'RESULT.json'), inputs=[pin(directory / p) for p in ('stats.bin', 'physical-stats.bin', 'report.bin')],
                           original_accepted_field=result['accepted'], original_completion_boolean=result['component_returned_nonzero'],
                           no_relabeling_of_prior_acceptance=True, native_report=native,
                           final_heap_live=stats[13], run_heap_peak=stats[14], final_heap_blocks=stats[15], final_locks_live=stats[17],
                           retained_physical_state=physical, full_post_close_RAM_not_recorded=True))
    relative = ['src/resident/resident31.c', 'src/resident/resident_format3.c',
                'src/resident/resident_physical31.c', 'src/stock_container/pnst_rel31_cycle.c',
                'src/si3_runtime/gateway.c', 'tools/publish_si3_resident_physical.py',
                'models/firebird/core-usb-pmu-pl022-v2/emu.cpp',
                'models/firebird/core-usb-pmu-pl022-v2/misc.c',
                'models/profiles/si34-reset/README.md', 'legacy/CM24/source/runtime/runtime_hooks.S']
    report = dict(schema='si34-closed-and-restart-readonly-review/1', source=pin(__file__), cm24=pin(args.cm24),
                  source_pins=[pin(args.source_root / p) for p in relative], original_ranges=ranges,
                  prior_closed_observations=closed, constructed_dispatch=dispatch_check(raw),
                  whole_capsule_reinitialize_allowed=False, new_exit_hook_implemented=False,
                  native_normal_restart_menu_qualified=False, native_save_before_restart_qualified=False,
                  native_Boot1_Boot2_takeover_qualified=False, new_full_model=False, physical_media_supplied=False,
                  conclusion='CLOSED retains native allocations/locks and physical handles; existing INIT/reset is terminal. A clean initial capsule requires complete pinned initial pages and external storage/controller ownership. Common restart entry also serves fault/update paths; dispatch reachability alone does not prove normal exit or save completion.')
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2); stream.write('\n')
    print(json.dumps(dict(output=str(args.output), constructed_dispatch_reached=True,
                          close_receipts=len(closed), full_exit_qualified=False)))


if __name__ == '__main__':
    main()
