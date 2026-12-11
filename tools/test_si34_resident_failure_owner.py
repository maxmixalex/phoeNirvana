#!/usr/bin/env python3
"""Bounded ARM failure-owner observations from an accepted resident RAM copy.

Original3.1 resolver/release and resident locks execute actual instructions.
Failure injection and the public-flush return are explicit fixtures. No NAND,
controller, host-storage transport, or full model is available to this test.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
import unicorn as un
import unicorn.arm_const as ar


def pin(path):
    path = Path(path)
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def word(data, offset=0):
    return struct.unpack_from('<I', data, offset)[0]


def exercise(root, mode, service, candidate=None, corrected=False):
    runtime = json.loads((root / 'runtime.json').read_text())
    build = json.loads((root / 'build.json').read_text())
    original_result = json.loads((root / 'result.json').read_text())
    assert original_result['model_segment_accepted'] is True
    private = (root / 'private.bin').read_bytes()
    module = (root / 'module.bin').read_bytes()
    for name, data in [('resident.ram.bin', private), ('module.ram.bin', module)]:
        original = next(x for x in original_result['artifacts'] if Path(x['path']).name == name)
        assert len(data) == original['bytes'] and hashlib.sha256(data).hexdigest() == original['sha256']
    symbols = build['symbols']
    u = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    for row in runtime['physical_pages']:
        u.mem_map(row['va'], 4096)
        data = private[row['pa'] - runtime['reserved_start']:row['pa'] - runtime['reserved_start'] + 4096]
        assert len(data) == 4096
        if 'w' not in row['permissions']:
            assert hashlib.sha256(data).hexdigest() == row['sha256']
        u.mem_write(row['va'], data)
    u.mem_map(0x11538000, 0x4000)
    u.mem_write(0x11538000, module)
    if candidate:
        elf = ELFFile(io.BytesIO(candidate.read_bytes()))
        for segment in elf.iter_segments():
            if segment['p_type'] == 'PT_LOAD' and segment['p_memsz']:
                address, size = segment['p_vaddr'], segment['p_memsz']
                assert 0x11f00000 <= address < address + size <= 0x11f10000
                lo, end = address & ~4095, (address + size + 4095) & ~4095
                u.mem_map(lo, end - lo)
                u.mem_write(address, segment.data())
        entry = elf['e_entry']
        u.mem_write(symbols['pnr_physical31_flush_file'], struct.pack('<II', 0xe51ff004, entry))
    stop = 0x0fff0000
    u.mem_map(stop, 4096)
    def rd(address, count=1):
        return list(struct.unpack('<' + 'I' * count, u.mem_read(address, count * 4)))
    def wr(address, *values):
        u.mem_write(address, struct.pack('<' + 'I' * len(values), *values))
    def locks():
        rows = rd(symbols['locks'], 384)
        return [dict(slot=i, key=rows[i*3], count=rows[i*3+1], capacity=rows[i*3+2])
                for i in range(128) if rows[i*3]]
    before_locks = locks()
    before_heap = bytes(u.mem_read(symbols['heap'], 786432))
    before_stats = rd(symbols['pnr_stats'], 20)
    assert before_stats[0] == 1 and before_stats[1] == 1 and before_stats[2:4] == [0, 0]
    assert rd(symbols['pnr_physical31_stats'], 1) == [1]
    events, resolver, counters = [], {}, dict(instructions=0, public_flush=0, resolver=0, release=0,
                                               companion_lock_releases=0)
    current_fd = None
    pending = None
    def hook(uc, address, size, unused):
        nonlocal pending, current_fd
        counters['instructions'] += 1
        if address == symbols['pnr_physical31_flush_file']:
            current_fd = uc.reg_read(ar.UC_ARM_REG_R0)
        if pending is not None and address == pending['return']:
            rc = uc.reg_read(ar.UC_ARM_REG_R0)
            actual_file = rd(pending['file_out'])[0]
            actual_context = rd(pending['context_out'])[0]
            resolver.update(returncode=rc, actual_file=actual_file, actual_context=actual_context,
                            locks_after_resolve=locks())
            if rc == 0:
                if mode == 'invalid-file': wr(pending['file_out'], 0)
                elif mode == 'invalid-context': wr(pending['context_out'], 0)
                elif mode == 'fault-after-resolve': wr(symbols['pnr_stats'] + 12, 3)
                elif mode == 'policy-rejected':
                    uc.mem_write(actual_context + 12, struct.pack('<H', 0x1e7))
            pending = None
        if address == 0x1039a3c8:
            counters['resolver'] += 1
            pending = dict(return_=uc.reg_read(ar.UC_ARM_REG_LR))
            pending = {'return': pending['return_'], 'file_out': uc.reg_read(ar.UC_ARM_REG_R1),
                       'context_out': uc.reg_read(ar.UC_ARM_REG_R2)}
        if address == 0x103b29c8:
            counters['release'] += 1
            events.append(dict(kind='actual-original-context-release', context=uc.reg_read(ar.UC_ARM_REG_R0)))
        if address == symbols['pnr_lock_release'] and counters['release']:
            counters['companion_lock_releases'] += 1
            number = counters['companion_lock_releases']
            events.append(dict(kind='original-companion-lock-release', number=number,
                               key=uc.reg_read(ar.UC_ARM_REG_R0)))
            if (mode == 'release-first-fault' and number == 1 or
                    mode == 'release-second-fault' and number == 2):
                # Corrupt only this subordinate argument; the actual bounded
                # lock implementation diagnoses it and the native companion
                # executes its own failure/partial-release return path.
                events.append(dict(kind='injected-null-lock-release-argument', number=number))
                uc.reg_write(ar.UC_ARM_REG_R0, 0)
        if address == 0x10396060:
            counters['public_flush'] += 1
            # Explicit callback result: no original storage flush executes.
            uc.reg_write(ar.UC_ARM_REG_R0, 0xffffffb9 if mode == 'public-flush-error' else 0)
            uc.reg_write(ar.UC_ARM_REG_PC, uc.reg_read(ar.UC_ARM_REG_LR))
        if address == symbols['pnr_model_transport']:
            raise AssertionError('unexpected host storage transport')
    def memory(uc, access, address, size, value, unused):
        assert address < 0x80000000, 'MMIO is forbidden in this component fixture'
    u.hook_add(un.UC_HOOK_CODE, hook)
    u.hook_add(un.UC_HOOK_MEM_READ | un.UC_HOOK_MEM_WRITE, memory)
    def call(address, arg):
        u.reg_write(ar.UC_ARM_REG_CPSR, 0xd3)
        u.reg_write(ar.UC_ARM_REG_SP, 0x11100000)
        u.reg_write(ar.UC_ARM_REG_LR, stop)
        u.reg_write(ar.UC_ARM_REG_R0, arg)
        for i in range(4, 12):
            u.reg_write(getattr(ar, 'UC_ARM_REG_R' + str(i)), 0xabc00000 + i)
        u.emu_start(address, stop, count=500000)
        assert u.reg_read(ar.UC_ARM_REG_PC) == stop, 'bounded instruction return not reached'
        assert u.reg_read(ar.UC_ARM_REG_SP) == 0x11100000
        assert all(u.reg_read(getattr(ar, 'UC_ARM_REG_R' + str(i))) == 0xabc00000 + i for i in range(4, 12))
        return struct.unpack('<i', struct.pack('<I', u.reg_read(ar.UC_ARM_REG_R0)))[0]
    cfg = rd(symbols['pnr_configuration'], 14)
    request = cfg[12]
    sequence = before_stats[4]
    def operation(op):
        nonlocal sequence
        sequence += 1
        wr(request, cfg[0], cfg[1], op, cfg[5], 0, 0, 0, sequence, 0xdddddddd, 0xcccccccc)
        value = call(symbols['pnr_service_entry'], request)
        assert rd(request + 32, 2) == [value & 0xffffffff, 0]
        return value
    fd = 0xffff if mode == 'invalid-fd' else 0
    result = operation(3) if service else call(symbols['pnr_physical31_flush_file'], fd)
    after_locks = locks()
    differences = [dict(before=a, after=b) for a, b in zip(before_locks, after_locks) if a != b]
    after_heap = bytes(u.mem_read(symbols['heap'], 786432))
    heap_changes = [dict(address=symbols['heap'] + i,
                         before=word(before_heap, i), after=word(after_heap, i))
                    for i in range(0, len(before_heap), 4)
                    if before_heap[i:i+4] != after_heap[i:i+4]]
    def headers(data):
        offset, previous, rows = 0, 0xffffffff, []
        while offset < len(data):
            magic, size, used, back = struct.unpack_from('<4I', data, offset)
            assert magic == 0x314b4c42 and size >= 16 and size % 16 == 0
            assert used in (0, 1) and back == previous and offset + 16 + size <= len(data)
            rows.append((offset, size, used, back))
            previous, offset = offset, offset + 16 + size
        assert offset == len(data)
        return rows
    assert len(before_locks) == len(after_locks) and headers(before_heap) == headers(after_heap)
    expected_payload_changes = {row['before']['key'] - 4 for row in differences}
    if mode == 'policy-rejected':
        expected_payload_changes.add(resolver['actual_context'] + 12)
    assert {row['address'] for row in heap_changes} == expected_payload_changes, heap_changes
    assert rd(symbols['pnr_stats'], 20)[11:19] == before_stats[11:19]
    if mode == 'success':
        assert result == 0 and not differences and counters['public_flush'] == 1
    else:
        assert result == (-2 if service else -1)
        expected_locks = (1 if mode == 'release-second-fault' else
                          2 if mode in ('invalid-context', 'fault-after-resolve', 'release-first-fault') or
                          (not corrected and mode == 'invalid-file') else 0)
        assert len(differences) == expected_locks, differences
        assert all(x['before']['count'] == 1 and x['after']['count'] == 0 for x in differences)
        snapshot = bytes(u.mem_read(symbols['locks'], 1536))
        native_before = {k: v for k, v in counters.items() if k != 'instructions'}
        assert operation(5) == -3 and operation(4) == -3
        assert call(symbols['pnr_runtime_reset'], 0) == -3
        assert bytes(u.mem_read(symbols['locks'], 1536)) == snapshot
        assert {k: v for k, v in counters.items() if k != 'instructions'} == native_before
        assert call(symbols['pnr_physical31_flush_file'], fd) == -1
        assert {k: v for k, v in counters.items() if k != 'instructions'} == native_before
    physical = rd(symbols['pnr_physical31_stats'], 9)
    stats = rd(symbols['pnr_stats'], 20)
    lifecycle = rd(symbols['lifecycle'])[0]
    format3_state = rd(symbols['pnr_format3'] + build['format3_layout']['state_offset'])[0]
    if mode != 'success':
        expected_stage = {'invalid-fd': 42, 'policy-rejected': 45, 'invalid-file': 43,
                          'fault-after-resolve': 42, 'invalid-context': 43,
                          'public-flush-error': 46, 'release-first-fault': 44,
                          'release-second-fault': 44}[mode]
        assert physical[:2] == [3, expected_stage]
        assert stats[3] == (2 if mode.startswith('release-') else 3)
        if service:
            assert lifecycle == 4 and stats[:3] == [0, 1, 0] and format3_state == 5
    return dict(case=mode, through_resident_service=service, returncode=result,
        counters=counters, resolver=resolver, release_events=events, fd_actually_passed=current_fd,
        locks_different=differences, physical_state=physical,
        outer_lifecycle=lifecycle, resident_fault=stats[3],
        initialized=stats[0], mounted=stats[1], heap_live=stats[13], locks_live=stats[17],
        format3_state=format3_state,
        heap_allocation_headers_unchanged=True, heap_payload_word_changes=heap_changes,
        ABI_preserved=True, retry_INIT_SHUTDOWN_reset_refused=mode != 'success',
        original_resolver_executed=bool(counters['resolver']),
        original_companion_executed=bool(counters['release']), public_flush_is_explicit_stub=True,
        real_device_error_observed=False, physical_media_supplied=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--expect-cleanup', action='store_true')
    args = parser.parse_args()
    for entry in json.loads((args.inputs / 'INPUTS.json').read_text())['inputs'].values():
        actual = pin(args.inputs / entry.get('file', Path(entry['copy_path']).name))
        assert actual['bytes'] == entry['bytes'] and actual['sha256'] == entry['sha256'], actual
    rows = []
    for mode in ('success', 'invalid-fd', 'policy-rejected', 'invalid-file',
                 'fault-after-resolve', 'invalid-context', 'public-flush-error',
                 'release-first-fault', 'release-second-fault'):
        rows.append(exercise(args.inputs, mode, False, args.candidate, args.expect_cleanup))
    for mode in ('invalid-file', 'fault-after-resolve', 'invalid-context', 'public-flush-error',
                 'release-first-fault', 'release-second-fault'):
        rows.append(exercise(args.inputs, mode, True, args.candidate, args.expect_cleanup))
    report = dict(schema='si34-resident-failure-owner-ARM-observation/2',
        observation_completed=True, corrected_invalid_file_preflight_release=args.expect_cleanup, cases=rows,
        test=pin(__file__), inputs=pin(args.inputs / 'INPUTS.json'),
        candidate=pin(args.candidate) if args.candidate else None,
        full_native_flush_or_NAND_execution=False, full_model=False,
        full_instance_reset_or_reinitialization_qualified=False)
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(json.dumps(dict(output=str(args.output), cases=len(rows), corrected=args.expect_cleanup)))


if __name__ == '__main__':
    main()
