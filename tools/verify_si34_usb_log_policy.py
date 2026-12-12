#!/usr/bin/env python3
"""Execute exact USB log argument blocks and the native severity filter.

Component check only: formatter, mutex and scheduler callees are explicit
fixtures. No USB transfer, filesystem operation or whole-model pass is claimed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import io
from elftools.elf.elffile import ELFFile
import unicorn as uc
import unicorn.arm_const as ar
from si34_cm24_usb_log_policy import BASE, SITES, WRAPPER, apply_usb_log_policy

STOP, STACK, TABLE = 0x13000000, 0x11ff0000, 0x11459498
REGS = [getattr(ar, 'UC_ARM_REG_R%d' % n) for n in range(13)]
REGS += [ar.UC_ARM_REG_SP, ar.UC_ARM_REG_LR, ar.UC_ARM_REG_CPSR]


def cpu(data):
    machine = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    machine.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    machine.mem_map(BASE, 0x2000000)
    machine.mem_map(STOP, 4096)
    machine.mem_write(BASE, bytes(data))
    machine.reg_write(ar.UC_ARM_REG_CPSR, 0x60000013)
    for index, reg in enumerate(REGS[:13]):
        machine.reg_write(reg, 0x11e00000+index*0x1000)
    machine.reg_write(ar.UC_ARM_REG_SP, STACK)
    machine.reg_write(ar.UC_ARM_REG_LR, STOP)
    return machine


def argument_block(data, site):
    machine = cpu(data)
    writes = []
    machine.hook_add(uc.UC_HOOK_MEM_WRITE, lambda m, a, address, size, value, opaque:
                     writes.append((address, size, value)))
    machine.emu_start(site, WRAPPER, count=64, timeout=1000000)
    assert machine.reg_read(ar.UC_ARM_REG_PC) == WRAPPER
    return [machine.reg_read(r) for r in REGS], writes


def native_filter(data, wrapper_level):
    machine = cpu(data)
    initial = b''.join(struct.pack('<II', 0xffffff, 0xfffdcfeb) for _ in range(14))
    machine.mem_write(TABLE, initial)
    machine.mem_write(0x113d666c, struct.pack('<I', 1))
    machine.reg_write(ar.UC_ARM_REG_R0, 6)
    machine.reg_write(ar.UC_ARM_REG_R1, 2)
    machine.emu_start(0x100ad878, STOP, count=64, timeout=1000000)
    expected = bytearray(initial)
    struct.pack_into('<I', expected, 6*8+4, 0xfffdcfe9)
    assert machine.mem_read(TABLE, len(initial)) == expected
    accepted, native_level, fixtures = [], [], []

    def hook(m, pc, size, opaque):
        if pc in (0x10490be4, 0x10490b50, 0x104217f4, 0x10426238,
                  0x10429b58, 0x10429b90):
            fixtures.append(pc)
            # The original wrapper severity mapping and native producer filter
            # execute unchanged. These calls only provide scheduler/formatting
            # context, avoiding a claim about the full native runtime here.
            value = 0x114aec90 if pc == 0x10429b58 else 0
            m.reg_write(ar.UC_ARM_REG_R0, value)
            m.reg_write(ar.UC_ARM_REG_PC, m.reg_read(ar.UC_ARM_REG_LR))
        elif pc == 0x100aeadc:
            native_level.append(m.reg_read(ar.UC_ARM_REG_R3))
            assert m.reg_read(ar.UC_ARM_REG_R2) == 0x06000002
        elif pc == 0x100aeb7c:
            accepted.append(True)
            m.emu_stop()

    machine.hook_add(uc.UC_HOOK_CODE, hook)
    machine.reg_write(ar.UC_ARM_REG_R0, wrapper_level)
    machine.reg_write(ar.UC_ARM_REG_R2, 0x11e00000)
    machine.reg_write(ar.UC_ARM_REG_R3, 395)
    machine.reg_write(ar.UC_ARM_REG_SP, STACK)
    machine.reg_write(ar.UC_ARM_REG_LR, STOP)
    machine.emu_start(WRAPPER, STOP, count=300, timeout=1000000)
    assert machine.reg_read(ar.UC_ARM_REG_PC) == (0x100aeb7c if accepted else STOP)
    return dict(wrapper_level=wrapper_level, native_levels=native_level,
                reaches_original_log_allocation=bool(accepted), explicit_fixture_calls=fixtures)


def early_policy_wrapper(data, object_path):
    elf = ELFFile(io.BytesIO(object_path.read_bytes()))
    section = elf.get_section_by_name('.text.pnnest_cm24_log_levels')
    assert section and section['sh_flags'] == 6
    assert elf.get_section_by_name('.rel.text.pnnest_cm24_log_levels') is None
    code = section.data()
    assert len(code) <= 128 and len(code) % 4 == 0
    machine = cpu(data)
    entry = 0x11e00000
    machine.mem_write(entry, code)
    preserved = REGS[4:12]+[ar.UC_ARM_REG_SP]
    before = [machine.reg_read(r) for r in preserved]
    calls = []
    def hook(m, pc, size, opaque):
        if pc in (0x100ad8a8, 0x100ad878):
            calls.append(dict(entry=pc, r0=m.reg_read(ar.UC_ARM_REG_R0),
                              r1=m.reg_read(ar.UC_ARM_REG_R1)))
    machine.hook_add(uc.UC_HOOK_CODE, hook)
    machine.reg_write(ar.UC_ARM_REG_R0, 0xfffdcfeb)
    machine.emu_start(entry, STOP, count=100, timeout=1000000)
    assert machine.reg_read(ar.UC_ARM_REG_PC) == STOP
    assert [machine.reg_read(r) for r in preserved] == before
    assert len(calls) == 2 and calls[0]['entry'] == 0x100ad8a8
    assert calls[0]['r0'] == 0xfffdcfeb and calls[1] == dict(entry=0x100ad878, r0=6, r1=2)
    for index in range(14):
        actual = struct.unpack('<II', machine.mem_read(TABLE+index*8, 8))
        assert actual == (0, 0xfffdcfe9 if index == 6 else 0xfffdcfeb)
    return dict(object=str(object_path), object_sha256=hashlib.sha256(object_path.read_bytes()).hexdigest(),
                compiled_ARM_bytes=len(code), original_native_callees_executed=calls,
                no_external_fixtures=True, preserved_callee_saved_registers_and_SP=True,
                all_14_component_masks_verified=True, only_component6_bit2_disabled=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original-raw', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--log-policy-object', type=Path)
    args = parser.parse_args()
    original = args.original_raw.read_bytes()
    image = bytearray(original)
    receipt = apply_usb_log_policy(image, original)
    changed = [i for i, (a, b) in enumerate(zip(original, image)) if a != b]
    assert changed == sorted(site-BASE for site, *_ in SITES)
    blocks = []
    for site, call, old, digest, reason in SITES:
        before, original_writes = argument_block(original, site)
        after, patched_writes = argument_block(image, site)
        assert before[0] == old and after[0] == 3
        assert before[1:] == after[1:] and original_writes == patched_writes
        blocks.append(dict(address=site, wrapper_call=call,
                           only_R0_changed=True, stack_and_flag_side_effects_identical=True))
    filters = [native_filter(image, level) for level in (1, 2, 3)]
    assert [row['native_levels'] for row in filters] == [[1], [0x4000], [2]]
    assert [row['reaches_original_log_allocation'] for row in filters] == [True, True, False]
    wrapper = early_policy_wrapper(image, args.log_policy_object) if args.log_policy_object else None
    # All guards must reject before mutation, including a changed context and
    # reapplication. A foreign original cannot reach a patch loop.
    rejected = []
    for name, candidate, raw in (
        ('foreign raw', bytearray(original), original[:16]+b'x'+original[17:]),
        ('changed context', bytearray(original), original),
        ('already patched', bytearray(image), original),
    ):
        if name == 'changed context':
            candidate[SITES[-1][0]-BASE-4] ^= 1
        before = bytes(candidate)
        try:
            apply_usb_log_policy(candidate, raw)
        except ValueError:
            assert bytes(candidate) == before
            rejected.append(name)
        else:
            raise AssertionError('failed to reject '+name)
    result = dict(schema='si34-usb-lifecycle-log-policy-components/1', passed=True,
                  patch=receipt, argument_blocks=blocks, native_filter=filters,
                  early_compiled_policy_wrapper=wrapper,
                  changed_bytes=len(changed), negative_guards=rejected,
                  input=dict(path=str(args.original_raw), sha256=hashlib.sha256(original).hexdigest()),
                  ordinary_model_USB_test=False, physical_execution=False)
    with args.output.open('x') as output:
        json.dump(result, output, indent=2)
        output.write('\n')
    print(json.dumps(dict(output=str(args.output), blocks=len(blocks), changed_bytes=len(changed),
                          native_errors_and_warnings_retained=True, ordinary_USB_pass=False)))


if __name__ == '__main__':
    main()
