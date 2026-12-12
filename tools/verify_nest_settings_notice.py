#!/usr/bin/env python3
"""Reproduce acknowledged-status reopening using the compiled Nest entry.

Original modal, logger and namespace services are explicit ABI fixtures. The
ordinary F reproduction is separate evidence; this tool never starts a model
or qualifies files, durable transfer, power, or the original Settings UI.
"""
import argparse
import json
import struct
from pathlib import Path

from build_si34_nest import load_module
from si34_cm24_return import pin
from verify_nest_documents_order import BASE, STACK, STOP, home_notice_fixtures


def fixtures(path):
    import unicorn as uc
    import unicorn.arm_const as ar
    meta, blob, symbols = load_module(path)
    cases = []
    names = ('acknowledged', 'home_then_settings', 'fresh_result', 'new_after_home',
             'pending_cancel', 'pending_accept', 'pending_active', 'pending_lease',
             'pending_document')
    for name in names:
        u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        u.mem_map(BASE, 0x2000000)
        u.mem_map(0x18000000, 0x10000)
        u.mem_map(STOP, 4096)
        u.mem_write(meta['module_start'], blob)
        report = symbols['pnnest_native_cm24']
        events, bodies = [], []
        held = [0]

        def put(address, value):
            u.mem_write(address, struct.pack('<I', value & 0xffffffff))

        def word(address):
            return struct.unpack('<I', u.mem_read(address, 4))[0]

        def text(address):
            data = bytes(u.mem_read(address, 384))
            end = next(i for i in range(0, 384, 2) if data[i:i+2] == b'\0\0')
            return data[:end].decode('utf-16le')

        def ret(cpu, value=0):
            cpu.reg_write(ar.UC_ARM_REG_R0, value & 0xffffffff)
            cpu.reg_write(ar.UC_ARM_REG_PC, cpu.reg_read(ar.UC_ARM_REG_LR))

        put(report+4, 2)
        put(report+16, 1)  # Old, already acknowledged conflict remains in report.
        if name in ('home_then_settings', 'fresh_result', 'new_after_home'):
            put(report+44, 1)
        if name.startswith('pending_'):
            put(report+84, 1)
        if name == 'pending_active':
            put(report, 1)
        if name == 'pending_lease':
            put(symbols['active_lease'], 0x18000200)

        def hook(cpu, pc, width, unused):
            if pc == 0x1002e0a0:
                events.append('original_home')
                ret(cpu)
                return
            if pc == 0x100ad878:
                assert events[-1] == 'original_home'
                assert cpu.reg_read(ar.UC_ARM_REG_R0) == 6 and cpu.reg_read(ar.UC_ARM_REG_R1) == 2
                events.append('connector_info_off')
                ret(cpu)
                return
            if pc == 0x1004b704:
                ret(cpu, int(name == 'pending_document'))
                return
            if pc == 0x10061c3c:
                ret(cpu)
                return
            if pc == 0x10041044:
                assert not word(report) and not word(symbols['active_lease'])
                events.append('recovery_choice')
                ret(cpu, 0x13ef if name == 'pending_accept' else 0)
                return
            if pc == symbols['pnlog_cm24_pause']:
                events.append('pause')
                ret(cpu)
                return
            if pc == symbols['pnns_cm24_acquire']:
                events.append('acquire')
                held[0] = cpu.reg_read(ar.UC_ARM_REG_R0)
                put(held[0], 1)
                ret(cpu)
                return
            if pc == (symbols['run'] & ~1):
                assert name == 'pending_accept' and events[-3:] == ['recovery_choice', 'pause', 'acquire']
                assert cpu.reg_read(ar.UC_ARM_REG_R0) == held[0]
                assert cpu.reg_read(ar.UC_ARM_REG_R1) == word(symbols['recovery_request']) == 2
                events.append('explicit_transfer_fixture')
                put(report+44, 1)
                put(report+84, 0)
                ret(cpu)
                return
            if pc == symbols['pnns_cm24_release']:
                assert cpu.reg_read(ar.UC_ARM_REG_R0) == held[0]
                events.append('release')
                put(held[0], 0)
                ret(cpu)
                return
            if pc == symbols['pnlog_cm24_resume']:
                assert held[0] and not word(held[0])
                events.append('resume')
                ret(cpu)
                return
            if pc == 0x10041648:
                assert not word(report+44) and not word(report) and not word(symbols['active_lease'])
                events.append('status')
                bodies.append(text(cpu.reg_read(ar.UC_ARM_REG_R2)))
                ret(cpu)
                return
            assert pc != (symbols['storage_stop'] & ~1), 'unexpected terminal path'

        u.hook_add(uc.UC_HOOK_CODE, hook)

        def call(home=False):
            u.reg_write(ar.UC_ARM_REG_CPSR, 0x13)
            u.reg_write(ar.UC_ARM_REG_SP, STACK)
            u.reg_write(ar.UC_ARM_REG_LR, STOP)
            u.reg_write(ar.UC_ARM_REG_R0, 0)
            u.reg_write(ar.UC_ARM_REG_R1, 4)
            for i in range(4, 12):
                u.reg_write(getattr(ar, 'UC_ARM_REG_R'+str(i)), 0x5d000000+i)
            entry = symbols['pnnest_cm24_home_ready' if home else 'pnnest_native_entry']
            u.emu_start(entry, STOP, count=100000, timeout=3000000)
            assert u.reg_read(ar.UC_ARM_REG_PC) == STOP and u.reg_read(ar.UC_ARM_REG_SP) == STACK
            assert all(u.reg_read(getattr(ar, 'UC_ARM_REG_R'+str(i))) == 0x5d000000+i for i in range(4, 12))

        if name in ('home_then_settings', 'new_after_home'):
            call(home=True)
            assert len(bodies) == 1 and not word(report+44)
        if name == 'new_after_home':
            put(report+44, 1)  # Explicit new-result fixture, not a storage claim.
        call()
        # A second cancelled recovery request is a new intentional Settings
        # visit; suppress it here to test only already-acknowledged status.
        if name == 'pending_cancel':
            assert events == ['recovery_choice']
            put(report+84, 0)
        call()
        expected = 2 if name == 'new_after_home' else int(name in ('home_then_settings', 'fresh_result', 'pending_accept'))
        assert len(bodies) == expected, (name, events, len(bodies), expected)
        assert not word(report+44)
        if name == 'pending_accept':
            assert events == ['recovery_choice', 'pause', 'acquire', 'explicit_transfer_fixture', 'release', 'resume', 'status']
            assert not word(symbols['recovery_request'])
        elif name != 'pending_cancel':
            assert not any(e in events for e in ('pause', 'acquire', 'explicit_transfer_fixture'))
        cases.append(dict(name=name, events=events, status_count=len(bodies),
                          returned_ABI_preserved=True, passed=True))
    return dict(module=pin(path), cases=cases, passed=True,
                services_and_transfer_are_explicit_fixtures=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--module', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert not args.output.exists()
    result = dict(schema='nest-settings-notice-component/1', tool=pin(__file__),
                  settings=fixtures(args.module), home=home_notice_fixtures(args.module),
                  passed=True, whole_system_qualified=False, physical_execution=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print(json.dumps(dict(result=pin(args.output), settings_cases=9, home_cases=7, passed=True)))


if __name__ == '__main__':
    main()
