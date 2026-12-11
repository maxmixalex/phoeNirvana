#!/usr/bin/env python3
"""Run pinned original ARM power-query fragments with explicit register fixtures.

These are CPU controls, not a peripheral implementation or a whole Off run.
No native call is replaced: each bounded fragment starts after the caller's
identity dispatch, or before the native polling loop. Fixture register values
are declared inputs and are never admitted into an emulator snapshot.
"""
import argparse
import json
from pathlib import Path
import struct

from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_R0

from audit_si34_power_paths import CM24, STOCK31, code, pin, check

BASE = 0x10000000
STACK = 0x20000000
RETURN = 0x20001000
PMU = 0x900b0000
DMA = 0xbc000000
DDR_CXII = 0x90120000
RANGES = {
    'identity_query_dispatch': (0x100b3f8c, 0x100b3fe4),
    'Off_DMA_poll': (0x100b58f4, 0x100b5908),
}
DDR_RANGE = {'CXII_DDR_dependency': (0x10107198, 0x10107214)}


def machine(raw, address):
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    page = address & ~0xfff
    uc.mem_map(page, 4096)
    uc.mem_write(page, raw[page - BASE:page - BASE + 4096])
    uc.mem_map(STACK, 8192)
    uc.reg_write(UC_ARM_REG_SP, STACK + 2048)
    # Both selected query blocks finish with the native pop {r3,pc}.
    uc.mem_write(STACK + 2048, struct.pack('<II', 0, RETURN))
    return uc


def query(raw, branch, gate, status):
    # 0x10 identity uses its own register layout; the CM branch is the else.
    entry, mask, offset = ((0x100b3f9c, 0x100, 0x0c) if branch == 'identity-0x10'
                           else (0x100b3fb8, 0x08000000, 0x1c))
    uc = machine(raw, entry)
    for page in (PMU, DMA):
        uc.mem_map(page, 4096)
    uc.mem_write(PMU + 0x18, struct.pack('<I', gate))
    uc.mem_write(DMA + offset, struct.pack('<I', status))
    reads = []
    def read(uc, access, address, size, value, data):
        if address >= PMU:
            reads.append(dict(address=address, size=size))
    uc.hook_add(UC_HOOK_MEM_READ, read)
    uc.emu_start(entry, RETURN, count=32)
    check(uc.reg_read(UC_ARM_REG_PC) == RETURN, 'query fragment did not return')
    gated = bool(gate & mask)
    expected = 0 if gated else status if branch == 'identity-0x10' else status & 3
    expected_reads = [dict(address=PMU + 0x18, size=4)]
    if not gated:
        expected_reads.append(dict(address=DMA + offset, size=4))
    value = uc.reg_read(UC_ARM_REG_R0)
    check(value == expected and reads == expected_reads, 'native DMA query contract changed')
    return dict(kind='native-query-fragment', branch=branch, entry=entry,
                PMU_gate=gate, DMA_status=status, result=value, reads=reads, passed=True)


def poll(raw, values, expected_exit):
    entry, exit_pc = 0x100b58f4, 0x100b5904
    uc = machine(raw, entry)
    uc.mem_map(DMA, 4096)
    reads, pcs = [], []
    def read(uc, access, address, size, value, data):
        check(address == DMA + 0x1c and size == 4, 'unexpected DMA poll access')
        status = values[min(len(reads), len(values) - 1)]
        uc.mem_write(address, struct.pack('<I', status))
        reads.append(status)
    def step(uc, address, size, data):
        check(entry <= address <= exit_pc, 'poll escaped its original fragment')
        pcs.append(address)
    uc.hook_add(UC_HOOK_MEM_READ, read)
    uc.hook_add(UC_HOOK_CODE, step)
    uc.emu_start(entry, exit_pc, count=64)
    exited = uc.reg_read(UC_ARM_REG_PC) == exit_pc
    check(exited == expected_exit, 'native busy/idle poll behavior differs')
    if exited:
        first_clear = next(i for i, value in enumerate(values) if value & 3 == 0)
        check(reads == values[:first_clear + 1], 'poll dropped or added a register read')
    else:
        check(len(reads) > 1 and all(value & 3 for value in reads), 'busy poll did not stay busy')
    return dict(kind='native-Off-poll-fragment', input_status_sequence=values,
                observed_status_sequence=reads, exited=exited, final_PC=uc.reg_read(UC_ARM_REG_PC),
                instructions=len(pcs), WFI_executed=False, passed=True)


def ddr_fault(raw):
    uc = machine(raw, 0x10107198)
    # Mapping the CM DMA bank cannot satisfy the separate DDR dependency.
    uc.mem_map(DMA, 4096)
    faults = []
    try:
        uc.emu_start(0x10107198, 0x101071ac, count=8)
    except UcError as error:
        faults.append(str(error))
    check(faults and uc.reg_read(UC_ARM_REG_PC) == 0x101071a8,
          'CXII DDR read must fault with only CM DMA mapped')
    check(struct.unpack_from('<I', raw, 0x10107200 - BASE)[0] == DDR_CXII,
          'native DDR literal differs')
    return dict(kind='native-CXII-DDR-fragment', fault_PC=0x101071a8,
                required_address=DDR_CXII + 0x28, CM_DMA_mapped=True,
                error=faults[0], passed=True)


def run(stock_path, cm_path):
    check(pin(stock_path)['sha256'] == STOCK31, 'original CM3.1 raw differs')
    check(pin(cm_path)['sha256'] == CM24, 'CM24 raw differs')
    stock, cm = stock_path.read_bytes(), cm_path.read_bytes()
    check(struct.unpack_from('<I', stock, 0x100b3fe0 - BASE)[0] == PMU,
          'native PMU literal differs')
    cases = []
    statuses = [0, 1, 2, 3, 4, 0x80000000, 0xffffffff]
    for branch in ('identity-0x10', 'CM-else'):
        for gate in (0, 0x100, 0x08000000, 0x08000100):
            for status in statuses:
                cases.append(query(stock, branch, gate, status))
    for sequence in ([0], [4], [0x80000000], [1, 0], [2, 0], [3, 2, 1, 4],
                     [1], [2], [3], [0xffffffff]):
        cases.append(poll(stock, sequence, any(value & 3 == 0 for value in sequence)))
    cases.append(ddr_fault(cm))
    return dict(schema='si34-native-power-register-fragment-controls/1', passed=True,
        cases=len(cases), controls=cases, stock31=pin(stock_path), CM24=pin(cm_path),
        runner=pin(__file__), original_code=dict(stock31=code(stock, RANGES), CM24=code(cm, DDR_RANGE)),
        ARM_instructions_executed=True, fixture_MMIO_values=True,
        original_function_entry_executed=False, hardware_model_executed=False,
        snapshot_opened=False, NAND_opened=False, physical_hardware=False,
        model_admission_changed=False, deep_sleep_qualified=False,
        inference=dict(compatible_register_family='PL081/PL08x; CM part/revision not established',
            EnabledChannels_offset=0x1c, relevant_bits=3,
            primary_reference='https://documentation-service.arm.com/static/5e8e469788295d1e18d3ad72',
            reference_sections=['DDI0218E 3.3', 'DDI0218E 3.4.8', 'DDI0218E 3.4.19'],
            inferred_idle_state_from_legacy_snapshot=False),
        missing_before_model_admission=[
            'CM DMA part/revision or corroborating native channel programming/ID evidence',
            'Defined channel state at reset and exact serialized state or justified legacy migration',
            'Transfer/enable/completion/error behavior and channel state tests, not a constant idle read',
            'CM gated OTG physical clock-domain access remains an explicit unqualified hypothesis',
            'Stock Off through WFI and wake with RAM/clock restoration; then a separate 6.4 CM backend'])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--stock31', type=Path, required=True)
    p.add_argument('--cm24', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    r = run(a.stock31, a.cm24)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    with a.output.open('x') as f:
        f.write(json.dumps(r, indent=2) + '\n')
    print(json.dumps(dict(result=pin(a.output), cases=r['cases'], passed=True,
                          hardware_model_executed=False, deep_sleep_qualified=False)))


if __name__ == '__main__':
    main()
