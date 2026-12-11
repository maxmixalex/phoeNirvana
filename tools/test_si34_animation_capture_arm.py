#!/usr/bin/env python3
"""Old/new compiled ARM capture against observed tables and explicit heap fixture.

Only CP15 reads are supplied at their instruction boundary. All capture and
guard instructions execute normally; this is not a malloc or whole-UI proof.
"""
import argparse
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6,
    UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
    UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR)
from verify_si2_runtime_state import Snapshot, pin, require, same_pin

REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
        UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
        UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_R12, UC_ARM_REG_SP,
        UC_ARM_REG_LR, UC_ARM_REG_PC]
BASE, LOAD, SP, OWNER, FRAME, STOP = 0x10000000, 0x114e56a4, 0x1800d800, 0x1800e000, 0x1800df00, 0x40000000
FIXTURE = dict(ram=32 << 20, scratch=0x11515c00, payload=0x11518428,
               payload_bytes=7173658, stack_top=0x1800e800, backup=0x11c00000)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ('observation', 'old-elf', 'new-elf', 'output'):
        p.add_argument('--'+key, type=Path, required=True)
    a = p.parse_args()
    report = json.loads(a.observation.read_text())
    snapshot_ref = next(x for x in report['inputs'].values() if x['path'].endswith('/final.snp'))
    snapshot_path = Path(snapshot_ref['path'])
    inputs = [a.observation, a.old_elf, a.new_elf, snapshot_path]
    before = {str(x.resolve()): pin(x) for x in inputs}
    require(same_pin(pin(snapshot_path), snapshot_ref), 'observed snapshot differs')
    s = Snapshot(snapshot_path, dict(nand=4232, arm=204, cpu_events=4))
    ttbr = report['CP15']['ttbr'] & ~0x3fff
    table = s.physical(ttbr, 16384)
    tables = {ttbr: table}
    # Only tables that the real guard can dereference are retained. The full
    # L1 remains available for its no-overlap scan of every table descriptor.
    spans = [(LOAD, 65536), (SP-8192, FIXTURE['stack_top']-(SP-8192)),
             (FIXTURE['scratch'], 10240), (FIXTURE['payload'], FIXTURE['payload_bytes']),
             (FIXTURE['backup'], 153600), (report['LCD']['upbase'], 153600),
             (0xc0000000, 64), (0x900d0000, 64)]
    for address, size in spans:
        for page in range(address & ~0xfffff, (address+size-1 & ~0xfffff)+1, 0x100000):
            d = struct.unpack_from('<I', table, 4*(page >> 20))[0]
            if d & 3 in (1, 3):
                base, count = (d & ~1023, 1024) if d & 3 == 1 else (d & ~4095, 4096)
                if base not in tables:
                    require(len(tables) < 32, 'bounded observed table count exceeded')
                    tables[base] = s.physical(base, count)
    s.finish()
    cp15 = {1: report['CP15']['control'], 2: report['CP15']['ttbr'], 3: report['CP15']['domains']}
    cases = []
    for name, path, expected in [('old', a.old_elf, 0), ('new', a.new_elf, 1)]:
        cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM); cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
        for address, count in [(BASE, 32 << 20), (0x18000000, 65536),
                               (0xc0000000, 4096), (0x900d0000, 4096), (STOP, 4096)]:
            cpu.mem_map(address, count)
        for address, data in tables.items(): cpu.mem_write(address, data)
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            symbols = {x.name: int(x['st_value']) for x in elf.get_section_by_name('.symtab').iter_symbols()}
            for segment in elf.iter_segments():
                if segment['p_type'] == 'PT_LOAD':
                    cpu.mem_write(LOAD+int(segment['p_vaddr']), segment.data())
        lcd = report['LCD']
        cpu.mem_write(0xc0000000, struct.pack('<7I', *lcd['timing'], lcd['upbase'], 0, lcd['control']))
        # Exact public C layout of pnla_host in these two compiled candidates:
        # 72B state, followed by six uint32_t host fields, same for both runs.
        cpu.mem_write(OWNER, b'\0'*72+struct.pack('<6I', *FIXTURE.values()))
        cpu.mem_write(FRAME, b'\xa5'*20)
        cpu.reg_write(UC_ARM_REG_CPSR, 0xd3)
        cpu.reg_write(UC_ARM_REG_SP, SP); cpu.reg_write(UC_ARM_REG_LR, STOP)
        cpu.reg_write(UC_ARM_REG_R0, OWNER); cpu.reg_write(UC_ARM_REG_R1, FRAME)
        for i, reg in enumerate(REGS[4:12]): cpu.reg_write(reg, 0xabcd0000+i)
        writes, reads, steps = [], [], [0]
        def code(uc, pc, size, unused):
            steps[0] += 1
            if pc == STOP: uc.emu_stop(); return
            word = struct.unpack('<I', uc.mem_read(pc, 4))[0]
            if word & 0xfff00fff == 0xee100f10:
                crn, rd = (word >> 16) & 15, (word >> 12) & 15
                require(crn in cp15 and rd < 15, 'unexpected CP15 read')
                reads.append(dict(pc=pc, instruction=word, crn=crn, value=cp15[crn]))
                uc.reg_write(REGS[rd], cp15[crn]); uc.reg_write(UC_ARM_REG_PC, pc+4)
        def write(uc, access, address, size, value, unused):
            require(SP-8192 <= address < address+size <= SP or
                    FRAME <= address < address+size <= FRAME+20,
                    'capture wrote outside stack/output fixture')
            writes.append(dict(address=address, bytes=size))
        cpu.hook_add(UC_HOOK_CODE, code); cpu.hook_add(UC_HOOK_MEM_WRITE, write)
        cpu.emu_start(LOAD+symbols['animation_capture'], STOP+4, count=2000000, timeout=10000000)
        result = cpu.reg_read(UC_ARM_REG_R0)
        require(cpu.reg_read(UC_ARM_REG_PC) == STOP and result == expected,
                name+' capture result differs: '+str(result))
        require(cpu.reg_read(UC_ARM_REG_SP) == SP and
                [cpu.reg_read(x) for x in REGS[4:12]] == list(range(0xabcd0000, 0xabcd0008)),
                'AAPCS preservation failed')
        frame = bytes(cpu.mem_read(FRAME, 20))
        require(frame == (b'\xa5'*20 if not expected else struct.pack('<5I', lcd['upbase'], 76800, 320, 0, lcd['control'])),
                'capture output contract differs')
        cases.append(dict(candidate=name, elf=pin(path), result=result, instructions=steps[0],
            CP15_read_boundaries=reads, AAPCS_preserved=True,
            stores_only_stack_and_output=True, stores=len(writes), frame_hex=frame.hex()))
    require(before == {str(x.resolve()): pin(x) for x in inputs}, 'component input changed')
    output = dict(schema='si34-actual-ARM-animation-capture-component/1', passed=True,
        inputs=before, fixture=FIXTURE, load_address=LOAD, stack_pointer=SP,
        observed_table_bytes={hex(k): len(v) for k, v in tables.items()}, cases=cases,
        inputs_unchanged=True, tool=pin(__file__), original_guest_executed=False,
        guard_function_returns_intercepted=False, CP15_reads_supplied_from_actual_snapshot=True,
        heap_and_stack_addresses_are_explicit_component_fixture=True,
        actual_malloc_or_ordinary_UI_proven=False)
    with a.output.open('x') as f: json.dump(output, f, indent=2); f.write('\n')
    print(json.dumps(dict(output=pin(a.output), cases=[{k:x[k] for k in ('candidate', 'result', 'instructions')} for x in cases])))


if __name__ == '__main__': main()
