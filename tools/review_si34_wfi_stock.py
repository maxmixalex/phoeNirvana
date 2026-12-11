#!/usr/bin/env python3
"""Read emitted stock/WFI/reset snapshots; never alter or execute a guest."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from elftools.elf.elffile import ELFFile
from si34_lifecycle_stock import pin, save
from verify_si2_runtime_state import Snapshot

MISC = ('memctl_cx', 'gpio', 'timer', 'fastboot', 'watchdog', 'rtc',
        'pmu', 'timer_cx', 'hdq1w', 'led', 'adc')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def observe(path, sizes, keypad_layout, original_code, power_source=None):
    s = Snapshot(path, dict(nand=4232, arm=204, cpu_events=4))
    s.f.seek(s.layout['cpu_offset']); cpu = s.exact(204)
    events = struct.unpack('<I', s.exact(4))[0]
    s.f.seek(s.ram_offset); ram = s.f.read(32 << 20)
    assert len(ram) == 32 << 20
    sram = s.f.read(0x20000); assert len(sram) == 0x20000
    s.f.seek(s.memory_offset+(65 << 20))
    misc = {name: s.exact(sizes[name]) for name in MISC}
    keypad = s.exact(keypad_layout[0]); s.finish()
    words = struct.unpack('<51I', cpu)
    pc, ttbr = words[15], words[19]

    def physical(address, count):
        if 0x10000000 <= address <= 0x12000000-count:
            return ram[address-0x10000000:address-0x10000000+count]
        if 0xa4000000 <= address <= 0xa4020000-count:
            return sram[address-0xa4000000:address-0xa4000000+count]
        raise ValueError(f'unobserved physical region {address:x}')

    def u32(address):
        return struct.unpack('<I', physical(address, 4))[0]

    def pa(address):
        if not words[18] & 1:
            return address
        l1 = u32((ttbr & ~0x3fff)+4*(address >> 20))
        if l1 & 3 == 2:
            return (l1 & 0xfff00000) | (address & 0xfffff)
        assert l1 & 3 == 1
        l2a = (l1 & ~0x3ff)+4*((address >> 12) & 255)
        l2 = u32(l2a)
        if l2 & 3 == 1:
            assert all(u32((l2a & ~63)+i*4) == l2 for i in range(16))
            return (l2 & 0xffff0000) | (address & 0xffff)
        assert l2 & 3 in (2, 3)
        return (l2 & ~4095) | (address & 4095)

    def virtual(address, count):
        data = b''
        while count:
            n = min(count, 4096-(address & 4095))
            data += physical(pa(address), n); address += n; count -= n
        return data

    code_equal = {}
    callbacks = None; current = execute = task = None
    if words[18] & 1:
        for name, code in original_code.items():
            code_equal[name] = virtual(code['start'], code['bytes']).hex() == code['hex']
        callbacks = list(struct.unpack('<2I', virtual(0x10b35d54, 8)))
        current, execute = struct.unpack('<2I', virtual(0x10b89b34, 4)+virtual(0x10b89b3c, 4))
        if execute:
            raw_task = virtual(execute, 0x80)
            assert struct.unpack_from('<I', raw_task, 12)[0] == 0x5441534b
            saved_sp = struct.unpack_from('<I', raw_task, 0x2c)[0]
            stack = virtual(saved_sp, 192)
            task = dict(address=execute, raw_hex=raw_task.hex(), saved_SP=saved_sp,
                        name=raw_task[16:24].split(b'\0', 1)[0].decode('ascii'),
                        saved_stack_hex=stack.hex(),
                        saved_stack_words=list(struct.unpack('<48I', stack)))
    k = keypad_layout[1]
    active, enable = keypad[k+keypad_layout[4]], keypad[k+keypad_layout[5]]
    pmu = struct.unpack('<5I', misc['pmu'][:20])
    timer = [dict(zip(('load', 'value', 'prescale', 'control', 'interrupt', 'reload'),
                     struct.unpack_from('<IIBBBB', misc['timer_cx'], i*12))) for i in range(6)]
    opcode = None
    if pc:
        opcode = virtual(pc, 4).hex()
    backend = None
    if power_source is not None and words[18] & 1:
        source_slots = (0x100b6eac, 0x100b6dc8, 0x100b6f00,
                        0x100b6f0c, 0x100b6f2c, 0x100b6fa8)
        slots = struct.unpack('<6I', virtual(0x10b0c898, 24))
        start = 0x100b6db4
        base = slots[2] - (source_slots[2]-start)
        assert slots == tuple(base+x-start for x in source_slots)
        code = physical(base, len(power_source))
        assert code == power_source
        backend = dict(table=0x10b0c898, SRAM_base=base,
                       original_source_start=start, bytes=len(code), SHA256=sha(code),
                       original_bytes_equal=True,
                       slots=[dict(source=x, actual=y)for x,y in zip(source_slots,slots)])
    return dict(snapshot=pin(path), RAM_SHA256=sha(ram), SRAM_SHA256=sha(sram),
                CPU_hex=cpu.hex(), cpu_events=events, PC=pc, PC_opcode_hex=opcode,
                control=words[18], TTBR=ttbr, domain=words[20],
                actual_WFI_wait=bool(events & 16 and opcode == '900f07ee'),
                keypad=dict(hex=keypad.hex(), SHA256=sha(keypad), active=active, enable=enable,
                            enabled_pending=active & enable, keys=list(struct.unpack_from('<16H', keypad))),
                misc_SHA256={name: sha(value) for name, value in misc.items()},
                pmu=dict(zip(('clocks_load', 'wake_mask', 'disable', 'disable2', 'clocks'), pmu)),
                timers=timer, callbacks=callbacks, native_current=current, native_execute=execute,
                native_execute_TASK=task,
                power_backend=backend,
                original_code_equal=code_equal)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--workspace', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args(); base = a.workspace.resolve(); out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    repo = Path(__file__).resolve().parents[1]
    core = base/'work-power/wfi-build-r2/core-usb-pmu-pl022-v2'
    binary = base/'work-power/wfi-build-r2/headless-usb-pmu-pl022-v2/phoe-harness'
    with binary.open('rb') as f:
        symbols = ELFFile(f).get_section_by_name('.symtab')
        sizes = {name: symbols.get_symbol_by_name(name)[0]['st_size'] for name in MISC}
    assert list(sizes.values()) == [12,48,102,4096,12,8,24,72,1,20,120]
    layout_source = repo/'evidence/si34-reset-cpu-descriptor/20261209/keypad-observation/layout.cpp'
    command = ['g++', '-std=c++11', '-I'+str(core), str(layout_source), '-o', str(out/'layout')]
    subprocess.run(command, check=True, capture_output=True)
    keypad_layout = list(map(int, subprocess.check_output([out/'layout']).split()))
    assert keypad_layout == [124,48,0,4,9,10,44,48]
    original_report = repo/'evidence/si34-reset-cpu-irq/20261209/NATIVE-IRQ-R2.json'
    original_code = json.loads(original_report.read_text())['original_code']
    names = ('stock-cold-original-r1', 'stock-cold-corrected-r1', 'stock-wfi-key-wake-r1',
             'stock-cpu-idle-r1', 'stock-cpu-scan-r1', 'stock-off-on-r1')
    runs = {}
    for name in names:
        p = base/'work-power'/name; r = json.loads((p/'RESULT.json').read_text())
        assert r['clean'] and r['inputs_unchanged'] and r['NAND_audit_complete']
        state = observe(p/'final.snp', sizes, keypad_layout, original_code)
        assert all(state['original_code_equal'].values())
        runs[name] = dict(result=pin(p/'RESULT.json'), plan=pin(p/'PLAN.json'),
                          frame=pin(p/'frame.ppm'), paired_state=r['paired_state'],
                          summary=r['summary'], final=state, samples=[])
        for sample in sorted((p/'samples').glob('*.json')):
            runs[name]['samples'].append(dict(metadata=pin(sample), summary=json.loads(sample.read_text()),
                                             state=observe(sample.with_suffix('.snp'), sizes, keypad_layout, original_code)))
        if r.get('reset_phases'):
            phases = {}
            for phase in r['reset_phases']:
                v = phase['observation']; d = Path(phase['metadata']['path']).parent
                phases[v['phase']] = dict(metadata=phase['metadata'], observation=v,
                                         media=pin(d/v['raw_file']), state=observe(d/v['snapshot_file'], sizes, keypad_layout, original_code))
            before, after = phases['before-event'], phases['after-cpu-only']
            expected_cpu = bytearray(204); struct.pack_into('<I', expected_cpu, 64, 0xd3);struct.pack_into('<I', expected_cpu, 72, 0x50078)
            preserved = {k: before['state'][k] == after['state'][k]
                         for k in ('RAM_SHA256', 'SRAM_SHA256', 'keypad', 'misc_SHA256')}
            preserved['NAND'] = before['media']['sha256'] == after['media']['sha256']
            preserved['controller'] = before['observation']['nand_controller'] == after['observation']['nand_controller']
            preserved['scheduler_reset_count'] = before['observation']['scheduler_resets'] == after['observation']['scheduler_resets']
            preserved['machine_reset_count'] = before['observation']['machine_resets'] == after['observation']['machine_resets']
            assert all(preserved.values()) and after['state']['CPU_hex'] == expected_cpu.hex() and after['state']['cpu_events'] == 0
            runs[name].update(reset_phases=phases, reset_boundary_preserved=preserved,
                              exact_original_cpu_reset=True)
    old, new = runs[names[0]], runs[names[1]]
    stock_pending = runs['stock-cpu-scan-r1']; stock_idle = runs['stock-cpu-idle-r1']
    assert stock_pending['reset_phases']['before-event']['state']['keypad']['enabled_pending'] == 2
    assert stock_pending['final']['keypad']['enabled_pending'] == 2
    assert stock_pending['final']['callbacks'] == [0,0]
    task = stock_pending['final']['native_execute_TASK']
    frame = task['saved_stack_words']
    assert frame[0] == 1 and frame[1] == 0x20000013
    assert frame[16:18] == [0x10587fb0, 0x102dc7b4]
    assert frame[20:24] == [0x34, 0x10057a98, task['saved_SP']+0x9c, 0x105880f8]
    assert frame[29] == 0x10057d80
    assert stock_idle['reset_phases']['before-event']['state']['keypad']['enabled_pending'] == 0
    assert stock_idle['final']['callbacks'] == [0x10057a98,0x10056268]
    report = dict(schema='si34-actual-stock-WFI-reset-contrast/1', passed=True,
                  reviewer=pin(__file__), original_code_reference=pin(original_report),
                  actual_model=pin(binary), source_files=[pin(core/x)for x in ('emu.cpp','cpu.cpp','coproc.cpp','keypad.cpp','keypad.h','misc.c','misc.h','schedule.c','interrupt.c','mem.c')],
                  layout_command=command, layout_source=pin(layout_source), compiler_layout=keypad_layout,
                  ELF_misc_symbol_sizes=sizes, runs=runs,
                  cold_final_frame_equal=old['frame']['sha256'] == new['frame']['sha256'],
                  cold_final_NAND_equal=old['paired_state']['media']['sha256'] == new['paired_state']['media']['sha256'],
                  cold_excess_instruction_count_removed=old['summary']['instructions']-new['summary']['instructions'],
                  stock_only_pending_IRQ_failure_reproduced=True,
                  stock_saved_frame_confirms_IRQ_enabled_before_callback_install=True,
                  native_mechanism=json.loads(original_report.read_text())['native_mechanism'],
                  CPU_reset_pending_source_cleared=False, model_semantics_changed_by_this_followup=False,
                  deep_sleep_qualified=False, physical_execution=False,
                  limits=['Cold-frame/NAND equality is not whole mutable-state equivalence',
                          'CPU-only reset is an explicit model action, not measured physical Reset-button behavior',
                          'Ctrl+Home screen-off retains ordinary timer IRQs and clocks; no deep-sleep claim',
                          'Sampled RAM snapshots are observations, not proof of RAM self-refresh during an unentered deep state'])
    save(out/'REPORT.json', report)
    print(json.dumps({k: report[k] for k in ('passed','cold_final_frame_equal','cold_final_NAND_equal','cold_excess_instruction_count_removed','stock_only_pending_IRQ_failure_reproduced','deep_sleep_qualified')}))


if __name__ == '__main__':
    main()
