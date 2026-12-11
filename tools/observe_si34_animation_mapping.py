#!/usr/bin/env python3
"""Bounded, read-only observation of an ordinary CM32 animation framebuffer.

Derive serialized LCD offsets from the model's source and ELF. This observes
an existing endpoint; it neither resumes a guest nor patches RAM or a snapshot.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

from elftools.elf.elffile import ELFFile
from verify_si2_runtime_state import Snapshot, pin, require, same_pin

MISC = ['memctl_cx', 'gpio', 'timer', 'fastboot', 'watchdog', 'rtc', 'pmu',
        'timer_cx', 'hdq1w', 'led', 'adc']
MEMORY_ORDER = ['misc', 'keypad', 'usb', 'lcd', 'des', 'sha256', 'serial',
                'interrupt', 'serial_cx', 'cx2', 'usb_cx2']
BASE, RAM_BYTES, FRAME_BYTES = 0x10000000, 32 << 20, 320 * 240 * 2


def body(source, name):
    return source.split('bool ' + name + '_suspend(emu_snapshot *snapshot)', 1)[1].split(
        'bool ' + name + '_resume', 1)[0]


def elf_symbols(path):
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        symbols = {s.name: s for s in elf.get_section_by_name('.symtab').iter_symbols()}
        return {name: int(s['st_size']) for name, s in symbols.items()}


def launcher_guard(path):
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        symbol = elf.get_section_by_name('.symtab').get_symbol_by_name('identity_span')[0]
        section = elf.get_section(symbol['st_shndx'])
        start, count = int(symbol['st_value']), int(symbol['st_size'])
        data = section.data()[start-int(section['sh_addr']):start-int(section['sh_addr'])+count]
        # Actual retained ARM compares the loaded L2 kind to 2 and otherwise
        # falls through to return0. Refuse a different implementation.
        pattern = struct.pack('<5I', 0xe2043003, 0xe3530002, 0x0004400a,
                              0x0affffe0, 0xe3a00000)
        require(data.count(pattern) == 1, 'retained small-page-only guard differs')
        return dict(symbol='identity_span', address=start, bytes=count,
                    sha256=hashlib.sha256(data).hexdigest(),
                    L2_guard_address=start+data.index(pattern),
                    L2_guard_instruction_hex=pattern.hex(),
                    accepted_L2_type=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('result', 'model-source', 'launcher-elf', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    args = parser.parse_args()
    result = json.loads(args.result.read_text())
    require(result['schema'] == 'si34-ordinary-lifecycle-segment/1' and
            result['accepted'] and result['clean'], 'ordinary segment not accepted')
    model = Path(result['inputs']['binary']['path'])
    snapshot_path = Path(result['paired_state']['snapshot']['path'])
    source = args.model_source.resolve()
    sources = [source / name for name in ('mem.c', 'mem.h', 'misc.c', 'keypad.cpp',
               'usb.c', 'lcd.c', 'lcd.h', 'cpu.h')]
    paths = [args.result.resolve(), model, snapshot_path, args.launcher_elf.resolve(), *sources]
    before = {str(path): pin(path) for path in paths}
    require(same_pin(before[str(model)], result['inputs']['binary']), 'model pin differs')
    require(same_pin(before[str(snapshot_path)], result['paired_state']['snapshot']),
            'snapshot pin differs')
    sizes = elf_symbols(model)
    require({x: sizes[x] for x in ('nand', 'arm', 'cpu_events')} ==
            dict(nand=4232, arm=204, cpu_events=4), 'unsupported model CPU/NAND ABI')
    memory = body((source/'mem.c').read_text(), 'memory')
    require(re.findall(r'&& (\w+)_suspend\(snapshot\)', memory) == MEMORY_ORDER,
            'model memory serialization order differs')
    require('snapshot_write(snapshot, mem_and_flags, MEM_MAXSIZE)' in memory and
            '#define MEM_MAXSIZE (65*1024*1024)' in (source/'mem.h').read_text(),
            'serialized memory blob differs')
    require(re.findall(r'snapshot_write\(snapshot, &(\w+), sizeof\(\1\)\)',
            body((source/'misc.c').read_text(), 'misc')) == MISC,
            'misc serialization order differs')
    for name, filename in [('keypad', 'keypad.cpp'), ('usb', 'usb.c'), ('lcd', 'lcd.c')]:
        require(re.findall(r'snapshot_write\(snapshot, &(\w+), sizeof\(\1\)\)',
                body((source/filename).read_text(), name)) == [name],
                name + ' serialization differs')
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    layout_source = out/'layout.cpp'
    fields = [('lcd_state', 'timing'), ('lcd_state', 'upbase'), ('lcd_state', 'framebuffer'),
              ('lcd_state', 'control'), ('arm_state', 'control'),
              ('arm_state', 'translation_table_base'), ('arm_state', 'domain_access_control')]
    expressions = ['sizeof(lcd_state)', 'sizeof(arm_state)'] + [
        'offsetof(' + t + ',' + f + ')' for t, f in fields]
    layout_source.write_text('#include <cstddef>\n#include <cstdio>\n#include "lcd.h"\n'
        '#include "cpu.h"\nint main(){printf("' + ' '.join(['%zu'] * len(expressions)) +
        '\\n",' + ','.join(expressions) + ');}\n')
    command = ['g++', '-std=c++11', '-I'+str(source), str(layout_source), '-o', str(out/'layout')]
    subprocess.run(command, check=True, capture_output=True, timeout=30)
    offsets = list(map(int, subprocess.check_output([str(out/'layout')], text=True).split()))
    require(offsets[:2] == [sizes['lcd'], sizes['arm']], 'compiled header/ELF sizes differ')
    s = Snapshot(snapshot_path, {x: sizes[x] for x in ('nand', 'arm', 'cpu_events')})
    s.f.seek(s.layout['cpu_offset']); cpu = s.exact(sizes['arm'])
    control, ttbr, domains = [struct.unpack_from('<I', cpu, offset)[0] for offset in offsets[-3:]]
    require(control == result['summary']['control'] and ttbr == result['summary']['ttbr'] and
            list(struct.unpack_from('<16I', cpu)) == result['summary']['registers'],
            'snapshot CPU differs from ordinary summary')
    lcd_offset = s.memory_offset + 65*1024*1024 + sum(sizes[x] for x in MISC+['keypad', 'usb'])
    s.f.seek(lcd_offset); lcd = s.exact(sizes['lcd'])
    timing = list(struct.unpack_from('<4I', lcd, offsets[2]))
    upbase, framebuffer, cfg = [struct.unpack_from('<I', lcd, o)[0] for o in offsets[3:6]]
    table = s.physical(ttbr & ~0x3fff, 16384)
    l1 = lambda address: struct.unpack_from('<I', table, 4*(address >> 20))[0]
    own = l1(ttbr)
    require(own & 3 == 2 and own & 0xfff00000 == ttbr & 0xfff00000,
            'L1 lacks the old guard identity mapping')
    require(BASE <= upbase < upbase + FRAME_BYTES <= BASE + RAM_BYTES,
            'LCD buffer outside physical RAM')
    l2_tables, rows = {}, []
    for address in range(upbase, upbase+FRAME_BYTES, 1024):
        d = l1(address); domain = (domains >> (2*((d >> 5) & 15))) & 3
        row = dict(address=address, l1=d, domain=domain)
        if d & 3 == 2:
            physical = (d & 0xfff00000) | (address & 0xfffff)
            ap, kind, old_supported = (d >> 10) & 3, 'section-1MiB', True
        else:
            require(d & 3 == 1, 'unknown L1 mapping')
            base = d & 0xfffffc00
            own = l1(base)
            require(own & 3 == 2 and own & 0xfff00000 == base & 0xfff00000,
                    'L2 lacks old guard identity mapping')
            if base not in l2_tables:
                require(len(l2_tables) < 4, 'too many framebuffer L2 tables')
                l2_tables[base] = s.physical(base, 1024)
            p = struct.unpack_from('<I', l2_tables[base], 4*((address >> 12) & 255))[0]
            row.update(l2_address=base+4*((address >> 12) & 255), l2=p)
            if p & 3 == 1:
                physical = (p & 0xffff0000) | (address & 0xffff)
                ap, kind, old_supported = (p >> (4+2*((address >> 14) & 3))) & 3, 'large-64KiB', False
            else:
                require(p & 3 == 2, 'unknown L2 mapping; tiny pages remain unsupported')
                physical = (p & 0xfffff000) | (address & 4095)
                ap, kind, old_supported = (p >> (4+2*((address >> 10) & 3))) & 3, 'small-4KiB', True
        row.update(physical=physical, mapping=kind, ap=ap, identity=physical == address,
                   privileged_writable=domain == 3 or (domain == 1 and ap != 0),
                   old_identity_span_supported=old_supported)
        rows.append(row)
    s.finish()
    after = {str(path): pin(path) for path in paths}
    require(before == after, 'an observation input changed')
    geometry = dict(width=(((timing[0] >> 2) & 63)+1)*16,
                    height=(timing[1] & 1023)+1, clocks_per_line=((timing[2] >> 16) & 1023)+1)
    old_failures = [row for row in rows if not row['old_identity_span_supported']]
    report = dict(schema='si34-readonly-animation-mapping-observation/1', inputs=before,
        snapshot_layout=s.layout, serialization_order=MEMORY_ORDER, misc_order=MISC,
        model_ELF_sizes={x: sizes[x] for x in MISC+['keypad', 'usb', 'lcd', 'arm', 'nand', 'cpu_events']},
        layout_compile_command=command, compiled_offsets=offsets, layout_source=pin(layout_source),
        layout_binary=pin(out/'layout'), lcd_serialized_offset=lcd_offset,
        LCD=dict(upbase=upbase, framebuffer=framebuffer, control=cfg, timing=timing, geometry=geometry,
                 control_guard_pass=(cfg & 0xebf) == 0x82d,
                 geometry_guard_pass=geometry == dict(width=320, height=240, clocks_per_line=320),
                 latched_frame_equals_upbase=framebuffer == upbase),
        CP15=dict(control=control, ttbr=ttbr, domains=domains), mappings=rows,
        old_launcher_guard=launcher_guard(args.launcher_elf),
        old_guard_would_reject_framebuffer=bool(old_failures),
        first_old_guard_failure=old_failures[0] if old_failures else None,
        framebuffer_entire_span_identity_writable=all(r['identity'] and r['privileged_writable'] for r in rows),
        inputs_unchanged=True, guest_executed=False, snapshot_or_RAM_mutated=False,
        limitation='Endpoint-only state. No instruction at animation_capture was observed in this tool; '
                   'backup allocation and all other capture ownership guards are not proven here.',
        tool=pin(__file__))
    (out/'RESULT.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(result=pin(out/'RESULT.json'), LCD=report['LCD'],
                         first_old_guard_failure=report['first_old_guard_failure'],
                         identity_writable=report['framebuffer_entire_span_identity_writable'])))


if __name__ == '__main__':
    main()
