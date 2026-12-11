#!/usr/bin/env python3
"""Execute selected CX REL read/seek/close invalid-handle paths on cold RAM.

No file is opened, no native table entry is forged, and no backend is supplied.
This verifies an ABI error path only, not successful reads or persistence.
"""
import argparse
from collections import Counter
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import time

import cx64_cold_evidence as e
import cx64_native_heap_component as heap
from cx64_stock_observer import observe_vfs
from stock31_abi import extract
from verify_cx64_original_baseline import pin, require


def execute(args):
    import unicorn as uc
    import unicorn.arm_const as ar
    from elftools.elf.elffile import ELFFile

    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    cold = args.cold.resolve(strict=True)
    paths = [cold/n for n in ('RESULT.json', 'final.snp', 'summary.json', 'media.delta')]
    paths += [args.raw, args.build]
    pins = [pin(p) for p in paths]
    require(pins[0]['sha256'] == heap.COLD and pins[1]['sha256'] == heap.SNAP,
            'wrong independent CX cold component endpoint')
    parent, summary = json.loads(paths[0].read_text()), json.loads(paths[2].read_text())
    require(parent['summary'] == summary and parent['clean_model_segment'] and parent['returncode'] == 0,
            'cold summary changed')
    with paths[3].open('rb') as f:
        delta = dict(dirty_blocks=[dict(index=i, sha256=e.digest(b)) for i, b in e.delta_records(f)])
    with gzip.open(paths[1], 'rb') as f:
        header = f.read(1032)
    original, snap = e.snapshot(paths[1], header[520:].split(b'\0')[0].decode(),
        header[8:520].split(b'\0')[0].decode(), summary, delta)
    raw = args.raw.read_bytes()
    descriptor = extract(args.raw, 'cx')
    build = json.loads(args.build.read_text())
    require(build['descriptor'] == descriptor, 'selected adapter is not derived from this CX image')
    for p in [build['elf'], *build['sources'], build['generated_header']]:
        require(pin(p['path']) == p, 'selected adapter build input changed')
    elf_path = Path(build['elf']['path'])
    image = original.data[0x80000:0x4080000]
    machine = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    machine.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    machine.mem_map(heap.BASE, heap.RAM_BYTES)
    machine.mem_write(heap.BASE, image)
    machine.mem_map(heap.CALLER, 65536)
    machine.mem_map(heap.STOP, 4096)
    elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbols = {s.name: s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    caller = []
    for segment in elf.iter_segments():
        if segment['p_type'] == 'PT_LOAD' and segment['p_filesz']:
            address, data = segment['p_vaddr'], segment.data()
            require(heap.CALLER <= address < address+len(data) < heap.REPORT, 'adapter outside test region')
            machine.mem_write(address, data)
            if segment['p_flags'] & 1:
                caller.append((address, address+len(data)))
    expected_identity = [descriptor['signature'], descriptor['product'], descriptor['RAM_bytes']]
    require(list(struct.unpack('<3I', machine.mem_read(symbols['pn_stock31_identity'], 12))) == expected_identity,
            'compiled target identity differs')
    expected_entries = [descriptor['functions'][n]['address'] for n in
                        ('mount', 'unmount', 'open', 'read', 'write', 'seek', 'close', 'flush')]
    require(list(struct.unpack('<8I', machine.mem_read(symbols['pn_stock31_entry_points'], 32))) == expected_entries,
            'compiled REL entry points differ')
    view = heap.View(machine.mem_read)
    config = heap.derive(raw, view)

    class Virtual:
        def virtual(self, address, size):
            require(original.translate(address) == address, 'component needs unsupported virtual mapping')
            return view.physical(address, size)

    before_vfs = observe_vfs(Virtual(), raw)
    require(before_vfs['REL_handles']['capacity'] < 32767 and
            before_vfs['REL_handles']['active_count'] == before_vfs['VFS_active_file_count'] == 0,
            'requires independent out-of-range handle and stopped empty tables')
    counts, writes, errors = Counter(), [], []

    def code(cpu, pc, size, unused):
        if any(a <= pc < b for a, b in caller):
            return
        try:
            require(pc not in heap.FORBIDDEN, heap.FORBIDDEN.get(pc, ''))
            require(heap.BASE <= pc < pc+size <= heap.BASE+len(raw), 'execution outside original CX raw')
            require(image[pc-heap.BASE:pc-heap.BASE+size] == raw[pc-heap.BASE:pc-heap.BASE+size]
                    == bytes(cpu.mem_read(pc, size)), 'modified CX OS instruction '+hex(pc))
            counts[pc] += 1
        except (ValueError, uc.UcError) as err:
            errors.append(str(err)); cpu.emu_stop()

    def write(cpu, access, address, size, value, unused):
        if heap.BASE <= address < heap.BASE+heap.RAM_BYTES:
            writes.append(dict(address=address, bytes=size, value=value,
                               PC=cpu.reg_read(ar.UC_ARM_REG_PC)))

    machine.hook_add(uc.UC_HOOK_CODE, code)
    machine.hook_add(uc.UC_HOOK_MEM_WRITE, write)
    preserved = [getattr(ar, 'UC_ARM_REG_R'+str(i)) for i in range(4, 12)]
    machine.reg_write(ar.UC_ARM_REG_CPSR, 0x13)
    machine.reg_write(ar.UC_ARM_REG_SP, heap.STACK)
    machine.reg_write(ar.UC_ARM_REG_LR, heap.STOP)
    for r, v in zip(preserved, range(0xabb00000, 0xabb00008)):
        machine.reg_write(r, v)
    for i, value in enumerate([heap.REPORT, *expected_identity]):
        machine.reg_write(getattr(ar, 'UC_ARM_REG_R'+str(i)), value)
    started, error = time.monotonic(), None
    try:
        machine.emu_start(symbols['pn_stock31_invalid_handle'], heap.STOP,
                          count=1000000, timeout=5000000)
    except uc.UcError as err:
        error = str(err)
    values = struct.unpack('<4I3i2I', machine.mem_read(heap.REPORT, 36))
    report = dict(zip(('magic', 'version', 'done', 'identity_match', 'read_result', 'seek_result',
                       'close_result', 'buffer_untouched', 'adapter_negatives'), values))
    returned = machine.reg_read(ar.UC_ARM_REG_PC) == heap.STOP
    abi = returned and machine.reg_read(ar.UC_ARM_REG_SP) == heap.STACK and all(
        machine.reg_read(r) == v for r, v in zip(preserved, range(0xabb00000, 0xabb00008)))
    abi = abi and machine.reg_read(ar.UC_ARM_REG_CPSR) & 0xff == 0x13
    vfs_unchanged = before_vfs == observe_vfs(Virtual(), raw)
    RAM_unchanged = image == bytes(machine.mem_read(heap.BASE, heap.RAM_BYTES))
    hits = {name: counts[address['address']] for name, address in descriptor['functions'].items()}
    expected_hits = {name: int(name in ('read', 'seek', 'close')) for name in descriptor['functions']}
    inputs_unchanged = pins == [pin(p) for p in paths]
    passed = returned and abi and not error and not errors and report['done'] == 1
    passed = passed and machine.reg_read(ar.UC_ARM_REG_R0) == 0 and vfs_unchanged and RAM_unchanged
    passed = passed and hits == expected_hits and inputs_unchanged
    result = dict(schema='cx64-native-REL-error-component/1', passed=bool(passed), inputs=pins,
                  snapshot_structure=snap, selected_build=pin(args.build), tool=pin(__file__),
                  helpers=[pin(Path(__file__).parent/n) for n in ('cx64_native_heap_component.py',
                    'cx64_cold_evidence.py', 'cx64_public_abi.py', 'cx64_stock_observer.py', 'stock31_abi.py')],
                  report=report, returned=returned, ABI_preserved=abi, error=error, errors=errors,
                  original_RAM_unchanged=RAM_unchanged, original_RAM_write_events=writes,
                  original_VFS_unchanged=vfs_unchanged, inputs_unchanged=inputs_unchanged,
                  original_REL_capacity=before_vfs['REL_handles']['capacity'], invalid_handle=32767,
                  exact_native_entry_hits=hits, native_instruction_hits={hex(k): v for k,v in sorted(counts.items())},
                  all_executed_OS_instructions_match_original=not errors,
                  allocator_or_scheduler_or_file_service_replacements=0,
                  synthetic_native_handle_or_task_created=False, elapsed_seconds=time.monotonic()-started,
                  file_opened=False, file_written=False, backend_supplied=False, NAND_access=False,
                  successful_file_read_or_reopen_qualified=False, physical_execution=False,
                  OS64_runtime_qualified=False, original_model_segment_accepted=parent['model_segment_accepted'],
                  scope='Selected CX adapter executes original REL invalid-handle read/seek/close only; full native error returns and no RAM or VFS changes. Synthetic caller and stack; no MMU/IRQ/concurrent scheduler.')
    (out/'RESULT.json').write_text(json.dumps(result, indent=2)+'\n')
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('cold', 'raw', 'build', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    a = p.parse_args()
    result = execute(a)
    print(json.dumps(dict(passed=result['passed'], report=result['report'], output=str(a.output))))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
