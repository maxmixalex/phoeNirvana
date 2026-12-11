#!/usr/bin/env python3
"""Execute the compiled capacity binder against a full verified runtime image.

Also execute its actual original linked consumers' bounded configuration checks.
The consumer checks use flat private-VA aliases; they do not qualify MMU/cache,
ordinary startup, disk I/O, scheduler operation or physical hardware.
"""
import argparse
import gc
import hashlib
import io
import json
import resource
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'host'))
from phoeplatform.storage import pin, checked, verify_binding
from si34_capacity_family import runtime_layout
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_MEM_WRITE, UC_HOOK_CODE
from unicorn.arm_const import UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR
from elftools.elf.elffile import ELFFile

BASE, STOP, WORK = 0x10000000, 0x22000000, 0x30000000
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
SAVED = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
         UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11)


def machine(image):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    cpu.ctl_set_tcg_buffer_size(4 << 20)
    cpu.mem_map(BASE, 32 << 20)
    cpu.mem_write(BASE, image)
    cpu.mem_map(STOP, 4096)
    cpu.mem_map(WORK, 65536)
    return cpu


def call(cpu, pc, *arguments):
    cpu.reg_write(UC_ARM_REG_CPSR, 0xd3)
    cpu.reg_write(UC_ARM_REG_SP, WORK+0xff00)
    cpu.reg_write(UC_ARM_REG_LR, STOP)
    for index, register in enumerate(SAVED): cpu.reg_write(register, 0xabc00000+index)
    for register, value in zip(REGS, arguments): cpu.reg_write(register, value)
    cpu.emu_start(pc, STOP, count=1000000)
    if cpu.reg_read(UC_ARM_REG_PC) == STOP:
        assert cpu.reg_read(UC_ARM_REG_SP) == WORK+0xff00
        assert [cpu.reg_read(register) for register in SAVED] == list(range(0xabc00000, 0xabc00008))
    return cpu.reg_read(UC_ARM_REG_R0), cpu.reg_read(UC_ARM_REG_PC)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--binding', type=Path, action='append', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.absolute(); output.mkdir(exist_ok=False)
    description = runtime_layout(args.runtime)
    bindings = [verify_binding(path) for path in args.binding]
    bindings.sort(key=lambda row: row['storage']['sectors'])
    assert [row['storage']['sectors'] for row in bindings] == [8192, 16384, 24576, 32768]
    runtime = json.loads(args.runtime.read_text())
    image = checked(description['image']).read_bytes()
    layout = description['layout']
    raw_layout = struct.pack('<7I', layout['magic'], layout['version'], layout['image_bytes'],
                             *layout['sector_offsets'], layout['resident_identity_offset']) + bytes.fromhex(layout['template_identity_hex'])
    source = ROOT/'src/boot_storage/pn_capacity_bind.c'
    elf_path = output/'capacity-bind.elf'
    command = [str(args.compiler), '-std=c11', '-Os', '-mcpu=arm926ej-s', '-marm', '-ffreestanding',
               '-fno-builtin', '-fno-lto', '-nostdlib', '-Wall', '-Wextra', '-Werror',
               '-Wl,--build-id=none,-Ttext=0x21000000,-e,pncb_apply', str(source), '-o', str(elf_path)]
    build = subprocess.run(command, check=True, capture_output=True, text=True)
    elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbols = {item.name: item['st_value'] for item in elf.get_section_by_name('.symtab').iter_symbols()}
    outer = next(item for item in runtime['native_modules'] if item['id'] == 'native-outer-return-cm24-v1')
    gateway_elf = ELFFile(io.BytesIO(checked(runtime['elf']).read_bytes()))
    gateway_symbols = {item.name: item['st_value'] for item in gateway_elf.get_section_by_name('.symtab').iter_symbols()}
    assert all(runtime['symbols'][name] == gateway_symbols[name] for name in ('pnsi_sectors', 'pnsg_config', 'pnvb_init', 'pnsi_register_disk'))
    capsule = json.loads(checked(runtime['bound_capsule']).read_text())
    allowed = set()
    for offset, size in [(layout['resident_identity_offset'], 24), *[(at, 4) for at in layout['sector_offsets']]]:
        allowed.update(range(BASE+offset, BASE+offset+size))
    rows = []
    for binding in bindings:
        sectors = binding['storage']['sectors']
        cpu = machine(image)
        cpu.mem_map(0x20ff0000, 131072)
        for segment in elf.iter_segments():
            if segment['p_type'] == 'PT_LOAD': cpu.mem_write(segment['p_vaddr'], segment.data())
        identity = bytes.fromhex(binding['storage']['uuid'])
        assert len(identity) == 16
        identity += struct.pack('<4I', sectors, 22528+2048*sectors, 1, 0)
        cpu.mem_write(WORK, raw_layout); cpu.mem_write(WORK+0x100, identity)
        writes = []
        def observe(uc, access, address, size, value, unused):
            if BASE <= address < BASE+len(image): writes.append((address, size))
        write_hook = cpu.hook_add(UC_HOOK_MEM_WRITE, observe)
        result, pc = call(cpu, symbols['pncb_apply'], BASE, len(image), WORK, WORK+0x100)
        assert result == 0 and pc == STOP
        after = bytes(cpu.mem_read(BASE, len(image)))
        assert writes and all(set(range(address, address+size)) <= allowed for address, size in writes)
        expected = bytearray(image)
        at = layout['resident_identity_offset']; expected[at:at+24] = identity[:16]+struct.pack('<II', 1, sectors)
        for offset in layout['sector_offsets']: struct.pack_into('<I', expected, offset, sectors)
        assert after == expected
        cpu.hook_del(write_hook)
        del cpu
        gc.collect()
        # Actual linked outer checker returns true only when its loaded sector
        # datum agrees with the gateway. No native-return value is intercepted.
        outer_cpu = machine(after)
        rc, pc = call(outer_cpu, outer['symbols']['gateway_configuration'])
        assert rc == 1 and pc == STOP
        outer_cpu.mem_write(BASE+layout['sector_offsets'][1], struct.pack('<I', sectors-1))
        rc, pc = call(outer_cpu, outer['symbols']['gateway_configuration'])
        assert rc == 0 and pc == STOP
        del outer_cpu
        gc.collect()
        # Stop at the linked pnvb_init entry, recording the real argument from
        # pnsi_register_disk. No registration or I/O result is substituted.
        disk_cpu = machine(after); observed = []
        def boundary(uc, address, size, unused):
            observed.append(uc.reg_read(UC_ARM_REG_R3)); uc.emu_stop()
        disk_hook = disk_cpu.hook_add(UC_HOOK_CODE, boundary, begin=gateway_symbols['pnvb_init'], end=gateway_symbols['pnvb_init'])
        call(disk_cpu, gateway_symbols['pnsi_register_disk'], 0)
        assert observed == [sectors]
        disk_cpu.hook_del(disk_hook)
        del disk_cpu
        gc.collect()
        # Actual resident code in its initial COLD state: a valid in-range
        # request reaches STATE, while one beyond the bound rejects INVALID.
        results = []
        for lba, count in [(sectors-1, 1), (sectors, 1), (sectors-1, 2)]:
            resident_cpu = machine(after)
            for page in runtime['physical_pages']:
                if page['mapped']:
                    offset = page['pa']-BASE
                    resident_cpu.mem_write(page['va'], after[offset:offset+4096])
            request = runtime['symbols']['pnsg_request']
            resident_cpu.mem_write(request, struct.pack('<10I', 0x33524e50, 1, 1, 83, lba, count,
                                                       runtime['symbols']['pnsg_payload'], 1, 0, 0))
            rc, pc = call(resident_cpu, capsule['entry'], request)
            assert pc == STOP
            results.append(struct.unpack('<i', struct.pack('<I', rc))[0])
            del resident_cpu
            gc.collect()
        # stock_container.h: PNSC_INVALID=-1, PNSC_STATE=-3.
        assert results == [-3, -1, -1], results
        rows.append(dict(sectors=sectors, binder_return=0, exact_full_image_bytes=True,
                         native_image_write_bytes=sum(size for _, size in writes),
                         allowed_write_bytes=len(allowed), bound_image_sha256=hashlib.sha256(after).hexdigest(),
                         completed_calls_preserve_AAPCS_registers_and_stack=True,
                         original_disk_init_argument=observed[0], original_outer_agreement=1,
                         original_outer_disagreement=0, resident_cold_boundary_results=results))
    record = dict(schema='si34-native-capacity-bind-review/1', passed=True, runtime=pin(args.runtime),
                  image=description['image'], binder_source=pin(source), binder_elf=pin(elf_path), command=command,
                  layout=layout, bindings=[row['manifest'] for row in bindings], cases=rows,
                  test_source=pin(Path(__file__)),
                  host_peak_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                  host_emulators_released_between_cases=True,
                  source_runtime_unchanged=pin(checked(description['image'])) == description['image'],
                  consumer_execution='actual linked ARM code, flat private-VA aliases; no native result injection',
                  cache_MMU_transition_executed=False, filesystem_IO_executed=False,
                  ordinary_boot_qualified=False, physical_hardware=False)
    (output/'RESULT.json').write_text(json.dumps(record, indent=2)+'\n')
    print(json.dumps(record, indent=2))


if __name__ == '__main__': main()
