#!/usr/bin/env python3
"""Bounded ARM component checks of the actual paired Launcher SRAM ELF.

No standalone binder compilation, model resume, device access or filesystem I/O
is performed by guest code. Negative vectors are component input fixtures only.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import resource
import struct
import zlib

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
    UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
    UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_SP, UC_ARM_REG_LR,
    UC_ARM_REG_PC, UC_ARM_REG_CPSR, UC_ARM_REG_CP_REG)

BASE, SRAM, WORK, STOP = 0x10000000, 0xa4000000, 0x30000000, 0x22000000
SAVED = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
         UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11)
ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def pin(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def checked(row):
    check(pin(row['path']) == row, 'input identity differs: ' + row['path'])
    return Path(row['path'])


def changed_word(data, index, value):
    data = bytearray(data)
    struct.pack_into('<I', data, index * 4, value)
    return bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('build', 'family', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    check(not args.output.exists(), 'fresh output file required')
    source_pins = [pin(args.build), pin(args.family)]
    build, family = [json.loads(p.read_text()) for p in (args.build, args.family)]
    check(build['runtime'] == family['runtime'], 'paired runtime differs')
    runtime = json.loads(checked(build['runtime']).read_text())
    source_pins.append(build['runtime'])
    from si34_capacity_family import verify as verify_family
    check(verify_family(args.family) == family, 'full current family pairing differs')
    browser = runtime['resident_reservation_kib'] == 1868
    check(runtime['nest_gateway'] is True and
          runtime['reserved_end'] == (0x1170f000 if browser else 0x1170b000),
          'exact fixed Nest/browser runtime required')
    artifacts = {Path(x['path']).name: x for x in build['artifacts']}
    elf_pin, binary_pin = [artifacts[x] for x in ('compressed-sram.elf', 'compressed-sram.bin')]
    elf = ELFFile(io.BytesIO(checked(elf_pin).read_bytes()))
    blob = checked(binary_pin).read_bytes()
    symbols = {s.name: s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    source_pins += [elf_pin, binary_pin]
    binder_sources = [x for x in build['sources'].values()
                      if Path(x['path']).name in ('pn_capacity_bind.c', 'pn_capacity_bind.h', 'pn_capacity_sram.c')]
    check(len(binder_sources) == 3, 'actual binder source closure required')
    for row in binder_sources:
        checked(row)
    source_pins += binder_sources
    image_pin = family['image']
    check(runtime['model_image'] == image_pin, 'actual image differs')
    original = checked(image_pin).read_bytes()
    source_pins.append(image_pin)
    normalized = family['normalized_common_payload']
    check(all(normalized[k] == build['expected_payload'][k]
              for k in ('bytes', 'sha256', 'crc32', 'modification')),
          'actual paired PNCZ expectation differs')
    modification = normalized['modification']
    check(modification == dict(address=0x11536ee0, bytes=32, replacement='all zero'),
          'unexpected normalization')
    image = bytearray(original)
    at = modification['address'] - BASE
    image[at:at+32] = bytes(32)
    image = bytes(image)
    check(len(image) == normalized['bytes'] and hashlib.sha256(image).hexdigest() == normalized['sha256']
          and zlib.crc32(image) == normalized['crc32'], 'actual decompressed payload identity differs')
    layout = family['layout']
    raw_layout = struct.pack('<7I', layout['magic'], layout['version'], layout['image_bytes'],
                             *layout['sector_offsets'], layout['resident_identity_offset'])
    raw_layout += bytes.fromhex(layout['template_identity_hex'])
    check(len(raw_layout) == 52 and 0x1706000 <= layout['resident_identity_offset'] <= 0x170b000-24,
          'actual verified split-bank identity required')
    check(layout['sector_offsets'] == [0x1538d48, 0x1538d60, 0x16c3b74], 'actual scalar pins differ')
    capacities = family['capacities']
    check([x['storage']['sectors'] for x in capacities] == [8192, 16384, 24576, 32768],
          'four fixed capacities required')
    identities = []
    for row in capacities:
        manifest = json.loads(checked(row['binding']).read_text())
        check(manifest['storage'] == row['storage'], 'family member storage differs')
        source_pins.append(row['binding'])
        storage = row['storage']
        identities.append(bytes.fromhex(storage['uuid']) + struct.pack('<4I', storage['sectors'],
            storage['file_bytes'], storage['transaction_protocol'], 0))

    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_926)
    cpu.ctl_set_tcg_buffer_size(4 << 20)
    for address, size in ((BASE, 32 << 20), (SRAM, 0x20000), (WORK, 4096), (STOP, 4096)):
        cpu.mem_map(address, size)
    for segment in elf.iter_segments():
        if segment['p_type'] == 'PT_LOAD':
            check(SRAM <= segment['p_vaddr'] <= SRAM+0x20000-segment['p_memsz'], 'SRAM segment bounds')
            cpu.mem_write(segment['p_vaddr'], segment.data())
    check(bytes(cpu.mem_read(SRAM, len(blob))) == blob, 'actual ELF and SRAM binary differ')
    check(bytes(cpu.mem_read(symbols['pncb_expected_layout'], 52)) == raw_layout,
          'actual linked layout differs from family')
    selected = [identity for row, identity in zip(capacities, identities)
                if row['binding'] == build['capacity_binding']]
    check(len(selected) == 1, 'one exact linked capacity member required')
    paired_identity = selected[0]
    check(bytes(cpu.mem_read(symbols['pn_resource_sha'], 32)) == paired_identity,
          'paired SRAM wrapper identity differs')
    stack_top = build['sram']['stack_top'] - 0x100
    stack_bottom = build['sram']['stack_bottom']
    writes = []

    def observe(unused_cpu, access, address, size, value, unused):
        writes.append((address, size))

    cpu.hook_add(UC_HOOK_MEM_WRITE, observe)
    rows = []

    def run(name, identity=identities[0], descriptor=raw_layout, expected=0,
            corrupt_image=None, wrapper=False, cpsr=0xd3, control=0x51078,
            alias=None):
        if wrapper:
            identity = paired_identity
        before = bytearray(image)
        if corrupt_image is not None:
            before[corrupt_image] ^= 1
        before = bytes(before)
        cpu.mem_write(BASE, before)
        cpu.mem_write(WORK, descriptor)
        cpu.mem_write(WORK+0x100, identity)
        cpu.reg_write(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0, control))
        cpu.reg_write(UC_ARM_REG_CPSR, cpsr)
        cpu.reg_write(UC_ARM_REG_SP, stack_top)
        cpu.reg_write(UC_ARM_REG_LR, STOP)
        for i, reg in enumerate(SAVED):
            cpu.reg_write(reg, 0xabc00000+i)
        arguments = [BASE, len(image), WORK, WORK+0x100]
        if alias == 'layout': arguments[2] = BASE+0x100
        if alias == 'identity': arguments[3] = BASE+0x100
        if alias == 'null-image': arguments[0] = 0
        for reg, value in zip(ARGS, arguments): cpu.reg_write(reg, value)
        writes.clear()
        cpu.emu_start(symbols['pn_capacity_bind_runtime' if wrapper else 'pncb_apply'], STOP, count=100000)
        check(cpu.reg_read(UC_ARM_REG_PC) == STOP, name + ': no bounded return')
        result = struct.unpack('<i', struct.pack('<I', cpu.reg_read(UC_ARM_REG_R0)))[0]
        check(result == expected, name + ': result ' + str(result))
        check(cpu.reg_read(UC_ARM_REG_SP) == stack_top and
              [cpu.reg_read(r) for r in SAVED] == list(range(0xabc00000, 0xabc00008)), name + ': AAPCS')
        check(cpu.reg_read(UC_ARM_REG_CPSR) & 0xc0 == cpsr & 0xc0, name + ': IRQ/FIQ masks changed')
        check(cpu.reg_read(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0)) == control,
              name + ': CP15 control changed')
        image_writes = [(a, n) for a, n in writes if BASE <= a < BASE+len(image)]
        check(all(BASE <= a <= BASE+len(image)-n or stack_bottom <= a <= stack_top-n
                  for a, n in writes), name + ': write outside image/stack')
        wanted = bytearray(before)
        if expected == 0:
            sectors = struct.unpack_from('<I', identity, 16)[0]
            at = layout['resident_identity_offset']
            wanted[at:at+24] = identity[:16] + struct.pack('<II', 1, sectors)
            for at in layout['sector_offsets']: struct.pack_into('<I', wanted, at, sectors)
            spans = [(BASE+layout['resident_identity_offset'], 24)] + [(BASE+x, 4) for x in layout['sector_offsets']]
            check(image_writes and sum(n for _, n in image_writes) == 36 and
                  all(any(lo <= a and a+n <= lo+size for lo, size in spans) for a, n in image_writes),
                  name + ': exact 36-byte publication set')
        else:
            check(not image_writes, name + ': rejected call wrote image')
        after = bytes(cpu.mem_read(BASE, len(image)))
        check(after == wanted, name + ': complete image comparison')
        check(bytes(cpu.mem_read(WORK, 52)) == descriptor and
              bytes(cpu.mem_read(WORK+0x100, 32)) == identity, name + ': immutable inputs modified')
        rows.append(dict(name=name, returned=result, image_store_bytes=sum(n for _, n in image_writes),
                         complete_image_equal_expected=True, bounded_return=True, AAPCS_preserved=True,
                         IRQ_FIQ_masks_preserved=True, CP15_control_preserved=True,
                         image_sha256=hashlib.sha256(after).hexdigest()))

    for row, identity in zip(capacities, identities):
        run('actual-layout-' + str(row['storage']['sectors']), identity=identity)
    for offset in (0x1538000, 0x1542ffc, 0x16c2000, 0x16fc000, 0x16fe000,
                   0x1705ffc, 0x170aff0, 0x170b000, 0x170a67d):
        run('invalid-identity-span-' + hex(offset), descriptor=changed_word(raw_layout, 6, offset), expected=-5911)
    run('identity-crosses-interior-page', descriptor=changed_word(raw_layout, 6, 0x1706ff0), expected=-5911)
    run('wrong-image-span', descriptor=changed_word(raw_layout, 2, len(image)-4096), expected=-5911)
    for index, value in ((3, 0x170a000), (4, layout['sector_offsets'][0]), (3, 0x170a67c)):
        run('invalid-scalar-' + str(index) + '-' + hex(value), descriptor=changed_word(raw_layout, index, value), expected=-5911)
    run('wrong-layout-magic', descriptor=changed_word(raw_layout, 0, 0), expected=-5911)
    run('wrong-layout-version', descriptor=changed_word(raw_layout, 1, 2), expected=-5911)
    run('wrong-resident-template', corrupt_image=layout['resident_identity_offset'], expected=-5913)
    for at in layout['sector_offsets']:
        run('wrong-scalar-template-' + hex(at), corrupt_image=at, expected=-5913)
    for index, value in ((4, 8193), (5, 0), (6, 2), (7, 1)):
        run('invalid-file-identity-' + str(index), identity=changed_word(identities[0], index, value), expected=-5912)
    run('zero-UUID', identity=bytes(16)+identities[0][16:], expected=-5912)
    for alias in ('layout', 'identity', 'null-image'):
        run('overlap-or-null-' + alias, alias=alias, expected=-5910)
    run('actual-wrapper-masked-MMU-DCache-off', wrapper=True)
    run('actual-wrapper-IRQ-enabled', wrapper=True, cpsr=0x53, expected=-5910)
    run('actual-wrapper-FIQ-enabled', wrapper=True, cpsr=0x93, expected=-5910)
    run('actual-wrapper-DCache-on', wrapper=True, control=0x5107c, expected=-5910)
    run('actual-wrapper-MMU-on', wrapper=True, control=0x51079, expected=-5910)
    check(all(pin(x['path']) == x for x in source_pins), 'inputs changed during component')
    report = dict(schema='si34-actual-sram-capacity-bind-arm/1', passed=True,
        inputs=source_pins, test_source=pin(__file__), actual_symbols={k:hex(symbols[k]) for k in
            ('pncb_apply', 'pn_capacity_bind_runtime', 'pncb_expected_layout', 'pn_resource_sha')},
        layout=layout, normalized_payload_sha256=hashlib.sha256(image).hexdigest(), cases=rows,
        case_count=len(rows), actual_SRAM_ELF_loaded=True, standalone_binder_compiled=False,
        native_result_or_instruction_interception=False, exact_CPSR_and_CP15_instructions=True,
        prior_capacity_family_used_with_member_manifest_pins=True,
        capacity_native_FS_proofs_reexecuted=False, host_peak_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        entire_image_compared_each_case=True, model_executed=False, device_or_NAND_access=False,
        ordinary_boot_qualified=False, physical_hardware=False)
    args.output.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(output=pin(args.output), passed=True, cases=len(rows))))


if __name__ == '__main__':
    main()
