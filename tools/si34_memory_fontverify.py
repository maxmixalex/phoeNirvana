#!/usr/bin/env python3
"""Compare all 90 compressed banks with actual CM24 ARM bank selection.

This executes the compiled ARM codec/cache and the unmodified native row-pointer
selector in isolated RAM. It does not boot the OS, install hooks, reclaim memory,
execute SetFont or exercise renderer locks/interrupts.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import zlib

from si34_memory_fontbanks import BASE, MAX_BANK, font_records, pin, require

ROOT = Path(__file__).resolve().parents[1]
CODE, SOURCE, DESTINATION, CONTROL = 0x20000000, 0x21000000, 0x22000000, 0x23000000
STACK, STOP = 0x24000000, 0x25000000
SELECTOR, SELECTOR_END = 0x103DF030, 0x103DF0F0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('raw', 'package', 'compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    from elftools.elf.elffile import ELFFile
    import unicorn as un
    from unicorn import arm_const as ar

    raw = args.raw.read_bytes()
    fonts = font_records(raw)
    manifest = json.loads((args.package / 'FONT-BANKS.json').read_text())
    encoded_path = args.package / 'font-banks.pnfb'
    encoded = encoded_path.read_bytes()
    require(pin(encoded_path)['sha256'] == manifest['encoded']['sha256'], 'package changed')
    require(manifest['raw']['sha256'] == pin(args.raw)['sha256'], 'raw binding changed')
    require(manifest['font_count'] == len(fonts) and manifest['bank_count'] == 90, 'package count')
    codec = manifest.get('codec', 'rle')
    require(codec in ('rle', 'lz4hc'), 'unknown codec')
    acquire = 'pnfb_acquire_lz4' if codec == 'lz4hc' else 'pnfb_acquire'
    args.output.mkdir(parents=True, exist_ok=False)
    elf_path = args.output / 'font-bank.elf'
    source = ROOT / 'src/compat/cm24_font_bank.c'
    command = [str(args.compiler.resolve()), '-std=c11', '-mcpu=arm926ej-s', '-marm', '-Os',
        '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-fno-lto',
        '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fstack-usage',
        '-Wall', '-Wextra', '-Werror', '-nostdlib', '-Wl,-Ttext=0x20000000',
        '-Wl,-e,pnfb_decode', str(source), '-o', str(elf_path)]
    completed = subprocess.run(command, text=True, capture_output=True)
    (args.output / 'build.log').write_text(completed.stdout + completed.stderr)
    require(completed.returncode == 0, 'ARM component compilation failed')
    elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    require(elf['e_machine'] == 'EM_ARM', 'not ARM ELF')
    symbols = {s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    machine = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    machine.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    machine.mem_map(BASE, 0x1600000)
    machine.mem_write(BASE, raw)
    for address, size in ((CODE, 0x10000), (SOURCE, 0x30000), (DESTINATION, 0x22000),
                          (CONTROL, 0x1000), (STACK, 0x10000), (STOP, 0x1000)):
        machine.mem_map(address, size)
    for segment in elf.iter_segments():
        if segment['p_type'] == 'PT_LOAD' and segment['p_filesz']:
            va = segment['p_vaddr']
            # GNU ld emits an ELF-header PT_LOAD below -Ttext; it is not code.
            if CODE <= va < va + segment['p_filesz'] <= CODE + 0x10000:
                machine.mem_write(va, segment.data())
    args_regs = [ar.UC_ARM_REG_R0, ar.UC_ARM_REG_R1, ar.UC_ARM_REG_R2, ar.UC_ARM_REG_R3]
    saved_regs = [getattr(ar, 'UC_ARM_REG_R' + str(i)) for i in range(4, 12)]
    sp = STACK + 0xff00
    invalid = []
    def bad_memory(uc, access, address, size, value, ignored):
        invalid.append(dict(pc=uc.reg_read(ar.UC_ARM_REG_PC), access=access, address=address, bytes=size))
        return False
    machine.hook_add(un.UC_HOOK_MEM_INVALID, bad_memory)
    def call(address, *values):
        machine.reg_write(ar.UC_ARM_REG_CPSR, 0x13)
        machine.reg_write(ar.UC_ARM_REG_SP, sp)
        machine.reg_write(ar.UC_ARM_REG_LR, STOP)
        for reg, value in zip(saved_regs, range(0xaca00004, 0xaca0000c)):
            machine.reg_write(reg, value)
        for i, value in enumerate(values):
            if i < 4:
                machine.reg_write(args_regs[i], value)
            else:
                machine.mem_write(sp + (i - 4) * 4, struct.pack('<I', value))
        machine.emu_start(address, STOP, count=25000000, timeout=10000000)
        require(machine.reg_read(ar.UC_ARM_REG_PC) == STOP, 'component did not return')
        require(machine.reg_read(ar.UC_ARM_REG_SP) == sp and
            [machine.reg_read(r) for r in saved_regs] == list(range(0xaca00004, 0xaca0000c)), 'ARM ABI changed')
        return machine.reg_read(ar.UC_ARM_REG_R0)
    destination = DESTINATION + 32
    cache = CONTROL
    pointer_out = CONTROL + 128
    rows = []
    for native, packaged in zip(fonts, manifest['fonts']):
        require(all(native[k] == packaged[k] for k in native), 'font metadata changed')
        for bank in packaged['banks']:
            require(bank['id'] < native['bank_count'], 'bank index')
            offset = bank['offset']
            source_bytes = encoded[offset:offset + bank['bytes']]
            require(hashlib.sha256(source_bytes).hexdigest() == bank['encoded_sha256'], 'bank bytes')
            machine.mem_write(SOURCE, source_bytes)
            machine.mem_write(DESTINATION, b'\xa5' * (MAX_BANK + 64))
            machine.mem_write(cache, struct.pack('<8I', destination, MAX_BANK, 0, 0, 0, 0, 0, 0))
            require(call(symbols[acquire], cache, native['id'], bank['id'], SOURCE,
                len(source_bytes), bank['decoded_bytes'], bank['crc32'], pointer_out) == 0, 'ARM acquire failed')
            require(struct.unpack('<I', machine.mem_read(pointer_out, 4))[0] == destination, 'published pointer')
            decoded = bytes(machine.mem_read(destination, bank['decoded_bytes']))
            require(hashlib.sha256(decoded).hexdigest() == bank['decoded_sha256'], 'ARM decode hash')
            require(bytes(machine.mem_read(DESTINATION, 32)) == b'\xa5' * 32 and
                bytes(machine.mem_read(destination + bank['decoded_bytes'], 32)) == b'\xa5' * 32, 'ARM output overrun')
            # Original selector only changes the current-bank row table and dc.
            machine.mem_write(native['address'] + 0xdc, b'\xff' * 4)
            before = bytes(machine.mem_read(native['address'], native['metadata_bytes']))
            require(call(SELECTOR, native['address'], bank['id']) == 0, 'original selector failed')
            row_base = native['address'] + native['row_table_offset']
            actual = struct.unpack('<' + 'I' * native['height'], machine.mem_read(row_base, 4 * native['height']))
            expected = [native['address'] + native['metadata_bytes'] + bank['id'] * native['bank_bytes'] +
                i * native['row_stride'] for i in range(native['height'])]
            require(list(actual) == expected, 'original row-pointer derivation')
            native_bank = b''.join(bytes(machine.mem_read(p, native['row_stride'])) for p in actual)
            require(native_bank == decoded, 'native bank differs from ARM decoded bank')
            after = bytes(machine.mem_read(native['address'], native['metadata_bytes']))
            changed = [i for i, (a,b) in enumerate(zip(before,after)) if a != b]
            require(all(0xdc <= i < 0xe0 or native['row_table_offset'] <= i <
                native['row_table_offset'] + 4 * native['height'] for i in changed), 'native selector wrote other metadata')
            # While borrowed another font/bank must not evict the live bytes.
            require(call(symbols[acquire], cache, native['id'] + 100, bank['id'], SOURCE,
                len(source_bytes), bank['decoded_bytes'], bank['crc32'], pointer_out) == 0xfffffffd, 'borrow was evicted')
            require(call(symbols['pnfb_release'], cache, native['id'], bank['id']) == 0, 'release')
            require(call(symbols['pnfb_release'], cache, native['id'], bank['id']) == 0xffffffff, 'double release accepted')
            rows.append(dict(font=native['name'], bank=bank['id'], decoded_bytes=len(decoded),
                original_rows=len(actual), sha256=hashlib.sha256(decoded).hexdigest(),
                original_selector_equal=True, ABI_preserved=True, borrowed_bank_not_evicted=True))
    negatives = []
    malformed = [('repeat-missing-value', b'\x80', 3),
        ('literal-truncated', b'\x02x', 3), ('output-overflow', b'\xffA', 3),
        ('output-underfill', b'\x00A', 2), ('trailing-packet', b'\x00A\x00B', 1)]
    if codec == 'lz4hc':
        malformed = [('length-truncated', b'\xf0', 16), ('literal-truncated',b'\x30A',3),
            ('zero-offset',b'\x10A\0\0',5), ('offset-before-start',b'\x10A\x02\0',5),
            ('match-overflow',b'\x10A\x01\0\x10B',3),
            ('match-length-truncated',b'\x1fA\x01\0',30),
            ('missing-final-literals',b'\x10A\x01\0',5), ('output-underfill',b'\x10A',2),
            ('literal-output-overflow',b'\x20AB',1)]
    for name, data, size in malformed:
        machine.mem_write(SOURCE, data)
        machine.mem_write(DESTINATION, b'\xa5' * (MAX_BANK + 64))
        machine.mem_write(cache, struct.pack('<8I', destination, MAX_BANK, 0, 0, 0, 0, 0, 0))
        status = call(symbols[acquire], cache, 1, 0, SOURCE, len(data), size, 0, pointer_out)
        require(status == 0xfffffffe and bytes(machine.mem_read(pointer_out, 4)) == bytes(4), name)
        require(struct.unpack('<8I', machine.mem_read(cache, 32))[6:] == (0,0), 'failed cache published')
        require(bytes(machine.mem_read(DESTINATION, 32)) == b'\xa5' * 32 and
            bytes(machine.mem_read(destination + size, 32)) == b'\xa5' * 32, 'malformed output escaped bounds')
        negatives.append(dict(name=name, rejected=True, pointer_not_published=True, guards_preserved=True))
    decoder = symbols['pnfb_decode_lz4' if codec == 'lz4hc' else 'pnfb_decode']
    machine.mem_write(SOURCE,b'\xa5'*64)
    require(call(decoder,SOURCE,8,SOURCE+1,8)==0xffffffff and
        bytes(machine.mem_read(SOURCE,64))==b'\xa5'*64, 'overlapping buffers admitted')
    require(call(decoder,0xfffffff0,32,destination,32)==0xffffffff, 'source address wrap admitted')
    negatives.extend([dict(name='overlapping-input-output',rejected=True,source_unchanged=True),
        dict(name='source-address-wrap',rejected=True,invalid_memory_access=False)])
    require(not invalid, 'invalid ARM memory accesses')
    report = dict(schema='si34-font-bank-ARM-component-verification/1', passed=True, codec=codec,
        raw=pin(args.raw), package=pin(args.package / 'FONT-BANKS.json'), compiler=pin(args.compiler),
        elf=pin(elf_path), sources=[pin(source),pin(source.with_suffix('.h')),pin(__file__)], command=command,
        original_selector=dict(address=SELECTOR, bytes=SELECTOR_END-SELECTOR,
            sha256=hashlib.sha256(raw[SELECTOR-BASE:SELECTOR_END-BASE]).hexdigest(),
            modified=False, service_shims=False),
        cases=rows, negative_cases=negatives, invalid_memory_accesses=invalid,
        all_75_fonts_and_90_banks_verified=len(rows)==90, original_native_selector_executed=True,
        linked_ARM_decoder_and_cache_executed=True, full_guest_boot=False,
        SetFont_executed=False, renderer_execution=False, allocator_execution=False,
        native_allocator_reclaimed_bytes=0, complete_static_closure=False,
        physical_hardware=False, runtime_modified=False)
    (args.output / 'RESULT.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(passed=True, banks=len(rows), malformed_cases=len(negatives),
        native_allocator_reclaimed_bytes=0, result=str(args.output / 'RESULT.json'))))


if __name__ == '__main__':
    main()
