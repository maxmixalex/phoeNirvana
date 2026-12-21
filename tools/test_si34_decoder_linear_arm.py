#!/usr/bin/env python3
"""Exercise pncp_decode in the linked ARM926 SRAM ELF, including its ARM-only
bit trees and CRC. The panel stays inactive. Stage-record MMIO is model RAM.
No Launcher, guest, file service or physical hardware is exercised here.
"""
import argparse
import hashlib
import lzma
from pathlib import Path
import random
import struct
import sys
import zlib

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR,
                               UC_ARM_REG_PC, UC_CPU_ARM_926)

SRAM, SOURCE, DEST, STOP = 0xa4000000, 0x11900000, 0x10000000, 0x40000000


def verify(elf_path, payload):
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.ctl_set_cpu_model(UC_CPU_ARM_926)
    u.ctl_set_tcg_buffer_size(4 << 20)
    u.mem_map(SRAM, 128 << 10)
    u.mem_map(0x90000000, 1 << 20, UC_PROT_READ | UC_PROT_WRITE)
    u.mem_map(SOURCE, 7 << 20, UC_PROT_READ)
    u.mem_map(DEST, 24 << 20, UC_PROT_READ | UC_PROT_WRITE)
    with elf_path.open('rb') as f:
        elf = ELFFile(f)
        paired = bool(elf.get_section_by_name('.symtab').get_symbol_by_name('pn_expected_header'))
        entry = elf.get_section_by_name('.symtab').get_symbol_by_name('pncp_decode')[0]['st_value']
        for segment in elf.iter_segments():
            if segment['p_type'] == 'PT_LOAD':
                u.mem_write(segment['p_vaddr'], segment.data())

    def run(message, raw, expected=0, offset=0):
        n = len(raw)
        tail = b'\xa5' * min(32, (24 << 20) - n)
        u.mem_write(SOURCE + offset, bytes(message))
        u.mem_write(DEST, b'\xa5' * n + tail)
        for i, v in enumerate((SOURCE + offset, len(message), DEST, n)):
            u.reg_write(UC_ARM_REG_R0 + i, v)
        u.reg_write(UC_ARM_REG_SP, SRAM + 0xf000)
        u.reg_write(UC_ARM_REG_LR, STOP)
        u.emu_start(entry, STOP, 600_000_000)
        assert u.reg_read(UC_ARM_REG_PC) == STOP, 'decoder timeout'
        assert u.reg_read(UC_ARM_REG_R0) == expected, (n, expected)
        output = raw if not expected else bytes(n) if expected in (6, 7) else b'\xa5' * n
        assert u.mem_read(DEST, n + len(tail)) == output + tail, 'output, wipe or tail mismatch'

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'legacy/CM24/source/boot/tools'))
    from compressed_payload import unpack_payload, pack_payload
    if payload is None:
        if paired:
            raise ValueError('paired ELF requires its matching --payload')
        sample = random.Random(22).randbytes(8192) + b'launcher' * 8192
        message = pack_payload(sample, model_mask=2)
    else:
        message = payload.read_bytes()
    size = struct.unpack_from('<I', message, 16)[0]
    assert 0 < size < (24 << 20) and len(message) < (7 << 20)
    raw = unpack_payload(message)
    assert len(raw) == size
    run(message, raw)
    if paired:
        # The paired decoder accepts only its immutable header. Mutate
        # payload data under that exact header, including a direct page.
        corrupt = bytearray(message)
        corrupt[-5] ^= 1
        run(corrupt, raw, 5)
        print('ARM926 paired decode and corruption rejection passed,', size, 'bytes')
        return

    def frame(data, compressed, wrong_hash=False):
        header = bytearray(message[:128])
        header[8:12] = bytes(4)  # standalone LZMA-only variants
        struct.pack_into('<II', header, 12, len(compressed), len(data))
        struct.pack_into('<II', header, 32, zlib.crc32(data), zlib.crc32(compressed))
        header[40:72] = hashlib.sha256(data).digest()
        header[72:104] = hashlib.sha256(compressed).digest()
        if wrong_hash:
            header[40] ^= 1
        struct.pack_into('<I', header, 104, 0)
        struct.pack_into('<I', header, 104, zlib.crc32(header))
        return header + compressed

    # A fill and an overlapping copy crossing a chunk boundary, followed
    # by a literal-rich prefix ending in a long distance-one fill.
    for offset, data in enumerate((bytes(16385), b'xy' * 9648,
                                   random.Random(109).randbytes(11733) + bytes(50000)), 1):
        c = bytearray(lzma.compress(data, format=lzma.FORMAT_ALONE, preset=6))
        struct.pack_into('<Q', c, 5, len(data))
        run(frame(data, c), data, offset=offset)
    corrupt = frame(data, c)
    corrupt[150] ^= 1
    run(corrupt, data, 5)
    run(frame(data, c[:-1]), data, 6)
    run(frame(data, c + b'\0'), data, 6)
    run(frame(data, c, wrong_hash=True), data, 7)
    # A direct page with an unaligned input pointer exercises the byte
    # fallback in the SRAM copy, not an unaligned ARM926 word load.
    mixed = pack_payload(data, model_mask=2, direct_pages=True)
    assert mixed[8] == 1
    run(mixed, data, offset=1)
    # ARM BCJ must wrap at 24 bits, handle all eight LDM slots,
    # preserve a direct page, and leave partial final words alone.
    branch = struct.pack('<8I', *(0xeb000000 | i for i in (0, 1, 2, 3, 0x7fffff,
                          0x800000, 0xfffffe, 0xffffff)))
    page = random.Random(173).randbytes(4096)
    for n in range(32):
        data = branch * 128 + page + branch + branch[:n]
        mixed = pack_payload(data, model_mask=2, direct_pages=True, arm_filter=True)
        assert mixed[8] == 3 and unpack_payload(mixed) == data
        run(mixed, data, offset=n % 4)
    # Match copies overlap at the minimum word distance and may split at
    # chunk boundaries. Exercise each alignment with byte and word tails.
    rng = random.Random(926)
    rows = bytearray()
    for distance in (1, 2, 3, 4, 8, 12, 13, 16, 28, 32, 260):
        for start in range(4):
            for tail in range(4):
                rows.extend(rng.randbytes(16 + ((start - len(rows)) & 3)))
                seed = rng.randbytes(distance)
                rows.extend((seed * (1024 // distance + 4))[:1024 + tail])
    data = bytes(rows)
    run(pack_payload(data, model_mask=2), data)
    print('ARM926 decoder passed,', size, 'payload bytes plus copy, truncation and integrity cases')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--elf', type=Path, required=True, help='compressed-sram.elf')
    p.add_argument('--payload', type=Path, help='matching PNCZ payload, optional for standalone ELF')
    args = p.parse_args()
    verify(args.elf, args.payload)
