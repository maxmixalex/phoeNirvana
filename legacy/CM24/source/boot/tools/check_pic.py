#!/usr/bin/env python3
"""Reject absolute addresses to ELF-local symbols in a nonrelocating PRG."""
from pathlib import Path
import sys
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

with Path(sys.argv[1]).open('rb') as f:
    elf = ELFFile(f)
    for section in elf.iter_sections():
        if not isinstance(section, RelocationSection):
            continue
        symbols = elf.get_section(section['sh_link'])
        for rel in section.iter_relocations():
            # ARM PC-relative calls, data refs, PREL31. ABS32 is forbidden.
            if rel['r_info_type'] not in (1, 3, 28, 29, 42):
                sym = symbols.get_symbol(rel['r_info_sym']).name
                raise SystemExit(f'non-PIC relocation {rel.entry} {sym}')
    if elf.header['e_entry'] != 0:
        raise SystemExit('PRG entry must be zero in linked payload')
print('PIC relocation audit passed')
