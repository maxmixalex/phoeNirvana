"""Exact frozen SRAM checks with explicit header and ELF roles."""
import re
from elftools.elf.elffile import ELFFile

def read_layout(evidence, header_path):
    source = evidence.read_text(header_path)
    layout = {name: int(value, 16) for name, value in re.findall('^#define (PN_[A-Z0-9_]+) (0x[0-9a-f]+)$', source, re.M)}
    required = {'PN_SRAM_WORK_BASE', 'PN_SRAM_WORK_BYTES', 'PN_SRAM_WORK_END', 'PN_SRAM_STAGE', 'PN_SRAM_STATIC_LIMIT', 'PN_SRAM_STACK', 'PN_SRAM_STACK_BYTES', 'PN_SRAM_STATUS', 'PN_SRAM_STATUS_BYTES', 'PN_BOOT_CONTEXT_SRAM', 'PN_BOOT_CONTEXT_BYTES', 'PN_BOOT_RECORD', 'PN_BOOT_RECORD_BYTES', 'PN_BOOT_CONTEXT_DRAM', 'PN_FINAL_TRAMPOLINE'}
    if set(layout) != required:
        raise ValueError('SRAM layout must contain the exact shared integer contract')
    if layout['PN_SRAM_WORK_BASE'] != 2751463424 or layout['PN_SRAM_WORK_BYTES'] != 79872 or layout['PN_SRAM_WORK_END'] != 2751543296 or (layout['PN_SRAM_WORK_BASE'] + layout['PN_SRAM_WORK_BYTES'] != layout['PN_SRAM_WORK_END']):
        raise ValueError('This CM candidate is restricted to the reviewed conservative window')
    return layout

def inspect_sram(evidence, path, binary, layout):
    sram_base = layout['PN_SRAM_STAGE']
    sram_limit = layout['PN_SRAM_STATIC_LIMIT']
    stack_top = layout['PN_SRAM_STACK']
    with evidence.open_read(path, 'rb') as stream:
        elf = ELFFile(stream)
        if elf.header['e_machine'] != 'EM_ARM' or elf.header['e_entry'] != sram_base:
            raise ValueError('SRAM image has the wrong architecture or entry')
        symbols = {sym.name: sym['st_value'] for sym in elf.get_section_by_name('.symtab').iter_symbols()}
        if not sram_base < symbols['__bss_start'] <= symbols['__bss_end'] <= sram_limit:
            raise ValueError('SRAM data overlaps the reserved stack/status region')
        for segment in elf.iter_segments():
            if segment['p_type'] != 'PT_LOAD' or not segment['p_memsz']:
                continue
            address, size = (segment['p_paddr'], segment['p_memsz'])
            if segment['p_vaddr'] != address or not sram_base <= address <= address + size <= sram_limit or segment['p_filesz'] > size:
                raise ValueError('SRAM ELF segment is outside the reserved region')
        if not 0 < len(binary) <= sram_limit - sram_base:
            raise ValueError('SRAM copy bytes exceed the reserved region')
        return {'entry_address': sram_base, 'copy_bytes': len(binary), 'bss_start': symbols['__bss_start'], 'bss_end': symbols['__bss_end'], 'static_bytes': symbols['__bss_end'] - sram_base, 'stack_bottom': sram_limit, 'stack_top': stack_top, 'stack_bytes': stack_top - sram_limit, 'status_address': layout['PN_SRAM_STATUS'], 'status_bytes': layout['PN_SRAM_STATUS_BYTES'], 'work_base': layout['PN_SRAM_WORK_BASE'], 'work_bytes': layout['PN_SRAM_WORK_BYTES'], 'work_end_exclusive': layout['PN_SRAM_WORK_END'], 'boot_context_address': layout['PN_BOOT_CONTEXT_SRAM'], 'boot_context_bytes': layout['PN_BOOT_CONTEXT_BYTES'], 'fixed_boot_record_address': layout['PN_BOOT_RECORD'], 'fixed_boot_record_bytes': layout['PN_BOOT_RECORD_BYTES'], 'final_trampoline_bytes': symbols['pn_compressed_final_end'] - symbols['pn_compressed_final_begin']}
