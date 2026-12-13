"""Derive the pre-guest Nest authority location from the exact resident ELF.

This describes an initially zero private BSS object. It grants no root access:
the paired stock Launcher and decoder must validate and fill that object before
the guest starts. Guest-shared metadata is never an authority source.
"""
import hashlib
import io
import struct
from pathlib import Path

BASE = 0x10000000
AUTHORITY_BYTES = 528


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(path):
    path = Path(path).resolve(strict=True)
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def derive_authority(elf_pin, pages, image, epoch):
    from elftools.elf.elffile import ELFFile
    require(pin(elf_pin['path']) == elf_pin, 'Nest resident ELF identity differs')
    require(type(epoch) is int and epoch == 83, 'Nest resident epoch differs')
    elf = ELFFile(io.BytesIO(Path(elf_pin['path']).read_bytes()))
    require(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_ARM',
            'Nest authority requires the exact ARM32 LE resident')
    table = elf.get_section_by_name('.symtab')
    require(table is not None, 'Nest resident symbols absent')
    found = [s for s in table.iter_symbols() if s.name == 'pnr_nest_authority']
    require(len(found) == 1, 'Nest authority symbol is absent or ambiguous')
    symbol = found[0]
    va, size = symbol['st_value'], symbol['st_size']
    require(size == AUTHORITY_BYTES and not (va & 3) and
            0x11000000 <= va < va + size <= 0x110fb000 and
            (va & 4095) + size <= 4096 and
            symbol['st_info']['type'] == 'STT_OBJECT' and
            symbol['st_info']['bind'] == 'STB_GLOBAL' and type(symbol['st_shndx']) is int,
            'Nest authority symbol size, ownership or private bounds differ')
    section = elf.get_section(symbol['st_shndx'])
    require(section['sh_type'] == 'SHT_NOBITS' and section['sh_flags'] == 3 and
            section['sh_addr'] <= va and va + size <= section['sh_addr'] + section['sh_size'],
            'Nest authority must be writable, non-executable private BSS')
    layout = [s for s in table.iter_symbols() if s.name == 'pnr_nest_layout']
    require(len(layout) == 1 and layout[0]['st_size'] == 20 and
            type(layout[0]['st_shndx']) is int, 'Nest resident layout marker absent')
    marker = layout[0]
    ms = elf.get_section(marker['st_shndx'])
    off = marker['st_value'] - ms['sh_addr']
    require(ms['sh_flags'] & 2 and not (ms['sh_flags'] & 1) and
            0 <= off <= ms['sh_size'] - 20, 'Nest layout marker is not bounded readonly data')
    layout_bytes = ms.data()[off:off + 20]
    resource = [s for s in table.iter_symbols() if s.name == 'pnr_ndless_resource_protocol']
    resource_pin = None
    if resource:
        require(len(resource)==1 and resource[0]['st_size']==20 and
                type(resource[0]['st_shndx']) is int, 'Ndless resource authority marker differs')
        rm=resource[0];rs=elf.get_section(rm['st_shndx']);ro=rm['st_value']-rs['sh_addr']
        expected=struct.pack('<5I',0x52444e50,1,2,9,1324)
        require(rs['sh_type']=='SHT_PROGBITS' and rs['sh_flags']&2 and not(rs['sh_flags']&1) and
                0<=ro<=rs['sh_size']-20 and rs.data()[ro:ro+20]==expected,
                'Ndless fixed read-only authority capability differs')
        resource_pin=dict(address=rm['st_value'],bytes=20,sha256=hashlib.sha256(expected).hexdigest())
    commit = [s for s in table.iter_symbols() if s.name == 'pnr_nest_commit_protocol']
    expected_layout = (528, 1892, 2672, 1324, 1324)
    if commit:
        require(len(commit) == 1 and commit[0]['st_size'] == 4 and
                commit[0]['st_info']['type'] == 'STT_OBJECT' and
                commit[0]['st_info']['bind'] == 'STB_GLOBAL' and
                type(commit[0]['st_shndx']) is int and not (commit[0]['st_value'] & 3),
                'Nest commit protocol marker differs')
        protocol = commit[0]
        ps = elf.get_section(protocol['st_shndx'])
        poff = protocol['st_value'] - ps['sh_addr']
        require(ps['sh_type'] == 'SHT_PROGBITS' and ps['sh_flags'] & 2 and
                not (ps['sh_flags'] & 1) and 0 <= poff <= ps['sh_size'] - 4,
                'Nest commit protocol must be bounded readonly data')
        version = struct.unpack('<I', ps.data()[poff:poff + 4])[0]
        require(version in (2, 3), 'Nest commit protocol version differs')
        # Protocol3's recovery word occupies the preceding ABI padding before
        # CSha256; both compiled layouts are exactly2808 bytes, not an assumed
        # addition to the previous sizeof. The protocol marker still differs.
        expected_layout = (528, 1892, 2808, 1324, 1324)
    require(struct.unpack('<5I', layout_bytes) == expected_layout,
            'Nest resident source/destination wire or context ABI differs')
    rows = [p for p in pages if p['va'] == va & ~4095]
    require(len(rows) == 1, 'Nest authority private page absent or duplicated')
    row = rows[0]
    lo = row['pa']
    require(row['permissions'] == 'rw' and row['mapped'] is True and
            row['bytes'] == 4096 and type(lo) is int and not (lo & 4095) and
            0x1153c000 <= lo < lo + 4096 <= 0x116c0000,
            'Nest authority is not an admitted writable private capsule page')
    physical = lo + (va & 4095)
    require(len(image) >= physical + size - BASE, 'Nest authority outside runtime image')
    initial = image[physical - BASE:physical - BASE + size]
    require(initial == bytes(size), 'Nest authority is not initially disabled/zero')
    result=dict(schema='si34-nest-private-authority/1', physical=physical,
                bytes=size, private_va=va, physical_lo=lo, physical_hi=lo + 4096,
                epoch=epoch, symbol_pin=dict(name=symbol.name, value=va, bytes=size,
                    section=section.name, resident_elf=elf_pin),
                layout_pin=dict(address=marker['st_value'], bytes=20,
                    sha256=hashlib.sha256(layout_bytes).hexdigest()),
                zero_initial_sha256=hashlib.sha256(initial).hexdigest(),
                writer='paired-stock-launcher-and-decoder-before-guest-entry',
                guest_rebinding_allowed=False)
    if resource_pin:result.update(authority_version=2,ndless_resource_protocol=resource_pin)
    return result
