"""Ported frozen predicates. All file reads use the explicit evidence argument."""
import ctypes
import ctypes.util
import hashlib
from pathlib import Path
import struct
BASE = 268435456
FONT_START, FONT_END = (281424632, 288409896)
RAW_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
MAX_BANK = 131072

def require(evidence, ok, message):
    if not ok:
        raise ValueError(message)

def pin(evidence,path):
 return evidence.pin(path)


def font_records(evidence, raw):
    require(evidence, len(raw) == 22249472 and hashlib.sha256(raw).hexdigest() == RAW_SHA, 'exact original CM24 raw required')
    records = []
    address = FONT_START
    while address < FONT_END:
        offset = address - BASE
        u32 = lambda n: struct.unpack_from('<I', raw, offset + n)[0]
        u16 = lambda n: struct.unpack_from('<H', raw, offset + n)[0]
        require(evidence, raw[offset + 60:offset + 68] == b'NU__FONT', 'font signature')
        name = raw[offset + 4:offset + 36].split(b'\x00')[0].decode('ascii')
        require(evidence, name.startswith('tinspire') and all((32 <= ord(c) < 127 for c in name)), 'font name')
        size, bitmap, row_table, pixels = (u32(n) for n in (72, 140, 144, 148))
        height = u16(100)
        require(evidence, 256 <= bitmap < row_table < pixels < size <= FONT_END - address, 'font extents')
        stride = u16(bitmap + 10)
        bank_bytes = height * stride
        require(evidence, 0 < height <= 64 and 0 < stride < 32768 and (0 < bank_bytes <= MAX_BANK), 'bank dimensions')
        require(evidence, (size - pixels) % bank_bytes == 0, 'partial bitmap bank')
        bank_count = (size - pixels) // bank_bytes
        require(evidence, 0 < bank_count <= 8 and row_table + 4 * height * bank_count == pixels, 'row table extent')
        count, table = (u16(206), u32(208))
        require(evidence, 0 < count <= 256 and 224 <= table and (table + count * 8 <= bitmap), 'Unicode map extent')
        ranges = []
        for i in range(count):
            first, last, glyph, bank = struct.unpack_from('<4H', raw, offset + table + i * 8)
            require(evidence, first <= last and bank < bank_count, 'Unicode map bank/range')
            ranges.append(dict(first=first, last=last, glyph=glyph, bank=bank))
        records.append(dict(id=len(records) + 1, name=name, address=address, bytes=size, metadata_bytes=pixels, bitmap_record_offset=bitmap, row_table_offset=row_table, height=height, row_stride=stride, bank_bytes=bank_bytes, bank_count=bank_count, unicode_ranges=ranges, sha256=hashlib.sha256(raw[offset:offset + size]).hexdigest()))
        address = address + size + 3 & ~3
    require(evidence, address == FONT_END and len(records) == 75, 'font chain/count')
    return records

def lz4_functions(evidence):
 return evidence.lz4_functions()
