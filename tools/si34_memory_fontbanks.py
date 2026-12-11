#!/usr/bin/env python3
"""Losslessly pack every exact CM24 built-in TI font; do not alter a runtime.

This is a component experiment, not a RAM-reclamation claim. Native glyph-bank
selection, SetFont initialization, live row-pointer consumers, allocation and
exception/locking lifetimes still gate any integration.
"""
import argparse
import ctypes
import ctypes.util
import hashlib
import json
from pathlib import Path
import struct
import zlib

BASE = 0x10000000
FONT_START, FONT_END = 0x10C632F8, 0x1130C928
RAW_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
MAX_BANK = 131072


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(path):
    path = Path(path).resolve(strict=True)
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def encode(data):
    """Deterministic bounded PackBits variant, preferring >=3-byte runs."""
    result = bytearray()
    at = 0
    while at < len(data):
        run = 1
        while run < 130 and at + run < len(data) and data[at + run] == data[at]:
            run += 1
        if run >= 3:
            result.extend((128 + run - 3, data[at]))
            at += run
            continue
        start = at
        at += run
        while at < len(data) and at - start < 128:
            if at + 2 < len(data) and data[at] == data[at + 1] == data[at + 2]:
                break
            at += 1
        # The first run can be two bytes but never crosses the 128-byte bound.
        count = at - start
        require(1 <= count <= 128, 'literal packet bounds')
        result.append(count - 1)
        result.extend(data[start:at])
    return bytes(result)


def decode(data, expected):
    require(0 < expected <= MAX_BANK, 'decoded bank bounds')
    at = 0
    out = bytearray()
    while at < len(data):
        token = data[at]
        at += 1
        if token & 128:
            count = (token & 127) + 3
            require(at < len(data), 'truncated repeat')
            packet = bytes((data[at],)) * count
            at += 1
        else:
            count = token + 1
            require(count <= len(data) - at, 'truncated literal')
            packet = data[at:at + count]
            at += count
        require(count <= expected - len(out), 'decoded bank overflow')
        out.extend(packet)
    require(len(out) == expected, 'decoded bank length')
    return bytes(out)


def font_records(raw):
    require(len(raw) == 0x1538000 and hashlib.sha256(raw).hexdigest() == RAW_SHA,
            'exact original CM24 raw required')
    records = []
    address = FONT_START
    while address < FONT_END:
        offset = address - BASE
        u32 = lambda n: struct.unpack_from('<I', raw, offset + n)[0]
        u16 = lambda n: struct.unpack_from('<H', raw, offset + n)[0]
        require(raw[offset + 60:offset + 68] == b'NU__FONT', 'font signature')
        name = raw[offset + 4:offset + 36].split(b'\0')[0].decode('ascii')
        require(name.startswith('tinspire') and all(32 <= ord(c) < 127 for c in name), 'font name')
        size, bitmap, row_table, pixels = (u32(n) for n in (0x48, 0x8c, 0x90, 0x94))
        height = u16(0x64)
        require(0x100 <= bitmap < row_table < pixels < size <= FONT_END - address, 'font extents')
        stride = u16(bitmap + 0x0a)
        bank_bytes = height * stride
        require(0 < height <= 64 and 0 < stride < 32768 and 0 < bank_bytes <= MAX_BANK, 'bank dimensions')
        require((size - pixels) % bank_bytes == 0, 'partial bitmap bank')
        bank_count = (size - pixels) // bank_bytes
        require(0 < bank_count <= 8 and row_table + 4 * height * bank_count == pixels, 'row table extent')
        count, table = u16(0xce), u32(0xd0)
        require(0 < count <= 256 and 0xe0 <= table and table + count * 8 <= bitmap, 'Unicode map extent')
        ranges = []
        for i in range(count):
            first, last, glyph, bank = struct.unpack_from('<4H', raw, offset + table + i * 8)
            require(first <= last and bank < bank_count, 'Unicode map bank/range')
            ranges.append(dict(first=first, last=last, glyph= glyph, bank=bank))
        records.append(dict(id=len(records) + 1, name=name, address=address, bytes=size,
            metadata_bytes=pixels, bitmap_record_offset=bitmap, row_table_offset=row_table,
            height=height, row_stride=stride, bank_bytes=bank_bytes, bank_count=bank_count,
            unicode_ranges=ranges, sha256=hashlib.sha256(raw[offset:offset + size]).hexdigest()))
        address = (address + size + 3) & ~3
    require(address == FONT_END and len(records) == 75, 'font chain/count')
    return records


def lz4_functions():
    library = ctypes.CDLL(ctypes.util.find_library('lz4'))
    compress, expand = library.LZ4_compress_HC, library.LZ4_decompress_safe
    compress.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int]
    expand.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    compress.restype = expand.restype = ctypes.c_int
    def encode_block(data):
        result = ctypes.create_string_buffer(len(data) + len(data) // 255 + 16)
        count = compress(data, result, len(data), len(result), 12)
        require(count > 0, 'LZ4 HC compression')
        return result.raw[:count]
    def decode_block(data, expected):
        result = ctypes.create_string_buffer(expected)
        require(expand(data, result, len(data), expected) == expected, 'native liblz4 round trip')
        return result.raw
    return encode_block, decode_block


def pack(raw, codec='rle'):
    encode_block, decode_block = lz4_functions() if codec == 'lz4hc' else (encode, decode)
    records = font_records(raw)
    metadata, compressed = bytearray(), bytearray()
    for row in records:
        offset = row['address'] - BASE
        row['metadata_offset'] = len(metadata)
        metadata.extend(raw[offset:offset + row['metadata_bytes']])
        row['banks'] = []
        for i in range(row['bank_count']):
            start = offset + row['metadata_bytes'] + i * row['bank_bytes']
            original = raw[start:start + row['bank_bytes']]
            encoded = encode_block(original)
            require(decode_block(encoded, len(original)) == original, 'codec round trip')
            row['banks'].append(dict(id=i, offset=len(compressed), bytes=len(encoded),
                decoded_bytes=len(original), crc32=zlib.crc32(original),
                decoded_sha256=hashlib.sha256(original).hexdigest(),
                encoded_sha256=hashlib.sha256(encoded).hexdigest()))
            compressed.extend(encoded)
    return records, bytes(metadata), bytes(compressed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--codec', choices=('rle', 'lz4hc'), default='rle')
    args = parser.parse_args()
    before = pin(args.raw)
    records, metadata, compressed = pack(args.raw.read_bytes(), args.codec)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'font-metadata.bin').write_bytes(metadata)
    (args.output / 'font-banks.pnfb').write_bytes(compressed)
    original = FONT_END - FONT_START
    report = dict(schema='si34-font-bank-component/1', raw=before, tool=pin(__file__), codec=args.codec,
        fonts=records, font_count=len(records), bank_count=sum(r['bank_count'] for r in records),
        original_font_span_bytes=original, retained_metadata_bytes=len(metadata),
        compressed_bitmap_bytes=len(compressed), maximum_decoded_bank_bytes=max(r['bank_bytes'] for r in records),
        bounded_cache_bytes=MAX_BANK, candidate_directory_bytes=75 * 32 + 90 * 20,
        # Excludes linked decoder, allocator controls, alignment and any caches
        # needed by the as-yet unproven renderer ownership contract.
        component_storage_reduction_upper_bound_bytes=original - len(metadata) - len(compressed) - MAX_BANK - (75 * 32 + 90 * 20),
        metadata=pin(args.output / 'font-metadata.bin'), encoded=pin(args.output / 'font-banks.pnfb'),
        all_90_banks_round_trip=True, all_75_font_metadata_preserved=True,
        source_unchanged=pin(args.raw) == before, guest_executed=False, runtime_modified=False,
        native_allocator_reclaimed_bytes=0, complete_static_closure=False,
        integration_blockers=['Every bitmap consumer and indirect callback must use a borrowed bank.',
            'SetFont initializes persistent row pointers; switching fonts must not leave stale cache pointers.',
            'Font-header relocation roots and any constructed interior addresses need closure.',
            'Renderer lock/IRQ/error paths must release borrows before eviction.',
            'Native allocator must own and allocate the released physical bytes; package compression is not reclaimed RAM.'])
    (args.output / 'FONT-BANKS.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k:report[k] for k in ('font_count','bank_count','original_font_span_bytes',
        'retained_metadata_bytes','compressed_bitmap_bytes','maximum_decoded_bank_bytes',
        'component_storage_reduction_upper_bound_bytes','native_allocator_reclaimed_bytes')}))


if __name__ == '__main__':
    main()
