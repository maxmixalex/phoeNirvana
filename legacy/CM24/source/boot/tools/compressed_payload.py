#!/usr/bin/env python3
"""Strict PNCZ v1 container around one LZMA-alone stream; no device operations."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import lzma
from pathlib import Path
import struct
import zlib

HEADER = struct.Struct('<4sHH8I32s32s6I')
INPUT_BASE, INPUT_END = 0x11900000, 0x12000000
OUTPUT_BASE, OUTPUT_END = 0x10000000, 0x11800000
DICT_BYTES = 1 << 23
MODEL_RAM = {1: 0x04000000, 2: 0x02000000}
FILTER = {'id': lzma.FILTER_LZMA1, 'dict_size': DICT_BYTES, 'lc': 3,
          'lp': 0, 'pb': 2, 'mode': lzma.MODE_NORMAL, 'nice_len': 273,
          'mf': lzma.MF_BT4}


def _bounds(raw_bytes: int, entry_offset: int) -> None:
    if not 0 < raw_bytes < OUTPUT_END - OUTPUT_BASE:
        raise ValueError('output end must be strictly below 0x11800000')
    if not 0 <= entry_offset < raw_bytes or entry_offset % 4:
        raise ValueError('entry offset must be aligned and inside output')


def pack_payload(raw: bytes, *, model_mask: int, entry_offset: int = 0) -> bytes:
    _bounds(len(raw), entry_offset)
    if model_mask not in MODEL_RAM or entry_offset != 0:
        raise ValueError('one explicit model and entry 0x10000000 are required')
    ram = MODEL_RAM[model_mask]
    packed = lzma.compress(raw, format=lzma.FORMAT_ALONE, filters=[FILTER])
    # Python emits unknown size with an end marker. Bind the actual size while
    # retaining that mandatory marker; both decoders reject markerless streams.
    packed = packed[:5] + struct.pack('<Q', len(raw)) + packed[13:]
    if len(packed) + HEADER.size >= INPUT_END - INPUT_BASE:
        raise ValueError('complete compressed container must be below 7 MiB')
    head = HEADER.pack(b'PNCZ', 1, HEADER.size, 0, len(packed), len(raw),
                       OUTPUT_BASE, entry_offset, DICT_BYTES,
                       zlib.crc32(raw), zlib.crc32(packed),
                       hashlib.sha256(raw).digest(), hashlib.sha256(packed).digest(),
                       0, model_mask, OUTPUT_BASE + ram, OUTPUT_BASE, ram, 0)
    head = head[:104] + struct.pack('<I', zlib.crc32(head)) + head[108:]
    return head + packed


def inspect_payload(blob: bytes) -> dict:
    if not HEADER.size + 18 <= len(blob) < INPUT_END - INPUT_BASE:
        raise ValueError('invalid container length')
    (magic, version, header_bytes, flags, packed_bytes, raw_bytes, load,
     entry, dictionary, raw_crc, packed_crc, raw_sha, packed_sha,
     header_crc, model, stack, entry_address, minimum_ram, reserved) = HEADER.unpack_from(blob)
    if (magic, version, header_bytes, flags, reserved) != (b'PNCZ', 1, HEADER.size, 0, 0):
        raise ValueError('unsupported container header')
    if zlib.crc32(blob[:104] + bytes(4) + blob[108:128]) != header_crc:
        raise ValueError('header CRC mismatch')
    _bounds(raw_bytes, entry)
    if (load != OUTPUT_BASE or dictionary != DICT_BYTES or packed_bytes != len(blob) - HEADER.size
            or model not in MODEL_RAM or entry != 0 or entry_address != OUTPUT_BASE
            or stack != OUTPUT_BASE + MODEL_RAM[model] or minimum_ram != MODEL_RAM[model]):
        raise ValueError('invalid lengths or address contract')
    packed = blob[HEADER.size:]
    if packed[:5] != b'\x5d\x00\x00\x80\x00' or struct.unpack_from('<Q', packed, 5)[0] != raw_bytes:
        raise ValueError('unsupported LZMA-alone properties or output length')
    if zlib.crc32(packed) != packed_crc or hashlib.sha256(packed).digest() != packed_sha:
        raise ValueError('compressed input checksum mismatch')
    return {'schema': 'phoeNirvana-compressed-payload-v1', 'algorithm': 'LZMA-alone',
            'container_bytes': len(blob), 'packed_bytes': packed_bytes, 'raw_bytes': raw_bytes,
            'load_address': load, 'output_end': load + raw_bytes, 'entry_offset': entry,
            'dictionary_bytes': dictionary, 'raw_crc32': raw_crc, 'packed_crc32': packed_crc,
            'model_mask': model, 'stack_address': stack, 'entry_address': entry_address,
            'min_ram_bytes': minimum_ram, 'target_identity_verified': False,
            'raw_sha256': raw_sha.hex(), 'packed_sha256': packed_sha.hex(),
            'container_sha256': hashlib.sha256(blob).hexdigest(),
            'input_window_free_bytes': INPUT_END - INPUT_BASE - len(blob)}


def unpack_payload(blob: bytes) -> bytes:
    info = inspect_payload(blob)
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=32 << 20)
    try:
        raw = decoder.decompress(blob[HEADER.size:], max_length=info['raw_bytes'] + 1)
    except lzma.LZMAError as error:
        raise ValueError('invalid LZMA stream') from error
    if not decoder.eof or decoder.unused_data or len(raw) != info['raw_bytes']:
        raise ValueError('truncated, trailing or incorrect-length LZMA stream')
    if zlib.crc32(raw) != info['raw_crc32'] or hashlib.sha256(raw).hexdigest() != info['raw_sha256']:
        raise ValueError('decoded output checksum mismatch')
    return raw


def pack_npb(npb: bytes) -> bytes:
    """Validate and retain the represented NPB1 contract, rejecting any loss."""
    module_spec = importlib.util.spec_from_file_location('pn_original_npb', Path(__file__).resolve().parents[1]/'package.py')
    package = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(package)
    header = package.validate(npb)
    model = header['model_mask']
    if (model not in MODEL_RAM or header['load_address'] != OUTPUT_BASE
            or header['entry_address'] != OUTPUT_BASE
            or header['stack_address'] != OUTPUT_BASE + MODEL_RAM[model]
            or header['min_ram_bytes'] != MODEL_RAM[model]
            or any(header['r'+str(i)] for i in range(4))):
        raise ValueError('NPB1 target/register contract is not representable by PNCZ v1')
    return pack_payload(npb[64:], model_mask=model)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=['pack', 'unpack', 'verify'])
    parser.add_argument('input', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--entry-offset', type=lambda x: int(x, 0), default=0)
    parser.add_argument('--model', choices=['cm', 'cx'], help='required for raw input; must match NPB1 when supplied')
    args = parser.parse_args()
    if args.output and args.output.resolve() == args.input.resolve():
        parser.error('output must not overwrite the input')
    if args.operation != 'verify' and not args.output:
        parser.error('--output is required')
    data = args.input.read_bytes()
    if args.operation == 'pack':
        if data[:4] == b'NPB1':
            if args.entry_offset:
                parser.error('NPB1 already supplies the entry contract')
            blob = pack_npb(data)
            if args.model and inspect_payload(blob)['model_mask'] != {'cx':1,'cm':2}[args.model]:
                parser.error('--model disagrees with NPB1')
            raw = data[64:]
        else:
            if not args.model:
                parser.error('raw input requires explicit --model; prefer validated NPB1')
            raw = data
            blob = pack_payload(raw, model_mask={'cx':1,'cm':2}[args.model], entry_offset=args.entry_offset)
        if unpack_payload(blob) != raw:
            raise ValueError('independent host decoder roundtrip failed')
        result = blob
    else:
        blob = data
        result = unpack_payload(blob)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(result)
    print(json.dumps(inspect_payload(blob), indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
