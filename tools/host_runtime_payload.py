"""Frozen strict PNCZ byte predicates; no packing or filesystem operations."""
import hashlib,lzma,struct,zlib
HEADER = struct.Struct('<4sHH8I32s32s6I')

INPUT_BASE, INPUT_END = (294649856, 301989888)

OUTPUT_BASE, OUTPUT_END = (268435456, 293601280)

DICT_BYTES = 1 << 23

MODEL_RAM = {1: 67108864, 2: 33554432}

FILTER = {'id': lzma.FILTER_LZMA1, 'dict_size': DICT_BYTES, 'lc': 3, 'lp': 0, 'pb': 2, 'mode': lzma.MODE_NORMAL, 'nice_len': 273, 'mf': lzma.MF_BT4}

def _bounds(raw_bytes: int, entry_offset: int) -> None:
    if not 0 < raw_bytes < OUTPUT_END - OUTPUT_BASE:
        raise ValueError('output end must be strictly below 0x11800000')
    if not 0 <= entry_offset < raw_bytes or entry_offset % 4:
        raise ValueError('entry offset must be aligned and inside output')

def inspect_payload(blob: bytes) -> dict[str, object]:
    if not HEADER.size + 18 <= len(blob) < INPUT_END - INPUT_BASE:
        raise ValueError('invalid container length')
    magic, version, header_bytes, flags, packed_bytes, raw_bytes, load, entry, dictionary, raw_crc, packed_crc, raw_sha, packed_sha, header_crc, model, stack, entry_address, minimum_ram, reserved = HEADER.unpack_from(blob)
    if (magic, version, header_bytes, flags, reserved) != (b'PNCZ', 1, HEADER.size, 0, 0):
        raise ValueError('unsupported container header')
    if zlib.crc32(blob[:104] + bytes(4) + blob[108:128]) != header_crc:
        raise ValueError('header CRC mismatch')
    _bounds(raw_bytes, entry)
    if load != OUTPUT_BASE or dictionary != DICT_BYTES or packed_bytes != len(blob) - HEADER.size or (model not in MODEL_RAM) or (entry != 0) or (entry_address != OUTPUT_BASE) or (stack != OUTPUT_BASE + MODEL_RAM[model]) or (minimum_ram != MODEL_RAM[model]):
        raise ValueError('invalid lengths or address contract')
    packed = blob[HEADER.size:]
    if packed[:5] != b']\x00\x00\x80\x00' or struct.unpack_from('<Q', packed, 5)[0] != raw_bytes:
        raise ValueError('unsupported LZMA-alone properties or output length')
    if zlib.crc32(packed) != packed_crc or hashlib.sha256(packed).digest() != packed_sha:
        raise ValueError('compressed input checksum mismatch')
    return {'schema': 'phoeNirvana-compressed-payload-v1', 'algorithm': 'LZMA-alone', 'container_bytes': len(blob), 'packed_bytes': packed_bytes, 'raw_bytes': raw_bytes, 'load_address': load, 'output_end': load + raw_bytes, 'entry_offset': entry, 'dictionary_bytes': dictionary, 'raw_crc32': raw_crc, 'packed_crc32': packed_crc, 'model_mask': model, 'stack_address': stack, 'entry_address': entry_address, 'min_ram_bytes': minimum_ram, 'target_identity_verified': False, 'raw_sha256': raw_sha.hex(), 'packed_sha256': packed_sha.hex(), 'container_sha256': hashlib.sha256(blob).hexdigest(), 'input_window_free_bytes': INPUT_END - INPUT_BASE - len(blob)}

def unpack_payload(blob: bytes) -> bytes:
    info = inspect_payload(blob)
    if not isinstance(info["raw_bytes"], int) or not isinstance(info["algorithm"], str):
        raise ValueError("invalid payload metadata")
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
