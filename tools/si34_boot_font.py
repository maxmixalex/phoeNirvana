#!/usr/bin/env python3
"""Extract the authorized CM Boot2 tinspiresr7 subset for a private local build.

This reads a NAND file, accepts only the known unencrypted Boot2 3.10.16 image,
and decompresses its data on the host. It never executes or changes firmware.
No glyphs are distributed with the source. The output directory is private.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

ROOT = Path(__file__).resolve().parents[1]
STAGES = ROOT / 'src/boot_display/pn_boot_stages.def'
BOOT_BASE, FONT_ADDRESS = 0x11800000, 0x118f08bc
BOOT_SHA = 'adade910718e709fe400cc6948d5adb503b0e96d177ac15fd74eff85b5a1c0e4'
FONT_SHA = '5b785d2e2b35a71e594218bcd1c496c74386d66069ebcc0fd923804e21080334'
HEIGHT = 13


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(path):
    path = Path(path).resolve(strict=True)
    return dict(path=str(path), bytes=path.stat().st_size, sha256=sha(path.read_bytes()))


def stage_lines(path=STAGES):
    source = Path(path).read_text()
    rows = re.findall(r'^PN_BOOT_STAGE\(([A-Z_]+), "([A-Za-z ]+)"\)$', source, re.M)
    require(0 < len(rows) < 100 and len(set(name for name, _ in rows)) == len(rows), 'stage catalog')
    return [f'{text} ({i}/{len(rows)})...' for i, (_, text) in enumerate(rows, 1)]


def field(data, start, end):
    require(0 <= start <= end - 2 <= len(data) - 2, 'truncated image field')
    kind = int.from_bytes(data[start:start+2], 'big')
    count, start = kind & 15, start + 2
    if count >= 13:
        width = {13: 1, 14: 2, 15: 4}[count]
        require(width <= end - start, 'truncated field length')
        count = int.from_bytes(data[start:start+width], 'big')
        start += width
    require(count <= end - start, 'image field outside partition')
    return kind & 0xfff0, start, count


def decompress(data):
    # Public format: 64 common big-endian halfwords followed by an MSB-first
    # bitstream. A zero selects a six-bit table index; a one precedes 16 bits.
    # Only bounded, unencrypted data is accepted; there is no decryptor here.
    require(len(data) >= 132, 'compressed Boot2 header')
    size = int.from_bytes(data[:4], 'big')
    require(0 < size <= 1 << 20 and size % 2 == 0, 'Boot2 decoded size')
    common = [data[i:i+2] for i in range(4, 132, 2)]
    cursor, available, cache = 132, 0, 0

    def bits(count):
        nonlocal cursor, available, cache
        while available < count:
            require(cursor < len(data), 'truncated Boot2 bitstream')
            cache = (cache << 8) | data[cursor]
            cursor += 1
            available += 8
        available -= count
        value = cache >> available
        cache &= (1 << available) - 1
        return value

    output = bytearray()
    while len(output) < size:
        output.extend(bits(16).to_bytes(2, 'big') if bits(1) else common[bits(6)])
    require(cursor == len(data) and not cache, 'unexpected compressed Boot2 tail')
    require(sha(output) == BOOT_SHA, 'exact CM Boot2 3.10.16 raw identity required')
    # The complete BOOT_SHA identity above also binds every original vector.
    # Keep the words in the private input, not in this source publication.
    return bytes(output)


def from_nand(path):
    path = Path(path)
    require(path.stat().st_size == 138412032, 'CM NAND with 2048+64-byte pages required')
    with path.open('rb') as stream:
        manufacturing = stream.read(0x1000)
        start, end = struct.unpack_from('<2I', manufacturing, 0x870)
        require((start, end) == (0x20000, 0x2c0000), 'CM Boot2 partition boundaries')
        stream.seek(start // 2048 * 2112)
        pages = stream.read((end - start) // 2048 * 2112)
    image = b''.join(pages[i:i+2048] for i in range(0, len(pages), 2112))
    kind, start, count = field(image, 0, len(image))
    require(kind == 0x8000, 'Boot2 top-level field')
    end, fields = start + count, {}
    while start < end:
        kind, start, count = field(image, start, end)
        fields.setdefault(kind, []).append(image[start:start+count])
        start += count
    require(fields.get(0x8040) == [b'BOOT2     '] and fields.get(0x8010) == [b'511', b'512'] and
            fields.get(0x8020) == [b'3.10.16', b''] and
            fields.get(0x8080) == [struct.pack('>II', BOOT_BASE, 1)] and
            len(fields.get(0x8070, [])) == 1, 'exact unencrypted CM Boot2 header')
    packed = fields[0x8070][0]
    raw = decompress(packed)
    offset = FONT_ADDRESS - BOOT_BASE
    size = struct.unpack_from('<I', raw, offset+0x48)[0]
    require(size <= len(raw) - offset, 'font outside original Boot2')
    font = raw[offset:offset+size]
    require(sha(font) == FONT_SHA, 'exact tinspiresr7 identity')
    return font, dict(nand=pin(path), image_base=BOOT_BASE, version='3.10.16', flags=1,
        compressed_bytes=len(packed), compressed_sha256=sha(packed),
        decoded_bytes=len(raw), decoded_sha256=sha(raw), boot_code_executed=False,
        original_NAND_modified=False)


def glyphs(font, lines):
    require(len(font) == 12192 and sha(font) == FONT_SHA, 'exact private tinspiresr7 font')
    u32 = lambda at: struct.unpack_from('<I', font, at)[0]
    u16 = lambda at: struct.unpack_from('<H', font, at)[0]
    require(font[4:36].split(b'\0')[0] == b'tinspiresr7' and font[60:68] == b'NU__FONT' and
            u32(0x48) == len(font) and u16(0x64) == HEIGHT, 'Nucleus font name/height')
    count, locations, metrics, bitmap, rows, pixels = u16(0x7a), *(u32(x) for x in (0x7c, 0x80, 0x8c, 0x90, 0x94))
    stride = u16(bitmap+10)
    require(locations+(count+1)*4 == metrics and metrics+count*4 == bitmap and
            bitmap < rows and rows+HEIGHT*4 == pixels and pixels+HEIGHT*stride == len(font) and
            u16(bitmap+24) == u16(bitmap+26) == 1, 'bounded single-bank 1-bpp font')
    range_count, ranges = u16(0xce), u32(0xd0)
    require(0 < range_count <= 256 and ranges+range_count*8 <= locations, 'Unicode map bounds')
    mapping = {}
    for i in range(range_count):
        first, last, index, bank = struct.unpack_from('<4H', font, ranges+i*8)
        require(first <= last and index+last-first < count and bank == 0, 'Unicode map extent')
        for code in range(first, last+1):
            require(code not in mapping, 'overlapping Unicode maps')
            mapping[code] = index+code-first
    selected = []
    for code in sorted(set(map(ord, ''.join(lines)))):
        require(32 <= code <= 126 and code in mapping, 'stage character unavailable')
        index = mapping[code]
        left, right = u32(locations+4*index), u32(locations+4*(index+1))
        advance, bearing, reserved = struct.unpack_from('<BbH', font, metrics+4*index)
        require(0 <= left <= right <= stride*8 and right-left <= 8 and
                0 < advance <= 16 and -1 <= bearing <= 2 and not reserved, 'bounded glyph metrics')
        packed = []
        for row in range(HEIGHT):
            value = 0
            for col in range(right-left):
                bit = left+col
                if font[pixels+row*stride+bit//8] & (128 >> (bit % 8)):
                    value |= 128 >> col
            packed.append(value)
        selected.append(dict(code=code, advance=advance, bearing=bearing, width=right-left, rows=packed))
    widths = []
    by_code = {g['code']: g for g in selected}
    for text in lines:
        pen, ink_left, ink_right = 0, 0, 0
        require(len(text) < 64, 'boot stage line exceeds stack buffer')
        for c in text:
            g = by_code[ord(c)]
            if g['width']:
                ink_left = min(ink_left, pen+g['bearing'])
                ink_right = max(ink_right, pen+g['bearing']+g['width'])
            pen += g['advance']
        x = (320-pen)//2
        require(0 <= x+ink_left <= x+ink_right <= 320 and pen <= 318, 'stage line clips screen')
        widths.append(dict(text=text, advance_pixels=pen, centered_x=x,
                           ink_left=x+ink_left, ink_right=x+ink_right))
    return selected, widths


def header(selected):
    indices = {g['code']: i for i, g in enumerate(selected)}
    source = ['/* Private local extraction. Do not publish this generated file. */',
        '#ifndef PN_BOOT_FONT_PRIVATE_H', '#define PN_BOOT_FONT_PRIVATE_H',
        '#define PN_BOOT_FONT_HEIGHT 13u',
        'struct pn_boot_glyph { uint8_t advance,width; int8_t bearing; uint8_t rows[13]; };',
        'static const uint8_t pn_boot_font_map[95]={'+','.join(str(indices.get(c,255)) for c in range(32,127))+'};',
        'static const struct pn_boot_glyph pn_boot_font_glyphs[]={']
    for g in selected:
        source.append('{%d,%d,%d,{%s}},' % (g['advance'], g['width'], g['bearing'],
                      ','.join(hex(row) for row in g['rows'])))
    return '\n'.join(source+['};', '#endif', ''])


def load_font(path):
    manifest = json.loads(Path(path).read_text())
    require(manifest['schema'] == 'si34-private-boot-font/1' and
            manifest['font_address'] == FONT_ADDRESS and manifest['private_resource'] is True,
            'private boot font manifest')
    for item in (manifest['font'], manifest['header']):
        require(pin(item['path']) == item, 'private boot font input changed')
    selected, widths = glyphs(Path(manifest['font']['path']).read_bytes(), stage_lines())
    require(Path(manifest['header']['path']).read_text() == header(selected) and
            manifest['line_metrics'] == widths, 'generated subset and current stage catalog differ')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--nand', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    before = pin(args.nand)
    font, provenance = from_nand(args.nand)
    selected, widths = glyphs(font, stage_lines())
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    font_file, header_file = output/'tinspiresr7.private.bin', output/'pn_boot_font.private.h'
    font_file.write_bytes(font)
    header_file.write_text(header(selected))
    require(pin(args.nand) == before, 'source NAND changed during extraction')
    manifest = dict(schema='si34-private-boot-font/1', private_resource=True, provenance=provenance,
        font_address=FONT_ADDRESS, font_name='tinspiresr7', height=HEIGHT, bits_per_pixel=1,
        font=pin(font_file), header=pin(header_file), stage_catalog=pin(STAGES),
        glyph_count=len(selected), subset_bytes=95+16*len(selected),
        line_metrics=widths, tool=pin(__file__), boot_code_executed=False)
    path = output/'FONT.json'
    path.write_text(json.dumps(manifest, indent=2)+'\n')
    load_font(path)
    print(json.dumps(dict(manifest=pin(path), glyph_count=len(selected), subset_bytes=manifest['subset_bytes'],
                          maximum_line_width=max(r['advance_pixels'] for r in widths))))


if __name__ == '__main__':
    main()
