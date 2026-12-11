"""Ported frozen predicates. All file reads use the explicit evidence argument."""
import struct
from host_runtime_modules.si34_memory_fontbanks import BASE, FONT_START, FONT_END, font_records, lz4_functions, require
PAGE = 4096
MAP_START = FONT_START & -PAGE
MAP_END = FONT_END + PAGE - 1 & -PAGE
CACHE_BYTES = 32 * PAGE
CONTROL_BYTES = 2 * PAGE

def make_plan(evidence, raw):
    fonts = font_records(evidence, raw)
    encode, decode = lz4_functions(evidence)
    pointers = [0] * ((MAP_END - MAP_START) // PAGE)
    writes, regions, blocks = ([], [], [])
    for font in fonts[1:]:
        begin = font['address'] + font['metadata_bytes'] + PAGE - 1 & -PAGE
        end = font['address'] + font['bytes'] & -PAGE
        prefix = bytearray()
        first = len(blocks)
        for address in range(begin, end, PAGE):
            original = raw[address - BASE:address - BASE + PAGE]
            encoded = encode(original)
            require(evidence, decode(encoded, PAGE) == original, 'page codec exact round trip')
            stored = begin + len(prefix)
            pointers[(address - MAP_START) // PAGE] = stored
            blocks.append(dict(address=address, stored=stored, encoded_bytes=len(encoded)))
            prefix.extend(struct.pack('<H', len(encoded)))
            prefix.extend(encoded)
            prefix.extend(bytes(-len(prefix) & 3))
        require(evidence, len(prefix) <= end - begin, 'compressed page prefix fits its own bitmap')
        writes.append((begin, bytes(prefix)))
        pool = begin + len(prefix) + PAGE - 1 & -PAGE
        require(evidence, end - pool >= PAGE, 'every non-Chinese font has a pool page')
        regions.append(dict(font=font['name'], header=font['address'], bitmap=font['address'] + struct.unpack_from('<I', raw, font['address'] - BASE + 140)[0], complete_start=begin, complete_end=end, prefix_bytes=len(prefix), first_block=first, blocks=len(blocks) - first, start=pool, bytes=end - pool))
    extent = min((r for r in regions if r['bytes'] >= CACHE_BYTES + CONTROL_BYTES + PAGE), key=lambda r: r['bytes'])
    controls = extent['start']
    cache = controls + CONTROL_BYTES
    extent['start'] += CONTROL_BYTES + CACHE_BYTES
    extent['bytes'] -= CONTROL_BYTES + CACHE_BYTES
    require(evidence, sum((x != 0 for x in pointers)) == len(blocks), 'one entry per original page')
    return (dict(schema='si34-font-independent-pages/1', fonts=regions, blocks=blocks, builtin_bitmaps=[f['address'] + struct.unpack_from('<I', raw, f['address'] - BASE + 140)[0] for f in fonts], page_map=pointers, map_start=MAP_START, map_end=MAP_END, controls_address=controls, controls_bytes=CONTROL_BYTES, cache_address=cache, cache_bytes=CACHE_BYTES, cache_slots=32, encoded_bytes=sum((len(data) for _, data in writes)), conditional_native_free_payload=sum((r['bytes'] - 40 for r in regions)), largest_supplemental_payload=max((r['bytes'] - 40 for r in regions)), native_allocator_reclaimed_bytes=0), writes)
