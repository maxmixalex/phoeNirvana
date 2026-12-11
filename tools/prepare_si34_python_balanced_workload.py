#!/usr/bin/env python3
"""Prepare bounded ordinary Python documents from our saved two-Problem export.

Only the two ordinary deflate Python members change. Native XML and page state
remain byte-identical. A generated file needs ordinary transfer/open/run/save
validation before it is evidence of any calculator behavior.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib

NAMES = ('Document.xml', 'Problem1.xml', 'Problem2.xml', 'ownerone.py', 'ownertwo.py')
MAX_FILE = 128 * 1024
MAX_SOURCE = 32768


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def pin(path):
    return dict(path=str(Path(path).resolve()), **identity(Path(path).read_bytes()))


def read_members(data):
    require(22 <= len(data) <= MAX_FILE and data[:10] == b'*TIMLP0900' and
            data[-22:-18] == b'TIPD', 'bounded native Python TNS envelope')
    disk, start, first, count, size, central, comment = struct.unpack_from('<4H2IH', data, len(data)-18)
    require(disk == start == comment == 0 and first == count == len(NAMES) and
            central + size == len(data)-22, 'exact five-member directory')
    position, next_local, rows = central, 0, []
    for index, expected_name in enumerate(NAMES):
        require(data[position:position+4] == b'PK\x01\x02', 'central signature')
        fields = list(struct.unpack_from('<6H3I5H2I', data, position+4))
        made, version, flags, method, time, date, crc, packed, raw, names, extra, comments, disk, internal, external, local = fields
        require(flags == extra == comments == disk == 0 and local == next_local and
                raw <= 65536 and method == (13 if index < 3 else 8), 'member bounds/type/offset')
        name = data[position+46:position+46+names]
        require(name == expected_name.encode(), 'exact native member order/name')
        base = local + (10 if index == 0 else 4)
        require(index == 0 or data[local:local+4] == b'PK\x03\x04', 'local signature')
        require(struct.unpack_from('<5H3I2H', data, base) ==
                (version, flags, method, time, date, crc, packed, raw, names, 0), 'local/central identity')
        require(data[base+26:base+26+names] == name, 'local member name')
        next_local = base + 26 + names + packed
        require(next_local <= central, 'member overlaps directory')
        body = data[base+26+names:next_local]
        if method == 8:
            decoder = zlib.decompressobj(-15)
            plain = decoder.decompress(body, MAX_SOURCE+1)
            require(decoder.eof and not decoder.unused_data and not decoder.unconsumed_tail and
                    len(plain) == raw and zlib.crc32(plain) == crc, 'Python source CRC/length/termination')
        else:
            plain = None
        rows.append(dict(name=expected_name, fields=fields, body=body, plain=plain))
        position += 46 + names
    require(position == central+size and next_local == central, 'exact archive consumption')
    return rows


def pack_members(rows):
    local, directory = bytearray(), bytearray()
    for index, row in enumerate(rows):
        fields = row['fields'].copy()
        fields[15] = len(local)
        name, body = row['name'].encode(), row['body']
        made, version, flags, method, time, date, crc, packed, raw, names, extra, comments, disk, internal, external, offset = fields
        local += b'*TIMLP0900' if index == 0 else b'PK\x03\x04'
        local += struct.pack('<5H3I2H', version, flags, method, time, date, crc, packed, raw, names, 0)
        local += name + body
        directory += b'PK\x01\x02' + struct.pack('<6H3I5H2I', *fields) + name
    return bytes(local+directory+b'TIPD'+struct.pack('<4H2IH', 0, 0, len(rows), len(rows), len(directory), len(local), 0))


def program(target_bytes, variable, count):
    require(type(target_bytes) is int and 1024 <= target_bytes <= MAX_SOURCE and
            variable in ('a', 'b') and count in (30000, 50000), 'bounded reviewed workload')
    # Many ordinary definitions exercise Editor text and parser input. Comments
    # pad the exact source size; they are not presented as live GC allocations.
    pieces = ['# Balanced arena experiment: ordinary Editor source.\nimport gc\n']
    for index in range(target_bytes//128):
        pieces.append('def source_%03d(v):\n    return v+%d\n' % (index, index))
    pieces.append('%s=list(range(%d))\nprint(len(%s))\nprint(sum(%s))\n' % (variable, count, variable, variable))
    pieces.append('print("gc_endpoint",gc.mem_alloc(),gc.mem_free())\n')
    body = ''.join(pieces).encode('ascii')
    remaining = target_bytes-len(body)
    require(remaining >= 2, 'source padding space')
    # Keep every line bounded; a single enormous comment would instead test a
    # line-length edge case that is unrelated to an ordinary larger program.
    while remaining:
        amount = min(72, remaining)
        if amount == 1:
            body += b'\n'
        else:
            body += b'#'+b'.'*(amount-2)+b'\n'
        remaining -= amount
    require(len(body) == target_bytes, 'exact source size')
    compile(body, '<balanced-workload>', 'exec')
    return body


def prepare(template, output, source_bytes, usb_protocol='nnse'):
    require(usb_protocol in ('nnse', 'navnet'), 'explicit supported USB protocol')
    before = pin(template)
    data = Path(template).read_bytes()
    rows = read_members(data)
    require(pack_members(rows) == data, 'native template exact envelope roundtrip')
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    expected = {}
    for row, variable, count in zip(rows[3:], ('a', 'b'), (50000, 30000)):
        body = program(source_bytes, variable, count)
        compressor = zlib.compressobj(level=6, wbits=-15)
        packed = compressor.compress(body)+compressor.flush()
        row['body'], row['plain'] = packed, body
        row['fields'][6:9] = [zlib.crc32(body), len(packed), len(body)]
        (output/row['name']).write_bytes(body)
        expected[row['name']] = dict(**identity(body), list_length=count,
            arithmetic_sum=count*(count-1)//2, source_functions=source_bytes//128)
    candidate = pack_members(rows)
    reread = read_members(candidate)
    require(all(row['plain'] == expected_row['plain'] for row, expected_row in zip(reread[3:], rows[3:])),
            'generated Python exact decode')
    original = read_members(data)
    require(all(row['body'] == old['body'] and row['fields'][:15] == old['fields'][:15]
                for row, old in zip(reread[:3], original[:3])), 'native XML/state changed')
    name = 'balanced-%dk.tns' % (source_bytes//1024)
    path = output/name
    path.write_bytes(candidate)
    require(pin(template) == before, 'template changed during preparation')
    result = dict(schema='si34-python-balanced-ordinary-workload/1', template=before,
        generated_document=pin(path), sources=expected, tool=pin(__file__),
        native_XML_compressed_bytes_unchanged=True, native_problem_and_page_state_unchanged=True,
        exact_template_roundtrip=True, generated_source_CRCs_verified=True,
        ordinary_transfer_open_run_save_pending=True, guest_executed=False,
        source_text_bytes_not_GC_live_bytes=True, GC_endpoint_samples_not_high_water=True,
        expected_owner_count_after_both_run=2, expected_independent_arenas=4,
        usb_protocol=usb_protocol,
        preferred_candidate_bytes=524288, original_fallback_bytes=262144,
        capacity_is_not_guaranteed_before_native_allocation=True,
        physical_execution=False, default_changed=False)
    (output/'WORKLOAD.json').write_text(json.dumps(result, indent=2)+'\n')
    # A normal USB segment only. Its real parent must be chosen and reviewed by
    # the coordinator; this preparation never submits it to a model or device.
    actions=dict(label='transfer independent balanced Python source document', seconds=90,
        wall_seconds=180, usb_after_us=500000, stop_after_usb=True, usb_protocol=usb_protocol,
        send=[dict(local=str(path), remote='/'+name)],
        get=[dict(remote='/'+name, name='readback-'+name, expected=pin(path))])
    (output/'UPLOAD-ACTIONS.json').write_text(json.dumps(actions, indent=2)+'\n')
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--template', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--source-bytes', type=int, choices=(4096, 16384, 32768), default=16384)
    p.add_argument('--usb-protocol', choices=('nnse', 'navnet'), default='nnse',
        help='nnse for the modern 6.4 Python runtime; navnet only for an observed legacy endpoint')
    args = p.parse_args()
    result = prepare(args.template, args.output, args.source_bytes, args.usb_protocol)
    print(json.dumps(dict(document=result['generated_document'], guest_executed=False)))


if __name__ == '__main__':
    main()
