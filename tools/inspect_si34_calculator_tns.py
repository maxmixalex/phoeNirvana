#!/usr/bin/env python3
"""Read only our bounded two-member Calculator exports and verify their XML CRCs."""
import argparse
import json
from pathlib import Path
import resource
import struct
import zlib

from si34_launcher_handoff.compare_native_tns import backend, check, identity, inflate, pin


def inspect(path, output, decoder):
    before = pin(path)
    data = path.read_bytes()
    check(22 <= len(data) <= 65536 and data[:10] == b'*TIMLP0601' and
          data[-22:-18] == b'TIPD', 'exact bounded observed Calculator envelope')
    disk, start, first_count, count, size, central, comment = struct.unpack_from('<4H2IH', data, len(data)-18)
    check(disk == start == comment == 0 and first_count == count == 2 and
          central+size == len(data)-22, 'two-member single-volume directory')
    output.mkdir(parents=True, exist_ok=False)
    position, next_local, rows, names_seen = central, 0, [], set()
    for index in range(count):
        check(data[position:position+4] == b'PK\x01\x02', 'central directory signature')
        made, version, flags, method, time, date, crc, packed, raw, names, extra, comments, disk, internal, external, local = struct.unpack_from('<6H3I5H2I', data, position+4)
        check(flags == extra == comments == disk == 0 and method in (8, 13) and
              raw <= 65536 and local == next_local, 'member bounds or flags')
        name = data[position+46:position+46+names].decode('ascii')
        check(name in ('Document.xml', 'Problem1.xml') and name not in names_seen,
              'expected unique Calculator member')
        names_seen.add(name)
        base = local+(10 if index == 0 else 4)
        if index:
            check(data[local:local+4] == b'PK\x03\x04', 'local signature')
        check(struct.unpack_from('<5H3I2H', data, base) ==
              (version, flags, method, time, date, crc, packed, raw, names, 0),
              'local and central metadata differ')
        payload = base+26+names
        check(data[base+26:payload] == name.encode(), 'local member name differs')
        next_local = payload+packed
        check(next_local <= central, 'member overlaps directory')
        body = data[payload:next_local]
        clear = (decoder.decode_method13(body, raw, tixc_backend=decoder.PureTixcExpander())
                 if method == 13 else inflate(body))
        check(len(clear) == raw and zlib.crc32(clear) == crc, 'decoded member length or CRC differs')
        destination = output/name
        destination.write_bytes(clear)
        rows.append(dict(name=name, method=method, packed=identity(body), decoded=pin(destination),
                         advertised_crc32=f'{crc:08x}', decoded_CRC_verified=True))
        position += 46+names
    check(position == central+size and next_local == central and pin(path) == before,
          'directory consumption or immutable input differs')
    return dict(input=before, members=rows, exact_directory_consumption=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('vendor', 'before', 'after', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_AS, (256*1024*1024, 256*1024*1024))
    resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
    args.output.mkdir(parents=True, exist_ok=False)
    decoder, provenance = backend(args.vendor.resolve())
    before = inspect(args.before, args.output/'before', decoder)
    after = inspect(args.after, args.output/'after', decoder)
    report = dict(schema='si34-self-created-Calculator-TNS-inspection/1',
        before=before, after=after, decoder=provenance,
        comparisons=[dict(name=name, equal=(args.output/'before'/name).read_bytes() ==
                         (args.output/'after'/name).read_bytes()) for name in ('Document.xml', 'Problem1.xml')],
        input_archives_unchanged=True, native_document_execution_inferred=False,
        model_executed=False, physical_execution=False, tool=pin(__file__))
    (args.output/'RESULT.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(before=before['input'], after=after['input'],
                         all_four_decoded_members_CRC_verified=True)))


if __name__ == '__main__':
    main()
