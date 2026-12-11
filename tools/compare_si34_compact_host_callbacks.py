#!/usr/bin/env python3
"""Read-only callback-identity comparison for the fixed ordinary CM model.

The raw comparison is retained. This recognizes only five verified native host
ELF callback addresses and the explicit host flash pathname, without changing
any snapshot or excluding guest CPU, RAM, event timing or device state.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from si34_compact_pair import MODEL_SHA, checked, verify_pair
from si34_lifecycle_stock import pin, save

FUNCTIONS = ['_Z23throttle_interval_eventi', '_ZL17keypad_scan_eventi',
             'lcd_event', 'timer_cx_event', 'watchdog_event']


def require(ok, message):
    if not ok: raise ValueError(message)


def callback_identity(snapshot, length, model):
    require(pin(model)['sha256'] == MODEL_SHA, 'fixed reviewed ELF model required')
    with Path(model).open('rb') as f:
        elf = ELFFile(f)
        require(elf.elfclass == 64 and elf['e_machine'] == 'EM_X86_64', 'native x86_64 layout required')
        symbols = {s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols()}
        require(symbols['sched']['st_size'] == 152, 'native scheduler size differs')
        offsets = [symbols[name]['st_value'] for name in FUNCTIONS]
    start = length - 384 - 152
    with gzip.open(snapshot, 'rb') as f:
        f.seek(start); sched = f.read(152); suffix = f.read(384)
        require(len(sched) == 152 and len(suffix) == 384 and not f.read(1), 'full scheduler/extension tail required')
    for offset, magic, size in [(0, 0x4d554e50, 32), (32, 0x53534e50, 256),
                                (288, 0x57504e50, 32), (320, 0x48504e50, 64)]:
        require(struct.unpack_from('<3I', suffix, offset) == (magic, 1, size), 'extension geometry differs')
    pointers = [struct.unpack_from('<Q', sched, i * 24 + 16)[0] for i in range(5)]
    bias = pointers[0] - offsets[0]
    require(bias > 0 and bias % 4096 == 0 and all(p == bias + o for p,o in zip(pointers, offsets)),
            'every callback must resolve to its exact ELF symbol at one page-aligned load bias')
    return dict(scheduler_start=start, ELF_load_bias=bias,
        callbacks=[dict(name=n, offset=start+i*24+16, bytes=8, pointer=p, ELF_offset=o)
                   for i,(n,p,o) in enumerate(zip(FUNCTIONS, pointers, offsets))])


def compare(raw_path, callback_proof_path):
    raw_pin, source_pin = pin(raw_path), pin(callback_proof_path)
    raw = json.loads(Path(raw_path).read_text()); source = json.loads(Path(callback_proof_path).read_text())
    require(raw['schema'] == 'si34-compact-ordinary-execution-comparison/1', 'raw comparison required')
    require(source['schema'] == 'si34-compact-host-callback-identity/1' and source['passed'] and
            source['raw_comparison'] == raw_pin and not source['normalization_applied'], 'independent raw callback proof required')
    checked(source['model'])
    for row in source['source']: checked(row)
    for key in ('same_exact_parent_and_actions', 'summary_equal_except_host_elapsed_ns',
                'frames_every_byte_equal', 'cumulative_delta_every_byte_equal', 'complete_NAND_equal', 'inputs_unchanged'):
        require(raw[key], 'raw comparison prerequisite failed: ' + key)
    require(not raw['raw_NAND_created_by_compact'], 'unexpected compact raw NAND')
    proofs = [verify_pair(p['result']['path'], p['base']['path']) for p in raw['inputs']]
    require(proofs == raw['inputs'], 'endpoint closure changed after raw comparison')
    lengths = [p['snapshot_verification']['decompressed_bytes'] for p in proofs]
    require(lengths[0] == lengths[1], 'native serialized lengths differ')
    model = source['model']['path']
    callbacks = [callback_identity(p['snapshot']['path'], length, model) for p,length in zip(proofs, lengths)]
    require(callbacks[0]['scheduler_start'] == callbacks[1]['scheduler_start'], 'scheduler positions differ')
    digests = [hashlib.sha256(), hashlib.sha256()]; count = 0; equal = True
    with gzip.open(proofs[0]['snapshot']['path'], 'rb') as a, gzip.open(proofs[1]['snapshot']['path'], 'rb') as b:
        while True:
            chunks = [a.read(65536), b.read(65536)]
            require(len(chunks[0]) == len(chunks[1]), 'serialized length changed')
            if not chunks[0]: break
            canonical = []
            for side, chunk in enumerate(chunks):
                data = bytearray(chunk)
                fields = [(520, b'\0' * 512)] + [(r['offset'], struct.pack('<Q', i+1))
                    for i,r in enumerate(callbacks[side]['callbacks'])]
                for start, value in fields:
                    lo, hi = max(count, start), min(count+len(data), start+len(value))
                    if lo < hi: data[lo-count:hi-count] = value[lo-start:hi-start]
                digests[side].update(data); canonical.append(data)
            equal &= canonical[0] == canonical[1]; count += len(chunks[0])
    require(count == lengths[0], 'incomplete canonical comparison')
    unchanged = all(pin(p['snapshot']['path']) == p['snapshot'] for p in proofs)
    return dict(schema='si34-compact-ordinary-callback-canonical-comparison/1', passed=bool(equal and unchanged),
        tool=pin(__file__), raw_comparison=raw_pin, callback_source_proof=source_pin,
        raw_snapshot_comparison_passed=raw['passed'], full_original_snapshots_unchanged=unchanged,
        canonical_serialized_bytes=count, canonical_SHA256=[d.hexdigest() for d in digests],
        all_serialized_guest_state_equal=equal, callbacks=callbacks,
        only_host_fields_compared_by_identity=['512-byte host flash pathname', 'five verified 8-byte ELF callback addresses'],
        guest_CPU_RAM_events_or_devices_excluded=False, model_executed=False,
        conclusion='One same-parent 2-second ordinary idle comparison; no application, power or physical-hardware qualification.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('raw', 'callback-proof', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    require(not args.output.exists(), 'new canonical report required')
    result = compare(args.raw, args.callback_proof); save(args.output, result)
    print(json.dumps({k:result[k] for k in ('passed', 'raw_snapshot_comparison_passed', 'all_serialized_guest_state_equal')}))
    return 0 if result['passed'] else 1


if __name__ == '__main__': raise SystemExit(main())
