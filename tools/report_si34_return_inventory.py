#!/usr/bin/env python3
"""Compare complete original-ARM inventories of two accepted return media.

Read-only: this starts no guest and changes no input or historical verdict.
The stock inventory component retains its exact 348-entry baseline criterion;
this report separately qualifies complete reads of the two current endpoints.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

STOCK_SHA = 'c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
MODEL_SHA = '119a840670c477bd88eb1e5aa727c5396469691745212a8a474b90662810353a'
CONTAINER = 'A:\\phoe-os.pnsc'


def check(ok, why):
    if not ok:
        raise ValueError(why)


def pin(path):
    path = Path(path).resolve(strict=True)
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return dict(path=str(path), bytes=path.stat().st_size, sha256=h.hexdigest())


def checked(ref):
    check(pin(ref['path']) == ref, 'input pin changed: ' + ref['path'])
    return Path(ref['path'])


def diff(before, after):
    a, b = ({r['path']: r for r in rows} for rows in (before, after))
    return dict(added=[b[p] for p in sorted(b.keys() - a.keys())],
                removed=[a[p] for p in sorted(a.keys() - b.keys())],
                changed=[dict(before=a[p], after=b[p]) for p in sorted(a.keys() & b.keys()) if a[p] != b[p]])


def inventory(result_path, endpoint_path):
    result_path = Path(result_path)
    out = result_path.parent
    result = json.loads(result_path.read_text())
    endpoint = json.loads(Path(endpoint_path).read_text())
    check(endpoint['model_segment_accepted'] and endpoint['source_inputs_unchanged'] and
          endpoint['guest_registers_or_PC_changed'] is False and endpoint['physical_hardware'] is False,
          'media must belong to an accepted ordinary endpoint')
    target = endpoint['paired_state']['NAND']
    actual = result['original_NAND']
    check(all(actual[k] == target[k] for k in ('bytes', 'sha256')),
          'inventory is not the exact accepted endpoint media')
    checked(actual)
    check(result['schema'] == 'phoe-si34-stock31-native-controller-probe/1' and
          result['stage'] == 'inventory' and result['hardware'] is False and result['full_OS'] is False and
          result['resident_integration'] is False, 'wrong inventory component scope')
    check(result['source_files_unchanged_during_run'] and result['NAND_input_unchanged'] and
          result['NAND_mutation_intents'] == 0 and result['NAND_audit_complete'] and
          result['returncode'] == 0, 'source, read-only audit or process check failed')
    for ref in result['source_pins']:
        checked(ref)
    check(any(p['sha256'] == STOCK_SHA for p in result['source_pins']) and
          any(p['sha256'] == MODEL_SHA for p in result['source_pins']), 'unqualified raw/model identity')
    s = result['summary']
    check(s['stop_reason'] == 'stop-pc' and s['pc'] == result['probe_symbols']['pnr_phys_stop'] and
          s['unsupported_accesses'] == 0 and s['halted_exception'] == -1 and
          all(v == 0 for v in s['fault_state'].values()) and s['exception_counts'] == [0] * 8,
          'native inventory did not complete without a fault')
    words = result['probe_report_words']
    stats = result['resident_stats_words']
    check(words[:4] == [0x33594850, 3, 0, 0] and words[4] != 0 and words[7] == 0 and
          stats[3] == stats[12] == 0 and result['native_geometry']['bounded'],
          'original mount/native return/format-denial/allocator check failed')
    audit_path = out / 'nand.jsonl'
    events = [json.loads(line) for line in audit_path.read_text().splitlines()]
    check(not any(e.get('kind') == 'mutation-intent' for e in events) and
          any(e.get('kind') == 'audit-coverage' and e.get('complete') for e in events),
          'actual NAND audit is incomplete or contains a write intent')
    ram_path = out / 'inventory.ram.bin'
    data = ram_path.read_bytes()
    check(len(data) == 32 + 512 * 304, 'wrong inventory RAM length')
    header = list(struct.unpack_from('<8I', data))
    check(header == result['inventory']['header'] and header[0:2] == [0x33564e49, 2] and
          0 < header[2] <= 512 and header[6:] == [0, 0], 'incomplete native inventory header')
    rows = []
    for index in range(header[2]):
        row = data[32 + index * 304:32 + (index + 1) * 304]
        path_data = row[:256]
        check(b'\0' in path_data, 'unterminated inventory path')
        path = path_data.split(b'\0', 1)[0].decode('utf-8')
        check(path.startswith('A:\\') and '/' not in path and
              all(p not in ('', '.', '..') for p in path[3:].split('\\')),
              'noncanonical original path')
        size, attr = struct.unpack_from('<II', row, 256)
        read_bytes, state = struct.unpack_from('<II', row, 296)
        check(state == 2, 'native row did not finish: ' + path)
        item = dict(path=path, bytes=size, attr=attr)
        if attr & 16:
            check(read_bytes == 0, 'directory row has file read count')
        else:
            check(read_bytes == size, 'native file read was incomplete: ' + path)
            item['sha256'] = row[264:296].hex()
        rows.append(item)
    rows.sort(key=lambda r: r['path'])
    check(len({r['path'].casefold() for r in rows}) == len(rows), 'duplicate directory entry')
    files = [r for r in rows if not r['attr'] & 16]
    dirs = len(rows) - len(files)
    check(header[3:6] == [dirs + 1, len(files), sum(r['bytes'] for r in files)],
          'native directory/file/byte totals differ')
    json_path = out / 'inventory-native.json'
    check(rows == json.loads(json_path.read_text()), 'RAM rows differ from retained host inventory')
    counts = {e['pc']: e['hits'] for e in s['pc_watches']}
    check(counts.get(0x10395630) == counts.get(0x10396164) == len(files),
          'original file open/close count differs from completed rows')
    baseline_ref = result['inventory']['baseline_manifest']
    baseline = json.loads(checked(baseline_ref).read_text())
    same = rows == baseline
    check(result['inventory']['native_complete'] is True and
          result['inventory']['exact_matches_baseline'] == same and
          result['component_returned_nonzero'] == same, 'historical baseline verdict is inconsistent')
    return rows, dict(result=pin(result_path), ordinary_endpoint=pin(endpoint_path),
        accepted_endpoint_NAND=target, exact_inventory_input=actual,
        inventory=pin(json_path), inventory_RAM=pin(ram_path), NAND_audit=pin(audit_path),
        complete_original_native_inventory=True, entries=len(rows), directories_excluding_root=dirs,
        files=len(files), file_bytes=header[5], original_open_calls=counts[0x10395630],
        original_close_calls=counts[0x10396164], all_rows_finished=True,
        all_file_bytes_read=True, native_EOF_and_close_checks_passed=True,
        all_directories_enumerated_and_closed=True, NAND_mutation_intents=0,
        full_NAND_input_unchanged=True, source_inputs_unchanged=True,
        historical_baseline=dict(manifest=baseline_ref, entries=len(baseline),
            original_exact_verdict=same, original_result_unmodified=True,
            differences=diff(baseline, rows)), probe_elf=result['probe_elf'],
        device_config=result['device_config'], source_pins=result['source_pins'])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('before-run', 'after-run', 'before-endpoint', 'after-endpoint', 'launcher-build', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    check(not a.output.exists() and not a.output.with_suffix('.tool.py').exists(), 'output must be new')
    before, br = inventory(a.before_run, a.before_endpoint)
    after, ar = inventory(a.after_run, a.after_endpoint)
    build = json.loads(a.launcher_build.read_text())
    check(build['schema'] == 'si34-ordinary-launcher-live-VFS-build/2', 'wrong launcher manifest')
    tns = [r for r in build['artifacts'] if r['path'].endswith('.tns')]
    check(len(tns) == 1, 'ambiguous launcher artifact')
    paired = []
    for path, ref in (('A:\\documents\\payload.pncz.tns', build['paired_payload']),
                      ('A:\\documents\\si34-live-v2.tns', tns[0])):
        checked(ref)
        for rows in (before, after):
            found = [r for r in rows if r['path'] == path]
            check(len(found) == 1 and all(found[0][k] == ref[k] for k in ('bytes', 'sha256')),
                  'paired upload content differs: ' + path)
        paired.append(dict(path=path, expected=ref, both_full_native_reads_equal=True))
    changes = diff(before, after)
    outside = dict(added=[r for r in changes['added'] if r['path'] != CONTAINER],
                   removed=[r for r in changes['removed'] if r['path'] != CONTAINER],
                   changed=[r for r in changes['changed'] if r['before']['path'] != CONTAINER])
    containers = [[r for r in rows if r['path'] == CONTAINER] for rows in (before, after)]
    check(all(len(x) == 1 for x in containers), 'project container missing/ambiguous')
    report = dict(schema='si34-native-return-complete-file-comparison/1',
        before=br, after=ar, launcher_build=pin(a.launcher_build), paired_uploads=paired,
        changes=changes, unchanged_entries=len(before) - len(changes['removed']) - len(changes['changed']),
        exact_project_container_path=CONTAINER, project_container=[x[0] for x in containers],
        outside_project_container_changes=outside, all_other_entries_unchanged=not any(outside.values()),
        full_native_file_enumeration_read_and_close_verified=True, hardware=False,
        ordinary_UI_resumed=False, guest_executed_by_this_reader=False,
        historical_baseline_criteria_changed=False,
        limits=['Fresh original3.1 ARM read-only component; not a resume of either live OS.',
                'Reports these two exact media endpoints and all enumerated differences.',
                'Does not establish physical durability, power-loss behavior or later settings persistence.'])
    source = a.output.with_suffix('.tool.py')
    with source.open('xb') as stream:
        stream.write(Path(__file__).read_bytes())
    report['reader'] = pin(source)
    with a.output.open('x') as stream:
        stream.write(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(report=pin(a.output), entries=len(before),
        unchanged=report['unchanged_entries'], changes={k: len(v) for k, v in changes.items()},
        all_other_entries_unchanged=report['all_other_entries_unchanged'])))


if __name__ == '__main__':
    main()
