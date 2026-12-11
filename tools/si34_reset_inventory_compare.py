#!/usr/bin/env python3
"""Verify complete read-only native inventories around fresh reset experiments.

The component inventory checks every row, read count, native close and NAND
audit. It does not turn a component probe into an ordinary UI run. Identical
after-media from independent reset cases can share one complete read.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from audit_si34_power_paths import STOCK31
from report_si34_return_inventory import diff
from si34_usb_cable_profile import pin
from validate_si34_usb_cable_model import check, exact
from verify_si2_runtime_state import Snapshot

CONTAINER = 'A:\\phoe-os.pnsc'


def inventory(path, media, model):
    r = json.loads(path.read_text())
    check(r['schema'] == 'phoe-si34-stock31-native-controller-probe/1' and r['stage'] == 'inventory' and
          not r['hardware'] and not r['full_OS'] and not r['resident_integration'], 'inventory component scope')
    check(r['returncode'] == 0 and r['source_files_unchanged_during_run'] and r['NAND_input_unchanged'] and
          r['NAND_mutation_intents'] == 0 and r['NAND_audit_complete'], 'inventory changed inputs or did not finish')
    for ref in r['source_pins'] + [r['original_NAND'], r['device_config']]:
        exact(ref)
    check(all(r['original_NAND'][k] == media[k] for k in ('bytes', 'sha256')), 'inventory belongs to different media')
    check(model in r['source_pins'] and any(x['sha256'] == STOCK31 for x in r['source_pins']), 'raw/model identity differs')
    s = r['summary']
    check(s['stop_reason'] == 'stop-pc' and s['pc'] == r['probe_symbols']['pnr_phys_stop'] and
          s['unsupported_accesses'] == 0 and s['halted_exception'] == -1 and
          not any(s['fault_state'].values()) and s['exception_counts'] == [0]*8, 'native inventory faulted')
    w, stats = r['probe_report_words'], r['resident_stats_words']
    check(w[:4] == [0x33594850,3,0,0] and w[4] and w[7] == 0 and stats[3] == stats[12] == 0 and
          r['native_geometry']['bounded'], 'mount/format-denial/allocator failure')
    audit = path.parent / 'nand.jsonl'
    events = [json.loads(line) for line in audit.read_text().splitlines()]
    check(not any(e['kind'] == 'mutation-intent' for e in events) and
          any(e['kind'] == 'audit-coverage' and e.get('complete') for e in events), 'read-only audit failed')
    ram_path = path.parent / 'inventory.ram.bin'
    ram = ram_path.read_bytes()
    check(len(ram) == 32+512*304, 'inventory RAM length differs')
    header = list(struct.unpack_from('<8I', ram))
    check(header == r['inventory']['header'] and header[:2] == [0x33564e49,2] and
          0 < header[2] <= 512 and header[6:] == [0,0], 'incomplete native inventory header')
    rows = []
    for i in range(header[2]):
        row = ram[32+i*304:32+(i+1)*304]
        check(b'\0' in row[:256], 'unterminated inventory path')
        name = row[:256].split(b'\0',1)[0].decode('utf-8')
        check(name.startswith('A:\\') and '/' not in name and
              all(p not in ('','.','..') for p in name[3:].split('\\')), 'noncanonical native path')
        size, attr = struct.unpack_from('<II', row, 256)
        read, state = struct.unpack_from('<II', row, 296)
        check(state == 2 and read == (0 if attr & 16 else size), 'incomplete native file read')
        item = dict(path=name, bytes=size, attr=attr)
        if not attr & 16:
            item['sha256'] = row[264:296].hex()
        rows.append(item)
    rows.sort(key=lambda x:x['path'])
    check(len({x['path'].casefold() for x in rows}) == len(rows), 'duplicate native directory entry')
    files = [x for x in rows if not x['attr'] & 16]
    check(header[3:6] == [len(rows)-len(files)+1,len(files),sum(x['bytes'] for x in files)], 'native totals differ')
    check(rows == json.loads((path.parent/'inventory-native.json').read_text()), 'parsed native RAM differs from JSON')
    counts = {x['pc']:x['hits'] for x in s['pc_watches']}
    check(counts.get(0x10395630) == counts.get(0x10396164) == len(files), 'native file open/close totals differ')
    return rows, dict(result=pin(path), inventory=pin(path.parent/'inventory-native.json'),
        RAM=pin(ram_path), audit=pin(audit), exact_media=media, entries=len(rows), files=len(files),
        directories_excluding_root=len(rows)-len(files), native_read_bytes=header[5],
        all_native_rows_finished=True, all_native_file_bytes_read=True, native_open_close_balanced=True,
        zero_NAND_mutations=True, input_NAND_unchanged=True, independent_component_not_UI_flow=True)


def stock_code(case_path, case, raw):
    ref = case['final_observed_pair']['snapshot']
    exact(ref)
    s = Snapshot(ref['path'], dict(nand=4232,arm=204,cpu_events=4))
    regions = []
    for address,size in ((0x10000000,4096),(0x10360000,65536),(0x10390000,65536)):
        actual = s.physical(address,size)
        check(actual == raw[address-0x10000000:address-0x10000000+size], 'final stock code region differs')
        regions.append(dict(address=address, bytes=size, sha256=hashlib.sha256(actual).hexdigest()))
    s.finish()
    segment = Path(case['segments'][-1]['path']).parent
    console = segment/'console.log'
    banners = ['Boot Loader Stage 1 (3.00.99)','Boot Loader Stage 2 (3.10.16)',
               'System build date: Aug 14 2011, 10:56:18']
    check(all(x.encode() in console.read_bytes() for x in banners), 'missing original boot banner')
    return dict(case=pin(case_path), snapshot=ref, console=pin(console), regions=regions,
                actual_original_stock_code_verified=True, banners=banners)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for n in ('baseline','before','after','stock31','output'):
        p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--case',type=Path,action='append',required=True)
    a = p.parse_args()
    baseline = json.loads(a.baseline.read_text())
    check(baseline['passed'] and baseline['source_inputs_unchanged'] and
          not baseline['excluded_guest_or_device_state'], 'fresh baseline absent')
    exact(baseline['plan'])
    bp = json.loads(Path(baseline['plan']['path']).read_text())
    model = bp['transition']['to_model']
    exact(model)
    check(pin(a.stock31)['sha256'] == STOCK31, 'stock reference differs')
    raw = a.stock31.read_bytes()
    cases, codes, after_media = [], [], None
    for path in a.case:
        case = json.loads(path.read_text())
        exact(case['request'])
        request = json.loads(Path(case['request']['path']).read_text())
        check(request['baseline'] == pin(a.baseline) and request['model'] == model and
              case['source_inputs_unchanged'] and case['boundary_contract_passed'] and
              case['actual_Boot1_Boot2_stock_entry_reached'] and case['final_guest_segment_clean'] and
              not case['physical_hardware'], 'reset case is not a clean independently observed boundary')
        media = case['final_observed_pair']['NAND']
        exact(media)
        if after_media:
            check(all(media[k] == after_media[k] for k in ('bytes','sha256')), 'after-media differ; separate inventories required')
        else:
            after_media = media
        cases.append(dict(result=pin(path), action=case['action'], final_media=media))
        codes.append(stock_code(path, case, raw))
    before, br = inventory(a.before, bp['inputs']['NAND'], model)
    after, ar = inventory(a.after, after_media, model)
    changes = diff(before, after)
    containers = [[x for x in rows if x['path'] == CONTAINER] for rows in (before, after)]
    check(all(len(x) == 1 for x in containers), 'container missing or duplicated')
    unchanged = not any(changes.values())
    report = dict(schema='si34-integrated-reset-native-file-comparison/1', baseline=pin(a.baseline),
        before=br, after=ar, cases=cases, stock_code=codes, differences=changes,
        all_outer_entries_and_file_contents_equal=unchanged,
        container_before=containers[0][0], container_after=containers[1][0],
        complete_container_equal=containers[0] == containers[1],
        one_after_inventory_covers_only_exact_byte_identical_media=True,
        passed=unchanged and containers[0] == containers[1], during_transaction_reset_tested=False,
        physical_hardware=False, physical_power_loss_equivalence=False, whole_system_acceptance=False,
        runner=pin(__file__))
    with a.output.open('x') as f:
        f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result=pin(a.output),passed=report['passed'],entries=len(before),
                          container_SHA256=containers[0][0]['sha256'])))


if __name__ == '__main__':
    main()
