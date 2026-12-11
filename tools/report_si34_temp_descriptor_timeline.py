#!/usr/bin/env python3
"""Extract an ordinary save's observed reservation/writer descriptor sequence.

This reads an exact SAVE report and its pinned trace/module. No guest resumes,
PC injections, file changes or unobserved foreign-owner guarantees are made.
"""
import argparse
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile
from build_si34_save_publish import load_module, pin, check


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report_pin = pin(args.report)
    r = json.loads(args.report.read_text())
    check(r['model_segment_accepted'] and r['actual_module_RX_and_hooks_verified'] and
          r['outcome'] == 'completed-native-save-receipt' and r['input_files_unchanged'],
          'requires actual completed ordinary save observation')
    for name in ('module', 'snapshot', 'NAND', 'trace', 'result'):
        check(pin(r[name]['path']) == r[name], 'observation input changed: '+name)
    module, _, symbols = load_module(r['module']['path'])
    check('pnft_cm24' in symbols and r['pc_watches']['records_omitted'] == 0,
          'temporary candidate and complete requested watches required')
    with Path(module['elf']['path']).open('rb') as stream:
        elf = ELFFile(stream)
        owner = next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name == 'pn34_save_guard')
        lo, hi = owner['st_value'], owner['st_value']+owner['st_size']
        returns = []
        for segment in elf.iter_segments():
            if segment['p_type'] != 'PT_LOAD' or not segment['p_flags'] & 1:
                continue
            data, base = segment.data(), segment['p_vaddr']
            for pc in range(lo, hi, 4):
                word = struct.unpack_from('<I', data, pc-base)[0]
                if word >> 24 != 0xeb:
                    continue
                delta = word & 0xffffff
                if delta & 0x800000:
                    delta -= 0x1000000
                if pc+8+delta*4 == symbols['pnft_cm24_bind']:
                    returns.append(pc+4)
        check(len(returns) == 1, 'exact reservation binding call shape')
    rows = r['pc_watches']['records']
    def one(address):
        found = [row for row in rows if row['pc'] == address]
        check(len(found) == 1, 'requires exactly one observed '+hex(address))
        return found[0]
    bind = one(symbols['pnft_cm24_bind'])
    bound = one(returns[0])
    archive_open = one(symbols['pn34_checked_archive_open'])
    archive_close = one(symbols['pn34_checked_archive_close'])
    drop = one(symbols['pnft_cm24_drop_descriptor'])
    fd = bind['registers'][1]
    check(fd == r['temporary_owner']['identity']['descriptor'] and bound['registers'][0] == 0,
          'successful binding to actual returned descriptor')
    temp = r['paths']['temporary']['address']
    writers = [row for row in rows if row['pc'] == 0x10492c18 and row['registers'][0] == temp and
               archive_open['step'] < row['step'] < archive_close['step']]
    check(len(writers) == 1 and writers[0]['registers'][1] == 4,
          'actual dedicated r+b native open flags')
    closes = [row for row in rows if row['pc'] == 0x10491ca8]
    writer_closes = [row for row in closes if archive_close['step'] < row['step'] < drop['step']]
    check(writer_closes and writer_closes[0]['registers'][0] != fd, 'writer closed distinct descriptor')
    writer_close = writer_closes[0]
    check(not any(row['registers'][0] == fd and bound['step'] < row['step'] < drop['step'] for row in closes),
          'reservation POSIX close observed before publication lease')
    reservation_closes = [row for row in closes if row['step'] > drop['step']]
    check(reservation_closes and reservation_closes[0]['registers'][0] == fd,
          'drop did not call original POSIX close on reservation')
    reservation_close = reservation_closes[0]
    acquisitions = [row for row in rows if row['pc'] == symbols['pnns_cm24_acquire']]
    check(len(acquisitions) == 2 and archive_close['step'] < acquisitions[1]['step'] < drop['step'],
          'descriptor drop must follow second actual lease acquisition')
    witness = [('bind', bind), ('bind_return', bound), ('archive_open', archive_open),
        ('writer_native_open', writers[0]), ('archive_close', archive_close),
        ('writer_native_close', writer_close), ('publication_lease_acquire', acquisitions[1]),
        ('reservation_drop', drop), ('reservation_native_close', reservation_close)]
    task = r['native']['receipt_task']
    for _, row in witness:
        check(row['ttbr'] == 0xa4004000 and row['cpsr'] & 31 in (0x13, 0x1f) and
              task['stack_low'] <= row['registers'][13] < task['stack_high'],
              'witness outside observed native GUI stack/mode bounds')
    check(pin(args.report) == report_pin, 'source report changed')
    result = dict(schema='si34-ordinary-temp-descriptor-timeline/1', report=report_pin,
        module=r['module'], source_result=r['result'], snapshot=r['snapshot'], NAND=r['NAND'], trace=r['trace'],
        actual_GUI_save_completed=True, target=r['paths']['target']['text'],
        reservation_identity=r['temporary_owner']['identity'], writer_POSIX_descriptor=writer_close['registers'][0],
        writer_native_open_flags=writers[0]['registers'][1], reservation_raw_close_before_drop_observed=False,
        distinct_writer_closed_before_reservation=True, reservation_closed_after_second_lease=True,
        observed_GUI_stack_bounds=[task['stack_low'], task['stack_high']],
        ordered_witness=[dict(label=label, **row) for label, row in witness],
        pc_watch_records=r['pc_watches']['recorded_count'], pc_watch_omissions=0,
        serializer=r['serializer_telemetry'], temporary_owner=r['temporary_owner'], queue=r['namespace_queue'],
        lower_close_or_management_bypasses_closed=False, foreign_wait_resume_qualified=False,
        whole_OS_namespace_qualification=False, new_guest_execution=False, tool=pin(__file__))
    with args.output.open('x') as stream:
        stream.write(json.dumps(result, indent=2)+'\n')
    print(json.dumps(dict(report=pin(args.output), reservation=fd,
        writer=writer_close['registers'][0], observed_order_valid=True)))


if __name__ == '__main__':
    main()
