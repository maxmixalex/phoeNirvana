#!/usr/bin/env python3
"""Parser/classifier regressions, explicitly not native save experiments."""
import argparse
from copy import deepcopy
import gzip
import json
from pathlib import Path
import shutil
import tempfile
from report_si34_native_save import (MAGIC, Memory, NATIVE_TTBR, RECEIPT_BYTES, classify,
    elf_layout, load_module, parse_receipt, pin, read_watches, check)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--module', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--layout-compiler', type=Path,
        help='independent ABI validation compiler; frozen runtime module is not rebuilt')
    args = p.parse_args()
    module, _, symbols = load_module(args.module)
    layout = elf_layout(module, symbols, layout_compiler=args.layout_compiler)
    empty = parse_receipt(Memory(bytes(RECEIPT_BYTES), 0), 0x10000000)
    summary = dict(pc=0, registers=[0]*16)
    cases = []

    if layout.get('compiler_derived_layout'):
        from si34_save_receipt_abi import compiler_layout
        headers = [Path(s['path']) for s in module['sources'] if Path(s['path']).suffix == '.h']
        mutations = [
            ('same-size-reordered-owner-fields', 'cm24_file_io.h',
             'uint32_t faulted, open_descriptors, opened, closed;',
             'uint32_t open_descriptors, faulted, opened, closed;', 'cm24_file_owner.faulted.offset'),
            ('changed-path-array-width', 'pn_save_replace.h',
             '#define PNSV_PATH_BYTES 256u', '#define PNSV_PATH_BYTES 252u', 'pnsp_paths.target.bytes'),
        ]
        for name, header, old, new, expected_difference in mutations:
            with tempfile.TemporaryDirectory(prefix='save-ABI-negative-', dir=Path(__file__).resolve().parents[1]) as directory:
                root = Path(directory)
                for path in headers:
                    shutil.copyfile(path, root/path.name)
                path = root/header
                original = path.read_text()
                check(original.count(old) == 1, 'negative ABI source anchor changed')
                path.write_text(original.replace(old, new))
                try:
                    compiler_layout([root/h.name for h in headers], args.layout_compiler or module['compiler']['path'],
                        [arg for arg in module['command'] if arg.startswith('-D')],
                        'pnq_cm24' in symbols, 'pnft_cm24' in symbols)
                except ValueError as error:
                    check('compiler-derived receipt ABI differs' in str(error) and expected_difference in str(error),
                          'negative ABI control did not reach compiler-derived mismatch')
                    cases.append(dict(case=name, passed=True, rejected_reason=str(error),
                                      original_frozen_headers_modified=False, guest_executed=False))
                else:
                    raise ValueError('changed ARM receipt layout was accepted: ' + name)

    def test(name, data, expected, endpoint=None, extra=None):
        result = classify(data, endpoint or summary, layout, extra)
        check(result['outcome'] == expected, name+': '+result['outcome'])
        cases.append(dict(case=name, passed=True, classification=result))
        return result

    test('all-zero-unentered', empty, 'not-entered')
    active = deepcopy(empty)
    active['receipt'].update(magic=MAGIC, attempt=1, busy=1, stage=2)
    active['lease'].update(active=1, stage=4)
    point = dict(pc=layout['acquire_return'], registers=[0]*16)
    result = test('acquire-return-before-status-store', active, 'in-progress', point)
    check(result['checkpoint']['lease_status_field_is_not_yet_written'], 'acquire window lost')
    point['registers'][0] = (-5704) & 0xffffffff
    result = test('acquire-failure-before-status-store', active, 'in-progress', point)
    check(result['checkpoint']['r0_signed'] == -5704, 'native negative return lost')
    refused = deepcopy(active)
    refused['receipt'].update(busy=0, result=-5805)
    refused['lease'].update(active=0, result=-5704)
    test('prewrite-refusal', refused, 'precondition-rejected')
    failed = deepcopy(active)
    failed['receipt'].update(stage=4, busy=0, faulted=1, temp_reserved=1, serialization_called=1, result=-5808)
    test('temporary-preserved-failure', failed, 'failed-after-temporary-reservation')
    terminal = deepcopy(active)
    terminal['receipt'].update(stage=5, result=-5809)
    test('terminal-entry-before-stage-255-write', terminal, 'terminal',
         dict(pc=layout['terminal_range'][0], registers=[0]*16))
    terminal['receipt']['stage'] = 255
    test('latched-terminal', terminal, 'terminal')
    if layout.get('namespace_queue_terminal_range'):
        test('namespace-queue-terminal-before-coordinator-state-change', active, 'namespace-queue-terminal',
             dict(pc=layout['namespace_queue_terminal_range'][0],registers=[0]*16))
    done = deepcopy(empty)
    done['receipt'].update(magic=MAGIC, attempt=1, stage=7, temp_reserved=1,
        serialization_called=1, publication_complete=1, serializer_status=1, recovery_status=1)
    done['lease']['stage'] = 5
    done['logger'].update(state=4, close_after=1, paused_task_state=7)
    done['sync']['commit_called'] = 1
    test('synthetic-complete-receipt', done, 'completed-native-save-receipt')
    broken = deepcopy(done)
    broken['lease']['active'] = 1
    test('completion-with-live-lease-is-inconsistent', broken, 'inconsistent-completion-receipt')
    pending = deepcopy(done)
    pending['receipt'].update(stage=6, busy=1)
    test('publication-is-not-resource-restoration', pending, 'in-progress')
    invalid = deepcopy(empty)
    invalid['receipt']['magic'] = 1
    test('unknown-magic', invalid, 'unrecognized-or-partially-written-receipt')

    if layout.get('retry_cleanup_enabled'):
        cleaned = deepcopy(done)
        cleaned['receipt'].update(stage=9, publication_complete=0, serializer_status=0, result=-5808)
        telemetry = dict(attempt=1, failure_sources=1, archive_open_calls=1, archive_opened=0,
            archive=0, file=0, path_matches_reserved=1, archive_close_calls=0, ferror_before=0,
            flush_status=0, ferror_after=0, close_status=0, fflush_calls=0, fclose_calls=0,
            archive_freed=0, close_complete=0, dirty_after_restore=0, temporary_removed=1,
            retry_eligible=1, cleanup_status=0)
        for source in (1,2,4,8):
            t=deepcopy(telemetry);t['failure_sources']=source
            if source!=1:
                t.update(archive_opened=1,archive=0x11908000,file=0x11909000,
                    archive_close_calls=1,fflush_calls=1,fclose_calls=1,archive_freed=1,close_complete=1)
            result=test('synthetic-retry-source-'+str(source),cleaned,
                'cleaned-serialization-failure-retryable',extra=dict(serializer_telemetry=t))
            check(not result['completed_save_receipt'] and result['retryable_failure_receipt'],
                  'failed serialization was promoted to a successful save')
        for field,value in [('failure_sources',3),('temporary_removed',0),('close_status',-1),
                            ('dirty_after_restore',5),('retry_eligible',0)]:
            t=deepcopy(telemetry);t[field]=value
            test('inconsistent-retry-'+field,cleaned,'inconsistent-retry-cleanup-receipt',
                 extra=dict(serializer_telemetry=t))
        bad=deepcopy(cleaned);bad['lease']['active']=1
        test('retry-with-live-lease',bad,'inconsistent-retry-cleanup-receipt',
             extra=dict(serializer_telemetry=telemetry))

    with tempfile.TemporaryDirectory(prefix='si34-save-report-') as directory:
        trace = Path(directory)/'trace.jsonl.gz'
        events = [dict(kind='pc-watch', pc=0x1042c090, ttbr=NATIVE_TTBR, hit=i+1) for i in range(64)]
        events.append(dict(kind='pc-watch', pc=0x1042a014, ttbr=0x10004000, hit=1))
        with gzip.open(trace, 'wt') as stream:
            for event in events:
                stream.write(json.dumps(event)+'\n')
        watch_summary = dict(pc_watches=[dict(pc=0x1042c090, hits=100, records=64),
                                         dict(pc=0x1042a014, hits=1, records=1)])
        watches = read_watches(trace, watch_summary, symbols, {})
        check(watches['records_omitted'] == 36 and len(watches['native_scheduler_records']) == 64,
              'watch truncation or TTBR discrimination lost')
        cases.append(dict(case='64-record-limit-and-native-TTBR-filter', passed=True))
        watch_summary['pc_watches'][0]['records'] = 63
        try:
            read_watches(trace, watch_summary, symbols, {})
        except ValueError:
            cases.append(dict(case='watch-summary-mismatch-rejected', passed=True))
        else:
            raise ValueError('inconsistent trace accepted')
    result = dict(schema='si34-native-save-report-parser-tests/1', module=pin(args.module),
        receipt_layout=layout, cases=cases, all_passed=True,
        synthetic_classifier_fixtures=True, guest_executed=False, native_save_success_proved=False,
        tool=pin(__file__), report_tool=pin(Path(__file__).with_name('report_si34_native_save.py')))
    with args.output.open('x') as stream:
        stream.write(json.dumps(result, indent=2)+'\n')
    print(json.dumps(dict(report=pin(args.output), cases=len(cases), all_passed=True)))


if __name__ == '__main__':
    main()
