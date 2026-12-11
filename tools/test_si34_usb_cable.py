#!/usr/bin/env python3
"""Host-compile the actual candidate devices, frontend fixture and syntax check.

This does not link/start the full model, open media, or execute guest code.
"""
import argparse
import json
from pathlib import Path
import subprocess
from si34_usb_cable_profile import pin

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--binary', type=Path, help='also check the actual full frontend before snapshot open')
    a = p.parse_args(); a.output.mkdir(parents=True, exist_ok=False)
    source = a.source.resolve(strict=True); output = a.output.resolve()
    manifest = json.loads((source / 'SOURCE.json').read_text())
    for row in manifest['changed_files']:
        assert pin(row['path']) == row
    commands = []

    def run(command, name):
        process = subprocess.run(command, text=True, capture_output=True)
        (output / (name + '.log')).write_text(process.stdout + process.stderr)
        commands.append(dict(command=command, exit=process.returncode, log=pin(output / (name + '.log'))))
        assert process.returncode == 0, (name, process.stdout, process.stderr)
        return process.stdout

    flags = ['-O2', '-g', '-ffunction-sections', '-fdata-sections', '-DNO_TRANSLATION',
             '-DSUPPORT_LINUX', '-I' + str(source)]
    objects = []
    for name in ('usb', 'interrupt', 'misc'):
        obj = output / (name + '.o'); objects.append(str(obj))
        run(['gcc', '-std=c11'] + flags + ['-c', str(source / 'core-usb-pmu-pl022-v2' / (name + '.c')),
            '-o', str(obj)], name)
    core_exe, front_exe = output / 'usb-cable-core', output / 'usb-cable-frontend'
    run(['gcc', '-std=c11'] + flags + [str(ROOT / 'tests/model/usb_cable.c')] + objects +
        ['-Wl,--gc-sections', '-o', str(core_exe)], 'core-link')
    core = json.loads(run([str(core_exe)], 'core-run'))
    run(['g++', '-std=c++11'] + flags + [str(ROOT / 'tests/model/usb_cable_frontend.cpp'),
        '-o', str(front_exe)], 'frontend-link')
    trace = output / 'frontend-events.jsonl'
    front = json.loads(run([str(front_exe), str(trace)], 'frontend-run'))
    events = [json.loads(line) for line in trace.read_text().splitlines()]
    assert len(events) == 6 and events[0]['status'] == 0
    assert events[0]['requested_ns'] == 1000000 and events[0]['applied_ns'] == 10000000
    assert all(e['status'] == -7 for e in events[1:])
    assert all(not e['guest_state_directly_written'] and not e['electrical_timing_qualified'] for e in events)
    run(['g++', '-std=c++11'] + flags + ['-fsyntax-only',
        str(source / 'headless-usb-pmu-pl022-v2/main.cpp')], 'actual-main-syntax')
    cli = []
    if a.binary:
        build = json.loads((source / 'build.json').read_text())
        assert pin(a.binary) == build['binary']
        missing = output / 'deliberately-absent-snapshot.snp'
        assert not missing.exists()
        trace_out, summary_out, created_media = [output / n for n in ('unused-trace', 'unused-summary', 'must-not-create.raw')]
        base = [str(a.binary), '--model', 'cm-cas', '--cm-identity-profile', 'observed-cm-cas-20261205',
            '--snapshot-in', str(missing), '--max-guest-us', '2000000', '--trace', str(trace_out),
            '--summary', str(summary_out), '--usb-vbus-at-us', '1000000', '0']
        cases = [('observe-only', ['--observe-only']), ('load', ['--load', '0x10000000', str(missing)]),
            ('store', ['--set32', '0x10000000', '0']), ('register', ['--reg', '0', '0']),
            ('entry', ['--entry', '0x10000000']), ('redirect', ['--redirect-pc', '0x10000000', '0x10000004']),
            ('payload', ['--payload', str(missing)]), ('create-flash', ['--create-flash', str(created_media)]),
            ('features', ['--features', '5']), ('upload', ['--send-file', str(missing), '/test.tns']),
            ('download', ['--get-file', '/test.tns', str(created_media)]), ('descriptors', ['--usb-descriptors']),
            ('reset', ['--usb-reset-at', '10']), ('timed-reset', ['--usb-reset-at-us', '10'])]
        for name, extra in cases:
            process = subprocess.run(base + extra, text=True, capture_output=True)
            assert process.returncode == 2 and 'VBUS inputs require bounded unmodified snapshot execution' in process.stderr
            assert not trace_out.exists() and not summary_out.exists() and not created_media.exists()
            cli.append(dict(name=name, argv=base+extra, exit=process.returncode, stderr=process.stderr,
                            rejected_before_snapshot_open=True, output_files_created=False))
        # A valid continuation must pass this gate. Stop at opening an absent
        # snapshot so the host parser can be checked without any guest/NAND.
        process = subprocess.run(base, text=True, capture_output=True)
        assert process.returncode == 2 and 'Failed to restore snapshot' in process.stderr
        assert 'VBUS inputs require' not in process.stderr
        assert not trace_out.exists() and not summary_out.exists() and not created_media.exists()
        cli.append(dict(name='valid-continuation-reaches-snapshot-open', argv=base, exit=2,
            stderr=process.stderr, rejected_before_snapshot_open=False,
            absent_snapshot_open_expected=True, output_files_created=False))
    report = dict(schema='si34-usb-vbus-host-tests/1', passed=True,
        source_manifest=pin(source / 'SOURCE.json'), core=core, frontend=front,
        commands=commands, test_sources=[pin(ROOT / 'tests/model/usb_cable.c'),
            pin(ROOT / 'tests/model/usb_cable_frontend.cpp'), pin(__file__)],
        binaries=[pin(core_exe), pin(front_exe)], trace=pin(trace),
        actual_frontend_binary=pin(a.binary) if a.binary else None, actual_frontend_CLI=cli,
        unchanged_real_model_components=['interrupt.c', 'misc.c timer and USB PMU gates'],
        fixture_only=['cpu_int_check notification counter', 'host transport reset counter',
            'snapshot stream uses a 40-byte host buffer', 'frontend device-call routing stub'],
        full_model_compiled=bool(a.binary), guest_executed=False, NAND_opened=False,
        native_provider_callbacks_qualified=False, physical_hardware_qualified=False)
    result = output / 'RESULT.json'; result.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(result=pin(result), cases=core['cases'] + front['cases'] + len(cli), passed=True)))


if __name__ == '__main__':
    main()
