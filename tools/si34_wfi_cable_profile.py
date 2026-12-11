#!/usr/bin/env python3
"""Compose the existing exact-source VBUS profile and ARM926 WFI correction.

Both historical transforms keep their checks. This creates a distinct model
for new cold runs; it does not admit an older snapshot under a changed binary.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

import si34_usb_cable_profile as cable
import si34_wfi_idle_profile as wfi


def compose(source, output, build=False):
    source, output = Path(source).resolve(), Path(output).resolve()
    if output.exists():
        raise FileExistsError(output)
    if shutil.disk_usage(output.parent).free < 1400 * 1024 * 1024:
        raise ValueError('1400 MiB free required')
    output.mkdir()
    intermediate, candidate = output / 'vbus-source', output / 'combined'
    cable_report = cable.prepare(source, intermediate)
    wfi_report = wfi.apply(intermediate, candidate)
    profile = candidate / 'model_profile.h'
    profile.write_text('#define PHOE_MODEL_PROFILE "si34-arm926-wfi-vbus-v1"\n'
                       '#define PHOE_UART_SNAPSHOT_JSON "true"\n')
    expected = {'model_profile.h', 'core-usb-pmu-pl022-v2/emu.cpp',
                'core-usb-pmu-pl022-v2/usb.c', 'core-usb-pmu-pl022-v2/usb.h',
                'headless-usb-pmu-pl022-v2/main.cpp',
                'usb_cable.h', 'usb_cable.inc', 'usb_cable_frontend.inc'}
    changes, compiled = [], []
    for path in sorted(candidate.rglob('*')):
        if not path.is_file() or not (path.suffix in ('.c', '.cpp', '.h', '.inc', '.S') or path.name == 'Makefile'):
            continue
        relative = str(path.relative_to(candidate))
        actual = cable.pin(path); compiled.append(dict(relative=relative, **actual))
        old = source / relative
        if not old.is_file() or cable.pin(old)['sha256'] != actual['sha256']:
            changes.append(actual)
            if relative not in expected:
                raise ValueError('unexpected source change: ' + relative)
    assert {str(Path(x['path']).relative_to(candidate)) for x in changes} == expected
    # Confirm the scheduler bytes are exactly the independently exercised fix.
    assert (candidate / 'core-usb-pmu-pl022-v2/emu.cpp').read_text() == wfi.corrected_loop(
        (source / 'core-usb-pmu-pl022-v2/emu.cpp').read_text())
    report = dict(schema='si34-wfi-vbus-composed-profile/1', source=str(source),
                  tool=cable.pin(__file__), VBUS_transform=cable_report,
                  WFI_transform=wfi_report, changed_files=changes, compiled_inputs=compiled,
                  compiled=False, snapshot_layout_changed=False,
                  CPU_reset_changed=False, NAND_semantics_changed=False,
                  PMU_gate_policy_changed=False, DMA_or_DDR_added=False,
                  guest_executed=False, physical_hardware_qualified=False,
                  historical_admission_inherited=False, deep_sleep_qualified=False)
    (candidate / 'SOURCE.json').write_text(json.dumps(report, indent=2) + '\n')
    if build:
        command = ['make', '-j2', 'TRANSLATION_ENABLED=FALSE', 'SUPPORT_LINUX=TRUE', 'LFLAGS=-pie']
        with (candidate / 'build.log').open('w') as log:
            subprocess.run(command, cwd=candidate / wfi.HEADLESS, stdout=log,
                           stderr=subprocess.STDOUT, check=True)
        report.update(compiled=True, command=command,
                      binary=cable.pin(candidate / wfi.HEADLESS / 'phoe-harness'))
        (candidate / 'build.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-root', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--build', action='store_true')
    a = p.parse_args()
    r = compose(a.source_root, a.output, a.build)
    print(json.dumps(dict(compiled=r['compiled'], binary=r.get('binary'))))
