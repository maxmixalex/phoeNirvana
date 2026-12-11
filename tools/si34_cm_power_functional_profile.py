#!/usr/bin/env python3
"""Separate CM functional power model from the verified WFI/VBUS source.

This changes model semantics, not a guest image. Its new snapshot version
requires its own cold boot and cannot inherit a prior model's DMA state.
"""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

from si34_usb_cable_profile import pin, replace

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT/'models/profiles/si34-cm-power-functional'
BASE_BINARY = '3fd43518d75ee9646d83554cabebb3479811735ae08727a4de91e6b362081188'


def prepare(source, out):
    source, out = source.resolve(), out.resolve()
    build = json.loads((source/'build.json').read_text())
    if not build['compiled'] or build['binary']['sha256'] != BASE_BINARY:
        raise ValueError('verified composed WFI/VBUS build required')
    if pin(build['binary']['path']) != build['binary']:
        raise ValueError('source binary changed')
    for row in build['compiled_inputs']:
        if pin(row['path']) != {k: row[k] for k in ('path', 'bytes', 'sha256')}:
            raise ValueError('source compilation input changed: '+row['path'])
    if out.exists() or source in out.parents:
        raise ValueError('independent fresh output required')
    shutil.copytree(source, out, ignore=shutil.ignore_patterns('*.o', '*.d', 'phoe-harness',
                    '*.pyc', '__pycache__', 'build.log', 'build.json'))
    helpers = []
    for name in ('cm_power.h', 'cm_dma.inc', 'cm_sleep.inc', 'cm_otg.inc', 'cm_power_frontend.inc'):
        shutil.copyfile(PROFILE/name, out/name); helpers.append(pin(PROFILE/name))
    core = out/'core-usb-pmu-pl022-v2'; front = out/'headless-usb-pmu-pl022-v2/main.cpp'
    p = core/'misc.c'; text = replace(p.read_text(), '#include "misc.h"',
        '#include "misc.h"\n#include "../cm_power.h"')
    text = replace(text,'    memset(&pmu, 0, sizeof pmu);',
        '    memset(&pmu, 0, sizeof pmu);\n    pn_cm_sleep_reset();')
    text = replace(text,'        case 0x08: return 0x2000;',
        '        case 0x08: return pn_cm_sleep_reason();')
    before,pmutext=text.split('void pmu_write(uint32_t addr, uint32_t value) {',1)
    pmutext,after=pmutext.split('\n/* 90010000, 900C0000(?), 900D0000 */',1)
    pmutext = replace(pmutext,'        case 0x08: return;\n        case 0x0C:',
        '        case 0x08: pn_cm_sleep_ack(value); return;\n        case 0x0C:\n'
        '            if (value == 0x3au) { pn_cm_sleep_command(value); return; }')
    text=before+'void pmu_write(uint32_t addr, uint32_t value) {'+pmutext+'\n/* 90010000, 900C0000(?), 900D0000 */'+after
    p.write_text(text+'\n#include "../cm_dma.inc"\n#include "../cm_sleep.inc"\n')
    p = core/'keypad.cpp'; text=replace(p.read_text(),'#include "misc.h"',
        '#include "misc.h"\n#include "../cm_power.h"')
    text=replace(text,'void keypad_on_pressed() {',
        'void keypad_on_pressed() {\n    pn_cm_sleep_on_pressed();')
    p.write_text(text)
    p = core/'coproc.cpp'; text=replace(p.read_text(),'#include "cpu.h"',
        '#include "cpu.h"\n#include "../cm_power.h"')
    text=replace(text,'            if (arm.interrupts == 0) {',
        '            if (pn_cm_sleep_blocks() ||\n'
        '                (arm.interrupts == 0 && !pn_cm_sleep_wake_pending())) {')
    text=replace(text,'                cpu_events |= EVENT_WAITING;\n            }',
        '                cpu_events |= EVENT_WAITING;\n'
        '            } else pn_cm_sleep_wfi_completed();')
    p.write_text(text)
    p = core/'mem.c'; text = replace(p.read_text(), '#include "misc.h"', '#include "misc.h"\n#include "../cm_power.h"')
    text = replace(text, '            add_reset_proc(memctl_cx_reset);',
        '            add_reset_proc(memctl_cx_reset);\n'
        '            read_word_map[0xBC >> 2] = pn_cm_dma_read;\n'
        '            write_word_map[0xBC >> 2] = pn_cm_dma_write;\n'
        '            add_reset_proc(pn_cm_dma_reset);')
    p.write_text(text)
    p = core/'usb.c'; text = replace(p.read_text(), 'usb_state usb;',
        'usb_state usb;\n#include "../cm_otg.inc"')
    text = replace(text, '    if (!missing) return true;',
        '    if (!missing) return true;\n'
        '    if (pn_cm_otg_status_domain(address,width,writing,missing)) return true;')
    p.write_text(text)
    p = core/'emu.cpp'; text = replace(p.read_text(), 'extern "C" void pn_machine_reset();',
        'extern "C" void pn_machine_reset();\n#include "../cm_power.h"')
    text = replace(text, '(snapshot.header.version != PN_CM_IDENTITY_SNAPSHOT_VER &&\n'
        '                 snapshot.header.version != PN_CM_IDENTITY_LEGACY_SNAPSHOT_VER)',
        'snapshot.header.version != 0x504e0306u')
    text = replace(text, 'snapshot.nand_state_version = snapshot.header.version == PN_CM_IDENTITY_SNAPSHOT_VER ? 1u : 0u;',
        'snapshot.nand_state_version = 1u;')
    text = replace(text, 'snapshot.header.version = PN_CM_IDENTITY_SNAPSHOT_VER;',
        'snapshot.header.version = 0x504e0306u; /* CM DMA and sleep extensions; old snapshots rejected. */')
    text = replace(text, '                || !pn_phase_resume(&snapshot)',
        '                || !pn_phase_resume(&snapshot)\n                || !pn_cm_dma_resume(&snapshot)\n                || !pn_cm_sleep_resume(&snapshot)')
    text = replace(text, '            || !pn_phase_suspend(&snapshot))',
        '            || !pn_phase_suspend(&snapshot)\n            || !pn_cm_dma_suspend(&snapshot)\n            || !pn_cm_sleep_suspend(&snapshot))')
    text=replace(text,'                if (!(arm.interrupts & 0xC0) &&\n'
        '                    !(cpu_events & EVENT_DEBUG_STEP)) {',
        '                if (pn_cm_sleep_blocks() ||\n'
        '                    (!(arm.interrupts & 0xC0) && !pn_cm_sleep_wake_pending() &&\n'
        '                     !(cpu_events & EVENT_DEBUG_STEP))) {')
    text=replace(text,'                cpu_events &= ~EVENT_WAITING;',
        '                cpu_events &= ~EVENT_WAITING;\n                pn_cm_sleep_wfi_completed();')
    p.write_text(text)
    text = replace(front.read_text(), '#include "../usb_cable_frontend.inc"',
        '#include "../usb_cable_frontend.inc"\n#include "../cm_power.h"')
    # Define callbacks after the baseline gate observer, before any summaries.
    text = replace(text, 'static void pn_print_usbmode_profile(FILE *out)',
        '#include "../cm_power_frontend.inc"\n\nstatic void pn_print_usbmode_profile(FILE *out)')
    text = replace(text, '    pn_cable_summary(out);',
        '    pn_cable_summary(out);\n    pn_cm_power_summary(out);')
    text = text.replace('Only exact 32-bit reads at B00001A8/B40001A8 pass through closed gates;',
        'USBMODE and explicit B0 OTG status-domain reads pass through closed engine gates;')
    # Summary must report the actual profile's outer version, not PN0106.
    text = text.replace('PN_CM_IDENTITY_SNAPSHOT_VER', '0x504e0306u')
    front.write_text(text)
    (out/'model_profile.h').write_text('#define PHOE_MODEL_PROFILE "si34-cm-power-functional-v2"\n'
                                    '#define PHOE_UART_SNAPSHOT_JSON "true"\n')
    sources = [pin(p) for p in sorted(out.rglob('*')) if p.is_file() and
               (p.suffix in ('.c', '.cpp', '.h', '.inc', '.S') or p.name == 'Makefile')]
    report = dict(schema='si34-cm-functional-power-profile/1', source_build=pin(source/'build.json'),
        source_binary=build['binary'], profile_inputs=helpers+[pin(__file__)], compiled_inputs=sources,
        compiled=False, guest_executed=False, NAND_opened=False,
        snapshot_version=0x504e0306, old_snapshot_admitted=False,
        model_assumptions=['B0 OTG comparator/status is a retained readable domain while packet engine is gated',
            'Legacy CM DMA follows a two-channel PL08x-style polled-memory register contract; no device ID is exposed',
            'DMA reset disables channels, engine gating retains them, read-only enabled status remains accessible',
            'Supported DMA transfers execute atomically; physical latency and cache coherence are unqualified',
            'PMU command 0x3a arms low-power WFI after DMC sleep; ON edge uses wake-mask bit 13 independently of ON IRQ mask',
            'Low-power wake uses a separate CPU wake input; no IRQ pending state or guest register is fabricated'],
        reference=['https://www.hackspire.org/Memory-mapped_IO_ports_on_CX/',
            'https://www.nxp.com/docs/en/user-guide/UM10362.pdf',
            'https://documentation-service.arm.com/static/5e8e469788295d1e18d3ad72',
            'https://github.com/torvalds/linux/blob/v6.12/include/linux/amba/pl080.h'],
        physical_execution=False, physical_equivalence_claimed=False,
        CPU_only_reset_changed=False, pending_interrupts_cleared=False,
        DDR_or_NAND_backend_changed=False)
    (out/'SOURCE.json').write_text(json.dumps(report, indent=2)+'\n')
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-root', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--build', action='store_true')
    a = p.parse_args(); report = prepare(a.source_root, a.output)
    if a.build:
        if shutil.disk_usage(a.output).free < 1400*1024*1024:
            raise ValueError('1400 MiB free required for model build')
        command = ['make', '-j2', 'TRANSLATION_ENABLED=FALSE', 'SUPPORT_LINUX=TRUE', 'LFLAGS=-pie']
        with (a.output/'build.log').open('w') as log:
            subprocess.run(command, cwd=a.output/'headless-usb-pmu-pl022-v2', stdout=log, stderr=subprocess.STDOUT, check=True)
        report.update(compiled=True, command=command, binary=pin(a.output/'headless-usb-pmu-pl022-v2/phoe-harness'))
        (a.output/'build.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(compiled=report['compiled'], output=str(a.output))))


if __name__ == '__main__': main()
