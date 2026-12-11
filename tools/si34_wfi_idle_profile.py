#!/usr/bin/env python3
"""Build an isolated ARM926 WFI scheduler correction from an existing model tree.

The original model and its receipts are read-only inputs. This profile changes
the scheduler's treatment of an already pending WFI; it does not implement a
board power domain, change reset semantics, or qualify an Off/wake workflow.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


OLD = """            if (cpu_events & (EVENT_FIQ | EVENT_IRQ)) {
"""
NEW = """            /* ARM926 WFI remains pending across unrelated scheduler events.
             * arm.interrupts represents the CPU IRQ/FIQ input lines before
             * CPSR masking. A masked line still completes WFI; exception
             * entry below continues to depend on the normal masked events.
             * Keep the existing serialized PC-at-WFI representation. */
            if (cpu_events & EVENT_WAITING) {
                if (!(arm.interrupts & 0xC0) &&
                    !(cpu_events & EVENT_DEBUG_STEP)) {
                    cycle_count_delta = 0;
                    break;
                }
                arm.reg[15] += 4;
                cpu_events &= ~EVENT_WAITING;
            }

            if (cpu_events & (EVENT_FIQ | EVENT_IRQ)) {
"""
OLD_IRQ = """                if (cpu_events & EVENT_WAITING)
                    arm.reg[15] += 4; // Skip over wait instruction

"""
OLD_CLEAR = """            cpu_events &= ~EVENT_WAITING;

            if (arm.cpsr_low28 & 0x20)
"""
NEW_CLEAR = """            if (arm.cpsr_low28 & 0x20)
"""
CORE = 'core-usb-pmu-pl022-v2'
HEADLESS = 'headless-usb-pmu-pl022-v2'
REFERENCE = 'https://documentation-service.arm.com/static/5e8e3d1088295d1e18d3a9b2'
WFI_STATE = """        case 0x070080: /* MCR p15, 0, <Rd>, c7, c0, 4: Wait for interrupt */
            cycle_count_delta = 0;
            if (arm.interrupts == 0) {
                arm.reg[15] -= 4;
                cpu_events |= EVENT_WAITING;
            }
            break;
"""


def pin(path):
    path = Path(path)
    return dict(path=str(path.resolve()), bytes=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def corrected_loop(text):
    for anchor in (OLD, OLD_IRQ, OLD_CLEAR):
        if text.count(anchor) != 1:
            raise ValueError('WFI scheduler source anchor is absent or ambiguous')
    return text.replace(OLD, NEW).replace(OLD_IRQ, '').replace(OLD_CLEAR, NEW_CLEAR)


def apply(source, output):
    source, output = Path(source).resolve(), Path(output).resolve()
    if source == output or source in output.parents:
        raise ValueError('output must be separate from the retained source tree')
    if output.exists():
        raise FileExistsError(output)
    original = source / CORE / 'emu.cpp'
    corrected = corrected_loop(original.read_text())
    if (source / CORE / 'coproc.cpp').read_text().count(WFI_STATE) != 1:
        raise ValueError('CP15 WFI state representation changed')
    compiled_inputs = sorted(p for p in source.rglob('*') if p.is_file() and
                             (p.suffix in ('.c','.cpp','.h','.inc','.S') or p.name == 'Makefile'))
    frozen = [pin(p) for p in compiled_inputs]
    shutil.copytree(source, output, ignore=shutil.ignore_patterns(
        '*.o', '*.pyc', '__pycache__', 'phoe-harness', 'build.log'))
    target = output / CORE / 'emu.cpp'
    target.write_text(corrected)
    # The profile is explicitly distinct from every historical model admission.
    (output / 'model_profile.h').write_text(
        '#define PHOE_MODEL_PROFILE "si34-arm926-wfi-idle-v1"\n'
        '#define PHOE_UART_SNAPSHOT_JSON "true"\n')
    report = dict(schema='si34-wfi-idle-profile/1', source_inputs=frozen,
                  profile_tool=pin(__file__),
                  changed_source=pin(target), profile=pin(output / 'model_profile.h'),
                  reference=REFERENCE, reference_sections=['2.3.8 / Table 2-17', '12.1.1'],
                  snapshot_layout_changed=False, CPU_reset_changed=False,
                  peripheral_reset_changed=False, NAND_semantics_changed=False,
                  MMIO_behavior_changed=False, guest_executed=False,
                  historical_admission_inherited=False, deep_sleep_qualified=False,
                  limits=[
                      'CPU Idle/WFI only; no CM board clock or retention domain inferred',
                      'Debug-step is an existing host debugger control, not a modeled EDBGRQ pin',
                      'Electrical interrupt pulse timing and drain-buffer latency remain unmodeled',
                      'Actual Off, repeated wake and filesystem workflow require separate evidence'])
    if frozen != [pin(Path(row['path'])) for row in frozen]:
        raise ValueError('retained input changed during profile creation')
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source-root', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--compile', action='store_true')
    args = ap.parse_args()
    result = apply(args.source_root, args.output)
    if args.compile:
        command = ['make', '-j2', 'TRANSLATION_ENABLED=FALSE', 'SUPPORT_LINUX=TRUE', 'LFLAGS=-pie']
        with (args.output / 'build.log').open('w') as log:
            subprocess.run(command, cwd=args.output / HEADLESS, stdout=log,
                           stderr=subprocess.STDOUT, check=True)
        result.update(command=command, binary=pin(args.output / HEADLESS / 'phoe-harness'))
    (args.output / 'WFI-PROFILE.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
