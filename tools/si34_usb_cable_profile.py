#!/usr/bin/env python3
"""Prepare a separate opt-in VBUS model copy; compile only with --build.

The default produces source and a pin manifest. It never opens NAND/snapshots or
executes guest code. Full builds enforce the existing 1400 MiB free-space gate.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / 'models/profiles/si34-usb-cable'
SOURCE_TREE = 'd33aab9962791a1881bf070d38bbe373724d3ea794d03cac33bc3ad0f3b4d1ff'
BASE_BUILD = 'ebca4ef054d1947ae85c8bd4d7eb0f6c51140b9722e880e2a4feb499201cf3df'
LOCKED = {
    'core-usb-pmu-pl022-v2/usb.c': '13b096fd21bd005eacf024806d3053f718970c347a35ff0aa246ba1717d7fd1d',
    'core-usb-pmu-pl022-v2/usb.h': '0adc6fafa26e22a1b73ed90173e1da64efa2ba03580f000485d17676132df76a',
    'headless-usb-pmu-pl022-v2/main.cpp': 'deb4680b55cd2d360b125c2fef6a64b7ed60a7c2482a25c92cc1de98fd4a863b',
    'core-usb-pmu-pl022-v2/interrupt.c': 'd21bff6206bc48b9209cc4805ec646d5e7d60daf02d1d3da2aec4b9aa3eb71a8',
    'core-usb-pmu-pl022-v2/misc.c': '6999a6cc0832f6a91bc0f9acf2e99b074a5a1b39c8a194a66e46c4b2fb02f03e',
}


def pin(path):
    path = Path(path).resolve(strict=True)
    return dict(path=str(path), bytes=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def replace(text, old, new):
    if text.count(old) != 1:
        raise ValueError('model anchor differs: ' + old[:100])
    return text.replace(old, new)


def prepare(source, out):
    source, out = source.resolve(strict=True), out.resolve()
    if source == out or source in out.parents:
        raise ValueError('output must be a separate source copy')
    for name, expected in LOCKED.items():
        if pin(source / name)['sha256'] != expected:
            raise ValueError('not the verified base: ' + name)
    base_build = pin(source / 'build.json')
    if base_build['sha256'] != BASE_BUILD:
        raise ValueError('base model build identity differs')
    out.mkdir(parents=True, exist_ok=False)
    copied = []
    for directory in ('core-usb-pmu-pl022-v2', 'headless-usb-pmu-pl022-v2'):
        for path in sorted((source / directory).rglob('*')):
            if path.is_symlink():
                raise ValueError('source symlink is not part of this profile')
            if not path.is_file() or path.suffix in ('.o', '.d') or path.name == 'phoe-harness':
                continue
            dest = out / path.relative_to(source)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)
            copied.append(dict(relative=str(path.relative_to(source)), **pin(path)))
    # Existing reset profile includes two root helpers, also pinned here.
    for name in ('model_profile.h', 'reset_frontend.inc', 'reset_flash.inc'):
        path = source / name
        if path.exists():
            shutil.copyfile(path, out / name)
            copied.append(dict(relative=name, **pin(path)))
    tree = [{k:row[k] for k in ('relative', 'bytes', 'sha256')} for row in copied]
    tree_hash = hashlib.sha256(json.dumps(tree, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if tree_hash != SOURCE_TREE:
        raise ValueError('complete base source tree differs')
    helpers = []
    for name in ('usb_cable.h', 'usb_cable.inc', 'usb_cable_frontend.inc'):
        shutil.copyfile(PROFILE / name, out / name)
        helpers.append(pin(PROFILE / name))
    changed = []
    p = out / 'core-usb-pmu-pl022-v2/usb.h'
    p.write_text(replace(p.read_text(), 'extern usb_state usb;',
        '#include "../usb_cable.h"\nextern usb_state usb;'))
    changed.append(pin(p))
    p = out / 'core-usb-pmu-pl022-v2/usb.c'
    text = replace(p.read_text(), 'static void pn_usb_reset_shared(void) {',
        '#include "../usb_cable.inc"\n\nstatic void pn_usb_reset_shared(void) {\n'
        '    const uint32_t external_inputs = pn_usb_cable_reset_inputs();')
    text = replace(text, '    usb.otgsc = 0x0F20; // 1120 if nothing plugged in',
        '    usb.otgsc = external_inputs | 0x20u; // physical input survives controller reset')
    p.write_text(text); changed.append(pin(p))
    p = out / 'headless-usb-pmu-pl022-v2/main.cpp'
    text = replace(p.read_text(), 'static void poll_timed_inputs() {',
        '#include "../usb_cable_frontend.inc"\n\nstatic void poll_timed_inputs() {')
    text = replace(text, '    for (auto &event : timed_usb_resets)',
        '    pn_cable_poll(now);\n    if (pn_cable_failed) return;\n    for (auto &event : timed_usb_resets)')
    text = replace(text, '        else if (arg == "--usb-reset-at")',
        '        else if (arg == "--usb-vbus-at-us") {\n'
        '            uint64_t at = microseconds_number(next());\n'
        '            uint32_t present = number(next());\n'
        '            if (!pn_cable_add(at, present)) { fprintf(stderr, "Invalid ordered VBUS event\\n"); return 2; }\n'
        '        }\n        else if (arg == "--usb-reset-at")')
    text = replace(text, '    observed_model = model;',
        '    if (!pn_cable_events.empty() && (observe_only || !snapshot_in || payload ||\n'
        '            !loads.empty() || !stores.empty() || !registers.empty() || have_entry ||\n'
        '            have_redirect || have_features || create_flash || !trace_path || !summary_path || !guest_time_limit_ns ||\n'
        '            send_os_path || !usb_actions.empty() || usb_descriptors_requested ||\n'
        '            !usb_resets.empty() || !timed_usb_resets.empty() ||\n'
        '            pn_cable_events.back().at > guest_time_limit_ns)) {\n'
        '        fprintf(stderr, "VBUS inputs require bounded unmodified snapshot execution, receipts, and no host USB actions\\n"); return 2;\n'
        '    }\n    observed_model = model;')
    anchor = '    fprintf(out, ",\\\"halted_exception\\\":%d,\\\"last_instruction_pc\\\":%u", halted_exception, current_pc);'
    text = replace(text, anchor, '    pn_cable_summary(out);\n' + anchor)
    text = replace(text, '    return pn_phase_faults ? 7 :',
        '    if (!pn_cable_complete()) return 8;\n    return pn_phase_faults ? 7 :')
    text = replace(text, '         "  --summary FILE       JSON final state\\n"',
        '         "  --usb-vbus-at-us US 0|1  external B-device VBUS level; quiescent host only\\n"\n'
        '         "  --summary FILE       JSON final state\\n"')
    p.write_text(text); changed.append(pin(p))
    p = out / 'model_profile.h'
    p.write_text('#define PHOE_MODEL_PROFILE "si34-cm-b-device-vbus-v1"\n'
                 '#define PHOE_UART_SNAPSHOT_JSON "true"\n')
    changed.append(pin(p))
    for row in copied:
        if pin(row['path'])['sha256'] != row['sha256']:
            raise ValueError('source changed while copying')
    report = dict(schema='si34-usb-vbus-model-source/1', source= str(source),
        base_build=base_build, base_source_tree_sha256=tree_hash,
        source_files=copied, profile_inputs=helpers + [pin(__file__)],
        changed_files=changed, compiled=False, guest_executed=False,
        NAND_opened=False, snapshot_layout_changed=False,
        controller=0, CM_product=0x110, maximum_timed_events=64,
        guest_input_path='OTGSC comparator inputs -> edge latches -> usb_int_check -> int_set(INT_USB)',
        physical_hardware_qualified=False, whole_system_power_qualified=False,
        limits=['Awake B-device, known device mode and existing USB gates ready only',
            'No active host transport, automatic enumeration, host mode, dual controller or charger protocol',
            'Idealized threshold endpoint changes; no voltage ramp, debounce, physical timing or gated wake qualification',
            'PORTSC/USBSTS/endpoint state unchanged by cable input; original device driver handles detach',
            'Canonical OTG input levels remain in existing snapshot fields and survive modeled controller/CPU reset',
            'Native provider callbacks and PM branches require new whole-system evidence'])
    (out / 'SOURCE.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-root', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--build', action='store_true')
    a = p.parse_args()
    report = prepare(a.source_root, a.output)
    if a.build:
        free = shutil.disk_usage(a.output).free
        if free < 1400 * 1024 * 1024:
            raise ValueError('full model build requires 1400 MiB free; source prepared only')
        command = ['make', '-j1', 'TRANSLATION_ENABLED=FALSE', 'SUPPORT_LINUX=TRUE', 'LFLAGS=-pie']
        with (a.output / 'build.log').open('w') as f:
            subprocess.run(command, cwd=a.output / 'headless-usb-pmu-pl022-v2',
                           stdout=f, stderr=subprocess.STDOUT, check=True)
        report.update(compiled=True, command=command,
            binary=pin(a.output / 'headless-usb-pmu-pl022-v2/phoe-harness'))
        (a.output / 'build.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(source_manifest=pin(a.output / 'SOURCE.json'), compiled=report['compiled'])))


if __name__ == '__main__':
    main()
