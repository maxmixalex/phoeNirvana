#!/usr/bin/env python3
"""Plan or run ordinary Ctrl+ON / ON through the existing physical model.

This tool does not alter the model, runtime, PMU, clocks, CPU or boot flags.
The production physical runner retains its independent media/state checks.
An off LCD or an idle WFI is never classified as deep sleep.
"""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

from run_si2_ui_step import compile_plan
from run_si34_physical_system import regular_pin, execution_failures

ROOT = Path(__file__).resolve().parents[1]


def make_plan(parent_path, output):
    parent_path = parent_path.resolve(strict=True)
    parent = json.loads(parent_path.read_text())
    if parent.get('model_segment_accepted') is not True or execution_failures(parent):
        raise ValueError('parent must be an accepted original physical resident endpoint')
    invocation_path = parent_path.parent / 'invocation.json'
    if regular_pin(invocation_path) != parent['invocation']:
        raise ValueError('parent invocation changed')
    invocation = json.loads(invocation_path.read_text())
    roles = invocation['input_roles']
    pair = parent['paired_state']
    for item in [*pair.values(), *(roles[k] for k in
                 ('binary', 'model_build', 'runtime', 'boot1', 'fixed_time'))]:
        if item and regular_pin(item['path']) != item:
            raise ValueError('pinned input changed: ' + item['path'])
    if parent['summary']['usb_host']['connected'] or parent['summary']['usb_actions_started']:
        raise ValueError('this test requires the chosen no-USB parent endpoint')
    runtime = json.loads(Path(roles['runtime']['path']).read_text())
    image = runtime['model_image']
    if regular_pin(image['path']) != image:
        raise ValueError('runtime image pin changed')
    data = Path(image['path']).read_bytes()
    # Scan only the native OS image, before the gateway. A matching word is
    # merely a candidate until an actual PC-watch hit establishes execution.
    wfi = [0x10000000 + i for i in range(0, 0x1538000, 4)
           if struct.unpack_from('<I', data, i)[0] & 0x0fff0fff == 0x0e070f90]
    if 0x10001f5c not in wfi:
        raise ValueError('expected native idle WFI is absent')
    ui = dict(seconds=16, wall_seconds=120, events=[
        dict(at=2, keys=['ctrl', 'home'], hold=.09, modifier_lead=.08),
        dict(at=8, keys=['home'], hold=.09),
        dict(at=10.5, keys=['scratchpad'], hold=.09),
        dict(at=11.5, text='7*6', hold=.09, interval=.18),
        dict(at=12.3, keys=['enter'], hold=.09)],
        frames=[1, 4, 7, 10, 14, 16])
    keys = compile_plan(ui)
    argv = [sys.executable, str(ROOT / 'tools/run_si34_physical_system.py')]
    for key in ('binary', 'model_build', 'runtime', 'boot1', 'fixed_time'):
        if roles[key]:
            argv += ['--' + key.replace('_', '-'), roles[key]['path']]
    argv += ['--snapshot', pair['snapshot']['path'], '--nand', pair['nand']['path'],
             '--resume', '--resume-manifest', str(parent_path),
             '--output', str(output.resolve()), '--guest-seconds', '16',
             '--wall-seconds', '120', '--max-instructions', '2000000000',
             '--save-state', '--sparse-host-flags', '--sample-at-us', '6000000',
             '--watch-pc-limit', '8']
    for event in keys:
        argv += ['--key', ','.join(map(str, event))]
    for seconds in ui['frames']:
        argv += ['--frame-at-us', str(seconds * 1000000)]
    watches = wfi + [runtime['symbols'][name] for name in ('pnsg_shutdown', 'pnvb_sync')]
    for address in dict.fromkeys(watches):
        argv += ['--watch-pc', hex(address)]
    return dict(schema='si34-normal-power-plan/1', parent=regular_pin(parent_path),
        parent_invocation=regular_pin(invocation_path), paired_inputs=pair,
        runner=regular_pin(ROOT / 'tools/run_si34_physical_system.py'),
        planner=regular_pin(Path(__file__)), runtime=roles['runtime'],
        output=str(output.resolve()), argv=argv, ui_plan=ui,
        expanded_keys=[list(event) for event in keys],
        static_WFI_candidates=wfi, all_candidates_reachable=False,
        no_USB_actions=True, no_model_runtime_runner_modification=True,
        no_CPU_RAM_register_bootflag_injection=True, no_reset_requested=True,
        new_full_media_children=1, off_sample_RAM_bytes=32 * 1024 * 1024,
        minimum_free_bytes=768 * 1024 * 1024,
        admission='Execute only after the coordinating agent releases the disk window',
        observations=dict(
            LCD='Actual power-state records: control bit0 enable and bit11 power; prior 0x392d to0x312c is a comparison, not an injected expectation',
            PWM='Actual full-word write records and known/origin metadata; no brightness/electrical inference',
            frame='Renderer ignores LCD enable/power/PWM; an off frame may retain visible pixels',
            WFI='Actual native PC-watch counts, off checkpoint PC, final CPU event bits; WFI already occurs at normal Home',
            clocks='Compare actual clocks/wake_mask/disable/disable2, clock rates and scheduled event/IRQ progress',
            storage='Compare parent/off-sample/final native service counters; watch explicit shutdown symbol; retain physical runner strict checks',
            wake='Actual ON event followed by changed native framebuffer and scratchpad7*6=42, subject to visual review'),
        limitations=[
            'CM PMU wake_mask is stored but has no CM deep-sleep execution state',
            'EVENT_SLEEP exists only in the CXII branch; the CM path asserts against it',
            'SDRAM sleep command changes a status field but does not model self-refresh timing or retention',
            'PMU gate fields are not comprehensive peripheral/CPU clock-domain modeling',
            'WFI is scheduled wait behavior; no electrical power or physical wake timing is proven',
            'The exported PPM is not a physical display or backlight observation',
            'This is not a stock-OS return, cold reset, native-launcher exit, or deep-sleep proof',
            'Transaction protocol1 acknowledged-descriptor-corruption gap remains unchanged'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--parent', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--execute', action='store_true')
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError(args.output)
    plan = make_plan(args.parent, args.output)
    args.plan.parent.mkdir(parents=True, exist_ok=True)
    if args.plan.exists():
        existing = json.loads(args.plan.read_text())
        if existing != plan:
            raise ValueError('prepared plan changed; use a new plan path')
    else:
        args.plan.write_text(json.dumps(plan, indent=2) + '\n')
    if not args.execute:
        print(json.dumps(dict(plan=regular_pin(args.plan), executed=False)))
        return
    if shutil.disk_usage(args.plan.parent).free < plan['minimum_free_bytes']:
        raise RuntimeError('insufficient disk window for one child and bounded observations')
    subprocess.run(plan['argv'], check=True)
    result = json.loads((args.output / 'result.json').read_text())
    print(json.dumps(dict(plan=regular_pin(args.plan), executed=True,
        model_segment_accepted=result.get('model_segment_accepted'),
        power_and_visual_interpretation_pending=True, deep_sleep_proven=False)))


if __name__ == '__main__':
    main()
