#!/usr/bin/env python3
"""Execute native UI/USB plans over a bound single-CPU resident snapshot pair.

Reuses the verified keypad mapping. UI success remains an independent assessment.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from run_si2_ui_step import compile_plan

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('config', 'previous', 'plan', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    plan = json.loads(args.plan.read_text())
    events = compile_plan(plan)
    backend = config.get('backend', 'logical-sector')
    if backend not in ('logical-sector', 'original-physical'):
        raise ValueError('unknown UI storage backend')
    physical = backend == 'original-physical'
    runner = 'run_si34_physical_system.py' if physical else 'run_si3_resident_system.py'
    argv = [sys.executable, str(ROOT / 'tools' / runner)]
    names = ('binary', 'model_build', 'runtime', 'boot1', 'fixed_time') if physical else \
            ('binary', 'runtime', 'nand', 'boot1', 'fixed_time')
    for name in names:
        if name in config:
            argv += ['--' + name.replace('_', '-'), config[name]]
    media_role = '--nand' if physical else '--volume'
    media_name = 'media.after.raw' if physical else 'disk.img'
    argv += ['--snapshot', str(args.previous / 'final.snp'), media_role,
             str(args.previous / media_name), '--resume', '--resume-manifest',
             str(args.previous / 'result.json'), '--output', str(args.output),
             '--guest-seconds', str(plan['seconds']), '--wall-seconds',
             str(plan.get('wall_seconds', 180)), '--save-state', '--sparse-host-flags']
    for event in events:
        argv += ['--key', ','.join(map(str, event))]
    for instant in plan.get('frames', []):
        argv += ['--frame-at-us', str(round(instant * 1000000))]
    for instant in plan.get('samples', []):
        argv += ['--sample-at-us', str(round(instant * 1000000))]
    for pc in plan.get('watch_pc', []):
        argv += ['--watch-pc', hex(pc) if isinstance(pc, int) else str(pc)]
    if 'watch_pc_limit' in plan:
        argv += ['--watch-pc-limit', str(plan['watch_pc_limit'])]
    for event in plan.get('touch', []):
        argv += ['--touch', ','.join(map(str, [round(event[0] * 1000000), *event[1:]]))]
    for directory in plan.get('usb_dir', []):
        argv += ['--usb-dir', directory]
    for local, remote in plan.get('usb_send', []):
        argv += ['--usb-send', local, remote]
    for remote, local in plan.get('usb_get', []):
        argv += ['--usb-get', remote, local]
    if 'usb_after_us' in plan:
        argv += ['--usb-after-us', str(plan['usb_after_us'])]
    if args.dry_run:
        print(json.dumps(dict(argv=argv, events=events, ui_success_asserted=False), indent=2))
        return
    if args.output.exists():
        raise FileExistsError(args.output)
    completed = subprocess.run(argv, check=False)
    if not args.output.exists():
        completed.check_returncode()
    (args.output / 'ui-plan.json').write_text(json.dumps(dict(plan=plan,
        expanded_keys=events, config=config, source_plan=str(args.plan.resolve()),
        ui_success_asserted=False), indent=2) + '\n')
    completed.check_returncode()
    result = json.loads((args.output / 'result.json').read_text())
    if result.get('model_segment_accepted') is not True:
        raise RuntimeError('UI step lacks a qualified resident model endpoint')


if __name__ == '__main__':
    main()
