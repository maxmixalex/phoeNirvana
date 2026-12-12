#!/usr/bin/env python3
"""Add frame-only observations to the unchanged, pinned ordinary /3 runner.

The shared runner still parses all execution options and owns every parent,
USB, model, memory, NAND and completion gate. This wrapper only extends its
newly written command with the model's existing screen observation options.
The actual command, wrapper, schedule and unmodified core are all retained.
No per-frame RAM snapshot, guest hook or instruction intervention is added.
"""
import argparse
import json
from pathlib import Path
import shutil
import sys

import run_si34_wfi_stock_v3 as core
from read_si34_power_endpoint_v3 import RUNNER_SHA_V3,gate,checked


def schedule(path):
    core.require(path.stat().st_size<=4096,'bounded frame schedule required')
    value=json.loads(path.read_text())
    core.require(type(value) is dict and set(value)=={'start_us','end_us','interval_us'} and
                 all(type(x) is int for x in value.values()),'integer frame window required')
    start,end,interval=(value[k] for k in ('start_us','end_us','interval_us'))
    core.require(0<=start<end<=120000000 and 10000<=interval<=1000000,
                 'bounded frame-only schedule required')
    times=list(range(start,end,interval))
    core.require(len(times)<=6000,'at most6000 frame-only observations')
    return value,times


def main():
    parser=argparse.ArgumentParser(description=__doc__,add_help=False)
    parser.add_argument('--frame-plan',type=Path,required=True)
    args,ordinary=parser.parse_known_args()
    path=args.frame_plan.absolute();frame_pin=core.pin(path);window,times=schedule(path)
    core_pin=core.pin(core.__file__);wrapper_pin=core.pin(__file__)
    core.require(core_pin['sha256']==RUNNER_SHA_V3,'unchanged reviewed /3 core required')
    original_save=core.save;old_argv=sys.argv;observation=None

    def save_with_frames(destination,value):
        nonlocal observation
        if Path(destination).name=='PLAN.json':
            core.require(observation is None and value['schema']=='si34-wfi-stock-plan/3' and
                         value['CPU_only_reset'] is None and value['ordinary_USB_actions'] is None,
                         'one ordinary non-USB frame continuation required')
            argv=value['argv'];out=Path(destination).parent
            core.require(argv.count('--max-guest-us')==1 and
                         window['end_us']<=int(argv[argv.index('--max-guest-us')+1]) and
                         not any(x in argv for x in ('--frame-dir','--frame-at-us','--sample-dir','--sample-at-us')),
                         'frame window must fit the unchanged execution and cannot add RAM samples')
            # Keep the core's1,050MiB stop margin while budgeting uncompressed
            #320x240 RGB frames, metadata and one ordinary final snapshot.
            required=(1050<<20)+len(times)*232000+(120<<20)
            core.require(shutil.disk_usage(out).free>=required,'insufficient space for requested frame-only observations')
            frames=out/'frames';frames.mkdir()
            argv.extend(['--frame-dir',str(frames)])
            for us in times:argv.extend(['--frame-at-us',str(us)])
            saved=out/'frame-observer-source.py';shutil.copyfile(__file__,saved)
            saved_plan=out/'FRAME-SCHEDULE.json';shutil.copyfile(path,saved_plan)
            observation=dict(schema='si34-frame-only-observation/1',core=core_pin,
                wrapper=wrapper_pin,preserved_wrapper=core.pin(saved),
                schedule=frame_pin,preserved_schedule=core.pin(saved_plan),
                window=window,requested_frames=len(times),per_frame_RAM_snapshot=False,
                guest_intervention=False,physical_LCD_refresh_rate_claimed=False)
            value['inputs'].update(frame_observer=wrapper_pin,frame_schedule=frame_pin)
            value['frame_only_observation']=observation
        elif Path(destination).name=='RESULT.json':
            core.require(observation is not None,'frame plan was not recorded')
            value['frame_only_observation']=observation
        original_save(destination,value)

    # The only hook is the host-side metadata writer. PLAN's argv and inputs
    # are the same objects the unchanged core subsequently executes/rechecks.
    core.save=save_with_frames
    sys.argv=[sys.argv[0],*ordinary]
    try:
        core.main()
    finally:
        core.save=original_save;sys.argv=old_argv
    core.require(core.pin(core.__file__)==core_pin and core.pin(__file__)==wrapper_pin and
                 core.pin(path)==frame_pin,'frame observer input changed during execution')
    output=Path(ordinary[ordinary.index('--output')+1]).resolve()
    result=json.loads((output/'RESULT.json').read_text())
    plan=json.loads(checked(result['plan']).read_text());gate(result,plan)
    core.require(result['frame_only_observation']==plan['frame_only_observation']==observation,
                 'actual frame observation receipt differs')
    actual=[int(plan['argv'][i+1]) for i,v in enumerate(plan['argv']) if v=='--frame-at-us']
    core.require(actual==times,'actual frame observation command differs')
    metadata=sorted((output/'frames').glob('*.json'));frames=sorted((output/'frames').glob('*.ppm'))
    core.require(len(metadata)==len(frames)==len(times),'incomplete frame-only observation output')
    original_save(output/'FRAME-CAPTURE.json',dict(observation=observation,
        endpoint=core.pin(output/'RESULT.json'),metadata_files=len(metadata),frame_files=len(frames),
        requested_sampling_interval_us=window['interval_us'],
        actual_timestamps='Each model observation JSON records requested_ns and applied_ns',
        snapshot_count=1,ordinary_core_gate_passed=True))


if __name__=='__main__':main()
