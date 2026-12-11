#!/usr/bin/env python3
"""Run an exact expanded-key prefix of a recorded UI plan on a cloned pair."""
import argparse,json,subprocess,sys
from pathlib import Path
from verify_si2_runtime_state import pin
ROOT=Path(__file__).resolve().parents[1]

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for key in ('source_run','previous','output'):ap.add_argument('--'+key.replace('_','-'),type=Path,required=True)
    ap.add_argument('--seconds',type=int,required=True);a=ap.parse_args()
    if not 1<=a.seconds<=60:raise ValueError('bounded diagnostic prefix required')
    source=a.source_run/'ui-plan.json';ui=json.loads(source.read_text());config=ui['config'];plan=ui['plan']
    if a.seconds>plan['seconds']:raise ValueError('prefix exceeds original plan')
    keys=[x for x in ui['expanded_keys'] if x[0]<a.seconds*1000000]
    argv=[sys.executable,str(ROOT/'tools/run_si3_resident_system.py')]
    for name in ('binary','runtime','nand','boot1','fixed_time'):
        if name in config:argv+=['--'+name.replace('_','-'),config[name]]
    argv+=['--snapshot',str(a.previous/'final.snp'),'--volume',str(a.previous/'disk.img'),
        '--resume','--resume-manifest',str(a.previous/'result.json'),'--output',str(a.output),
        '--guest-seconds',str(a.seconds),'--wall-seconds','90','--save-state','--sparse-host-flags']
    for key in keys:argv+=['--key',','.join(map(str,key))]
    for instant in sorted(set([x for x in plan.get('frames',[]) if x<a.seconds]+[a.seconds])):
        argv+=['--frame-at-us',str(round(instant*1000000))]
    # Keep the original USB schedule even if it lies beyond this prefix.
    for remote,name in plan.get('usb_get',[]):argv+=['--usb-get',remote,name]
    if 'usb_after_us' in plan:argv+=['--usb-after-us',str(plan['usb_after_us'])]
    if any(plan.get(k) for k in ('usb_send','usb_dir','usb_mkdir','touch')):
        raise ValueError('this diagnostic only covers the recorded key/USB-get plan')
    record={'schema':'si34-original-key-prefix/1','source_ui_plan':pin(source),
        'prior_result':pin(a.previous/'result.json'),'cut_before_key_us':a.seconds*1000000,
        'expanded_keys':keys,'argv':argv,'synthetic_key_releases_added':False,
        'guest_application_state_modified_outside_original_inputs':False,'tool':pin(__file__)}
    result=subprocess.run(argv,check=False)
    if a.output.exists():
        record['returncode']=result.returncode
        (a.output/'original-prefix.json').write_text(json.dumps(record,indent=2)+'\n')
    result.check_returncode()

if __name__=='__main__':main()
