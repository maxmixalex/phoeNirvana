#!/usr/bin/env python3
"""Read-only reanalysis of the retained two passive model runs.

The first comparison's FAIL remains immutable. Resolve only its documented
host callback identity and explicit frame model-name metadata; compare every
other byte/field again, without another model process or media mutation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from compare_si34_usb_cable_baseline import compare_snapshots, clean_metadata
from validate_si34_usb_cable_model import check, exact
from si34_usb_cable_profile import pin


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--baseline',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();base=a.baseline.resolve(strict=True)
    first=json.loads((base/'RESULT.json').read_text());plan=json.loads((base/'PLAN.json').read_text())
    check(first['passed'] is False and first['snapshot_comparison']==
          dict(equal=False,reason='host ELF load bias is not page aligned'),'not the retained parser refusal')
    exact(first['plan']); records=[]; inputs={str(base/'RESULT.json'):pin(base/'RESULT.json')}
    for role in ('old','new'):
        path=base/role/'RESULT.json';exact(next(x for x in first['runs'] if x['path']==str(path)))
        run=json.loads(path.read_text());check(run['clean'] and run['returncode']==0,'unqualified run')
        for key in ('model','plan','snapshot','media','NAND_delta','frame','trace','audit'):
            exact(run[key]);inputs[run[key]['path']]=run[key]
        records.append(run)
    for row in plan['inputs'].values():exact(row);inputs[row['path']]=row
    # Reproduce the exact historical runner bytes instead of pretending the
    # current corrected parser was used to generate the first FAIL receipt.
    old_tool=subprocess.run(['git','show','e2f10fe:tools/compare_si34_usb_cable_baseline.py'],
        cwd=Path(__file__).resolve().parents[1],capture_output=True,check=True).stdout
    check(hashlib.sha256(old_tool).hexdigest()==plan['runner']['sha256'] and len(old_tool)==plan['runner']['bytes'],
          'historical comparison source no longer reconstructs')
    snapshot=compare_snapshots(*records)
    summaries=[dict(x['summary']) for x in records];excluded=[]
    for key in ('host_elapsed_ns','canonical_model_profile','usb_vbus_profile','usb_vbus_events','usb_vbus_events_complete'):
        excluded.append(dict(field=key,old=summaries[0].pop(key,None),new=summaries[1].pop(key,None)))
    check(records[0]['summary']['canonical_model_profile']=='si34-explicit-reset-v1' and
          records[1]['summary']['canonical_model_profile']=='si34-cm-b-device-vbus-v1' and
          records[1]['summary']['usb_vbus_events']==[] and records[1]['summary']['usb_vbus_events_complete'],
          'unexpected explicit model metadata')
    files={role:records[0][role]['sha256']==records[1][role]['sha256'] for role in ('media','NAND_delta','frame')}
    files['frame-000.ppm']=pin(base/'old/frame-000.ppm')['sha256']==pin(base/'new/frame-000.ppm')['sha256']
    frames=[json.loads((base/role/'frame-000.json').read_text()) for role in ('old','new')]
    frame_profiles=[x.pop('canonical_model_profile') for x in frames]
    check(frame_profiles==[x['summary']['canonical_model_profile'] for x in records],'frame identity metadata differs')
    streams={}
    for name in ('trace.jsonl','nand.jsonl'):
        normalized=[]
        for role,run in zip(('old','new'),records):
            mapping={run['media']['path']:'<paired-child-media>',str(base/role/'media.delta'):'<COW-delta>',
                     run['summary']['canonical_model_profile']:'<explicit-model-profile>'}
            normalized.append([clean_metadata(json.loads(line),mapping) for line in (base/role/name).read_text().splitlines()])
        streams[name]=dict(equal=normalized[0]==normalized[1],records=[len(x) for x in normalized])
    check(all(pin(x['path'])==x for x in inputs.values()),'read-only review input changed')
    passed=bool(snapshot['equal'] and summaries[0]==summaries[1] and frames[0]==frames[1] and
                all(files.values()) and all(x['equal'] for x in streams.values()))
    source=Path(plan['model_transition']['build']['path']).parent/'core-usb-pmu-pl022-v2/emu.cpp'
    result=dict(schema='si34-vbus-passive-baseline-readonly-review/1',passed=passed,
        previous_failed_comparison=pin(base/'RESULT.json'),previous_FAIL_not_overwritten=True,
        reader=pin(__file__),snapshot_reader=pin(Path(__file__).with_name('compare_si34_usb_cable_baseline.py')),
        actual_core_callback_source=pin(source),historical_runner=dict(commit='e2f10fe',**plan['runner']),
        actual_callback='_Z23throttle_interval_eventi',callback_reaches_frontend_via='gui_do_stuff -> poll_timed_inputs',
        native_model_and_run_outputs_changed=False,additional_guest_runs=0,
        snapshot=snapshot,summary_equal=summaries[0]==summaries[1],summary_explicit_metadata=excluded,
        frame_metadata_equal_except_model_name=frames[0]==frames[1],frame_explicit_model_names=frame_profiles,
        exact_output_files=files,streams=streams,inputs_unchanged=True,
        compared_guest_seconds=2,instructions=[x['summary']['instructions'] for x in records],
        guest_inputs=[],cable_event_qualified=False,deep_sleep_qualified=False,physical_hardware_qualified=False)
    with a.output.open('x') as f:f.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(result=pin(a.output),passed=passed,snapshot_equal=snapshot['equal'],
        snapshot_bytes=snapshot['compared_bytes'],snapshot_differences=snapshot['differing_bytes'],files=files)))


if __name__=='__main__':main()
