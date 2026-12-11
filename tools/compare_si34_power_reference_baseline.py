#!/usr/bin/env python3
"""Default-disabled diagnostic model against the old model, same stock parent."""
import argparse
import json
from pathlib import Path
from compare_si34_usb_cable_baseline import run_one,compare_snapshots,clean_metadata,write,MIN_FREE
from si34_usb_cable_profile import pin
from validate_si34_usb_cable_model import check,exact
from validate_si34_cm_power_reference_model import validate

DIAGNOSTIC=dict(enabled=False,reads=0,trace_records=0,trace_limit=64,only_B0_exact_word_read=True,
    original_gate_default_preserved=True,snapshot_state_changed=False,physical_accessibility_verified=False,
    clock_domain_modeled=False,whole_system_power_qualified=False)


def normal(value,new,summary=True):
    data=dict(value)
    check(data.pop('canonical_model_profile')==('si34-cm-gated-otg-diagnostic-v2'if new else'si34-explicit-reset-v1'),
        'profile differs')
    if new and summary:
        check(data.pop('gated_OTG_diagnostic')==DIAGNOSTIC,'diagnostic unexpectedly enabled or used')
        check(data.pop('usb_vbus_profile')=='cm-b-device-vbus/1' and
              data.pop('usb_vbus_events')==[] and data.pop('usb_vbus_events_complete')is True,'VBUS input present')
    data.pop('host_elapsed_ns',None)
    return data


def main():
    a=argparse.ArgumentParser(description=__doc__)
    for n in ('parent','build','tests','output'):a.add_argument('--'+n,type=Path,required=True)
    a.add_argument('--execute',action='store_true');p=a.parse_args()
    transition=validate(p.build,p.tests);parent=json.loads(p.parent.read_text());exact(parent['plan'])
    parentplan=json.loads(Path(parent['plan']['path']).read_text())
    check(parent['model_segment_accepted'] and parent['source_inputs_unchanged'] and
        not parent['guest_registers_or_PC_changed'] and not parent['physical_hardware'],'parent scope')
    check(parentplan['inputs']['model']==transition['from_model'],'comparison parent original model differs')
    inputs=dict(parent_result=pin(p.parent),parent_plan=parent['plan'],
        snapshot=parent['paired_state']['snapshot'],NAND=parent['paired_state']['NAND'],
        **{k:parentplan['inputs'][k]for k in ('boot1','fixed_time','candidate','payload')})
    for row in inputs.values():exact(row)
    check(all(e['applied']for e in parent['summary']['timed_key_events']),'pending parent key')
    out=p.output.resolve();path=out/'PLAN.json'
    plan=dict(schema='si34-power-reference-passive-comparison-plan/1',inputs=inputs,transition=transition,
        models=[transition['from_model'],transition['to_model']],seconds=2,guest_inputs=[],diagnostic_enabled=False,
        minimum_copy_free_bytes=MIN_FREE,runner=pin(__file__),
        bounded_runner=pin(Path(__file__).with_name('compare_si34_usb_cable_baseline.py')),guest_executed=False)
    if out.exists():check(json.loads(path.read_text())==plan,'frozen plan changed')
    else:out.mkdir(parents=True);write(path,plan)
    if not p.execute:print(json.dumps(dict(plan=pin(path),guest_executed=False)));return
    check(set(out.iterdir())=={path},'baseline directory not empty')
    runs=[run_one(name,model,inputs,out/name)for name,model in zip(('old','new'),plan['models'])]
    snap=compare_snapshots(*runs);summaries=[normal(r['summary'],bool(i))for i,r in enumerate(runs)]
    frames=[normal(json.loads((out/n/'frame-000.json').read_text()),i==1,False)for i,n in enumerate(('old','new'))]
    files={k:runs[0][k]['sha256']==runs[1][k]['sha256']for k in ('media','NAND_delta','frame')}
    files['frame-000.ppm']=pin(out/'old/frame-000.ppm')['sha256']==pin(out/'new/frame-000.ppm')['sha256']
    streams={}
    for name in ('trace.jsonl','nand.jsonl'):
        values=[]
        for label,run in zip(('old','new'),runs):
            mapping={run['media']['path']:'<child-media>',str(out/label/'media.delta'):'<delta>',
                run['summary']['canonical_model_profile']:'<explicit-model-profile>'}
            values.append([clean_metadata(json.loads(x),mapping)for x in(out/label/name).read_text().splitlines()])
        streams[name]=dict(equal=values[0]==values[1],records=[len(x)for x in values])
    unchanged=all(pin(row['path'])==row for row in inputs.values())
    passed=bool(snap['equal']and summaries[0]==summaries[1]and frames[0]==frames[1]and
        all(files.values())and all(s['equal']for s in streams.values())and unchanged)
    report=dict(schema='si34-power-reference-passive-comparison/1',plan=pin(path),passed=passed,
        runs=[pin(out/n/'RESULT.json')for n in ('old','new')],snapshot=snap,
        summary_equal=summaries[0]==summaries[1],frame_metadata_equal=frames[0]==frames[1],files=files,streams=streams,
        excluded_summary_fields=['host_elapsed_ns','canonical_model_profile','new exact disabled diagnostic metadata','new exact empty VBUS metadata'],
        excluded_guest_or_device_state=False,source_inputs_unchanged=unchanged,guest_inputs=[],
        instructions=[r['summary']['instructions']for r in runs],diagnostic_gated_reads_qualified=False,
        whole_system_power_qualified=False,physical_accessibility_verified=False)
    write(out/'RESULT.json',report);print(json.dumps(dict(result=pin(out/'RESULT.json'),passed=passed)))


if __name__=='__main__':main()
