#!/usr/bin/env python3
"""Observe stock Off under an explicit, unqualified retained-OTG read hypothesis.

The preserved stock reference runner supplies the exact same normal input plan
and bounded COW execution. A separately rebuilt model, passed default-disabled
comparison and explicit diagnostic flag are required together. No failed child
state, injected guest value, PC redirection or host power call is accepted.
"""
import argparse
import json
from pathlib import Path
from types import SimpleNamespace

import run_si34_stock_power_reference as stock
from compare_si34_usb_cable_baseline import write
from run_si34_usb_power_ui import cpu_layout
from si34_usb_cable_profile import pin
from validate_si34_usb_cable_model import check,exact
from validate_si34_cm_power_reference_model import validate


def plan(a):
    transition=validate(a.build,a.tests)
    baseline=json.loads(a.baseline.read_text());exact(baseline['plan'])
    bp=json.loads(Path(baseline['plan']['path']).read_text())
    check(baseline['schema']=='si34-power-reference-passive-comparison/1'and baseline['passed']and
          baseline['source_inputs_unchanged']and not baseline['guest_inputs']and
          not baseline['excluded_guest_or_device_state']and
          not bp['diagnostic_enabled']and bp['transition']==transition,'diagnostic baseline differs')
    check(bp['inputs']['parent_result']==pin(a.parent),'different original parent')
    for row in baseline['runs']:exact(row)
    p=stock.plan(SimpleNamespace(parent=a.parent,build=a.cable_build,tests=a.cable_tests,
        stock31=a.stock31,output=a.output))
    parentplan=json.loads(Path(p['inputs']['parent_plan']['path']).read_text())
    check(parentplan['inputs']['model']==transition['from_model'],'original parent model differs')
    layout=cpu_layout(transition['to_model']['path'])
    check(layout['fields']==p['CPU_layout']['fields'],'actual model CPU ABI changed')
    p['inputs'].update(default_disabled_baseline=pin(a.baseline),
        bounded_stock_runner=pin(stock.__file__))
    p.update(schema='si34-stock31-diagnostic-power-plan/1',runner=pin(__file__),
        model=transition['to_model'],model_transition=transition,CPU_layout=layout,
        diagnostic_option='--diagnostic-gated-otg-read',diagnostic_assumptions=[
            'B0 exact OTGSC word may be read from retained state while gates are closed',
            'Physical bus/clock accessibility is unknown; diagnostic reads carry explicit records',
            'No actual clock domain, DDR self-refresh latency or electrical behavior is established'],
        ordinary_acceptance_inherited=False,physical_accessibility_verified=False,
        clock_domain_modeled=False,whole_system_power_qualified=False)
    p['argv'][0]=p['model']['path'];p['argv'].append(p['diagnostic_option'])
    return p


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('parent','build','tests','cable-build','cable-tests','baseline','stock31','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--execute',action='store_true');a=parser.parse_args()
    p=plan(a);out=a.output.resolve();path=out/'PLAN.json'
    if out.exists():check(json.loads(path.read_text())==json.loads(json.dumps(p)),'frozen diagnostic plan changed')
    else:out.mkdir(parents=True);write(path,p)
    if not a.execute:
        print(json.dumps(dict(plan=pin(path),guest_executed=False,media_copied=False)));return
    stock.execute(p,path)
    result=json.loads((out/'RESULT.json').read_text());summary=result['summary']
    diagnostic=summary.get('gated_OTG_diagnostic')if summary else None
    events=[json.loads(x)for x in(out/'trace.jsonl').read_text().splitlines()
        if 'diagnostic-gated-OTG-read'in x]if(out/'trace.jsonl').exists()else[]
    check(diagnostic is None or diagnostic['enabled']is True,'diagnostic unexpectedly disabled')
    write(out/'DIAGNOSTIC-RESULT.json',dict(schema='si34-stock31-unqualified-power-diagnostic/1',
        plan=pin(path),normal_input_run=pin(out/'RESULT.json'),model_segment_clean=result['model_segment_clean'],
        explicit_assumptions=p['diagnostic_assumptions'],gated_OTG_diagnostic=diagnostic,read_events=events,
        original_failure_replaced=False,failed_child_resumed=False,ordinary_acceptance_inherited=False,
        guest_state_injection=False,clock_domain_modeled=False,physical_accessibility_verified=False,
        whole_system_power_qualified=False))
    print(json.dumps(dict(diagnostic=pin(out/'DIAGNOSTIC-RESULT.json'))))


if __name__=='__main__':main()
