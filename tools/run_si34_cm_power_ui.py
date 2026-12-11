#!/usr/bin/env python3
"""Ordinary timed UI/key/VBUS plan over the power runner's clean paired state.

This wrapper adds no execution hooks or success inference. All key edges are
compiled with the retained keypad mapping; run_si34_wfi_stock performs exact
model/parent/media admission and an independent read-only NAND/COW audit.
"""
import argparse,json,subprocess,sys
from pathlib import Path
from run_si2_ui_step import compile_plan
from si34_usb_cable_profile import pin

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,required=True)
    p.add_argument('--plan',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();parent=json.loads(a.parent.read_text());plan=json.loads(a.plan.read_text())
    if not parent.get('clean') or parent.get('schema') not in ('si34-wfi-stock-segment/1','si34-wfi-stock-segment/2','si34-wfi-stock-segment/3'):
        raise ValueError('clean power segment required')
    edges=compile_plan(plan);runner=Path(__file__).with_name('run_si34_wfi_stock_v3.py' if parent['schema'].endswith('/3') else 'run_si34_wfi_stock_v2.py' if parent['schema'].endswith('/2') else 'run_si34_wfi_stock.py')
    cmd=[sys.executable,str(runner),'--parent',str(a.parent),'--output',str(a.output),
        '--nand',parent['paired_state']['media']['path'],'--seconds',str(plan['seconds']),
        '--wall-seconds',str(plan.get('wall_seconds',180)),'--rss-mib','768',
        '--io-limit',str(plan.get('io_limit',1200000))]
    if parent['schema'].endswith('/3'):cmd+=['--usb-protocol',parent['host_usb_protocol']]
    for k in ('binary','boot1','fixed_time'):cmd+=['--'+k.replace('_','-'),parent['inputs'][k]['path']]
    for edge in edges:cmd+=['--key',*map(str,edge)]
    for e in plan.get('touch',[]):cmd+=['--touch',str(round(e[0]*1e6)),*map(str,e[1:])]
    for e in plan.get('vbus',[]):cmd+=['--vbus',str(round(e[0]*1e6)),str(e[1])]
    for t in plan.get('frames',[]):cmd+=['--sample-us',str(round(t*1e6))]
    r=subprocess.run(cmd,check=False)
    if a.output.is_dir():
        (a.output/'UI-PLAN.json').write_text(json.dumps(plan,indent=2)+'\n')
        (a.output/'UI-EXECUTION.json').write_text(json.dumps(dict(schema='si34-power-ordinary-ui/1',
            wrapper=pin(__file__),key_compiler=pin(Path(__file__).with_name('run_si2_ui_step.py')),
            source_plan=pin(a.plan),parent=pin(a.parent),edges=edges,argv=cmd,returncode=r.returncode,
            UI_success_asserted=False),indent=2)+'\n')
    raise SystemExit(r.returncode)
if __name__=='__main__':main()
