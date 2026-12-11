#!/usr/bin/env python3
"""Reject invalid CPU-reset continuations before output creation or guest run."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys

from si34_reset_run import pin
from validate_si34_usb_cable_model import check


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('case','ui','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();original=json.loads(a.case.read_text());out=a.output.resolve()
    out.mkdir(parents=True,exist_ok=False);rows=[]
    edits=[('failed-boundary',{'boundary_contract_passed':False}),
        ('different-action',{'action':'whole-model'}),
        ('instruction-before-reset',{'new_guest_instructions_before_cpu_reset':1}),
        ('interrupted-pair',{'final_pair':original['interrupted_pair']})]
    runner=Path(__file__).with_name('si34_reset_recovery_ui.py')
    for name,change in edits:
        forged=copy.deepcopy(original);forged.update(change)
        source=out/(name+'.json');source.write_text(json.dumps(forged,indent=2)+'\n')
        destination=out/(name+'-must-not-exist')
        command=[sys.executable,str(runner),'--parent',str(source),'--ui',str(a.ui),'--output',str(destination)]
        r=subprocess.run(command,capture_output=True,text=True)
        check(r.returncode!=0 and not destination.exists(),'invalid parent was admitted: '+name)
        log=out/(name+'.stderr');log.write_text(r.stderr)
        rows.append(dict(name=name,input=pin(source),argv=command,returncode=r.returncode,
            stderr=pin(log),rejected_before_output_creation=True,guest_executed=False))
    result=dict(schema='si34-CPU-reset-negative-continuation-checks/1',real_case=pin(a.case),ui=pin(a.ui),
        runner=pin(runner),cases=rows,passed=True,actual_model_execution_in_this_test=False,tool=pin(__file__))
    (out/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(result=pin(out/'RESULT.json'),rejected=len(rows))))


if __name__=='__main__':main()
