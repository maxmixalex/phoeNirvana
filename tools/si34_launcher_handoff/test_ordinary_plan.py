#!/usr/bin/env python3
"""Small offline CLI-boundary checks; no guest or media execution."""
import argparse
import json
from pathlib import Path

from execute_ordinary_run import ordinary_argv_only
from read_stock_vfs import check,pin


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--plan',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();plan=json.loads(a.plan.read_text());argv=plan['argv']
    ordinary_argv_only(argv)
    cases=[]
    for flag,values in (('--entry',['0']),('--load',['0','fake']),('--set32',['0','0']),
        ('--reg',['0','0']),('--redirect-pc',['0','0']),('--preload-os',['fake']),('--send-os',['fake']),
        ('--key',['0,0,0,0']),('--snapshot-in',['fake'])):
        error=None
        try:ordinary_argv_only(argv+[flag]+values)
        except ValueError as e:error=str(e)
        check(error is not None,'must reject '+flag)
        cases.append(dict(option=flag,rejected=True,error=error))
    error=None
    try:ordinary_argv_only(argv+['--key-at-us','1','0','9'])
    except ValueError as e:error=str(e)
    check(error is not None,'must reject truncated actual key option')
    cases.append(dict(option='truncated --key-at-us',rejected=True,error=error))
    result=dict(schema='si34-ordinary-model-plan-boundary-test/1',passed=True,
        accepted_actual_direct_model_plan=True,rejections=cases,guest_execution=False,
        inputs=[pin(a.plan)],sources=[pin(Path(__file__)),pin(Path(__file__).with_name('execute_ordinary_run.py'))])
    with a.output.open('x')as f:f.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),passed=True,rejection_cases=len(cases))))


if __name__=='__main__':main()
