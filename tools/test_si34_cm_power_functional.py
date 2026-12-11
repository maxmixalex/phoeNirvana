#!/usr/bin/env python3
"""Compile the actual CM functional profile helpers with explicit host boundaries."""
import argparse,json,os,subprocess
from pathlib import Path
from si34_usb_cable_profile import pin

ROOT=Path(__file__).resolve().parents[1]


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=False)
    source=ROOT/'tests/model/cm_power_functional.c';binary=a.output/'component'
    profile=ROOT/'models/profiles/si34-cm-power-functional'
    cmd=['cc','-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=address,undefined',
         '-fno-sanitize-recover=all','-I'+str(profile),str(source),'-o',str(binary)]
    compiled=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
    (a.output/'COMPILE.txt').write_text(compiled.stdout+compiled.stderr)
    if compiled.returncode:raise ValueError('component compile failed; inspect COMPILE.txt')
    # This fixture has no dynamic allocations. LSan cannot attach in this
    # executor; ASan bounds and UBSan checks remain enabled.
    env=dict(os.environ,ASAN_OPTIONS='detect_leaks=0')
    result=subprocess.run([str(binary)],capture_output=True,text=True,timeout=30,env=env)
    (a.output/'STDOUT.txt').write_text(result.stdout);(a.output/'STDERR.txt').write_text(result.stderr)
    if result.returncode or result.stderr:raise ValueError('component failed; inspect retained output')
    report=json.loads(result.stdout);report.update(schema='si34-cm-functional-power-component/1',
        command=cmd,ASAN_OPTIONS=env['ASAN_OPTIONS'],compiler=subprocess.check_output(['cc','--version'],text=True).splitlines()[0],
        sources=[pin(source),pin(__file__)]+[pin(profile/x)for x in ('cm_power.h','cm_dma.inc','cm_otg.inc','cm_sleep.inc')],binary=pin(binary))
    (a.output/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':main()
