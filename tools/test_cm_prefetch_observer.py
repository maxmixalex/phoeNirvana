#!/usr/bin/env python3
"""Compile actual core-loop/guard host controls and exercise rejecting CLI only."""
import argparse
import json
import os
from pathlib import Path
import resource
import subprocess
from build_cm_prefetch_observer import verify
from si34_reset_run import pin
from validate_si34_usb_cable_model import check,exact


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--build',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
    a=ap.parse_args();model=a.build.parent.resolve();s=verify(model)
    build=json.loads(a.build.read_text());exact(build['source']);exact(build['binary'])
    check(build['compiled'] and not build['GPIO_fix_included'],'build contract')
    a.output.mkdir(parents=True,exist_ok=False);out=a.output.resolve();repo=Path(__file__).resolve().parents[1]
    records=[];env={k:v for k,v in os.environ.items()if not k.startswith(('PN_','PNR_'))and k!='LD_PRELOAD'}
    env['UBSAN_OPTIONS']='halt_on_error=1:print_stacktrace=0'
    def limits():resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    def run(label,cmd,input=None):
        p=subprocess.run(cmd,input=input,capture_output=True,text=True,env=env,timeout=30,preexec_fn=limits)
        log=out/(label+'.log');log.write_text(p.stdout+p.stderr)
        records.append(dict(name=label,argv=cmd,exit=p.returncode,log=pin(log)))
        return p
    core=model/'core-usb-pmu-pl022-v2'
    base=Path(s['parent']['fresh_build']['path']).parent/'core-usb-pmu-pl022-v2'
    binaries=[]
    for label,src in (('guarded',core),('frozen-original',base)):
        binary=out/(label+'-core-test')
        cmd=['c++','-std=c++11','-O1','-g','-DNO_TRANSLATION','-ffunction-sections','-fdata-sections',
             '-fsanitize=undefined','-fno-sanitize-recover=undefined','-I',str(model),'-I',str(src),
             str(repo/'tests/cm_prefetch_core.cpp'),str(src/'cpu.cpp'),str(src/'thumb_interpreter.cpp'),
             '-Wl,--gc-sections','-o',str(binary)]
        p=run(label+'-build',cmd);check(p.returncode==0,'host core build failed')
        binaries.append(pin(binary))
        if label=='guarded':
            p=run('core-controls',[str(binary),str(out/'core-trace.jsonl')])
            check(p.returncode==0 and json.loads(p.stdout)['cases']==54,'actual core controls failed')
            trace=[json.loads(l)for l in (out/'core-trace.jsonl').read_text().splitlines()]
            stops=[e for e in trace if e['kind']=='observer-prefetch-stop']
            check(len(stops)==28 and all(not e['instruction_fetched'] and not e['instruction_executed'] and
                not e['guest_state_modified'] and 'opcode'not in e for e in stops),'stop trace semantics')
        else:
            for mode in ('blocked-arm','blocked-thumb'):
                p=run('old-'+mode,[str(binary),str(out/('old-'+mode+'.jsonl')),mode])
                check(p.returncode==-11,'original prefetch-negative did not access forbidden null cache')
    p=run('translation-build-rejected',['c++','-std=c++11','-fsyntax-only','-I',str(model),'-x','c++','-'],
          '#include "prefetch_guard.h"\n')
    check(p.returncode!=0 and 'requires the reviewed interpreter-only build'in p.stderr,'translation compile gate failed')
    binary=build['binary']['path']
    base_argv=[binary,'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--boot1',str(out/'absent-boot1'),'--flash',str(out/'absent-nand')]
    rejects=[['--fetch-allow','4','4'],['--fetch-allow','8','4'],['--fetch-allow','-1','4'],
        ['--fetch-allow','0','0x100000001'],['--fetch-allow','0','8','--fetch-allow','4','12'],
        ['--fetch-allow','16','24','--fetch-allow','0','8'],['--fetch-allow','0','8'],
        sum((['--fetch-allow',str(i*4),str(i*4+4)]for i in range(9)),[])]
    for i,args in enumerate(rejects):
        p=run('CLI-rejection-'+str(i),base_argv+args)
        check(p.returncode==2 and ('fetch allow range'in p.stderr or 'Prefetch observation requires'in p.stderr),
              'CLI must reject before opening absent firmware/NAND')
    check(not(out/'absent-boot1').exists()and not(out/'absent-nand').exists(),'CLI made media')
    verify(model)
    report=dict(schema='cm-prefetch-observer-host-components/1',passed=True,core_cases=54,
        negative_original_fetch_cases=2,translation_rejected=True,actual_CLI_rejections=8,
        source=pin(model/'SOURCE.json'),build=pin(a.build),model_binary=build['binary'],
        tools=[pin(__file__),pin(repo/'tests/cm_prefetch_core.cpp')],commands=records,binaries=binaries,
        trace=pin(out/'core-trace.jsonl'),firmware_executed=False,synthetic_instruction_executed=False,
        NAND_opened=False,GPIO_fix_included=False,whole_model_admission=False)
    result=out/'RESULT.json';result.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(pin(result)))


if __name__=='__main__':main()
