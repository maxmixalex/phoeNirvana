#!/usr/bin/env python3
"""Native host driver and reject-before-input tests; no target CPU execution."""
import argparse
import gzip
import json
import os
import struct
import subprocess
from pathlib import Path

from verify_cx64_original_baseline import pin, checked, require

ROOT=Path(__file__).resolve().parents[1]


def run_tests(build_path,output):
    build_path=Path(build_path).resolve();out=Path(output).resolve()
    build=json.loads(build_path.read_text());require(build['schema']=='cx64-derived-model-source/1','wrong model build')
    for item in build['derived_sources']:checked(item['path'],item)
    model=checked(build['binary']['path'],build['binary'])
    require(not out.exists(),'output exists');out.mkdir(parents=True)
    source=ROOT/'tests/model/cx64_controller.cpp';binary=out/'driver-host-test'
    driver=build_path.parent/'core-usb-pmu-pl022-v2/flash.cpp'
    command=['g++','-std=c++11','-O2','-ffunction-sections','-fdata-sections',
        '-DPN_CX_FLASH_SOURCE="'+str(driver)+'"',str(source),'-Wl,--gc-sections','-o',str(binary)]
    result=subprocess.run(command,text=True,capture_output=True)
    (out/'compile.log').write_text(result.stdout+result.stderr)
    require(result.returncode==0,'host component compile failed')
    cases=[]
    for name in ('tag-and-extension-negatives','roundtrip-fifth-address','suspend-unknown-rejected',
                 'explicit-command-reset','mutation-audit','unknown-read','unknown-address','unknown-command'):
        env={k:v for k,v in os.environ.items() if not k.startswith(('PN_','PNR_'))}
        env['PN_NAND_AUDIT']=str(out/(name+'.audit.jsonl'))
        result=subprocess.run([str(binary),name],env=env,capture_output=True,text=True,timeout=15)
        expected=95 if name.startswith('unknown-') else 0
        require(result.returncode==expected,'driver component case failed: '+name)
        audit=Path(env['PN_NAND_AUDIT'])
        rows=[json.loads(line) for line in audit.read_text().splitlines()] if audit.exists() else []
        if name=='mutation-audit':
            require(len([r for r in rows if r['kind']=='mutation-intent'])==2 and
                    len([r for r in rows if r['kind']=='mutation-committed'])==2,'mutation audit incomplete')
            require(rows[-1]['kind']=='audit-coverage' and rows[-1]['complete'],'coverage missing')
            require(any(r['kind']=='save-changes-blocked' for r in rows),'input writeback not blocked')
        cases.append(dict(case=name,returncode=result.returncode,stderr=result.stderr,
            audit=pin(audit) if audit.exists() else None,pass_=True))
    # Tiny headers exercise the actual model binary, stopping before NAND/CPU.
    cli_env={k:v for k,v in os.environ.items() if not k.startswith(('PN_','PNR_'))}
    cli_env.update(PN_NAND_AUDIT=str(out/'not-created.audit'),PN_NAND_DELTA=str(out/'not-created.delta'))
    common=[model['path'],'--model','cx','--cx-mode','ordinary','--snapshot-out',str(out/'not-created.snp'),
        '--max-instructions','12000000000','--max-guest-us','1000000','--max-wall-seconds','330',
        '--stop-on-bad','--stop-on-fault','--trace',str(out/'not-created.trace'),'--summary',str(out/'not-created.json'),
        '--frame',str(out/'not-created.ppm'),'--trace-limit','0','--io-trace-limit','1000']
    cli=[]
    header=struct.pack('<II',0xcafebee0,0x504e0005)+b'/missing-boot1\0'.ljust(512,b'\0')+b'/missing-nand\0'.ljust(512,b'\0')
    old=out/'synthetic-old-header.gz'
    with gzip.open(old,'wb') as f:f.write(header)
    variants=[('old-PN0005',common+['--snapshot-in',str(old)]),
              ('CM-model', [x if x!='cx' else 'cm-cas' for x in common]+['--snapshot-in','/missing']),
              ('payload',common+['--snapshot-in','/missing','--payload','/missing']),
              ('send-os',common+['--snapshot-in','/missing','--send-os','/missing']),
              ('duplicate-model',common+['--snapshot-in','/missing','--model','cx']),
              ('oversize-budget',common[:common.index('--max-instructions')+1]+['12000000001']+
                 common[common.index('--max-instructions')+2:]+['--snapshot-in','/missing'])]
    for name,argv in variants:
        result=subprocess.run(argv,env=cli_env,capture_output=True,text=True,timeout=10)
        require(result.returncode==2,'model gate did not reject '+name)
        require(not any(out.glob('not-created.*')),'rejected CLI wrote execution outputs')
        cli.append(dict(case=name,argv=argv,returncode=result.returncode,stderr=result.stderr,
                        no_guest_or_NAND_opened=name!='old-PN0005',no_guest_executed=True,pass_=True))
    for item in build['derived_sources']:checked(item['path'],item)
    checked(model['path'],model)
    report=dict(schema='cx64-model-host-components/1',build=pin(build_path),tester=pin(__file__),
        component_source=pin(source),component_binary=pin(binary),compile_command=command,
        cases=cases,model_CLI_negative_cases=cli,all_pass=True,
        scope='Actual derived C++ NAND driver on one anonymous synthetic block; metadata/CLI rejection only; no target ARM instructions.',
        actual_snapshot_resume_roundtrip=False,full_guest_booted=False,NAND_file_created=False,
        machine_reset_qualified=False,hardware_qualified=False)
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    return pin(out/'RESULT.json')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    print(json.dumps(run_tests(a.build,a.output)))


if __name__=='__main__':main()
