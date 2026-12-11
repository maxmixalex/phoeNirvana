#!/usr/bin/env python3
"""Compile the actual diagnostic USB core and negative gates on the host."""
import argparse
import json
from pathlib import Path
import subprocess
from si34_usb_cable_profile import pin,ROOT


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--binary',type=Path);a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    src=a.source.resolve();manifest=json.loads((src/'SOURCE.json').read_text())
    for row in manifest['changed_from_VBUS']:assert pin(row['path'])==row
    commands=[]
    def run(command,name):
        r=subprocess.run(command,text=True,capture_output=True)
        path=out/(name+'.log');path.write_text(r.stdout+r.stderr)
        commands.append(dict(argv=command,exit=r.returncode,log=pin(path)))
        assert r.returncode==0,(name,r.stdout,r.stderr)
        return r.stdout
    flags=['-O2','-g','-ffunction-sections','-fdata-sections','-DNO_TRANSLATION',
        '-DSUPPORT_LINUX','-I'+str(src)]
    objects=[]
    for name in ('usb','interrupt','misc'):
        obj=out/(name+'.o');objects.append(str(obj))
        run(['gcc','-std=c11',*flags,'-c',str(src/'core-usb-pmu-pl022-v2'/(name+'.c')),'-o',str(obj)],name)
    binary=out/'gated-otg-tests'
    run(['gcc','-std=c11',*flags,str(ROOT/'tests/model/gated_otg_diagnostic.c'),*objects,
        '-Wl,--gc-sections','-o',str(binary)],'core-link')
    results=[json.loads(x)for x in run([str(binary)],'core-run').splitlines()]
    assert len(results)==2 and all(x['passed']for x in results)
    run(['g++','-std=c++11',*flags,'-fsyntax-only',str(src/'headless-usb-pmu-pl022-v2/main.cpp')],'actual-main-syntax')
    cli=[]
    if a.binary:
        build=json.loads((src/'build.json').read_text());assert pin(a.binary)==build['binary']
        missing=out/'deliberately-absent.snp';trace=out/'unused.trace';summary=out/'unused.summary';media=out/'forbidden.raw'
        assert not missing.exists()
        base=[str(a.binary),'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
            '--snapshot-in',str(missing),'--max-guest-us','2000000','--trace',str(trace),
            '--summary',str(summary),'--stop-on-bad','--stop-on-fault','--diagnostic-gated-otg-read']
        cases=[('observe-only',['--observe-only']),('load',['--load','0x10000000',str(missing)]),
            ('store',['--set32','0x10000000','0']),('register',['--reg','0','0']),
            ('entry',['--entry','0x10000000']),('redirect',['--redirect-pc','0x10000000','0x10000004']),
            ('payload',['--payload',str(missing)]),('create-flash',['--create-flash',str(media)]),
            ('features',['--features','5']),('upload',['--send-file',str(missing),'/x.tns']),
            ('download',['--get-file','/x.tns',str(media)]),('descriptor',['--usb-descriptors']),
            ('reset',['--usb-reset-at','1']),('timed-reset',['--usb-reset-at-us','1'])]
        for name,extra in cases:
            r=subprocess.run(base+extra,text=True,capture_output=True)
            assert r.returncode==2 and 'Gated OTG diagnostic requires' in r.stderr,(name,r.stderr)
            assert not trace.exists()and not summary.exists()and not media.exists()
            cli.append(dict(name=name,argv=base+extra,exit=r.returncode,stderr=r.stderr,guest_executed=False))
        r=subprocess.run(base,text=True,capture_output=True)
        assert r.returncode==2 and 'Failed to restore snapshot'in r.stderr and 'Gated OTG diagnostic requires'not in r.stderr
        assert not trace.exists()and not summary.exists()and not media.exists()
        cli.append(dict(name='valid-CLI-reaches-only-absent-snapshot',argv=base,exit=r.returncode,stderr=r.stderr,guest_executed=False))
    report=dict(schema='si34-gated-OTG-diagnostic-host-tests/1',source_manifest=pin(src/'SOURCE.json'),
        passed=True,cases=results[-1]['cases']+len(cli),baseline=results[0],diagnostic=results[-1],
        commands=commands,binary=pin(binary),actual_model=pin(a.binary)if a.binary else None,CLI=cli,
        sources=[pin(__file__),pin(ROOT/'tests/model/gated_otg_diagnostic.c'),pin(ROOT/'tests/model/usb_cable.c')],
        original_USB_PMU_IRQ_code_compiled=True,guest_executed=False,NAND_opened=False,
        physical_accessibility_verified=False,whole_system_power_qualified=False)
    path=out/'RESULT.json';path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result=pin(path),cases=report['cases'],passed=True)))


if __name__=='__main__':main()
