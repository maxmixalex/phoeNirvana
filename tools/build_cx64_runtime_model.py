#!/usr/bin/env python3
"""Build the same CX machine with three explicit ordinary-transfer paths.

The exact accepted model source is required. Only the public USB pathname
allowlist changes; snapshots, MMU, peripherals, budgets and reset rejection do
not. No machine executes during the build or early CLI refusal checks.
"""
import argparse
import difflib
import json
from pathlib import Path
import subprocess
from verify_cx64_original_baseline import pin,require


def build(parent,output,split_transfer=False,ordinary_staging=False):
    parent=Path(parent).resolve();out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    receipt=parent/'BUILD.json';r=json.loads(receipt.read_text())
    require(r['binary']['sha256']=='14fb87d6ea47064684ac002a3ebc824a9c23a63b8002d1682bbc257c6c326c3a','accepted CX machine required')
    old_root=Path(r['binary']['path']).parents[1];sources=[]
    for row in r['derived_sources']:
        relative=Path(row['path']).relative_to(old_root);source=parent/relative;actual=pin(source)
        require((actual['bytes'],actual['sha256'])==(row['bytes'],row['sha256']),'archived CX source changed')
        dest=out/relative;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(source.read_bytes());sources.append(actual)
    frontend=out/'headless-usb-pmu-pl022-v2/main.cpp';before=frontend.read_text()
    old='usb_actions[0].remote!="/cx-readonly.tns" || usb_actions[1].remote!="/cx-readonly.tns" ||'
    new='(usb_actions[0].remote!="/cx-readonly.tns" && usb_actions[0].remote!="/payload.pncz.tns" && usb_actions[0].remote!="/phoe-os.pnsc") ||\n        usb_actions[1].remote!=usb_actions[0].remote ||'
    require(before.count(old)==1,'CX transfer allowlist anchor differs');after=before.replace(old,new)
    if split_transfer:
        shape='usb_actions.size()!=2 ||\n        usb_actions[0].kind!=USB_PUT || usb_actions[1].kind!=USB_GET ||'
        split='(usb_actions.size()!=1 && usb_actions.size()!=2) ||\n        (usb_actions.size()==1 && usb_actions[0].kind!=USB_PUT && usb_actions[0].kind!=USB_GET) ||\n        (usb_actions.size()==2 && (usb_actions[0].kind!=USB_PUT || usb_actions[1].kind!=USB_GET)) ||'
        require(after.count(shape)==1,'CX transfer shape anchor differs');after=after.replace(shape,split)
        pair='usb_actions[1].remote!=usb_actions[0].remote ||'
        require(after.count(pair)==1,'CX transfer pair anchor differs')
        after=after.replace(pair,'(usb_actions.size()==2 && usb_actions[1].remote!=usb_actions[0].remote) ||')
    if ordinary_staging:
        require(split_transfer,'ordinary staging requires bounded split transfer profile')
        after=after.replace('usb_actions[0].remote!="/phoe-os.pnsc"','usb_actions[0].remote!="/phoe-os.pnsc.tns" && usb_actions[0].remote!="/cx-promote.tns"')
    frontend.write_text(after)
    (out/'RUNTIME-SOURCE-DIFF.patch').write_text(''.join(difflib.unified_diff(before.splitlines(True),after.splitlines(True),fromfile='accepted/main.cpp',tofile='runtime/main.cpp')))
    command=['make','-j1','TRANSLATION_ENABLED=FALSE','SUPPORT_LINUX=TRUE','LFLAGS=-pie']
    with(out/'build.log').open('w')as log:
        completed=subprocess.run(command,cwd=frontend.parent,stdout=log,stderr=subprocess.STDOUT)
    require(completed.returncode==0,'CX runtime model compile failed')
    binary=frontend.parent/'phoe-harness';refusals=[]
    for args in (['--model','cm'],['--ram','128'],['--cx-mode','ordinary','--load','payload.bin'],['--set-register','pc','0x10000000']):
        p=subprocess.run([str(binary),*args],capture_output=True,text=True,timeout=5)
        require(p.returncode==2 and 'before input open' in p.stderr,'forbidden CLI failed open')
        refusals.append(dict(args=args,returncode=p.returncode,stderr=p.stderr.strip()))
    result=dict(schema='cx64-runtime-ordinary-transfer-model/1',profile_name='cx64-runtime-ordinary-staging-r1'if ordinary_staging else'cx64-runtime-split-transfer-r1'if split_transfer else'cx64-runtime-paired-transfer-r1',parent_build=pin(receipt),accepted_parent_binary=r['binary'],source_inputs=sources,
        source_diff=pin(out/'RUNTIME-SOURCE-DIFF.patch'),derived_frontend=pin(frontend),builder=pin(__file__),command=command,binary=pin(binary),
        exact_added_paths=['/payload.pncz.tns','/phoe-os.pnsc.tns','/cx-promote.tns']if ordinary_staging else['/payload.pncz.tns','/phoe-os.pnsc'],ordinary_staging=ordinary_staging,one_PUT_then_exact_GET_only=not split_transfer,split_single_PUT_or_GET=split_transfer,
        machine_implementation_unchanged=True,CPU_RAM_device_injection_allowed=False,machine_reset_allowed=False,
        forbidden_CLI_checks=refusals,guest_executed=False,physical_execution=False)
    (out/'RUNTIME-MODEL.json').write_text(json.dumps(result,indent=2)+'\n');return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--split-transfer',action='store_true',help='allow single PUT or GET segments within unchanged machine budgets')
    p.add_argument('--ordinary-staging',action='store_true',help='use stock .tns staging and separate ordinary promoter paths')
    a=p.parse_args();r=build(a.parent,a.output,a.split_transfer,a.ordinary_staging);print(json.dumps(r['binary']))
