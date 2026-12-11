#!/usr/bin/env python3
"""Boundedly decode our exact two-member Calculator exports and compare them.

This is read-only host evidence. It does not replace ordinary native reopen,
power-loss recovery, namespace ownership or hardware qualification.
"""
import argparse
import json
from pathlib import Path
import resource
import sys
import xml.etree.ElementTree as ET
sys.path.insert(0,str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from compare_native_tns import backend,read_tns,pin,check

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('vendor','new','overwrite','output'):
        p.add_argument('--'+name,type=Path,required=True)
    for name in ('save-as','original-after-save-as'):
        p.add_argument('--'+name,type=Path)
    a=p.parse_args()
    if (a.save_as is None)!=(a.original_after_save_as is None):
        p.error('--save-as and --original-after-save-as are a required pair')
    resource.setrlimit(resource.RLIMIT_AS,(256*1024*1024,256*1024*1024))
    resource.setrlimit(resource.RLIMIT_CPU,(15,15));a.output.mkdir(parents=True,exist_ok=False)
    module,provenance=backend(a.vendor.resolve())
    roles=('new','overwrite')+(('save_as','original_after_save_as') if a.save_as else ())
    paths={k:getattr(a,k) for k in roles}
    before={k:pin(v) for k,v in paths.items()};rows={};content={};text={};calculator={}
    for role,path in paths.items():
        row,clear,tokens=read_tns(path,a.output/role,module,envelope=b'*TIMLP0601',member_names=('Document.xml','Problem1.xml'))
        rows[role]=row;content[role]=clear;text[role]={}
        for name,body in clear.items():
            root=ET.fromstring(body);values=' '.join(root.itertext())
            check(len(values)<=8192,'bounded XML text required');text[role][name]=values
            if name=='Problem1.xml':
                ns='{urn:TI.Scratchpad}'
                calculator[role]=[dict(input=item.findtext(ns+'entr'),
                    result=item.findtext(ns+'rslt/'+ns+'full'))
                    for item in root.iter(ns+'erow')]
    checks=dict(new_and_overwritten_problem_differ=content['new']['Problem1.xml']!=content['overwrite']['Problem1.xml'])
    if a.save_as:
        checks.update(original_export_bytes_unchanged_by_Save_As=paths['overwrite'].read_bytes()==paths['original_after_save_as'].read_bytes(),
            Save_As_problem_matches_overwritten=content['save_as']['Problem1.xml']==content['overwrite']['Problem1.xml'],
            original_problem_unchanged_by_Save_As=content['original_after_save_as']['Problem1.xml']==content['overwrite']['Problem1.xml'])
    check(all(checks.values()),'export preservation/content comparison failed')
    check(before=={k:pin(v) for k,v in paths.items()},'input archives changed')
    report=dict(schema='si34-native-save-export-content/1',decoder=provenance,archives=rows,
        XML_text=text,calculator_rows=calculator,
        checks=checks,Save_As_comparison_performed=bool(a.save_as),
        all_archive_lengths_and_CRCS_verified=True,inputs_unchanged=True,
        guest_execution=False,native_reopen_proved=False,boot_recovery_proved=False,
        whole_OS_namespace_qualification=False,tool=pin(__file__))
    (a.output/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result=pin(a.output/'RESULT.json'),checks=checks)))

if __name__=='__main__':main()
