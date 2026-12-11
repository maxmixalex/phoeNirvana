#!/usr/bin/env python3
"""Check diagnostic module pairing and refusal boundaries without guest execution."""
import argparse
import json
from pathlib import Path
import tempfile

from build_si34_native_oom_probe import load_module,apply_oom_probe,verify_oom_probe
from build_si34_save_publish import apply_save_module,verify_save_module,load_module as load_save,START as SAVE_START
from si34_cm24_return import pin,check

def run(probe_path,runtime_path,output):
    m,_,_=load_module(probe_path);sp=Path(m['save_module']['path']);s,_,_=load_save(sp)
    START,END=m['assigned_reservation']
    runtime=json.loads(runtime_path.read_text());image_pin=runtime['model_image']
    check(pin(image_pin['path'])==image_pin,'input runtime image changed')
    image=bytearray(Path(image_pin['path']).read_bytes());raw=Path(m['original']['path']).read_bytes()
    old=next(x for x in runtime['native_modules'] if x['id']=='native-save-publication-cm24-v1')
    for patch in old['patches']:
        o=patch['address']-0x10000000;a=bytes.fromhex(patch['after'])
        check(image[o:o+len(a)]==a,'old save image hook differs');image[o:o+len(a)]=bytes.fromhex(patch['before'])
    image[SAVE_START-0x10000000:runtime['reserved_end']-0x10000000]=bytes([0xa7])*(runtime['reserved_end']-SAVE_START)
    clean=bytes(image);cases=[]
    def rejects(name,fn):
        try:fn()
        except ValueError as e:cases.append(dict(name=name,rejected=True,error=str(e)))
        else:raise ValueError('unexpected acceptance: '+name)
    args=(raw,sp,SAVE_START,runtime['reserved_end'],s['return_module']['path'])
    rejects('diagnostic save without explicit probe',lambda:apply_save_module(bytearray(clean),*args))
    save_row=apply_save_module(image,*args,oom_probe_manifest=probe_path)
    probe_row=apply_oom_probe(image,raw,probe_path,SAVE_START+save_row['bytes'],runtime['reserved_end'],sp)
    check(verify_save_module(save_row,image,SAVE_START,runtime['reserved_end'],s['return_module']['path'],probe_path)==SAVE_START+save_row['bytes'],'save verified end')
    check(verify_oom_probe(probe_row,image,SAVE_START+save_row['bytes'],runtime['reserved_end'],sp)==END,'probe verified end')
    cases.append(dict(name='explicit two-module build and independent verification',passed=True))
    rejects('diagnostic save verifier without probe',lambda:verify_save_module(save_row,image,SAVE_START,runtime['reserved_end'],s['return_module']['path']))
    absent=bytearray(image);absent[START-0x10000000:END-0x10000000]=bytes([0xa7])*(END-START)
    rejects('missing probe executable bytes',lambda:verify_oom_probe(probe_row,absent,SAVE_START+save_row['bytes'],runtime['reserved_end'],sp))
    changed=bytearray(image);changed[0x329064]^=1
    rejects('changed original 52-byte wrapper',lambda:verify_oom_probe(probe_row,changed,SAVE_START+save_row['bytes'],runtime['reserved_end'],sp))
    changed=bytearray(absent);changed[START-0x10000000]=0
    rejects('probe overwrite of occupied diagnostic page',lambda:apply_oom_probe(changed,raw,probe_path,SAVE_START+save_row['bytes'],runtime['reserved_end'],sp))
    wrong=dict(save_row);wrong['required_OOM_probe']=dict(save_row['required_OOM_probe'],sha256='0'*64)
    rejects('runtime required-probe pin mismatch',lambda:verify_save_module(wrong,image,SAVE_START,runtime['reserved_end'],s['return_module']['path'],probe_path))
    if m.get('trigger_attempt') is not None:
        with tempfile.TemporaryDirectory(prefix='oom-probe-config-',dir=output.parent) as td:
            q=Path(td)/'changed-trigger.json'
            for value in (1 if m['trigger_attempt']==2 else 2,3):
                q.write_text(json.dumps(dict(m,trigger_attempt=value)))
                rejects('manifest trigger changed to '+str(value),lambda:load_module(q))
    if 'final_pressure_allocator' in m:
        with tempfile.TemporaryDirectory(prefix='oom-pressure-config-',dir=output.parent) as td:
            q=Path(td)/'changed-pressure.json'
            for value in ('low-level' if m['final_pressure_allocator']=='original-wrapper' else 'original-wrapper','forced-NULL'):
                q.write_text(json.dumps(dict(m,final_pressure_allocator=value)))
                rejects('manifest pressure allocator changed to '+value,lambda:load_module(q))
    check(pin(image_pin['path'])==image_pin,'source runtime was modified')
    report=dict(schema='si34-native-OOM-probe-pairing-tests/1',passed=True,inputs=[pin(probe_path),pin(runtime_path),image_pin],
        cases=cases,component_runtime_derived_only_in_host_memory=True,original_runtime_unchanged=True,
        derived_runtime_not_saved_or_executed=True,actual_native_NULL_observed=False,physical_execution=False,tool=pin(__file__))
    output.write_text(json.dumps(report,indent=2)+'\n');return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('probe','runtime','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();check(not a.output.exists(),'output exists');r=run(a.probe.resolve(),a.runtime.resolve(),a.output.resolve())
    print(json.dumps(dict(passed=True,cases=len(r['cases']),output=str(a.output))))

if __name__=='__main__':main()
