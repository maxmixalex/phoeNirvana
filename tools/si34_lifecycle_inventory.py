#!/usr/bin/env python3
"""Read every original file natively and record an explicitly unpinned container.

The 348 original entries remain exact expectations. Only the already authorized
A:\\phoe-os.pnsc content is unknown after app operations; its actual complete
native SHA is recorded, never copied into an expected manifest before checking.
"""
from pathlib import Path
import argparse,json,subprocess,sys,time
from si34_lifecycle_stock import pin,save
ROOT=Path(__file__).resolve().parents[1]
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('nand','output','raw','build','compiler','model','device-config'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    baseline=ROOT/'evidence/si2-resource-intervention/cm20-single-r1/plan/fixture/baseline-manifest.json'
    expected=json.loads(baseline.read_text());assert len(expected)==348
    inputs={n:pin(getattr(a,n.replace('-','_'))) for n in ('nand','raw','build','compiler','model','device-config')}
    inputs.update(baseline=pin(baseline),runner=pin(Path(__file__)),native_runner=pin(ROOT/'tools/verify_si3_resident_physical.py'))
    run=out/'native'
    cmd=[sys.executable,str(ROOT/'tools/verify_si3_resident_physical.py'),'--stage','inventory']
    for n in ('nand','raw','build','compiler','model','device-config'):cmd+=['--'+n,str(getattr(a,n.replace('-','_')).resolve())]
    cmd+=['--output',str(run),'--expected-manifest',str(baseline),'--max-instructions','6000000000','--inventory-wall-seconds','360']
    save(out/'PLAN.json',dict(schema='si34-lifecycle-inventory-plan/1',input_roles=inputs,command=cmd,
        exact_original_entries=348,only_unknown_file='A:\\phoe-os.pnsc',unknown_file_length=31879168,
        native_runner_exact_manifest_expected_to_be_false='Original baseline intentionally has no new container entry',
        hidden_missing_entries=False,hardware=False))
    start=time.monotonic();result=subprocess.run(cmd,capture_output=True,text=True,timeout=390)
    (out/'driver.log').write_text(result.stdout+result.stderr)
    r=json.loads((run/'RESULT.json').read_text());rows=json.loads((run/'inventory-native.json').read_text())
    actual={x['path']:x for x in rows};assert len(actual)==len(rows)
    originals={x['path']:x for x in expected};missing=[];changed=[]
    for path,row in originals.items():
        if path not in actual:missing.append(path)
        elif actual[path]!=row:changed.append(dict(expected=row,actual=actual[path]))
    extra=[x for x in rows if x['path'] not in originals]
    container=next((x for x in extra if x['path']=='A:\\phoe-os.pnsc'),None)
    extra_ok=bool(len(extra)==1 and container and container['bytes']==31879168 and container['attr']==32 and len(container.get('sha256',''))==64)
    s=r['summary'];words=r['probe_report_words'];stats=r['resident_stats_words']
    execution=bool(result.returncode==0 and s['stop_reason']=='stop-pc' and not s['unsupported_accesses'] and
        all(s['fault_state'][x]==0 for x in ('address','data_status','instruction_status')) and
        words[0:4]==[0x33594850,3,0,0] and words[4] and words[7]==0 and stats[3]==stats[12]==0 and
        r['native_geometry']['bounded'] and r['inventory']['native_complete'] and
        r['NAND_audit_complete'] and r['NAND_mutation_intents']==0 and r['NAND_input_unchanged'] and
        r['source_files_unchanged_during_run'])
    unchanged=all(pin(v['path'])==v for v in inputs.values())
    record=dict(schema='si34-lifecycle-inventory-result/1',passed=execution and unchanged and not missing and not changed and extra_ok,
        plan=pin(out/'PLAN.json'),native_result=pin(run/'RESULT.json'),actual_inventory=pin(run/'inventory-native.json'),
        native_execution_complete=execution,input_roles_unchanged=unchanged,original_entries=len(expected),
        original_files=sum(not x['attr']&16 for x in expected),missing_original_entries=missing,changed_original_entries=changed,
        unexpected_entries=[x for x in extra if x['path']!='A:\\phoe-os.pnsc'],new_container_actual=container,
        container_content_expected_SHA=None,container_SHA_measured_by_native_ARM=True,
        exact_full_manifest_match_not_claimed=True,all_original_entries_identical=not missing and not changed,
        NAND_mutations=r['NAND_mutation_intents'],seconds=time.monotonic()-start,hardware=False)
    save(out/'RESULT.json',record)
    print(json.dumps({k:record[k] for k in ('passed','native_execution_complete','missing_original_entries','changed_original_entries','new_container_actual','seconds')}))
if __name__=='__main__':main()
