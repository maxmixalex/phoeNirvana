#!/usr/bin/env python3
"""Read actual OOM/Save evidence on the new diagnostic ordinary lane.

No legacy PLAN aliases are invented. A malloc/Save observation does not prove
old-document bytes or native reopen; those require separate actual evidence.
"""
import argparse,json
from pathlib import Path
import si34_diagnostic_ordinary_provenance_r2 as lane
from report_si34_native_oom_probe import observe_one
from si34_diagnostic_after_log import check,checked,pin,read


def classify(observations):
    check(1<=len(observations)<=16,'bounded actual observation chain')
    last=observations[-1];state=last['state']
    retained=next((o for o in observations if o['all_pressure_records_freed_at_retained_ledger_endpoint']),None)
    freed=bool(retained and state['stage']==8 and state['fault']==0 and
        state['ledger_free_called']==state['ledger_free_returned']==state['ledger_free_verified']==1 and
        all(last['ledger_record'][k]==1 for k in ('free_called','free_returned','free_verified')))
    cleaned=next((o for o in observations if o['save']['retryable_failure_receipt']),None)
    retry=bool(freed and cleaned and last['save']['completed_save_receipt']and
        last['save']['receipt']['attempt']>cleaned['save']['receipt']['attempt']and state['bypass_calls']>=1 and
        last['save']['receipt']['document']==cleaned['save']['receipt']['document']and
        last['save']['paths']['target']['text']==cleaned['save']['paths']['target']['text'])
    null=bool(retained and retained['native_52_byte_NULL_receipt']and retained['native_52_byte_NULL_PC_watch'])
    accepted=all(o['save']['model_segment_accepted']is True for o in observations)
    return dict(real_original_52_byte_NULL_observed=null,all_pressure_and_ledger_free_receipts_complete=freed,
        checked_serializer_failure_cleanup_observed=bool(cleaned),later_ordinary_save_success_observed=retry,
        allocator_Save_retry_sequence_observed=bool(accepted and null and freed and cleaned and retry),
        old_saved_document_bytes_verified=False,native_document_reopen_verified=False,
        complete_user_second_overwrite_workflow_qualified=False)


def link(before,after,plan,proof):
    check(plan['schema']==lane.PLAN and plan['parent']==before['result']and
          plan['parent_pair']==dict(snapshot=before['save']['snapshot'],NAND=before['save']['NAND'])and
          plan['inputs']['snapshot']==before['save']['snapshot'],'exact new-lane continuation pair required')
    check(proof['delta']['source_sha256']==before['save']['NAND']['sha256']and
          proof['delta']['final_sha256']==after['save']['NAND']['sha256'],'complete continuation media proof differs')
    if before['state']['magic']:
        for key in ('magic','task','ledger','record_count','pressure_bytes','original_request','original_result','original_returned'):
            check(after['state'][key]==before['state'][key],'one-shot pressure identity changed: '+key)
    else:check(after['state']['magic']in(0,0x504d4f50),'invalid initial pressure activation')
    return dict(source=before['result'],destination=after['result'],actual_paired_parent_exact=True,
                delta_source_and_final_verified=True,guest_PC_or_register_injection=False)


def report(revision_path,results):
    check(1<=len(results)<=16 and len(set(map(str,results)))==len(results),'bounded unique explicit result list')
    revision=lane.diagnostic(revision_path);revision_pin=pin(revision_path)
    module=checked(revision['runtime_delta']['module_contract']['probe'])
    observations=[];proofs=[];plans=[]
    for path in results:
        proofs.append(lane.completed(path));result=read(path);plan=read(checked(result['plan']))
        check(plan['revision']==revision_pin and plan['phase']=='ui','actual same diagnostic UI revision required')
        plans.append(plan);observations.append(observe_one(module,Path(path),False))
    links=[link(a,b,p,proof)for a,b,p,proof in zip(observations,observations[1:],plans[1:],proofs[1:])]
    for path,observation in zip(results,observations):check(pin(path)==observation['result'],'result changed during observation')
    check(pin(revision_path)==revision_pin,'diagnostic revision changed')
    return dict(schema='si34-standard-diagnostic-provenance-OOM-observation/1',tool=pin(__file__),revision=revision_pin,
        module=pin(module),observations=observations,exact_continuation_links=links,**classify(observations),
        diagnostic_only=True,production_acceptance_inherited=False,observer_only=True,
        execution_resume_permitted=False,physical_execution=False,
        byte_integrity_and_native_reopen_require_separate_actual_GET_and_UI_evidence=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--revision',type=Path,required=True);p.add_argument('--result',type=Path,action='append',required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args();value=report(a.revision,a.result)
    lane.write_new(a.output,value);print(json.dumps(dict(output=pin(a.output),complete_user_workflow=False)))


if __name__=='__main__':main()
