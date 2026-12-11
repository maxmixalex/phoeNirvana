#!/usr/bin/env python3
"""Normal CX UI only, rooted in a distinct independently finalized upload.

No USB actions, legacy-schema impersonation or modification of frozen tools.
Every step binds a direct review of its exact parent frame and intended inputs.
"""
import argparse,json
from pathlib import Path
from cx64_frozen_probe import c,old_evidence,old_runner,media,cold,verify_frozen
import cx64_upload_finalization as f
from cx64_resume_lifecycle import audit

REQUEST_SCHEMA='cx64-independent-probe-UI-request/1'
RESULT_SCHEMA='cx64-independent-probe-UI-result/1'


def parent_state(parent,finalization_path,record,depth=0):
    c.require(depth<64,'ordinary UI ancestry bound')
    fp=c.pin(finalization_path);r=c.load(parent)
    if parent==fp:
        state=record['independently_verified_state']
        return dict(snapshot=state['snapshot'],NAND=state['NAND']),state['snapshot_serialized_media_path'],record['summary']
    c.require(r['schema']==RESULT_SCHEMA and r['model_segment_accepted'] is True and
       r['status']=='ACCEPTED_INDEPENDENT_PROBE_UI_SEGMENT' and r['finalization']==fp and
       r['source_pins']==f.source_pins() and r['frozen_helpers']==verify_frozen() and
       all(r.get(k) is v for k,v in c.SCOPE.items()),'UI parent is not this independently finalized ancestry')
    q=c.load(r['request']);validate_request(q,record,depth+1)
    inv=c.load(r['invocation'])
    c.require(inv['schema']=='cx64-independent-probe-UI-invocation/1' and inv['request']==r['request'] and
       inv['finalization']==fp and inv['parent']==q['parent'] and inv['roles']==q['roles'] and
       inv['source_pins']==q['source_pins'] and inv['frozen_helpers']==q['frozen_helpers'] and
       inv['argv']==q['argv'] and inv['environment']==q['environment'],'UI invocation differs')
    for spec in r['endpoint_evidence'].values():c.pinned(spec)
    pair=r['paired_state'];out=Path(q['future_output'])
    for spec in pair.values():c.pinned(spec)
    old_runner.readonly_media(pair['NAND'])
    c.require(pair['snapshot']==r['endpoint_evidence']['final.snp'] and pair['NAND']['path']==str(out/'media.owned.raw') and
       pair['NAND']['sha256']==r['delta']['final_sha256'],'UI pair binding differs')
    c.require(json.loads((out/'summary.json').read_text())==r['summary'],'UI summary differs')
    c.require(old_evidence.clean_summary(r['summary'],q,q['parent_summary'],out)==r['ordinary_actions'],'UI events differ')
    c.require(old_evidence.trace(out/'trace.jsonl',q['parent_summary'])==r['trace'] and
       old_evidence.frames(out,q['events']['frames'])==r['timed_frames'],'UI trace/frame differs')
    c.require(media.delta_identity(q['parent_pair']['NAND']['path'],out/'media.delta')==r['delta'],
       'UI full source/delta reconstruction differs')
    c.require(audit(out/'nand.jsonl',r['delta'])==r['NAND_audit'],'UI complete audit differs')
    c.require(media.delta_identity(pair['NAND']['path'],out/'media.delta')['final_sha256']==pair['NAND']['sha256'],
       'UI materialized target/overlay differs')
    m,_=media.snapshot(pair['snapshot']['path'],pair['NAND']['path'],q['roles']['boot1']['path'],r['summary'],r['delta'])
    c.require(c.stopped(m,Path(q['roles']['original_raw']['path']).read_bytes(),
                       Path(q['roles']['r914_resource']['path']).read_bytes())==r['stock_observation'],
       'UI original stock context differs')
    del m
    c.require(r['returncode']==0 and r['forced_stop'] is None and r['owned_media_unchanged_during_guest'] is True and
       r['source_inputs_unchanged'] is True and r['original_failed_RESULT_unchanged'] is True,'UI runtime/source guards failed')
    c.pinned(parent)
    return pair,pair['NAND']['path'],r['summary']


def make_request(finalization,parent,output,guest_us,events,ui_review,record=None,depth=0):
    fp=c.pin(finalization);record=f.validate_record(finalization) if record is None else record
    parent=c.pin(parent);pair,serialized,summary=parent_state(parent,finalization,record,depth)
    old_runner.readonly_media(pair['NAND']);c.pinned(pair['snapshot'])
    events=c.events_checked(events,guest_us);review=c.ui_review(ui_review,parent,'ui',guest_us,events)
    output=Path(output).absolute();c.require(output==output.resolve() and output.parent.is_dir(),'canonical new output parent required')
    out=output/'execution';roles=record['proof']['roles']
    argv,env=c.shape('ui',roles,pair,out,guest_us,events)
    c.require(not any(x in argv for x in ('--send-file','--get-file','--stop-after-usb','--usb-after-us','--entry','--flash','--boot1')),
              'UI-only argv contract')
    return dict(schema=REQUEST_SCHEMA,phase='ui',finalization=fp,parent=parent,output=str(output),future_output=str(out),
        parent_pair=pair,parent_snapshot_serialized_media_path=serialized,parent_summary=summary,
        original_failed_upload=record['original_failed_result'],original_acceptance=record['original_acceptance'],
        roles=roles,source_pins=f.source_pins(),frozen_helpers=verify_frozen(),UI_review=review,
        argv=argv,environment=env,events=events,guest_us=guest_us,limits=c.LIMITS,
        guest_executed=False,NAND_created=False,paired_state=None,**c.SCOPE)


def validate_request(q,record=None,depth=0):
    c.require(q['schema']==REQUEST_SCHEMA and q['phase']=='ui' and q['source_pins']==f.source_pins() and
       q['frozen_helpers']==verify_frozen(),'UI request schema/source differs')
    actual=make_request(q['finalization']['path'],q['parent']['path'],q['output'],q['guest_us'],q['events'],
                        q['UI_review']['path'],record,depth)
    c.require(q==actual,'UI ancestry/fields/source/argv/env/budget differs')
    return q


def execute(path,q):
    out=Path(q['future_output']);created=False;checks=[]
    r=dict(schema=RESULT_SCHEMA,request=c.pin(path),finalization=q['finalization'],source_pins=f.source_pins(),
        frozen_helpers=verify_frozen(),status='NOT_ACCEPTED',model_segment_accepted=False,paired_state=None,
        guest_executed=False,original_failed_RESULT_unchanged=True,
        probe_semantics_or_dialog_verified=False,normal_stock_return_verified=False,**c.SCOPE)
    try:
        validate_request(q);c.pinned(r['request']);c.require(not out.exists(),'new owned execution directory required')
        checks.append(cold.check_space(out.parent,c.LIMITS['initial_free_bytes'],'1400 MiB initial'))
        out.mkdir(mode=0o700);created=True;child=out/'media.owned.raw'
        before=old_runner.copy_media(q['parent_pair']['NAND'],child)
        checks.append(cold.check_space(out,c.LIMITS['before_guest_free_bytes'],'1200 MiB before guest'))
        if q['events']['frames']:(out/'frames').mkdir()
        validate_request(q);c.pinned(r['request'])
        checks.append(cold.check_space(out,c.LIMITS['before_guest_free_bytes'],'1200 MiB immediately before guest'))
        inv=dict(schema='cx64-independent-probe-UI-invocation/1',request=r['request'],finalization=q['finalization'],
            parent=q['parent'],roles=q['roles'],source_pins=f.source_pins(),frozen_helpers=verify_frozen(),
            argv=q['argv'],environment=q['environment'],owned_media_before=before,resource_checks=checks,
            original_failed_RESULT_unchanged=True,CPU_or_RAM_injection=False,snapshot_header_rewritten=False)
        cold.write_new(out/'EXECUTION.json',inv);r['invocation']=c.pin(out/'EXECUTION.json')
        r.update(old_runner.run_process(q['argv'],cold.sanitized_environment(q['environment']),out))
        if (out/'summary.json').exists():
            r['summary']=json.loads((out/'summary.json').read_text());r['guest_executed']=r['summary'].get('instructions',0)>0
        r['owned_media_unchanged_during_guest']=c.pin(child)==before
        validate_request(q);c.pinned(r['request']);r['source_inputs_unchanged']=True
        c.require(r['returncode']==0 and r['forced_stop'] is None and r['owned_media_unchanged_during_guest'],
                  'UI process/readonly/budget guard failed')
        endpoints={name:c.pin(out/name) for name in ('summary.json','trace.jsonl','nand.jsonl','media.delta','final.snp','final.ppm','model.log')}
        for p in sorted((out/'frames').glob('*')) if (out/'frames').exists() else []:endpoints[str(p.relative_to(out))]=c.pin(p)
        r['ordinary_actions']=old_evidence.clean_summary(r['summary'],q,q['parent_summary'],out)
        r['trace']=old_evidence.trace(out/'trace.jsonl',q['parent_summary']);r['timed_frames']=old_evidence.frames(out,q['events']['frames'])
        delta=media.delta_identity(child,out/'media.delta');c.require(delta['base_sha256']==before['sha256'],'UI delta base differs')
        r['delta']=delta;r['NAND_audit']=audit(out/'nand.jsonl',delta)
        m,layout=media.snapshot(out/'final.snp',child,q['roles']['boot1']['path'],r['summary'],delta)
        r['snapshot_structure']=layout;r['stock_observation']=c.stopped(m,Path(q['roles']['original_raw']['path']).read_bytes(),
                                                                      Path(q['roles']['r914_resource']['path']).read_bytes())
        del m
        ppm=(out/'final.ppm').read_bytes();c.require(ppm.startswith(b'P6\n320 240\n255\n') and len(ppm)==230415,'full final frame required')
        for spec in endpoints.values():c.pinned(spec)
        checks.append(cold.check_space(out,c.LIMITS['remaining_free_bytes'],'1050 MiB before materialization'))
        cold.write_new(out/'MATERIALIZATION-INTENT.json',dict(schema='cx64-independent-UI-materialization-intent/1',
            request=r['request'],owned_base=before,delta=endpoints['media.delta'],expected_final_sha256=delta['final_sha256'],accepted=False))
        final=media.apply_validated_delta(child,out/'media.delta',delta)
        validate_request(q);c.pinned(r['request'])
        for spec in endpoints.values():c.pinned(spec)
        r.update(endpoint_evidence=endpoints,paired_state=dict(snapshot=c.pin(out/'final.snp'),NAND=final),
            model_segment_accepted=True,status='ACCEPTED_INDEPENDENT_PROBE_UI_SEGMENT')
    except (ValueError,OSError,KeyError,TypeError,json.JSONDecodeError,EOFError) as error:
        r.update(failure=str(error),status='NOT_ACCEPTED',model_segment_accepted=False,paired_state=None)
    r.update(resource_checks=checks,owned_output_created=created)
    if created:
        r['artifacts']=[c.pin(p) for p in sorted(out.rglob('*')) if p.is_file()];cold.write_new(out/'RESULT.json',r)
    return r


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('prepare')
    for name in ('finalization','parent','output','events','ui-review'):a.add_argument('--'+name,type=Path,required=True)
    a.add_argument('--guest-us',type=int,required=True)
    a=sub.add_parser('execute');a.add_argument('--request',type=Path,required=True);a=p.parse_args()
    if a.command=='prepare':
        q=make_request(a.finalization,a.parent,a.output,a.guest_us,json.loads(a.events.read_text()),a.ui_review)
        out=Path(q['output']);out.mkdir();cold.write_new(out/'REQUEST.json',q)
        print(json.dumps(dict(request=c.pin(out/'REQUEST.json'),guest_executed=False,NAND_created=False)))
    else:
        path=a.request.resolve(strict=True);q=json.loads(path.read_text());c.require(path==Path(q['output'])/'REQUEST.json','request path differs')
        validate_request(q);r=execute(path,q)
        print(json.dumps(dict(status=r['status'],model_segment_accepted=r['model_segment_accepted'],
            result=str(Path(q['future_output'])/'RESULT.json') if r['owned_output_created'] else None)))

if __name__=='__main__':main()
