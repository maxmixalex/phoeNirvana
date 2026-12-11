"""Independent ended-upload finalization. Never modifies the failed RESULT.

The original snapshot header continues to name its original unmaterialized
base. Its overlay is compared with a separately materialized full target; no
header conversion, new guest event or repeated NAND program is implied.
"""
import json
from pathlib import Path
from cx64_frozen_probe import c,old_evidence,old_runner,media,cold,verify_frozen
from cx64_resume_lifecycle import audit

RESULT_SHA='648c81d10d982e348f3c02d3619b8fa221c2cf66b3812128a0490a02696abee9'
POST_SHA='e643d6ea4e0398ff4dc825e0a1489ab9c55bd9145d12558f517248983998ab5e'
TEST_SHA='792745d2988039a73fcdbfafd198156bcd34f1bfc4338a4eb6ff17dafee7e9f8'
SCHEMA='cx64-public-probe-upload-finalization/1'
SCOPE=dict(original_failed_RESULT_unchanged=True,new_guest_executed=False,
    physical_hardware=False,new_installation=False,SDK_semantics_qualified=False,
    full_user_file_preservation_qualified=False,exclusive_storage_lease=False,
    OS64_handoff_admitted=False,SI34_platform_admitted=False)


def source_pins():
    verify_frozen()
    return [c.pin(Path(__file__).with_name(name)) for name in
        ('cx64_frozen_probe.py','cx64_resume_lifecycle.py','cx64_upload_finalization.py',
         'finalize_cx64_probe_upload.py','execute_cx64_probe_ui.py')]


def original(result_path,post_path,test_path):
    inputs=dict(original_result=c.checked(result_path,{'sha256':RESULT_SHA}),
                postobservation=c.checked(post_path,{'sha256':POST_SHA}),
                decoder_tests=c.checked(test_path,{'sha256':TEST_SHA}))
    r=c.load(inputs['original_result']);p=c.load(inputs['postobservation']);t=c.load(inputs['decoder_tests'])
    q=c.load(r['request']);old_runner.validate_request(q);inv=c.load(r['invocation'])
    c.require(r['schema']=='cx64-public-probe-result/1' and r['status']=='NOT_ACCEPTED' and
       r['model_segment_accepted'] is False and r['paired_state'] is None and
       r['failure']=='unsupported or incomplete ordinary CX audit: deinitialize','not the exact ended upload failure')
    c.require(q['phase']=='upload' and q['events']==dict(keys=[],touches=[],frames=[]) and
       inv['schema']=='cx64-public-probe-invocation/1' and inv['request']==r['request'] and
       inv['inputs']==q['roles'] and inv['parent']==q['parent'] and inv['source_pins']==q['source_pins'] and
       inv['argv']==q['argv'] and inv['environment']==q['environment'],'actual PUT/GET invocation changed')
    c.require(r['returncode']==0 and r['forced_stop'] is None and r['owned_media_unchanged_during_guest'] is True and
       r['source_inputs_unchanged'] is True and r['owned_output_created'] is True,'original guarded process incomplete')
    c.require(p['schema']=='cx64-upload-r1-independent-readonly-postobservation/1' and
       p['original_result']==inputs['original_result'] and p['original_request']==r['request'] and
       p['original_invocation']==r['invocation'] and p['media_materialized'] is False and p['accepted_pair'] is None,
       'different independent readonly observation')
    c.require(t['schema']=='cx64-upload-r1-resume-decoder-host-tests/1' and t['original_result']==inputs['original_result'] and
       t['all_pass'] is True and len(t['negative_cases'])==14 and all(x['rejected'] for x in t['negative_cases']),
       'exact decoder rejection evidence required')
    for spec in [*r['artifacts'],*p['source_pins'],*t['sources'],t['input_audit']]:c.pinned(spec)
    d=Path(result_path).resolve().parent
    c.require(c.pin(d/'media.owned.raw')==inv['owned_media_before'],'original unmaterialized base was changed')
    old_runner.readonly_media(inv['owned_media_before'])
    s=json.loads((d/'summary.json').read_text());c.require(s==r['summary'],'original summary differs')
    actual=dict(actual_actions=old_evidence.clean_summary(s,q,q['parent_summary'],d),
        actual_restore_trace=old_evidence.trace(d/'trace.jsonl',q['parent_summary']),
        timed_frames=old_evidence.frames(d,q['events']['frames']),full_media_delta=media.delta_identity(d/'media.owned.raw',d/'media.delta'))
    c.require(actual['full_media_delta']==r['delta'],'full base+overlay differs from failed RESULT')
    actual['decoded_audit']=audit(d/'nand.jsonl',actual['full_media_delta'])
    c.require(actual['decoded_audit']['intents']==actual['decoded_audit']['commits']==14 and
       actual['decoded_audit']['CP15_pre_effect_hooks']==66034,'actual exact upload write/CP15 totals differ')
    m,layout=media.snapshot(d/'final.snp',d/'media.owned.raw',q['roles']['boot1']['path'],s,actual['full_media_delta'])
    actual['complete_snapshot']=layout
    actual['stock_observation']=c.stopped(m,Path(q['roles']['original_raw']['path']).read_bytes(),
                                          Path(q['roles']['r914_resource']['path']).read_bytes())
    del m
    for key,value in actual.items():c.require(p[key]==value,'independent observation changed: '+key)
    v=actual['stock_observation']['VFS']
    c.require(v['VFS_active_file_count']==v['REL_handles']['active_count']==1,
              'preserve actual received-document active 1/1 handles; no quiescence substitution')
    for spec in [p['final_frame'],p['rendered_frame']]:c.pinned(spec)
    endpoints={name:c.pin(d/name) for name in ('summary.json','trace.jsonl','nand.jsonl','media.delta',
                                               'final.snp','final.ppm','final.png','model.log','probe.readback.tns')}
    state=dict(snapshot=endpoints['final.snp'],serialized_media_path=str(d/'media.owned.raw'),
        original_unmaterialized_base=inv['owned_media_before'],delta=endpoints['media.delta'],
        target_sha256=actual['full_media_delta']['final_sha256'],target_bytes=media.MEDIA_BYTES,
        snapshot_header_modified=False,host_materialization_is_not_a_guest_event=True)
    for spec in [*inputs.values(),*r['artifacts']]:c.pinned(spec)
    verify_frozen()
    return dict(inputs=inputs,original_request=r['request'],original_invocation=r['invocation'],
        old_admission=q['admission'],roles=q['roles'],source_pins=source_pins(),frozen_helpers=verify_frozen(),
        actual_original_summary=s,independent_observation=actual,endpoint_evidence=endpoints,
        state=state,original_acceptance=dict(model_segment_accepted=False,paired_state=None),**SCOPE)


def prepare(result_path,post_path,test_path,output):
    proof=original(result_path,post_path,test_path);output=Path(output).absolute()
    c.require(output==output.resolve() and output.parent.is_dir(),'canonical existing output parent required')
    return dict(schema='cx64-upload-finalization-request/1',proof=proof,output=str(output),
        future_output=str(output/'finalized'),source_pins=source_pins(),frozen_helpers=verify_frozen(),
        limits=c.LIMITS,copy_or_materialization_performed=False,guest_executed=False,
        operation='new independent media copy then apply exact ended-upload delta',**SCOPE)


def validate_request(q):
    c.require(q['schema']=='cx64-upload-finalization-request/1' and q['source_pins']==source_pins(),
              'finalization request/schema/source differs')
    i=q['proof']['inputs'];actual=prepare(*(i[k]['path'] for k in ('original_result','postobservation','decoder_tests')),q['output'])
    c.require(q==actual,'finalization proof/input/output contract differs')
    return q


def record(request_path,q,out,final_media):
    """A separate schema owns the independent outcome; no model RESULT rewrite."""
    proof=q['proof'];state=proof['state']
    return dict(schema=SCHEMA,status='INDEPENDENT_ENDED_UPLOAD_FINALIZED',request=c.pin(request_path),
        source_pins=source_pins(),frozen_helpers=verify_frozen(),proof=proof,
        materialization=c.pin(Path(out)/'MATERIALIZATION.json'),
        original_failed_result=proof['inputs']['original_result'],original_acceptance=proof['original_acceptance'],
        independently_verified_state=dict(snapshot=state['snapshot'],NAND=final_media,
            snapshot_serialized_media_path=state['serialized_media_path'],
            original_unmaterialized_base=state['original_unmaterialized_base'],overlay=state['delta']),
        endpoint_evidence=proof['endpoint_evidence'],summary=proof['actual_original_summary'],
        exact_original_USB_receipt=proof['independent_observation']['actual_actions'],
        original_process_was_not_reexecuted=True,guest_event_count_added=0,
        overlay_reconstruction_is_not_new_guest_writes=True,snapshot_header_modified=False,
        ordinary_UI_parent_admitted=True,probe_executed=False,**SCOPE)


def validate_record(path):
    spec=c.pin(path);r=c.load(spec)
    c.require(r['schema']==SCHEMA and r['status']=='INDEPENDENT_ENDED_UPLOAD_FINALIZED' and
       r['source_pins']==source_pins() and r['ordinary_UI_parent_admitted'] is True,
       'not separately finalized exact ended upload')
    q=c.load(r['request']);validate_request(q)
    state=r['independently_verified_state'];out=Path(q['future_output'])
    c.require(Path(path).resolve()==out/'FINALIZATION.json' and state['NAND']['path']==str(out/'media.finalized.raw'),
       'finalization output binding differs')
    old_runner.readonly_media(state['NAND'])
    expected=q['proof']['state']
    c.require(state['NAND']['bytes']==expected['target_bytes'] and state['NAND']['sha256']==expected['target_sha256'],
       'independent final media identity differs')
    source=Path(expected['original_unmaterialized_base']['path']).stat();target=Path(state['NAND']['path']).stat()
    c.require((source.st_dev,source.st_ino)!=(target.st_dev,target.st_ino),'independent media aliases original')
    # Overlay replay into an already materialized target must be an identity;
    # no write occurs here and no extra guest commit is counted.
    c.require(media.delta_identity(state['NAND']['path'],expected['delta']['path'])['final_sha256']==expected['target_sha256'],
       'snapshot overlay does not describe the materialized target')
    receipt=c.load(r['materialization'])
    c.require(Path(r['materialization']['path'])==out/'MATERIALIZATION.json' and
        receipt['schema']=='cx64-independent-upload-materialization/1' and receipt['request']==r['request'] and
        receipt['source_pins']==source_pins() and receipt['original_base']==expected['original_unmaterialized_base'] and
        receipt['materialized']==state['NAND'] and receipt['delta']==expected['delta'] and
        receipt['expected_delta']==q['proof']['independent_observation']['full_media_delta'] and
        receipt['new_guest_executed'] is False and receipt['guest_NAND_commands_added']==0 and
        receipt['old_base_unchanged'] is True and receipt['original_RESULT_unchanged'] is True and
        receipt['snapshot_header_rewritten'] is False and 0<=receipt['wall_seconds']<=330,
        'independent materialization receipt differs')
    c.require(receipt['owned_before']['path']==state['NAND']['path'] and
        receipt['owned_before']['bytes']==expected['original_unmaterialized_base']['bytes'] and
        receipt['owned_before']['sha256']==expected['original_unmaterialized_base']['sha256'],
        'independent copy source identity differs')
    checks=receipt['resource_checks']
    thresholds=[1400,1200,1050,1050]
    c.require(len(checks)==4 and all(x['minimum_bytes']==n*1024*1024 and x['free_bytes']>=x['minimum_bytes']
        for x,n in zip(checks,thresholds)),'materialization resource guards differ')
    intent=c.load(receipt['intent'])
    c.require(Path(receipt['intent']['path'])==out/'MATERIALIZATION-INTENT.json' and
        intent==dict(schema='cx64-independent-upload-materialization-intent/1',request=r['request'],
            original_failed_result=q['proof']['inputs']['original_result'],
            original_base=expected['original_unmaterialized_base'],owned_copy_before=receipt['owned_before'],
            delta=expected['delta'],expected_final_sha256=expected['target_sha256'],source_pins=source_pins(),
            new_guest_executed=False,guest_NAND_commands_added=0,snapshot_header_rewritten=False),
        'materialization intent differs')
    c.require(not (out/'FAILURE.json').exists(),'finalization has a recorded failure')
    wanted=record(r['request']['path'],q,out,state['NAND'])
    c.require(r==wanted,'independent finalization metadata differs')
    c.pinned(spec)
    return r
