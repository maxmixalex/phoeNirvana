"""Narrow CX ordinary public-probe admission; never executes the model.

The original cold RESULT remains false/null. This separately scoped contract
binds its bytes, real stock Home review, original CX VFS, and existing r914.
"""
import json
import math
from pathlib import Path
import struct

import cx64_cold_evidence as evidence
import cx64_public_abi as abi
import cx64_stock_observer as observer
import execute_cx64_cold as cold
from verify_cx64_original_baseline import pin, checked, require

COLD_SHA='909e5944b5caedbfea0f41918e132f09df11a89527e6ff783a3901ef23a3dbb7'
REVIEW_SHA='e5755e8793e4127343898585adfa4e39d2b6f081e348e8b23686f019914221ed'
RECOVERY_SHA='2ba39efd08325d5ae56ec3c497fca79f4d6cad9140eaa2b09fb14f75d96ed0d1'
BUILD_SHA='91da6732fb246cf3db90644995f21d9ef7aa7fb489858e0d26b13e66938a5e3d'
PROBE_SHA='8cbcf6484e8f07ad569c9e12cf67ee1ca440a458a415e93c2c6ce101a5a205ab'
REMOTE='/cx-readonly.tns'
SCOPE=dict(ordinary_readonly_probe_only=True,SI34_platform_admitted=False,
           OS64_handoff_admitted=False,physical_hardware=False,new_installation=False,
           exclusive_storage_lease=False,SDK_semantics_qualified=False,
           full_user_file_preservation_qualified=False)
LIMITS={**cold.LIMITS,'guest_us':90000000}


def pinned(spec):
    require(pin(spec['path'])==spec,'exact path/bytes/SHA changed: '+spec['path'])
    return spec


def load(spec):
    pinned(spec)
    return json.loads(Path(spec['path']).read_text())


def source_pins():
    paths=[Path(__file__),Path(observer.__file__),Path(__file__).with_name('execute_cx64_probe.py'),
           Path(__file__).with_name('cx64_probe_evidence.py')]
    paths += [Path(x['path']) for x in cold.source_pins()]
    return [pin(p) for p in paths]


def stopped(memory,raw,resource,quiescent=False):
    v=observer.observe_vfs(memory,raw);r=observer.observe_r914(memory,raw,resource)
    if quiescent:
        require(v['VFS_active_file_count']==0 and v['REL_handles']['active_count']==0,
                'cold endpoint has active file handles')
        require(all(x['count_offset_24']==1 and x['waiters_offset_32']==0
                    for x in v['VFS_semaphores']),'cold endpoint VFS semaphore state differs')
        require(len(v['REL_drives'])==1 and v['REL_drives'][0]['id']==1 and
                v['REL_drives'][0]['refs']==1,'cold drive linkage differs')
    return dict(VFS=v,r914=r,exclusive_lease_proven=False)


def make_admission(cold_path,review_path,recovery_path,probe_build):
    inputs=dict(cold_result=checked(cold_path,{'sha256':COLD_SHA}),
                Home_review=checked(review_path,{'sha256':REVIEW_SHA}),
                independent_recovery=checked(recovery_path,{'sha256':RECOVERY_SHA}),
                probe_build=checked(probe_build,{'sha256':BUILD_SHA}))
    r,ui,recovery,b=[load(inputs[k]) for k in
        ('cold_result','Home_review','independent_recovery','probe_build')]
    require(r['schema']=='cx64-controlled-cold-result/1' and r['clean_model_segment'] is True and
            r['model_segment_accepted'] is False and r['paired_state'] is None and
            r['ordinary_parent_admitted'] is False,'original cold scope differs')
    q=load(r['request']);cold.validate_request(q)
    inv=load(r['invocation'])
    require(inv['schema']=='cx64-controlled-cold-invocation/1' and inv['request']==r['request'] and
            inv['tools']==q['tools'] and inv['inputs']==q['roles'] and
            inv['argv']==q['argv'] and inv['environment']==q['environment'] and
            inv['fresh_Boot1_entry_zero'] is True and inv['snapshot_input'] is False,
            'cold actual invocation differs')
    for spec in r['endpoint_evidence'].values():pinned(spec)
    pair=r['checked_candidate_state']
    for spec in pair.values():pinned(spec)
    require(pair['snapshot']==r['endpoint_evidence']['final.snp'],'cold snapshot role differs')
    require(ui['schema']=='cx64-cold-root-frame-review/1' and ui['result']==inputs['cold_result'] and
            ui['source_frame']==r['endpoint_evidence']['final.ppm'] and
            ui['original_stock31_UI_visible'] is True and ui['original_RESULT_modified'] is False,
            'exact direct Home review absent')
    pinned(ui['rendered_frame'])
    require(recovery['schema']=='cx64-cold-independent-media-recovery/1' and
            recovery['compared_every_decoded_byte_to_actual_target'] is True and
            recovery['final_sha256']==pair['NAND']['sha256'] and
            recovery['model_delta_blocks_sha256']==r['delta']['dirty_blocks'] and
            recovery['inputs']==[q['roles']['factory'],q['roles']['historical_snapshot'],
                                  r['endpoint_evidence']['media.delta'],pair['NAND']],
            'exact independent complete-media proof differs')
    for spec in [*recovery['inputs'],recovery['verifier']]:pinned(spec)
    evidence.clean_summary(r['summary'])
    require(evidence.trace(r['endpoint_evidence']['trace.jsonl']['path'])==r['trace'],'cold trace differs')
    require(evidence.audit(r['endpoint_evidence']['nand.jsonl']['path'],r['delta'])==r['NAND_audit'],
            'cold audit differs')
    resource=pin(Path(q['source_directory'])/abi.RESOURCE_REL)
    memory,_=evidence.snapshot(pair['snapshot']['path'],pair['NAND']['path'],q['roles']['boot1']['path'],
                               r['summary'],r['delta'])
    fields=stopped(memory,Path(q['roles']['original_raw']['path']).read_bytes(),
                   Path(resource['path']).read_bytes(),True)
    del memory
    require(b['schema']=='cx64-public-readonly-probe-build/1' and b['artifact']['bytes']==1431 and
            b['artifact']['sha256']==PROBE_SHA and b['only_public_SVC_numbers']==[0,1,3,5,6,14,30,74] and
            b['no_file_write_or_rename_or_unlink'] is True and b['guest_executed'] is False,
            'only exact original read-only probe allowed')
    for spec in [b[k] for k in ('static','artifact','elf','disassembly','pic_audit')]+b['sources']:pinned(spec)
    out=dict(schema='cx64-public-probe-admission/1',inputs=inputs,cold_request=r['request'],
        cold_original_acceptance_unchanged=True,cold_original_accepted_pair=None,
        ordinary_parent=pair,roles={**q['roles'],'r914_resource':resource},
        probe=b['artifact'],expected_self_read=b['expected_self_read'],
        stock_observation=fields,direct_Home_review=inputs['Home_review'],
        ordinary_actions_permitted=['one exact probe PUT/GET','bounded normal file-browser UI'],
        original_cold_snapshot_actually_resumed=False,probe_executed=False,
        source_pins=source_pins(),limits=LIMITS,**SCOPE)
    for spec in inputs.values():pinned(spec)
    return out


def validate_admission(path):
    spec=pin(path);a=load(spec);r=a['inputs']
    fresh=make_admission(*(r[k]['path'] for k in ('cold_result','Home_review','independent_recovery','probe_build')))
    require(a==fresh,'admission scope/source/pair/observation differs')
    pinned(spec)
    return a


def events_checked(events,guest_us):
    require(isinstance(events,dict) and set(events)=={'keys','touches','frames'},'event fields differ')
    require(type(guest_us) is int and 1<=guest_us<=LIMITS['guest_us'],'guest time outside bound')
    require(len(events['keys'])+len(events['touches'])<=64 and len(events['frames'])<=16,'event count bound')
    def at(value):require(type(value) is int and 0<=value<guest_us,'event time outside segment')
    for row in events['keys']:
        require(type(row) is list and len(row)==4 and all(type(x) is int for x in row),'key record')
        at(row[0]);require(0<=row[1]<8 and 0<=row[2]<11 and row[3] in (0,1),'key geometry/state')
    for row in events['touches']:
        require(type(row) is list and len(row)==5,'touch record');at(row[0])
        require(all(type(x) in (int,float) and math.isfinite(x) and 0<=x<=1 for x in row[1:3]) and
                all(type(x) is int and x in (0,1) for x in row[3:]),'touch coordinate/state')
    for value in events['frames']:at(value)
    for group in (events['keys'],events['touches']):
        require([x[0] for x in group]==sorted(x[0] for x in group),'events out of order')
    require(events['frames']==sorted(set(events['frames'])),'frame events duplicate/unordered')
    return events


def shape(phase,roles,pair,out,guest_us,events):
    """Whole argv/environment reconstruction; no general-purpose extra options."""
    require(phase in ('upload','ui'),'phase outside public probe contract')
    events_checked(events,guest_us);out=Path(out)
    argv=[roles['model']['path'],'--model','cx','--cx-mode','ordinary','--snapshot-in',pair['snapshot']['path'],
        '--snapshot-out',str(out/'final.snp'),'--max-instructions','12000000000',
        '--max-guest-us',str(guest_us),'--max-wall-seconds','330','--stop-on-bad','--stop-on-fault',
        '--trace',str(out/'trace.jsonl'),'--summary',str(out/'summary.json'),'--frame',str(out/'final.ppm'),
        '--trace-limit','0','--io-trace-limit','10000','--no-instruction-tail']
    if phase=='upload':
        require(events==dict(keys=[],touches=[],frames=[]) and guest_us==90000000,
                'upload is exactly bounded PUT/GET without UI events')
        require(roles['probe']['bytes']==1431 and roles['probe']['sha256']==PROBE_SHA,'different probe')
        argv+=['--usb-protocol','native','--usb-after-us','1000000','--stop-after-usb',
               '--send-file',roles['probe']['path'],REMOTE,'--get-file',REMOTE,str(out/'probe.readback.tns')]
    else:
        for row in events['keys']:argv+=['--key-at-us',*map(str,row)]
        for row in events['touches']:argv+=['--touch-at-us',*map(str,row)]
        if events['frames']:
            argv+=['--frame-dir',str(out/'frames')]
            for value in events['frames']:argv+=['--frame-at-us',str(value)]
    env=dict(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(out/'nand.jsonl'),PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(out/'media.delta'),PN_AUDIT_SNAPSHOT_FLASH=str(out/'media.owned.raw'),
        PN_AUDIT_SNAPSHOT_BOOT1=roles['boot1']['path'],LD_PRELOAD=roles['fixed_time']['path'])
    return argv,env


def ui_review(path,parent,phase,guest_us,events):
    """Bind normal navigation to a separately reviewed actual parent frame.

    This is a record of direct review, never a generated assertion that the
    desired file is selected. Preparing an unreviewed UI plan is rejected.
    """
    if phase=='upload':
        require(path is None,'upload cannot carry a UI review or UI actions')
        return None
    require(path is not None,'normal UI requires a direct parent-frame review')
    spec=pin(path);v=load(spec);r=load(parent)
    require(v['schema']=='cx64-public-probe-UI-review/1' and v['reviewer']=='root' and
            v['parent']==parent and v['source_frame']==r['endpoint_evidence']['final.ppm'] and
            v['direct_frame_observed'] is True and v['target_remote']==REMOTE and
            v['purpose'] in ('navigate-to-probe','select-exact-probe','dismiss-probe','observe') and
            v['events']==events and v['guest_us']==guest_us and
            isinstance(v['observed_parent_UI'],str) and len(v['observed_parent_UI'])>=20 and
            v['no_install_or_delete_or_other_program'] is True,
            'review does not bind the exact observed parent, target and ordinary events')
    if v['purpose']=='observe':require(not events['keys'] and not events['touches'],'observe has input')
    pinned(v['source_frame']);pinned(spec)
    return spec
