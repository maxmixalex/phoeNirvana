"""Narrow recovery from the exact failed r5 dialog after committed promotion.

A forensic media observation is never an accepted CPU snapshot. Only a new,
separately observed Boot1 endpoint can become an ordinary upload parent.
"""
import gzip,hashlib,json,struct
from pathlib import Path
from si34_launcher_manifest import check,read_json,pinned,file_pin
from live_model_profile import STOCK_MODEL_SHA
from si34_reset_inventory_compare import inventory
from read_stock_vfs import read_ram,Memory,inspect
from ordinary_container import stock_endpoint

LIMIT=1024*1024
FAULT_SHA='17885853560ca5935e6ee49c54816c8f3a2ff9b9d60ee0e56955094ba7231160'
MEDIA_SHA='67dbf3e3eb02e67dca499418d2817d85e00bd49de0823806176bbe3d86e5a20f'
NATIVE_MODEL_SHA='ec55244f4a56abfab0b864c12d36474b5296e195e109a8780479fce9345d34e6'
COLD_SCHEMA='si34-promoter-forensic-cold-result/1'
ANCHOR_SCHEMA='si34-promoter-cold-recovery-anchor/1'
RESULT_SCHEMA='si34-ordinary-container-promotion-recovery-result/1'
PLAN_SCHEMA='si34-ordinary-container-promotion-recovery-plan/1'

def fnv(data):
    h=2166136261
    for x in data:h=((h^x)*16777619)&0xffffffff
    return h

def same_bytes(a,b):return all(a[k]==b[k]for k in ('bytes','sha256'))

def validate_build_identity(old,new):
    for name in ('new_container','expected_old_container','source_transport_remote','source_native_path','target_native_path','backup_native_path'):
        check(old[name]==new[name],'recovery changes installation identity: '+name)
    for name in ('binding','container','launcher_build','previous_launcher'):
        check(old['inputs'][name]==new['inputs'][name],'recovery changes bound input: '+name)
    check(same_bytes(old['immutable_intent'],new['immutable_intent']),'recovery changes immutable intent')
    check(new['artifact']['sha256']=='be98f5427f16a1094aa5194f9abfb861c6e6cd9886e4a61a17bae7d029fc7ef1' and
          new['artifact']['bytes']==6724,'only exact ABI-corrected r6 promoter is admitted')

def reconstructed(rec):
    check(rec['schema']=='si34-forensic-committed-media-reconstruction/1' and
          rec['failed_RESULT']['sha256']==FAULT_SHA and rec['forensic_media']['sha256']==MEDIA_SHA and
          rec['forensic_media']['bytes']==138412032 and not rec['accepted_pair_created'] and
          not rec['failed_CPU_snapshot_restored_or_resumed'] and not rec['previous_model_segment_accepted'],
          'only the exact unaccepted r5 fault storage is in scope')
    for name in ('failed_RESULT','failed_PLAN','audit','delta','source_media','forensic_media'):
        pinned(rec[name],138412032)
    failed=read_json(Path(rec['failed_RESULT']['path']));plan=read_json(Path(rec['failed_PLAN']['path']))
    check(failed['model_segment_accepted'] is False and failed['paired_state'] is None and
          failed['materialized_media'] is None and failed['plan']==rec['failed_PLAN'] and
          plan['expected_task_child']==rec['source_media'] and
          all(failed[k]is True for k in ('NAND_audit_complete','NAND_intent_commit_order_valid',
              'source_inputs_unchanged','child_unchanged_during_guest')),'fault/source identity differs')
    events=[json.loads(x)for x in gzip.open(rec['audit']['path'],'rt')];intents=[];pending=None;commits=0
    for e in events:
        if e['kind']=='mutation-intent':
            check(pending is None and e['operation']=='program' and e['write_enabled'],'unbounded mutation intent')
            pending=e;intents.append(e)
        elif e['kind']=='mutation-committed':
            check(pending is not None and e['row']==pending['row'] and e['seq']==pending['seq']+1,'commit ordering differs')
            pending=None;commits+=1
    check(pending is None and len(intents)==commits==7 and
          sum(x['kind']=='delta-export-complete'for x in events)==1 and
          any(x['kind']=='audit-coverage'and x['complete']and not x['overflow']for x in events),'incomplete fault-cut audit')
    overlays={};indices=[]
    with open(rec['delta']['path'],'rb')as f:
        check(f.read(8)==b'PNDELTA1' and struct.unpack('<4I',f.read(16))==(2112,65536,6,204),'wrong fault-cut delta')
        for _ in range(204):
            i=struct.unpack('<I',f.read(4))[0];data=f.read(135168)
            check(i<1024 and(not indices or i>indices[-1])and len(data)==135168,'bad delta block')
            indices.append(i);overlays[i]=data
        check(not f.read(1),'delta trailing bytes')
    changed={};digest=hashlib.sha256()
    with open(rec['source_media']['path'],'rb')as a,open(rec['forensic_media']['path'],'rb')as b:
        for block in range(1024):
            old=a.read(135168);new=overlays.get(block,old)
            check(len(old)==135168 and b.read(135168)==new,'reconstructed media differs from exported bytes')
            digest.update(new)
            if new!=old:
                for i in range(64):
                    x,y=old[i*2112:(i+1)*2112],new[i*2112:(i+1)*2112]
                    if x!=y:changed[block*64+i]=(fnv(x),fnv(y),sum(u!=v for u,v in zip(x,y)))
        check(not a.read(1)and not b.read(1),'media trailing bytes')
    check(digest.hexdigest()==MEDIA_SHA and set(changed)=={x['row']for x in intents},'unexpected committed page')
    for e in intents:check(changed[e['row']]==(e['before_fnv1a32'],e['predicted_after_fnv1a32'],e['predicted_changed_bytes']),'committed page audit mismatch')
    invocation=read_json(pinned(failed['invocation'],LIMIT))
    check(invocation['plan']==failed['plan'] and invocation['argv']==plan['argv'] and
          invocation['environment']==plan['environment'],'failed invocation differs')
    return failed,plan,invocation

def source(reconstruction_path,native_path,new_build_path):
    rec=read_json(reconstruction_path);failed,plan,invocation=reconstructed(rec)
    old_ref=failed['ordinary_promotion']['build'];old=read_json(pinned(old_ref,LIMIT))
    new=read_json(new_build_path);validate_build_identity(old,new)
    for build in (old,new):
        for spec in [*build['inputs'].values(),*build['sources'].values(),build['artifact'],build['immutable_intent'],build['elf']]:pinned(spec,32*LIMIT)
    nr=read_json(native_path);model=next(x for x in nr['source_pins']if x['sha256']==NATIVE_MODEL_SHA)
    rows,verification=inventory(native_path,rec['forensic_media'],model);index={x['path']:x for x in rows}
    check(verification['entries']==357 and verification['files']==70 and verification['native_read_bytes']==67185019,'unexpected native inventory scope')
    def exact_file(name,spec):check(name in index and same_bytes(index[name],spec),'native persistent file differs: '+name)
    exact_file('A:\\phoe-os.pnsc',new['new_container']);exact_file('A:\\phoe-os.previous.pnsc.tns',new['expected_old_container'])
    check('A:\\documents\\phoe-os.pnsc.tns'not in index,'staged alias should already be promoted')
    exact_file('A:\\documents\\si34-promote.tns',old['artifact'])
    directory='A:\\phoe-install-'+new['immutable_intent']['sha256'][:20]
    exact_file(directory+'\\intent',new['immutable_intent'])
    for name,data in [('probe-a',b'PNIA\0\1\2\3'),('probe-b',b'PNIB\4\5\6\7')]:
        exact_file(directory+'\\'+name,dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
    alias=failed['ordinary_promotion']['initial_staging_result']
    from ordinary_promotion import staged_anchor
    staged_anchor(read_json(pinned(alias,LIMIT)),new)
    roles={k:invocation['inputs'][k]for k in ('model','boot1','fixed_time')}
    for spec in roles.values():pinned(spec,4*LIMIT)
    check(roles['model']['sha256']==STOCK_MODEL_SHA and
          roles['boot1']['sha256']=='0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80' and
          roles['fixed_time']['sha256']=='4dd13a0e6ef5fe0be45dfcd8a980b4eea3e85c1766109c753cd88018692b2428','cold input roles differ')
    return dict(schema='si34-promoter-forensic-storage-admission/1',reconstruction=file_pin(reconstruction_path),
        native_inventory=file_pin(native_path),native_verification=verification,failed_RESULT=rec['failed_RESULT'],
        failed_invocation=failed['invocation'],old_build=old_ref,new_build=file_pin(new_build_path),
        alias_GET_ancestry=alias,source_media=rec['forensic_media'],roles=roles,failed_parent_accepted=False,
        accepted_old_snapshot_pair=False,resume_failed_CPU=False,validator=file_pin(Path(__file__)))

def cold_command(roles,child,out):
    return [roles['model']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--boot1',roles['boot1']['path'],'--flash',str(child),'--entry','0',
        '--max-guest-us','60000000','--max-instructions','8000000000','--max-wall-seconds','330',
        '--no-instruction-tail','--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','0',
        '--summary',str(out/'summary.json'),'--trace',str(out/'trace.jsonl'),'--frame',str(out/'final.ppm'),
        '--frame-dir',str(out),'--frame-at-us','30000000','--frame-at-us','60000000','--snapshot-out',str(out/'final.snp')]

def cold_environment(roles,child,out):
    return dict(PN_HISTORY_SPARSE_FLAGS='1',PN_NAND_READONLY='1',PN_AUDIT_SNAPSHOT_FLASH=str(child),
        PN_AUDIT_SNAPSHOT_BOOT1=roles['boot1']['path'],PN_NAND_AUDIT=str(out/'nand.jsonl'),
        PN_NAND_AUDIT_MAX_SITES='65536',PN_NAND_DELTA=str(out/'media.delta'),LD_PRELOAD=roles['fixed_time']['path'])

def stock_observation(result,build):
    endpoint=stock_endpoint(result,build);raw=pinned(endpoint['original_source'],16*LIMIT).read_bytes()
    ram,layout=read_ram(result['paired_state']['snapshot']['path'],result['summary'])
    fields=inspect(Memory(ram,result['summary']['ttbr']),raw)
    check(any(x['letter_index']==0 for x in fields['mounted_volumes']) and fields['REL_drives'],'original stock outer volume not mounted')
    return dict(endpoint=endpoint,VFS=fields,snapshot_layout=layout)

def cold_receipts(cold,plan,inv,admission):
    check(plan['schema']=='si34-promoter-forensic-cold-plan/1' and
          inv['schema']=='si34-promoter-forensic-cold-invocation/1' and
          plan['guest_executed'] is False and plan['physical_execution_allowed'] is False and
          plan['CPU_RAM_controller_fresh'] is True and plan['snapshot_input'] is None and
          plan['payload_input'] is None and plan['ordinary_input_events']==[] and
          plan['forensic_source_not_accepted_pair'] is True and
          cold['source']==plan['source']==inv['source']==admission and
          cold['failed_parent_accepted'] is False and cold['failed_CPU_resumed'] is False and
          cold['actual_Boot1_entry']==0 and cold['physical_hardware'] is False,
          'cold receipt scope changed')
    sources=plan['source_pins']
    check(sources==inv['source_pins'] and len({x['path'] for x in sources})==len(sources),
          'cold source list differs')
    for spec in sources:pinned(spec,4*LIMIT)
    runner=file_pin(Path(__file__).resolve().parents[1]/'si34_promoter_recovery.py')
    check(runner in sources and file_pin(Path(__file__)) in sources and
          plan['inputs']==inv['inputs']==dict(admission['roles'],runner=runner),
          'cold frozen runner/helper or execution input pins differ')
    for spec in plan['inputs'].values():pinned(spec,4*LIMIT)

def cold_storage(cold,plan,admission):
    out=Path(plan['run_directory']);delta=cold['materialized_media']['delta']
    check(delta==file_pin(out/'media.delta') and
          cold['materialized_media']['applied_only_after_guest_terminated'] is True,
          'cold exported media derivation differs')
    events=[json.loads(x)for x in gzip.open(out/'nand.jsonl.gz','rt')]
    pending=None;intents=0;commits=0
    for e in events:
        if e['kind']=='mutation-intent':
            check(pending is None,'cold overlapping NAND intents');pending=e;intents+=1
        elif e['kind']=='mutation-committed':
            check(pending is not None and e['row']==pending['row']and e['seq']==pending['seq']+1,
                  'cold NAND commit order differs');pending=None;commits+=1
    check(pending is None and intents==commits==cold['NAND_mutation_intents']==cold['NAND_commits'] and
          sum(x['kind']=='delta-export-complete'for x in events)==1 and
          any(x['kind']=='audit-coverage'and x.get('complete')and not x.get('overflow')for x in events),
          'cold NAND audit incomplete')
    overlays={};indices=[]
    with open(delta['path'],'rb')as f:
        check(f.read(8)==b'PNDELTA1','cold delta magic differs')
        page,pages,log,count=struct.unpack('<4I',f.read(16))
        check((page,pages,log)==(2112,65536,6)and count<=1024,'cold delta geometry differs')
        for _ in range(count):
            i=struct.unpack('<I',f.read(4))[0];data=f.read(135168)
            check(i<1024 and(not indices or i>indices[-1])and len(data)==135168,'cold delta block differs')
            indices.append(i);overlays[i]=data
        check(not f.read(1),'cold delta trailing bytes')
    check(indices==cold['materialized_media']['completed_exported_blocks'],'cold delta index receipt differs')
    with open(admission['source_media']['path'],'rb')as a,open(cold['paired_state']['NAND']['path'],'rb')as b:
        for i in range(1024):
            old=a.read(135168);check(len(old)==135168 and b.read(135168)==overlays.get(i,old),'cold paired NAND differs from original export')
        check(not a.read(1)and not b.read(1),'cold media trailing bytes')

def validate_anchor(path,new_build):
    before=file_pin(path);anchor=read_json(path);check(anchor['schema']==ANCHOR_SCHEMA,'explicit cold-recovery anchor required')
    admission=source(pinned(anchor['source']['reconstruction'],LIMIT),pinned(anchor['source']['native_inventory'],LIMIT),pinned(anchor['source']['new_build'],LIMIT))
    check(admission==anchor['source'] and admission['new_build']==new_build,'recovery source/build changed')
    cold=read_json(pinned(anchor['cold_result'],LIMIT));plan=read_json(pinned(cold['plan'],LIMIT));inv=read_json(pinned(cold['invocation'],LIMIT))
    cold_receipts(cold,plan,inv,admission)
    check(cold['schema']==COLD_SCHEMA and cold['model_segment_accepted']is True and cold['clean_model_segment']is True and
          cold['source_inputs_unchanged']and cold['child_unchanged_during_guest']and cold['NAND_audit_complete']and
          cold['NAND_intent_commit_order_valid']and cold['returncode']==0 and cold['forced_stop']is None and
          plan['source']==admission and inv['source']==admission and inv['plan']==cold['plan'], 'new cold endpoint is not independently accepted')
    out=Path(plan['run_directory']);child=Path(plan['expected_task_child']['path'])
    check(plan['argv']==cold_command(admission['roles'],child,out)==inv['argv'] and
          plan['environment']==cold_environment(admission['roles'],child,out)==inv['environment'] and
          same_bytes(plan['expected_task_child'],admission['source_media']) and
          cold['materialized_media']['before']==plan['expected_task_child'] and
          cold['materialized_media']['after']==cold['paired_state']['NAND'],'cold provenance or exact command differs')
    for spec in cold['paired_state'].values():pinned(spec,138412032)
    cold_storage(cold,plan,admission)
    check(cold['summary']['stop_reason']=='guest-time-limit' and not cold['summary']['usb_actions'] and
          not cold['summary']['unsupported_accesses']and not any(cold['summary']['fault_state'].values()),'cold segment fault or unexpected USB')
    log=pinned(cold['model_log'],4*LIMIT).read_text(errors='replace')
    banners=['Boot Loader Stage 1 (3.00.99)','Boot Loader Stage 2 (3.10.16)','System build date: Aug 14 2011, 10:56:18']
    check(cold['model_log']==file_pin(out/'model.log') and cold['actual_boot_banners']==banners and
          all(x in log for x in banners),'original cold boot log differs')
    build=read_json(Path(new_build['path']));launcher=read_json(pinned(build['inputs']['launcher_build'],LIMIT))
    observation=stock_observation(cold,launcher)
    check(observation==anchor['stock_observation'],'cold stock code/VFS observation changed')
    review=read_json(pinned(anchor['visual_review'],LIMIT))
    check(review['schema']=='si34-promoter-cold-visual-review/1' and review['cold_result']==anchor['cold_result'] and
          review['frame']==file_pin(out/'final.ppm')and review['original_stock_UI_visible']is True and
          review['no_fault_screen']is True and review['guest_state_modified']is False,'independent frame review missing')
    check(file_pin(path)==before and file_pin(Path(anchor['cold_result']['path']))==anchor['cold_result'] and
          file_pin(Path(cold['plan']['path']))==cold['plan'] and
          file_pin(Path(cold['invocation']['path']))==cold['invocation'],'cold anchor inputs changed during validation')
    return anchor
