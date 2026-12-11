#!/usr/bin/env python3
"""Read-only installation-completion proposal; no Launcher admission is changed.

Requires an actual r6 success dialog and complete native inventories bracketing
its retry. A new completion record never impersonates a model RESULT.
"""
import argparse,gzip,hashlib,json,os,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tools/si34_launcher_handoff'),str(ROOT/'host')]
from si34_launcher_manifest import check,read_json,pinned,file_pin
from si34_reset_inventory_compare import inventory
from report_si34_return_inventory import diff
from ordinary_container import stock_endpoint
LIMIT=1024*1024
RECOVERY_SCHEMA='si34-ordinary-container-promotion-recovery-result/1'
RECOVERY_VALIDATOR='abb786ab5defaf63d478e9afdf8582286374d071727d7ac8087dea51481cac87'
MODEL='c864383b6931e8dd4d10c6e1c62681fdfc4d1086f433ea68c03f895b99259787'
NATIVE_MODEL='ec55244f4a56abfab0b864c12d36474b5296e195e109a8780479fce9345d34e6'

def same(a,b):return all(a[k]==b[k]for k in ('bytes','sha256'))

def frozen_check(anchor_path,plan_paths):
    anchor=read_json(anchor_path);helper=anchor['source']['validator'];pinned(helper,LIMIT)
    check(helper['sha256']==RECOVERY_VALIDATOR,'unsupported frozen recovery validator')
    # A separate Python process retains its exact worktree module imports.
    # It executes only existing read-only validators, never a model or planner.
    code='''import json,sys
from pathlib import Path
p=Path(sys.argv[1]);sys.path[:0]=[str(p.parent),str(p.parent.parent),str(p.parents[2]/"host")]
from promotion_recovery import validate_anchor
from ordinary_promotion import validate_plan
a=json.loads(Path(sys.argv[2]).read_text());validate_anchor(Path(sys.argv[2]),a["source"]["new_build"])
for path in sys.argv[3:]:validate_plan(json.loads(Path(path).read_text()))
print(json.dumps({"anchor":True,"plans":len(sys.argv)-3,"guest_executed":False}))
'''
    run=subprocess.run([sys.executable,'-c',code,helper['path'],str(anchor_path),*map(str,plan_paths)],
        text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90)
    check(run.returncode==0,'frozen recovery validator rejected: '+run.stderr[-1200:])
    result=json.loads(run.stdout);check(result==dict(anchor=True,plans=len(plan_paths),guest_executed=False),'unexpected frozen validation result')
    return result

def segment_receipts(r,plan,inv,build_pin,anchor_pin,roles):
    check(r['schema']==RECOVERY_SCHEMA and all(r[k]is True for k in ('model_segment_accepted','source_inputs_unchanged',
        'clean_model_segment','child_unchanged_during_guest','NAND_audit_complete','NAND_intent_commit_order_valid')) and
        r['returncode']==0 and r['forced_stop']is None and r['physical_hardware']is False,
        'requires a real accepted ordinary r6 segment')
    check(plan['schema']=='si34-ordinary-container-promotion-recovery-plan/1' and
        plan['guest_executed']is False and plan['physical_execution_allowed']is False and
        plan['build']==build_pin and r['ordinary_promotion']['build']==build_pin and
        r['ordinary_promotion']['recovery_anchor']==plan['ordinary_promotion']['recovery_anchor']==anchor_pin and
        {k:plan['inputs'][k]for k in ('model','boot1','fixed_time')}==roles and roles['model']['sha256']==MODEL,
        'mixed installation build, anchor or role')
    check(inv['schema']=='si34-ordinary-container-promotion-recovery-invocation/1' and
        inv['plan']==r['plan']and inv['argv']==plan['argv']and inv['environment']==plan['environment']and
        all(inv['inputs'][k]==v for k,v in plan['inputs'].items())and
        inv['ordinary_promotion']==plan['ordinary_promotion'],'ordinary execution differs from reviewed plan')
    expected='usb-actions-complete'if plan['phase']=='promotion-upload'else'guest-time-limit'
    check(plan['phase']in ('promotion-upload','promotion-ui')and r['summary']['stop_reason']==expected and
        not r['summary']['unsupported_accesses']and not any(r['summary']['fault_state'].values()) and
        r['materialized_media']['after']==r['paired_state']['NAND'] and
        r['materialized_media']['applied_only_after_guest_terminated']is True,'unclean or unpaired ordinary endpoint')

def chain(final_path,anchor_path,promoter):
    anchor=read_json(anchor_path);anchor_pin=file_pin(anchor_path);build=read_json(promoter);build_pin=file_pin(promoter)
    check(build_pin==anchor['source']['new_build'],'different promoter from recovery')
    rows=[];seen=set();current=final_path
    for _ in range(64):
        ref=file_pin(current);check(ref['sha256']not in seen,'recovery ancestry cycle');seen.add(ref['sha256'])
        r=read_json(current)
        if ref==anchor['cold_result']:break
        plan=read_json(pinned(r['plan'],LIMIT));inv=read_json(pinned(r['invocation'],LIMIT))
        segment_receipts(r,plan,inv,build_pin,anchor_pin,anchor['source']['roles'])
        pinned(r['paired_state']['snapshot'],32*LIMIT)
        media=r['paired_state']['NAND']
        if Path(media['path']).exists():pinned(media,138412032)
        pinned(inv['runner'],LIMIT)
        events=[json.loads(x)for x in gzip.open(current.parent/'nand.jsonl.gz','rt')]
        intents=commits=0;pending=None
        for e in events:
            if e['kind']=='mutation-intent':check(pending is None,'overlapping intent');pending=e;intents+=1
            elif e['kind']=='mutation-committed':
                check(pending is not None and e['row']==pending['row']and e['seq']==pending['seq']+1,'unmatched commit');pending=None;commits+=1
        check(pending is None and intents==commits==r['NAND_mutation_intents']==r['NAND_commits'] and
            any(x['kind']=='audit-coverage'and x.get('complete')and not x.get('overflow')for x in events),
            'ordinary audit is incomplete')
        parent=read_json(pinned(plan['source_result'],LIMIT))
        check(plan['inputs']['snapshot']==parent['paired_state']['snapshot']and
            plan['NAND_relocation']['source']==parent['paired_state']['NAND']and
            same(plan['NAND_relocation']['target'],parent['paired_state']['NAND']), 'ordinary pair ancestry differs')
        if plan['phase']=='promotion-upload':
            rb=r['readbacks']['promoter'];pinned(rb['actual'],128*1024)
            check(r['USB_all_actions_complete']is True and rb['exact']is True and
                rb['expected']==build['artifact'] and same(rb['actual'],build['artifact']) and
                plan['source_result']==anchor['cold_result'],'exact cold-parent r6 upload/GET missing')
        rows.append(dict(result=ref,plan=r['plan'],invocation=r['invocation'],audit=file_pin(current.parent/'nand.jsonl.gz'),
            phase=plan['phase'],paired_state=r['paired_state'],
            intermediate_media_present=Path(media['path']).exists(),
            intermediate_media_not_reconstructed_by_this_reader=True))
        current=Path(plan['source_result']['path'])
    else:raise ValueError('recovery chain exceeded64 segments')
    check(rows and rows[-1]['phase']=='promotion-upload'and sum(x['phase']=='promotion-upload'for x in rows)==1,'unique recovery upload missing')
    frozen_check(anchor_path,[Path(x['plan']['path'])for x in rows])
    return list(reversed(rows))

def persistent_state(rows,build):
    by={x['path']:x for x in rows}
    def exact(name,pin):check(name in by and same(by[name],pin),'persistent managed file differs: '+name)
    exact('A:\\phoe-os.pnsc',build['new_container']);exact('A:\\phoe-os.previous.pnsc.tns',build['expected_old_container'])
    exact('A:\\documents\\si34-promote.tns',build['artifact'])
    check('A:\\documents\\phoe-os.pnsc.tns'not in by,'staged alias remains')
    base='A:\\phoe-install-'+build['immutable_intent']['sha256'][:20]
    exact(base+'\\intent',build['immutable_intent'])
    for name,value in [('probe-a',b'PNIA\0\1\2\3'),('probe-b',b'PNIB\4\5\6\7')]:
        exact(base+'\\'+name,dict(bytes=len(value),sha256=hashlib.sha256(value).hexdigest()))
    check(base+'\\probe-c'not in by,'interrupted rename probe remains')
    return dict(canonical=by['A:\\phoe-os.pnsc'],backup=by['A:\\phoe-os.previous.pnsc.tns'],intent=by[base+'\\intent'])

def inventories(before_path,after_path,before_media,after_media,build):
    parsed=[];receipts=[];baseline_verdicts=[]
    for path,media in [(before_path,before_media),(after_path,after_media)]:
        r=read_json(path);models=[x for x in r['source_pins']if x['sha256']==NATIVE_MODEL]
        check(len(models)==1,'exact original native inventory model required')
        rows,receipt=inventory(path,media,models[0]);persistent_state(rows,build);parsed.append(rows);receipts.append(receipt)
        baseline_verdicts.append(r['inventory']['exact_matches_baseline'])
    changes=diff(*parsed)
    check(not any(changes.values()),'pre/post full native inventory changed; requires separate investigation, not automatic completion')
    return dict(before=receipts[0],after=receipts[1],differences=changes,all_file_bytes_and_entries_unchanged=True,
        default_native_baseline_verdicts=baseline_verdicts,default_native_baseline_overridden=False,
        NAND_bytes_or_commit_count_required_equal=False,scope='Strictly the retry boundary after r6 ordinary PUT/GET; cold/USB changes are outside this comparison')

def dialog_review(review,dialog_ref,frame):
    check(review['schema']=='si34-promoter-success-dialog-review/1' and review['result']==dialog_ref and
        review['frame']==frame and review['direct_frame_inspection']is True and
        review['title']=='Container staging' and review['success_text']=='Exact new container verified.' and
        review['success_dialog_visible']is True and review['guest_state_modified']is False,
        'actual r6 success dialog frame review required')

def returned_review(review,result_ref,frame):
    check(review['schema']=='si34-promoter-returned-stock-review/1' and review['result']==result_ref and
        review['frame']==frame and review['direct_frame_inspection']is True and
        review['original_stock_file_browser_visible']is True and review['promotion_dialog_closed']is True and
        review['guest_state_modified']is False,'actual normal return to stock file browser required')

def complete(a):
    before={name:file_pin(getattr(a,name))for name in ('anchor','promoter','launcher','before_result','dialog_result',
        'final_result','dialog_review','returned_review','before_inventory','after_inventory')}
    build=read_json(a.promoter);launcher=read_json(a.launcher)
    # This first minimal proposal targets exactly the Launcher already bound by r6.
    check(before['launcher']==build['inputs']['launcher_build'],'new Launcher build needs a separate reviewed binding extension')
    check(launcher['schema']=='si34-ordinary-launcher-live-VFS-build/2'and launcher['physical_launch_allowed']is False and
        launcher['installer_created']is False and launcher['stock_handoff_qualified']is False,'Launcher scope changed')
    rows=chain(a.final_result,a.anchor,a.promoter);refs=[x['result']for x in rows]
    check(before['before_result']in refs and before['dialog_result']in refs and
        refs.index(before['before_result'])<refs.index(before['dialog_result'])<refs.index(before['final_result']),
        'retry preimage/dialog/final chronology differs')
    pre=read_json(a.before_result);end=read_json(a.final_result);dialog=read_json(a.dialog_result)
    frame=file_pin(a.dialog_result.parent/'final.ppm');review=read_json(a.dialog_review)
    dialog_review(review,before['dialog_result'],frame)
    returned_frame=file_pin(a.final_result.parent/'final.ppm')
    returned_review(read_json(a.returned_review),before['final_result'],returned_frame)
    post_index=refs.index(before['before_result'])+1;dialog_index=refs.index(before['dialog_result'])+1
    trigger=any('enter'in e.get('keys',[])for row in rows[post_index:dialog_index]
        for e in read_json(Path(row['plan']['path']))['UI'].get('events',[]))
    check(trigger,'ordinary Enter dispatch between preimage and success dialog missing')
    comparison=inventories(a.before_inventory,a.after_inventory,pre['paired_state']['NAND'],end['paired_state']['NAND'],build)
    endpoint=stock_endpoint(end,launcher)
    check(all(file_pin(getattr(a,k))==v for k,v in before.items()),'completion inputs changed during verification')
    return dict(schema='si34-ordinary-installation-completion-proposal/1',inputs=before,recovery_chain=rows,
        stock_endpoint=endpoint,full_retry_inventory=comparison,dialog_frame=frame,actual_success_dialog_reviewed=True,actual_normal_return_reviewed=True,returned_frame=returned_frame,
        exact_canonical_and_old_backup_verified=True,installation_retry_completed=True,
        ordinary_parent=end['paired_state'],ordinary_parent_result=before['final_result'],
        Launcher_upload_admission_enabled=False,Launcher_uploaded=False,Launcher_dispatched=False,
        whole_system_accepted=False,physical_execution_allowed=False,model_RESULT_schema_rewritten=False,
        next_extension='Explicit completion argument to phase upload only; retain exact original result/pair and all existing source/model/space guards. Current planner is intentionally unchanged.',
        tool=file_pin(Path(__file__)))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('anchor','promoter','launcher','before-result','dialog-result','final-result','dialog-review','returned-review','before-inventory','after-inventory','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();record=complete(a)
    with a.output.open('x')as f:json.dump(record,f,indent=2);f.write('\n')
    print(json.dumps(file_pin(a.output)))
if __name__=='__main__':main()
