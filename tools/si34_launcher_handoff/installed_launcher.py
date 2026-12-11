"""Explicit installed-container ancestry for ordinary Launcher upload/UI.

Completion is revalidated by its exact frozen reader. It does not substitute
for the existing model transition, candidate build, native transfer or guards.
"""
import argparse,json,subprocess,sys
from pathlib import Path
from si34_launcher_manifest import check,read_json,pinned,file_pin,ROOT
from live_model_profile import model_profile,STOCK_MODEL_SHA,AUDIT_MODEL_SHA
LIMIT=1024*1024
SCHEMA='si34-installed-launcher-admission/1'
RECOVERY_RESULT='si34-ordinary-container-promotion-recovery-result/1'

def require_marker(parent,plan):
    if plan['schema']=='si34-live-launcher-execution-plan/2' and (
            parent.get('schema')==RECOVERY_RESULT or parent.get('installed_launcher') or
            any(k.startswith('installation_')for k in plan.get('inputs',{}))):
        check('installed_launcher'in plan,'installed ancestry marker cannot be removed')
    previous=parent.get('installed_launcher') or {}
    inputs=plan.get('inputs',{});tag=plan.get('installed_launcher') or {}
    if previous.get('runtime_revision') or 'installation_revision'in inputs:
        check(tag.get('runtime_revision') is not None and
              tag['runtime_revision']==inputs.get('installation_revision'),
              'runtime revision marker cannot be removed')
        if previous.get('runtime_revision'):
            check(tag['runtime_revision']==previous['runtime_revision'],'parent runtime revision changed')

def completion(path):
    record=read_json(path);spec=record['tool'];pinned(spec,LIMIT)
    current=file_pin(ROOT/'tools/check_si34_install_completion.py')
    check(record['schema']=='si34-ordinary-installation-completion-proposal/1' and
          all(record[k]is True for k in ('installation_retry_completed','exact_canonical_and_old_backup_verified',
              'actual_success_dialog_reviewed','actual_normal_return_reviewed')) and
          all(record[k]is False for k in ('Launcher_upload_admission_enabled','Launcher_uploaded','Launcher_dispatched',
              'whole_system_accepted','physical_execution_allowed','model_RESULT_schema_rewritten')) and
          all(spec[k]==current[k]for k in ('bytes','sha256')), 'unsupported installation completion validator/scope')
    code='''import argparse,json,runpy,sys
from pathlib import Path
p=Path(sys.argv[1]);sys.path.insert(0,str(p.parent))
m=runpy.run_path(str(p));record=json.loads(Path(sys.argv[2]).read_text())
a=argparse.Namespace(**{k:Path(v["path"])for k,v in record["inputs"].items()})
actual=m["complete"](a)
if actual!=record:raise ValueError("installation completion no longer matches exact evidence")
print("verified")
'''
    result=subprocess.run([sys.executable,'-c',code,spec['path'],str(path)],text=True,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
    check(result.returncode==0 and result.stdout=='verified\n','installation completion rejected: '+result.stderr[-1200:])
    return record


def request_scope(phase,upload_payload,owned_child,ui):
    check(phase in ('upload','ui') and owned_child,'installed Launcher requires a new owned child')
    check(type(ui['seconds'])is int and 1<=ui['seconds']<=90,'installed UI duration bound')
    if phase=='upload':
        check(upload_payload is True and set(ui)<={'seconds','events'} and ui.get('events',[])==[],
              'installed upload requires exact payload+Launcher PUT/GET and no UI')
    else:check(upload_payload is False,'installed UI cannot upload another payload')

def candidate_inputs(inputs,build):
    expected_candidate=next(x for x in build['artifacts']if x['path'].endswith('/launcher-live-vfs-experimental.tns'))
    check(inputs['candidate']==expected_candidate and inputs['payload']==build['paired_payload'],
          'installed upload/UI inputs must be exact BUILD candidate and payload')
    pinned(expected_candidate,128*1024);pinned(build['paired_payload'],0x700000-1)


def candidate_contract(build,completion_record):
    auditor=next(x for x in build['sources'].values()if x['path'].endswith('/tools/si34_launcher_manifest.py'))
    for spec in [auditor,*build['sources'].values(),build['audit'],build['runtime'],build['paired_payload']]:pinned(spec,32*LIMIT)
    promoter=read_json(pinned(completion_record['inputs']['promoter'],LIMIT))
    expected=promoter['inputs']['binding']
    code='''import json,sys
from pathlib import Path
p=Path(sys.argv[1]);sys.path.insert(0,str(p.parent))
from si34_launcher_manifest import read_json,pinned,verify_source_admission
from phoeplatform.storage import runtime_binding,STANDARD_TUPLE
b=read_json(Path(sys.argv[2]));a=read_json(pinned(b["audit"],1048576));r=read_json(pinned(b["runtime"],1048576))
platform=verify_source_admission(a);binding=runtime_binding(platform,r)
if platform["qualified_tuple_id"]!=STANDARD_TUPLE:raise ValueError("installed tuple changed")
if binding["manifest"]!=json.loads(sys.argv[3])or a["runtime"]!=b["runtime"]:raise ValueError("runtime binding changed")
print(json.dumps({"tuple":a["source_platform_tuple"],"request":a["source_request"],"binding":binding["manifest"],"runtime":b["runtime"]}))
'''
    result=subprocess.run([sys.executable,'-c',code,auditor['path'],completion_record['inputs']['launcher']['path'],
        json.dumps(expected)],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90)
    check(result.returncode==0,'original source tuple/storage contract rejected: '+result.stderr[-1200:])
    return dict(json.loads(result.stdout),auditor=auditor)


def transition(inputs,profile,parent_roles):
    check(profile is not None,'installed Launcher requires explicit CP15 model transition evidence')
    actual=model_profile(inputs['model_build'],inputs['encoding_tests'],inputs['model_source_comparison'],inputs['prior_model'])
    check(profile==actual and inputs['prior_model']==parent_roles['model'] and inputs['model']==profile['to_model'] and
          inputs['model']['sha256']==AUDIT_MODEL_SHA and inputs['boot1']==parent_roles['boot1'] and
          inputs['fixed_time']==parent_roles['fixed_time'],'installed model/Boot1/time transition differs')
    return {k:profile[k]for k in ('model_build','encoding_tests','source_comparison')}


def exact_upload(parent,build_pin,completion_pin,build,revision_pin=None):
    check(parent['schema']=='si34-live-launcher-model-result/2' and parent['upload_and_GET_accepted']is True and
          parent['model_segment_accepted']is True and parent['source_inputs_unchanged']is True and
          parent['USB_all_actions_complete']is True and parent['installed_launcher']['phase']=='upload' and
          parent['installed_launcher']['build']==build_pin and parent['installed_launcher']['completion']==completion_pin,
          'installed UI needs this exact completed payload/Launcher upload')
    check(parent['installed_launcher'].get('runtime_revision')==revision_pin,
          'revision UI cannot borrow an upload from another runtime revision')
    plan=read_json(pinned(parent['plan'],LIMIT));inv=read_json(pinned(parent['invocation'],LIMIT))
    check(plan['phase']=='upload'and plan['build']==build_pin and plan['paired_payload_uploaded']is True and
          plan['expected_USB_actions']==4 and plan['readbacks']=={'payload':'readback-payload.pncz.tns','candidate':'readback-v2.tns'} and
          parent['installed_launcher']==plan['installed_launcher'] and
          inv['plan']==parent['plan']and inv['argv']==plan['argv']and inv['environment']==plan['environment']and
          inv['installed_launcher']==plan['installed_launcher'] and
          all(inv['inputs'][k]==v for k,v in plan['inputs'].items()),'installed upload plan/invocation differs')
    candidate=next(x for x in build['artifacts']if x['path'].endswith('/launcher-live-vfs-experimental.tns'))
    for name,expected in [('payload',build['paired_payload']),('candidate',candidate)]:
        rb=parent['readbacks'][name];pinned(rb['actual'],8*LIMIT)
        check(rb['exact']is True and rb['expected']==expected and all(rb['actual'][k]==expected[k]for k in ('bytes','sha256')),
              'installed upload exact GET differs: '+name)
    acts=parent['summary']['usb_actions']
    check([(x['kind'],x['remote'])for x in acts]==[('put-file','/payload.pncz.tns'),('get-file','/payload.pncz.tns'),
        ('put-file','/si34-live-v2.tns'),('get-file','/si34-live-v2.tns')] and
        all(x['finished']and x['progress']==100 for x in acts),'installed native transfers differ')
    check(parent['explicit_model_transition']==plan['model_transition']and
          parent['CP15_audit_coverage']['passed']is True,'installed upload CP15 coverage missing')


def prepare(phase,completion_path,build_path,parent_path,inputs,profile,ui,upload_payload,owned_child,revision_path=None):
    request_scope(phase,upload_payload,owned_child,ui)
    parent=read_json(parent_path);build=read_json(build_path);build_pin=file_pin(build_path)
    previous_tag=parent.get('installed_launcher') or {}
    check(not previous_tag.get('runtime_revision') or revision_path is not None,
          'runtime revision ancestry requires explicit --installation-revision')
    revision=None;revision_pin=None
    if revision_path is not None:
        from installed_runtime_revision import verify as verify_revision
        if completion_path is None:completion_path=pinned(read_json(revision_path)['completion'],LIMIT)
        revision=verify_revision(revision_path,completion_path,build_path);revision_pin=file_pin(revision_path)
    if completion_path is None:completion_path=pinned(parent['installed_launcher']['completion'],LIMIT)
    cp=file_pin(completion_path);record=completion(completion_path)
    check((build_pin==record['inputs']['launcher'] if revision is None else build_pin==revision['new_build']) and
          build['schema']=='si34-ordinary-launcher-live-VFS-build/2' and
          build['physical_launch_allowed']is False and build['stock_handoff_qualified']is False and
          build['installer_created']is False,'installed candidate BUILD differs')
    candidate_inputs(inputs,build)
    contract=candidate_contract(build,record) if revision is None else revision['new_candidate_contract']
    check(all(parent[k]is True for k in ('model_segment_accepted','source_inputs_unchanged','clean_model_segment',
          'NAND_audit_complete','NAND_intent_commit_order_valid')) and inputs['snapshot']==parent['paired_state']['snapshot'],
          'installed parent must retain exact clean snapshot/media pairing')
    parent_inv=read_json(pinned(parent['invocation'],LIMIT));roles={k:parent_inv['inputs'][k]for k in ('model','boot1','fixed_time')}
    model_evidence=transition(inputs,profile,roles)
    if phase=='upload':
        check(parent['schema']==RECOVERY_RESULT and file_pin(parent_path)==record['ordinary_parent_result'] and
              parent['paired_state']==record['ordinary_parent']and roles['model']['sha256']==STOCK_MODEL_SHA,
              'first installed upload requires the actual completed recovery endpoint')
        first_upload=None
    else:
        check(parent['schema']=='si34-live-launcher-model-result/2'and isinstance(parent.get('installed_launcher'),dict) and
              parent['installed_launcher']['schema']==SCHEMA and parent['installed_launcher']['completion']==cp and
              parent['installed_launcher']['build']==build_pin and parent['installed_launcher']['model_evidence']==model_evidence and
              parent['installed_launcher']['candidate_contract']==contract and
              parent['installed_launcher'].get('runtime_revision')==revision_pin and
              roles['model']['sha256']==AUDIT_MODEL_SHA,'installed UI ancestry or transition evidence changed')
        previous=read_json(pinned(parent['plan'],LIMIT))
        check(previous['installed_launcher']==parent_inv['installed_launcher']==parent['installed_launcher'] and
              parent_inv['plan']==parent['plan']and parent_inv['argv']==previous['argv']and
              parent_inv['environment']==previous['environment']and
              all(parent_inv['inputs'][k]==v for k,v in previous['inputs'].items())and
              previous['build']==build_pin and previous['installed_launcher']['completion']==cp,
              'installed UI parent PLAN/EXEC changed')
        if parent['installed_launcher']['phase']=='upload':
            first_upload=file_pin(parent_path);exact_upload(parent,build_pin,cp,build,revision_pin)
        else:
            check(parent['installed_launcher']['phase']=='ui','unexpected installed parent phase')
            first_upload=parent['installed_launcher']['first_upload_result'];exact_upload(read_json(pinned(first_upload,LIMIT)),build_pin,cp,build,revision_pin)
        check(parent['explicit_model_transition']==previous['model_transition']and
              parent['CP15_audit_coverage']['passed']is True,'installed UI parent CP15 coverage missing')
    inputs.update(installation_completion=cp,installation_helper=file_pin(Path(__file__)),installation_completion_validator=record['tool'])
    admission=dict(schema=SCHEMA,phase=phase,completion=cp,build=build_pin,
        actual_installation_result=record['ordinary_parent_result'],model_evidence=model_evidence,
        candidate_contract=contract,
        first_upload_result=first_upload,completion_does_not_replace_model_transition=True,
        source_tuple_or_storage_identity_changed=False,physical_execution_allowed=False)
    if revision is not None:
        from installed_runtime_revision import __file__ as revision_helper
        inputs.update(installation_revision=revision_pin,installation_revision_helper=file_pin(revision_helper))
        admission.update(runtime_revision=revision_pin,old_completion_does_not_qualify_new_payload=True)
    return admission


def validate_plan(plan):
    check(plan['schema']=='si34-live-launcher-execution-plan/2'and plan['phase']in ('upload','ui') and
          plan['failed_readonly_GET_parent']is None and 'container_staging'not in plan,
          'installed Launcher cannot inherit another recovery path')
    original=dict(plan['inputs']);inputs=dict(original)
    record=prepare(plan['phase'],pinned(plan['installed_launcher']['completion'],LIMIT),pinned(plan['build'],LIMIT),
        pinned(plan['source_result'],LIMIT),inputs,plan['model_transition'],plan['UI'],
        plan['paired_payload_uploaded'],plan['NAND_relocation']is not None,
        pinned(plan['installed_launcher']['runtime_revision'],LIMIT)if plan['installed_launcher'].get('runtime_revision')else None)
    check(record==plan['installed_launcher']and inputs==original,'installed Launcher plan bindings changed')
    execution_shape(plan,inputs)
    return record


def execution_shape(plan,inputs):
    argv=plan['argv']
    for flag,value in [('--model','cm-cas'),('--cm-identity-profile','observed-cm-cas-20261205'),
            ('--snapshot-in',inputs['snapshot']['path']),('--max-guest-us',str(plan['UI']['seconds']*1000000)),
            ('--max-instructions','12000000000'),('--max-wall-seconds','330')]:
        check(argv.count(flag)==1 and argv[argv.index(flag)+1]==value,'installed execution bound changed: '+flag)
    check(argv[0]==inputs['model']['path'] and not any(x in argv for x in (
        '--entry','--payload','--raw','--flash','--boot1','--pc','--register','--memory-write')),
        'installed Launcher permits no new model intervention')
    if plan['phase']=='upload':
        out=Path(plan['run_directory']);expected=[['--send-file',inputs['payload']['path'],'/payload.pncz.tns'],
            ['--get-file','/payload.pncz.tns',str(out/'readback-payload.pncz.tns')],
            ['--send-file',inputs['candidate']['path'],'/si34-live-v2.tns'],
            ['--get-file','/si34-live-v2.tns',str(out/'readback-v2.tns')]]
        actions=[plan['argv'][i:i+3]for i,x in enumerate(plan['argv'])if x in ('--send-file','--get-file')]
        check(actions==expected and plan['expected_USB_actions']==4 and
              plan['readbacks']=={'payload':'readback-payload.pncz.tns','candidate':'readback-v2.tns'} and
              plan['document_exports']==[],'installed Launcher upload actions differ')
        base=[inputs['model']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
            '--snapshot-in',inputs['snapshot']['path'],'--max-guest-us',str(plan['UI']['seconds']*1000000),
            '--max-instructions','12000000000','--max-wall-seconds','330','--no-instruction-tail',
            '--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','0',
            '--summary',str(out/'summary.json'),'--trace',str(out/'trace.jsonl'),
            '--frame',str(out/'final.ppm'),'--frame-dir',str(out),'--snapshot-out',str(out/'final.snp')]
        check(argv==base+['--usb-after-us','500000']+[v for row in expected for v in row]+['--stop-after-usb'],
              'installed upload contains another action or altered execution option')
    else:
        check(not any(x in argv for x in ('--send-file','--stop-after-usb','--usb-list')),
              'installed UI cannot upload or add an undeclared USB action')
        from ordinary_documents import prepare_exports
        out=Path(plan['run_directory']);ui=plan['UI'];copied=dict(inputs)
        exports=prepare_exports(ui.get('document_exports',[]),out,copied)
        check(exports==plan['document_exports'] and copied==inputs and
              not (ui.get('get_candidate') and exports),'installed document declarations differ')
        expected=([['--get-file','/si34-live-v2.tns',str(out/'readback-v2.tns')]]if ui.get('get_candidate')else[])
        expected+=[['--get-file',x['remote'],str(out/x['file'])]for x in exports]
        actual=[argv[i:i+3]for i,x in enumerate(argv)if x=='--get-file']
        check(actual==expected and plan['expected_USB_actions']==len(expected) and
              plan['readbacks']==({'candidate':'readback-v2.tns'}if ui.get('get_candidate')else{}),
              'installed UI GET is not exactly declared')
        check(argv.count('--usb-after-us')==int(bool(expected)) and
              argv.count('--usb-protocol')==int(bool(exports)), 'installed UI USB timing/protocol differs')
        if expected:
            check(argv[argv.index('--usb-after-us')+1]==str(round(ui.get('usb_after',1)*1000000)),
                  'installed UI declared USB time differs')
        if exports:check(argv[argv.index('--usb-protocol')+1]=='nnse','installed native document protocol differs')
