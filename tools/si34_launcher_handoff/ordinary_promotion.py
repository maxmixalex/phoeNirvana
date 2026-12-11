"""A separate ordinary PRG, with its own schema and frozen build identity."""
from pathlib import Path
import math
from si34_launcher_manifest import check,read_json,pinned,file_pin
from ordinary_container import stock_endpoint,result_scope
from live_model_profile import STOCK_MODEL_SHA
from run_si2_ui_step import compile_plan

PHASES=('promotion-upload','promotion-ui')
REMOTE='/si34-promote.tns'
READBACK='readback-si34-promote.tns'
LIMIT=1024*1024

def validate_ui(phase,ui):
    check(phase in PHASES and set(ui)<={'seconds','events','touch','frames','purpose'} and
          type(ui['seconds'])is int and 1<=ui['seconds']<=90,'bounded ordinary promotion UI only')
    check(type(ui.get('purpose',''))is str and len(ui.get('purpose',''))<=512,'bounded UI annotation')
    check(type(ui.get('events',[]))is list and len(ui.get('events',[]))<=128 and
          type(ui.get('touch',[]))is list and len(ui.get('touch',[]))<=256 and
          type(ui.get('frames',[]))is list and len(ui.get('frames',[]))<=32,'bounded ordinary input count')
    keys=compile_plan(ui);check(len(keys)<=4096,'bounded keypad expansion')
    def number(n):return type(n)in (int,float) and math.isfinite(n)
    for row in ui.get('touch',[]):
        check(type(row)is list and len(row)==5 and
              number(row[0]) and 0<=round(row[0]*1000000)<ui['seconds']*1000000 and
              all(number(n) and 0<=n<=1 for n in row[1:3]) and
              all(type(n)is int and n in (0,1) for n in row[3:]),'bounded normal touchpad input')
    for seconds in ui.get('frames',[]):
        check(number(seconds) and 0<round(seconds*1000000)<=ui['seconds']*1000000,'bounded frame observation')
    if phase=='promotion-upload':
        check(not keys and not ui.get('touch') and not ui.get('frames'),'promotion upload cannot include UI/frame actions')
    return keys

def exact_readback(parent,name,expected):
    row=parent['readbacks'][name]
    check(row['exact'] is True and row['expected']==expected and
          all(row['actual'][k]==expected[k]for k in ('bytes','sha256')),'readback receipt differs')
    pinned(row['actual'],32*LIMIT)

def staged_anchor(parent,build):
    check(parent['schema']=='si34-live-launcher-model-result/2' and
          parent['model_segment_accepted'] is True and parent['source_inputs_unchanged'] is True,
          'requires accepted alias GET parent')
    expected=dict(binding={'manifest':build['inputs']['binding']},
        container=build['inputs']['container'],build=build['inputs']['launcher_build'])
    check(parent['container_staging']==result_scope('container-alias-get',expected,True),
          'exact complete staged alias GET required')
    exact_readback(parent,'container',build['inputs']['container'])
    plan=read_json(pinned(parent['plan'],LIMIT));inv=read_json(pinned(parent['invocation'],LIMIT))
    check(plan['phase']=='container-alias-get' and plan['build']==expected['build'] and
          inv['plan']==parent['plan'] and inv['argv']==plan['argv'] and
          inv['environment']==plan['environment'] and
          inv['inputs']['container']==expected['container'],'staged GET execution differs')

def actions(phase,record,out,ui):
    keys=validate_ui(phase,ui)
    if phase=='promotion-upload':
        check(ui.get('events',[])==[],'promotion upload cannot include UI')
        return ['--usb-after-us','500000','--send-file',record['artifact']['path'],REMOTE,
                '--get-file',REMOTE,str(out/READBACK),'--stop-after-usb']
    result=[]
    for event in keys:
        result+=['--key-at-us',*map(str,event)]
    for event in ui.get('touch',[]):
        result+=['--touch-at-us',*map(str,[round(event[0]*1000000),*event[1:]])]
    for seconds in ui.get('frames',[]):
        result+=['--frame-at-us',str(round(seconds*1000000))]
    return result

def command(inputs,out,ui,phase,record):
    return [inputs['model']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--snapshot-in',inputs['snapshot']['path'],'--max-guest-us',str(ui['seconds']*1000000),
        '--max-instructions','12000000000','--max-wall-seconds','330','--no-instruction-tail',
        '--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','0',
        '--summary',str(out/'summary.json'),'--trace',str(out/'trace.jsonl'),
        '--frame',str(out/'final.ppm'),'--frame-dir',str(out),'--snapshot-out',str(out/'final.snp'),
        *actions(phase,record,out,ui)]

def prepare(phase,build_path,parent_path,inputs,ui,recovery_anchor_path=None):
    validate_ui(phase,ui)
    build=read_json(build_path);build_pin=file_pin(build_path);parent=read_json(parent_path)
    check(build['schema']=='si34-ordinary-container-promoter-build/1' and
          build['public_Ndless_file_API_only'] is True and
          all(build[k]is False for k in ('launcher_dispatched','guest_executed','hardware_admitted',
              'model_installation_accepted','in_place_upgrade','user_file_migration')),
          'unsupported promoter build')
    for spec in [*build['inputs'].values(),*build['sources'].values(),build['compiler'],
                 build['artifact'],build['elf'],build['expected_header'],build['immutable_intent'],build['pic_audit']]:
        pinned(spec,32*LIMIT)
    check(build['artifact']['bytes']<=128*1024 and inputs['model']['sha256']==STOCK_MODEL_SHA,
          'promoter size or original stock model differs')
    check(build['source_transport_remote']=='/phoe-os.pnsc.tns' and
          build['source_native_path']=='/documents/phoe-os.pnsc.tns' and
          build['target_native_path']=='/phoe-os.pnsc' and
          build['backup_native_path']=='/phoe-os.previous.pnsc.tns',
          'NavNet Documents namespace and native root paths must remain distinct')
    check(parent['model_segment_accepted'] is True and parent['source_inputs_unchanged'] is True and
          parent['clean_model_segment'] is True and parent['NAND_audit_complete'] is True and
          parent['NAND_intent_commit_order_valid'] is True and
          inputs['snapshot']==parent['paired_state']['snapshot'],'requires accepted exact paired parent')
    recovery=None
    if recovery_anchor_path is not None or parent.get('schema')=='si34-ordinary-container-promotion-recovery-result/1':
        from promotion_recovery import validate_anchor,COLD_SCHEMA,RESULT_SCHEMA
        if recovery_anchor_path is None:
            recovery_anchor_path=pinned(parent['ordinary_promotion']['recovery_anchor'],LIMIT)
        recovery=validate_anchor(recovery_anchor_path,build_pin)
        check({k:inputs[k]for k in ('model','boot1','fixed_time')}==recovery['source']['roles'],
              'ordinary recovery model/Boot1/time inputs changed')
        anchor=recovery['source']['alias_GET_ancestry']
        if phase=='promotion-upload':
            check(parent['schema']==COLD_SCHEMA and file_pin(parent_path)==recovery['cold_result'],
                  'recovery upload requires the exact independently observed cold endpoint')
        else:
            check(parent['schema']==RESULT_SCHEMA and
                  parent['ordinary_promotion']['build']==build_pin and
                  parent['ordinary_promotion']['recovery_anchor']==file_pin(recovery_anchor_path),
                  'recovery UI requires this exact r6 and cold ancestry')
            previous=read_json(pinned(parent['plan'],LIMIT))
            check(previous['schema']=='si34-ordinary-container-promotion-recovery-plan/1' and
                  previous['phase'] in PHASES and previous['build']==build_pin and
                  previous['ordinary_promotion']['recovery_anchor']==file_pin(recovery_anchor_path),
                  'different recovery parent plan')
            invocation=read_json(pinned(parent['invocation'],LIMIT))
            check(invocation['schema']=='si34-ordinary-container-promotion-recovery-invocation/1' and
                  invocation['plan']==parent['plan'] and invocation['argv']==previous['argv'] and
                  invocation['environment']==previous['environment'] and
                  all(invocation['inputs'][k]==v for k,v in previous['inputs'].items()) and
                  invocation['ordinary_promotion']==previous['ordinary_promotion'],
                  'recovery parent invocation differs')
            if previous['phase']=='promotion-upload':exact_readback(parent,'promoter',build['artifact'])
        inputs.update(promotion_recovery_anchor=file_pin(recovery_anchor_path),
            promotion_recovery_validator=file_pin(Path(__file__).with_name('promotion_recovery.py')))
    elif phase=='promotion-upload':
        staged_anchor(parent,build)
        anchor=file_pin(parent_path)
    else:
        check(parent['schema']=='si34-ordinary-container-promotion-result/1' and
              parent['ordinary_promotion']['build']==build_pin and
              parent['ordinary_promotion']['launcher_dispatched'] is False,
              'requires this promoter upload/UI parent')
        previous=read_json(pinned(parent['plan'],LIMIT))
        check(previous['phase'] in PHASES and previous['build']==build_pin,'different promoter parent plan')
        if previous['phase']=='promotion-upload':
            exact_readback(parent,'promoter',build['artifact'])
        anchor=parent['ordinary_promotion']['initial_staging_result'];pinned(anchor,LIMIT)
        staged_anchor(read_json(Path(anchor['path'])),build)
    launcher=read_json(pinned(build['inputs']['launcher_build'],LIMIT))
    endpoint=stock_endpoint(parent,launcher)
    inputs.update(promoter=build['artifact'],promotion_build=build_pin,
        promotion_helper=file_pin(Path(__file__)),promotion_launcher=build['inputs']['launcher_build'],
        promotion_initial_staging=anchor,promotion_stock_source=endpoint['original_source'],
        promotion_snapshot_reader=file_pin(Path(__file__).with_name('read_stock_vfs.py')),
        promotion_stock_ranges=file_pin(Path(__file__).with_name('collect_static_closure.py')))
    for i,spec in enumerate(build['sources'].values()):inputs['promotion_source_'+str(i)]=spec
    for name,spec in build['inputs'].items():inputs['promotion_input_'+name]=spec
    inputs['promotion_compiler']=build['compiler']
    record=dict(schema='si34-ordinary-container-promotion-admission/1',phase=phase,build=build_pin,
        artifact=build['artifact'],initial_staging_result=anchor,stock_endpoint=endpoint,
        launcher_dispatched=False,ordinary_file_promotion_possible=phase=='promotion-ui',
        native_promotion_verified=False,canonical_container_verified=False,hardware_admitted=False)
    if recovery:
        record.update(schema='si34-ordinary-container-promotion-recovery-admission/1',
            recovery_anchor=file_pin(recovery_anchor_path),staged_GET_is_ancestry_only=True,
            failed_r5_parent_accepted=False,fresh_cold_endpoint=recovery['cold_result'])
    return record

def validate_plan(plan):
    check(plan['schema']in ('si34-ordinary-container-promotion-plan/1','si34-ordinary-container-promotion-recovery-plan/1'),'promotion plan schema differs')
    inputs=dict(plan['inputs'])
    recovery=plan['ordinary_promotion'].get('recovery_anchor')
    check((recovery is not None)==(plan['schema']=='si34-ordinary-container-promotion-recovery-plan/1'),'explicit recovery schema differs')
    record=prepare(plan['phase'],pinned(plan['build'],LIMIT),pinned(plan['source_result'],LIMIT),inputs,plan['UI'],
        pinned(recovery,LIMIT)if recovery else None)
    check(inputs==plan['inputs'] and record==plan['ordinary_promotion'],'promotion inputs changed')
    argv=plan['argv'];out=Path(plan['run_directory'])
    check(argv==command(inputs,out,plan['UI'],plan['phase'],record),
          'unexpected promotion intervention')
    check(sum(x in ('--send-file','--get-file') for x in argv)==(2 if plan['phase']=='promotion-upload' else 0),
          'unexpected promotion USB action')
    check(plan['expected_USB_actions']==(2 if plan['phase']=='promotion-upload' else 0) and
          plan['readbacks']==({'promoter':READBACK} if plan['phase']=='promotion-upload' else {}) and
          plan['experimental_live_transition_possible'] is False and plan['NAND_relocation'] is not None and
          not plan['paired_payload_uploaded'] and not plan['document_exports'],'promotion scope differs')
    return record
