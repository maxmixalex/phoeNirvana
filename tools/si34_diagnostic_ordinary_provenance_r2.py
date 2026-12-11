"""Separate Standard nine-module diagnostic ordinary input contract.

No legacy revision/PLAN/RESULT is rewritten. prepare is metadata-only; execution
is in another explicit entry. Production stock ancestry is read in an isolated
host interpreter to keep its frozen imports separate from the new BUILD reader.
"""
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys

from si34_diagnostic_provenance_lane_sources import LANE_ROOT, admission, source_tree, final_inputs, revision_identity
from si34_diagnostic_after_log import ROOT, checked, check, exact, pin, read
import plan_si34_diagnostic_after_log as build_plan
from standard_cold_control import checked_ui, configuration
from standard_cold_installation import MEDIA_BYTES
from standard_cold_evidence import delta_identity, audit_rows, read_rows, initial_dirty_blocks, snapshot_pair
sys.path.insert(0,str(ROOT/'tools/si34_launcher_handoff'))
from live_model_profile import model_profile, cp15_coverage, AUDIT_MODEL_SHA
from ordinary_documents import observe_exports
from si34_diagnostic_coprocessor import observe_warnings, byte_contract

PLAN='si34-standard-diagnostic-provenance-ordinary-plan/1'
RESULT='si34-standard-diagnostic-provenance-ordinary-result/1'
INVOCATION='si34-standard-diagnostic-provenance-ordinary-invocation/1'
REVIEW='si34-standard-diagnostic-provenance-ordinary-review/1'
FILES=('summary.json','trace.jsonl','nand.jsonl','model.log','media.delta','final.snp','final.ppm')
LIMITS={'summary.json':2<<20,'trace.jsonl':64<<20,'nand.jsonl':64<<20,'model.log':8<<20,
        'media.delta':24+1024*(4+135168),'final.snp':32<<20,'final.ppm':230415}
BUDGET=dict(copy_free_MiB=1400,start_free_MiB=1200,running_free_MiB=1050,RSS_MiB=768,
            model_wall_seconds=330,external_wall_seconds=360,instructions=12000000000)
PURPOSES={'upload-diagnostic-pair','navigate-stock','select-diagnostic-launcher','open-diagnostic-launcher',
          'observe','document-action','read-documents'}


def fresh(path):
    p=Path(path).absolute()
    check(p==p.resolve() and not any(q.is_symlink()for q in (p,*p.parents)), 'canonical output required')
    check(not p.exists(),'fresh output required')
    return p


def write_new(path,value):
    p=fresh(path);p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('x')as f:f.write(json.dumps(value,indent=2)+'\n')


def stock_source(parent_path,boot_path):
    refs=[pin(parent_path),pin(boot_path),pin(ROOT/'tools/si34_standard_return_context.py')]
    code='''import json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import si34_standard_return_context as c
ctx=c.context();parent,plan,proof=c.current_stock(ctx,Path(sys.argv[2]),Path(sys.argv[3]))
print(json.dumps(dict(parent=parent,plan=plan,proof=proof,session=c.pin(c.SESSION),
 production_BUILD=ctx[1]['build'],production_revision=ctx[1]['revision'],
 completion=ctx[1]['installation_completion'])))
'''
    env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONNOUSERSITE='1')
    process=subprocess.run([sys.executable,'-c',code,str(ROOT/'tools'),str(parent_path),str(boot_path)],
                           capture_output=True,text=True,timeout=180,env=env)
    check(process.returncode==0,'frozen production stock source rejected: '+process.stderr[-1600:])
    check(refs==[pin(parent_path),pin(boot_path),pin(ROOT/'tools/si34_standard_return_context.py')],
          'stock inputs/helper changed during isolated read')
    value=json.loads(process.stdout)
    check(value['parent']['model_segment_accepted']is True and value['parent']['clean_model_segment']is True,
          'actual accepted stock source required')
    return value


def diagnostic(path):
    before=revision_identity(path);value=admission.verify(path)
    check(value['schema']==admission.SCHEMA and value['original2cd_ordinary_lane_accepts_this_successor_schema']is False and value['diagnostic_only']is True and
          value['ordinary_execution_admission']is False and value['actual_native_NULL_observed']is False and
          value['production_acceptance_inherited']is False, 'explicit separately audited diagnostic revision required')
    check(revision_identity(path)==before,'diagnostic revision or success monitor changed')
    return value


def watches(revision):
    symbols=revision['runtime_delta']['module_contract']['probe_symbols']
    names=('pnmp_archive_allocate','pnmp_original_return_observed','pnmp_before_ledger_release',
           'pnmp_after_ledger_release','pnmp_pressure_allocate','pnmp_terminal')
    return sorted({0x103292e0,0x10329064,*[symbols[n]for n in names]})


def ui_shape(ui,allowed_watches):
    check(type(ui)is dict and set(ui)=={'seconds','keys','watch_pc','stop_before_pc','document_exports','usb_after_us'},
          'exact diagnostic ordinary UI fields required')
    checked_ui({k:ui[k]for k in ('seconds','keys')})
    ws=ui['watch_pc'];check(type(ws)is list and len(ws)==len(set(ws))<=8 and
        all(type(x)is int and x in allowed_watches for x in ws),'only actual diagnostic/native allocation watches')
    stop=ui['stop_before_pc']
    check(stop is None or type(stop)is int and stop in allowed_watches,'only declared native observation stop')
    check(type(ui['usb_after_us'])is int and 0<=ui['usb_after_us']<ui['seconds']*1000000,'bounded native USB time')
    rows=ui['document_exports'];check(type(rows)is list and len(rows)<=4,'bounded document exports')
    from pathlib import PurePosixPath
    seen=set();names=set()
    for row in rows:
        check(type(row)is dict and set(row)in ({'remote','file','max_bytes'},{'remote','file','max_bytes','expected'}),
              'exact document export fields')
        remote,name=row['remote'],row['file']
        check(type(remote)is str and remote.startswith('/') and not remote.startswith('//')and remote.endswith('.tns')and
              len(remote)<=128 and str(PurePosixPath(remote))==remote and '..'not in PurePosixPath(remote).parts and
              '\\'not in remote and '\0'not in remote and remote not in seen,'native document path')
        check(type(name)is str and name.startswith('download-')and name.endswith('.tns')and 14<=len(name)<=96 and
              Path(name).name==name and '\\'not in name and '\0'not in name and name not in names,'document output role')
        check(type(row['max_bytes'])is int and 16<=row['max_bytes']<=4<<20,'document size limit')
        if 'expected'in row:checked(row['expected'])
        seen.add(remote);names.add(name)
    check(stop is None or not rows,'observation stop cannot interrupt GET')


def review_shape(review,parent_pin,frame,revision_pin,phase,allowed):
    check(set(review)=={'schema','parent','frame','revision','reviewer','direct_visual_inspection','purpose',
                       'diagnostic_only','guest_state_modified','UI'},'exact root review fields')
    check(review['schema']==REVIEW and review['parent']==parent_pin and review['frame']==frame and
          review['revision']==revision_pin and review['reviewer']=='root'and review['direct_visual_inspection']is True and
          review['diagnostic_only']is True and review['guest_state_modified']is False and review['purpose']in PURPOSES,
          'actual parent frame/diagnostic review required')
    ui_shape(review['UI'],allowed)
    if phase=='upload':
        check(review['purpose']=='upload-diagnostic-pair'and review['UI']['keys']==[]and
              review['UI']['watch_pc']==[]and review['UI']['stop_before_pc']is None and
              review['UI']['document_exports']==[], 'upload is only two PUT/two GET')
    else:
        check(review['purpose']!='upload-diagnostic-pair','UI cannot replace payload')
        if review['purpose']=='observe':check(review['UI']['keys']==[],'observe is input-free')
        if review['purpose']=='read-documents':check(review['UI']['keys']==[]and review['UI']['document_exports'],
                                                       'read documents is only declared GET')


def argv_for(phase,inputs,out,ui):
    args=[inputs['model']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
          '--snapshot-in',inputs['snapshot']['path'],'--max-guest-us',str(ui['seconds']*1000000),
          '--max-instructions','12000000000','--max-wall-seconds','330','--no-instruction-tail',
          '--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','0',
          '--summary',str(out/'summary.json'),'--trace',str(out/'trace.jsonl'),
          '--frame',str(out/'final.ppm'),'--snapshot-out',str(out/'final.snp')]
    if phase=='upload':
        return args+['--usb-after-us','500000','--send-file',inputs['payload']['path'],'/payload.pncz.tns',
            '--get-file','/payload.pncz.tns',str(out/'readback-payload.pncz.tns'),
            '--send-file',inputs['candidate']['path'],'/si34-live-v2.tns',
            '--get-file','/si34-live-v2.tns',str(out/'readback-v2.tns'),'--stop-after-usb']
    for event in ui['keys']:args+=['--key-at-us',*map(str,event)]
    if ui['watch_pc']:
        args+=['--watch-pc-limit','64']
        for pc in ui['watch_pc']:args+=['--watch-pc',hex(pc)]
    if ui['stop_before_pc']is not None:args+=['--stop-pc',hex(ui['stop_before_pc'])]
    if ui['document_exports']:
        args+=['--usb-after-us',str(ui['usb_after_us']),'--usb-protocol','nnse']
        for row in ui['document_exports']:args+=['--get-file',row['remote'],str(out/row['file'])]
    return args


def environment(inputs,out):
    return dict(PN_HISTORY_SPARSE_FLAGS='1',PN_NAND_READONLY='1',PN_AUDIT_SNAPSHOT_FLASH=str(out/'media.child.raw'),
                PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],PN_NAND_AUDIT=str(out/'nand.jsonl'),
                PN_NAND_AUDIT_MAX_SITES='65536',PN_NAND_DELTA=str(out/'media.delta'),LD_PRELOAD=inputs['fixed_time']['path'])


def output_roles(plan):
    out=Path(plan['run_directory']);roles=dict(LIMITS)
    if plan['phase']=='upload':roles.update({'readback-payload.pncz.tns':0x700000-1,'readback-v2.tns':128<<10})
    for row in plan['UI']['document_exports']:roles[row['file']]=row['max_bytes']
    return {name:dict(path=str(out/name),max_bytes=size)for name,size in roles.items()}


def frame_pin(parent_path):
    path=Path(parent_path).parent/'final.ppm';data=path.read_bytes()
    check(len(data)==230415 and data.startswith(b'P6\n320 240\n255\n'),'complete actual parent frame')
    return pin(path)


def prepare(revision_path,parent_path,review_path,out,phase,boot_path=None):
    check(phase in ('upload','ui'),'only explicit diagnostic upload/UI')
    initial=[pin(revision_path),pin(parent_path),pin(review_path)]
    source=source_tree();revision=diagnostic(revision_path)
    parent=read(parent_path);parent_pin=initial[1];anchor=None
    if phase=='upload':
        check(boot_path is not None,'real production return BOOT required')
        initial.append(pin(boot_path));anchor=stock_source(parent_path,boot_path)
        check(anchor['production_BUILD']==revision['old_BUILD']and anchor['production_revision']==revision['production_revision']and
              anchor['completion']==revision['production_completion'],'diagnostic cannot borrow another installation')
        prior=anchor['plan'];upload=None;ancestry=[]
    else:
        check(boot_path is None,'diagnostic UI cannot borrow production entry')
        proof=completed(parent_path)
        prior=read(checked(parent['plan']))
        check(prior['revision']==initial[0],'mixed diagnostic revision ancestry')
        upload=parent_pin if prior['phase']=='upload'else prior['upload_result']
        first=read(checked(upload));first_plan=read(checked(first['plan']))
        check(first_plan['phase']=='upload'and first_plan['revision']==initial[0]and first['upload_and_GET_accepted']is True,
              'UI requires exact completed diagnostic upload')
        ancestry=prior['UI_ancestry']+[parent_pin]
        check(len(ancestry)<=128 and len({r['path']for r in ancestry})==len(ancestry),'bounded acyclic diagnostic ancestry')
    invocation=read(checked(parent['invocation']));roles={k:invocation['inputs'][k]for k in ('model','boot1','fixed_time')}
    check(roles['model']['sha256']==AUDIT_MODEL_SHA,'exact existing119a model required')
    profile=model_profile(prior['inputs']['model_build'],prior['inputs']['encoding_tests'],
                          prior['inputs']['model_source_comparison'],roles['model'])
    candidate=read(checked(revision['new_BUILD']));artifact=next(x for x in candidate['artifacts']if x['path'].endswith('/launcher-live-vfs-experimental.tns'))
    pair=parent['paired_state'];media=checked(pair['NAND']);checked(pair['snapshot'])
    check(media.stat().st_mode&0o222==0,'parent media must already be readonly')
    inputs=dict(roles,snapshot=pair['snapshot'],candidate=artifact,payload=candidate['paired_payload'],
                model_build=profile['model_build'],encoding_tests=profile['encoding_tests'],
                model_source_comparison=profile['source_comparison'])
    warning_code=byte_contract(candidate,profile)
    review=read(review_path);review_shape(review,parent_pin,frame_pin(parent_path),initial[0],phase,watches(revision))
    ui=review['UI'];out=Path(out).absolute()
    check(out==out.resolve()and not any(p.is_symlink()for p in(out,*out.parents)),'canonical future output')
    for index,row in enumerate(ui['document_exports']):
        if 'expected'in row:inputs['document_expected_'+str(index)]=row['expected']
    value=dict(schema=PLAN,phase=phase,revision=initial[0],parent=parent_pin,parent_pair=pair,
        production_stock_anchor=anchor,production_BOOT=pin(boot_path)if boot_path else None,upload_result=upload,
        UI_ancestry=ancestry,review=initial[2],UI=ui,inputs=inputs,model_transition=profile,source=source,
        warning_byte_contract=warning_code,run_directory=str(out),expected_child=dict(pair['NAND'],path=str(out/'media.child.raw')),
        argv=argv_for(phase,inputs,out,ui),environment=environment(inputs,out),budgets=BUDGET,
        diagnostic_only=True,production_acceptance_inherited=False,guest_executed=False,
        physical_execution_allowed=False,new_installation_allowed=False,guest_state_injection=False)
    value['output_roles']=output_roles(value)
    plan_policy(value,revision)
    final_inputs([*initial,*inputs.values(),pair['NAND']],source)
    return value


def validate_plan(path):
    original=pin(path);value=read(path)
    check(value.get('schema')==PLAN and value['diagnostic_only']is True,'separate diagnostic plan schema required')
    expected=prepare(checked(value['revision']),checked(value['parent']),checked(value['review']),
                     value['run_directory'],value['phase'],checked(value['production_BOOT'])if value['production_BOOT']else None)
    check(exact(value,expected)and pin(path)==original,'diagnostic plan regeneration differs')
    return value


def expected_actions(plan):
    if plan['phase']=='upload':return [('put-file','/payload.pncz.tns'),('get-file','/payload.pncz.tns'),
                                      ('put-file','/si34-live-v2.tns'),('get-file','/si34-live-v2.tns')]
    return [('get-file',row['remote'])for row in plan['UI']['document_exports']]


def summary_check(summary,plan):
    ui=plan['UI'];upload=plan['phase']=='upload';stop=ui['stop_before_pc']
    reason='usb-actions-complete'if upload else 'stop-pc'if stop is not None else 'guest-time-limit'
    check(all(type(summary[k])is int for k in ('product','ram_mib','sram_bytes','unsupported_accesses',
          'halted_exception','machine_resets','instructions','guest_elapsed_ns','os_transfer_progress'))and
          all(type(v)is int for v in summary['fault_state'].values()),'typed actual model counters required')
    check((summary['model'],summary['product'],summary['ram_mib'],summary['sram_bytes'])==('cm-cas',0x110,32,0x20000),
          'CM identity differs')
    check(summary['stop_reason']==reason and summary['unsupported_accesses']==0 and summary['halted_exception']==-1 and
          summary['machine_resets']==0 and summary['fault_state']==dict(address=0,data_status=0,instruction_status=0),
          'unclean diagnostic model segment')
    check(type(summary['instructions'])is int and 0<summary['instructions']<=12000000000 and
          0<summary['guest_elapsed_ns']<=ui['seconds']*1000000000+10000000,'guest instruction/time bounds')
    if reason=='guest-time-limit':check(summary['guest_elapsed_ns']>=ui['seconds']*1000000000,'incomplete guest duration')
    if stop is not None:check(summary['pc']==stop,'observation stop PC differs')
    keys=[dict(requested_ns=t*1000,row=r,col=c,pressed=bool(v),applied=True)for t,r,c,v in ui['keys']]
    check(summary['timed_key_events']==keys and summary['timed_touch_events']==[],'actual ordinary events differ')
    acts=summary['usb_actions'];check([(r['kind'],r['remote'])for r in acts]==expected_actions(plan)and
        all(r['finished']is True and r['progress']==100 for r in acts),'actual USB actions differ or incomplete')
    check(summary['usb_actions_started']is bool(expected_actions(plan))and summary['os_transfer_progress']==-2 and
          summary['usb_descriptors']==[],'unexpected USB/OS transfer operation')
    check(sorted(r['pc']for r in summary['pc_watches'])==sorted(ui['watch_pc']), 'PC watch declarations differ')
    return True


def process_evidence(plan,result):
    """Verify raw files and the final paired bytes; never materializes a child."""
    out=Path(plan['run_directory']);check(not(out/'FAILURE.json').exists(),'failed run remains unaccepted')
    check(type(result['returncode'])is int and result['returncode']==0 and result['forced_stop']is None and result['source_inputs_unchanged']is True and
          result['child_unchanged_during_guest']is True and result['diagnostic_only']is True and
          result['physical_hardware']is False and result['guest_registers_or_PC_changed']is False,'unclean result')
    check(result['elapsed_seconds']<=360 and result['peak_RSS_KiB']<=768*1024 and
          result['owned_group_terminated_and_reaped']is True,'monitor limits/cleanup differ')
    allowed=set(output_roles(plan))|{'media.child.raw','EXECUTION.json','PROCESS-RESULT.json','OBSERVED-PAIR.json','RESULT.json'}
    check(all(p.is_file()and not p.is_symlink()and p.name in allowed for p in out.iterdir()),
          'unexpected output file/directory/symlink')
    pins={}
    for name,spec in output_roles(plan).items():
        p=Path(spec['path']);check(p.is_file()and not p.is_symlink()and p.stat().st_size<=spec['max_bytes'],'bounded output missing: '+name)
        pins[name]=pin(p)
    summary=read(out/'summary.json');check(exact(summary,result['summary']),'summary pin/record differs');summary_check(summary,plan)
    invocation=read(checked(result['invocation']))
    check(invocation==dict(schema=INVOCATION,plan=result['plan'],inputs=plan['inputs'],source=plan['source'],
          argv=plan['argv'],environment=plan['environment'],child_before=plan['expected_child'],
          runner=pin(LANE_ROOT/'tools/execute_si34_diagnostic_ordinary_provenance_r2.py')),'invocation differs')
    source=checked(plan['parent_pair']['NAND']);parent=read(checked(plan['parent']))
    delta=delta_identity(source,out/'media.delta');pair=result['paired_state']
    check(pair==dict(snapshot=pins['final.snp'],NAND=pin(out/'media.child.raw'))and
          delta['source_sha256']==plan['parent_pair']['NAND']['sha256']and delta['final_sha256']==pair['NAND']['sha256'],
          'delta/final media differs')
    rows=read_rows(out/'nand.jsonl');audit=audit_rows(rows,delta,cp15_coverage,False,
                                                  initial_dirty_blocks(plan['inputs']['snapshot']['path']))
    trace=read_rows(out/'trace.jsonl');config=configuration(trace,False,parent['summary'])
    serial=snapshot_pair(pair['snapshot']['path'],source,pair['NAND']['path'],delta,summary,plan['inputs']['boot1']['path'])
    revision=read(checked(plan['revision']));build=read(checked(revision['new_BUILD']))
    warnings=observe_warnings((out/'model.log').read_text(errors='replace'),rows,build,
                              plan['model_transition'],audit['CP15'])
    frame=(out/'final.ppm').read_bytes();check(len(frame)==230415 and frame.startswith(b'P6\n320 240\n255\n'),'incomplete frame')
    from report_si34_native_save import read_watches
    # Actual trace counts and record fields are checked by the existing native reader.
    watch=read_watches(out/'trace.jsonl',summary,{}, {})
    for row in watch['records']:
        check(type(row['step'])is int and 0<=row['step']<summary['instructions']and
              row['pc']in plan['UI']['watch_pc']and row['width']==4 and len(row['registers'])==16 and
              all(type(v)is int and 0<=v<2**32 for v in row['registers']), 'bounded actual ARM observation record')
    readbacks={}
    if plan['phase']=='upload':
        for name,role in [('readback-payload.pncz.tns','payload'),('readback-v2.tns','candidate')]:
            expected=plan['inputs'][role];actual=pins[name]
            check(all(expected[k]==actual[k]for k in ('bytes','sha256')),'ordinary exact GET differs')
            readbacks[role]=dict(expected=expected,actual=actual,exact=True)
    exports=[]
    for index,row in enumerate(plan['UI']['document_exports']):
        exports.append(dict(remote=row['remote'],file=row['file'],max_bytes=row['max_bytes'],
                            expected_input='document_expected_'+str(index)if 'expected'in row else None))
    documents=observe_exports(exports,out,summary['usb_actions'],plan['inputs'])
    check(all(row['accepted']for row in documents),'native document GET differs')
    check(pins=={name:pin(spec['path'])for name,spec in output_roles(plan).items()},'outputs changed during recheck')
    host_receipts={name:pin(out/name)for name in ('EXECUTION.json','PROCESS-RESULT.json','OBSERVED-PAIR.json')}
    check(host_receipts['EXECUTION.json']==result['invocation'],'invocation changed during evidence verification')
    return dict(outputs=pins,host_receipts=host_receipts,delta=delta,audit=audit,coprocessor_warnings=warnings,configuration=config,snapshot=serial,pc_watches=watch,
                readbacks=readbacks,documents=documents)


def completed(path):
    before=pin(path);value=read(path);check(value.get('schema')==RESULT and value['model_segment_accepted']is True and
        value['original_inputs_still_unchanged']is True,'final diagnostic RESULT required')
    plan=read(checked(value['plan']))
    check(plan['schema']==PLAN and Path(path).resolve()==Path(plan['run_directory'])/'RESULT.json',
          'only final RESULT is public')
    check(exact(plan['source'],source_tree())and plan['argv']==argv_for(plan['phase'],plan['inputs'],Path(plan['run_directory']),plan['UI'])and
          plan['environment']==environment(plan['inputs'],Path(plan['run_directory']))and plan['budgets']==BUDGET,
          'completed diagnostic source/command differs')
    revision=diagnostic(checked(plan['revision']))
    plan_policy(plan,revision)
    if plan['phase']=='upload':
        anchor=stock_source(checked(plan['parent']),checked(plan['production_BOOT']))
        check(exact(anchor,plan['production_stock_anchor']), 'original stock anchor changed')
    else:
        verify_ancestry(plan,revision)
        completed(checked(plan['upload_result']))
    proof=process_evidence(plan,value)
    check(exact(value['independent_evidence'],proof)and pin(path)==before,'completed evidence differs')
    for ref in [plan['parent'],plan['review'],*plan['inputs'].values(),plan['parent_pair']['NAND']]:checked(ref)
    check(value['upload_and_GET_accepted']==(plan['phase']=='upload'),'upload phase result differs')
    check(exact(plan['source'],source_tree())and pin(path)==before,
          'completed source/result changed during final verification')
    return proof


def plan_policy(plan,revision):
    expected={'schema','phase','revision','parent','parent_pair','production_stock_anchor','production_BOOT',
              'upload_result','UI_ancestry','review','UI','inputs','model_transition','source','run_directory',
              'warning_byte_contract','expected_child','argv','environment','budgets','diagnostic_only','production_acceptance_inherited',
              'guest_executed','physical_execution_allowed','new_installation_allowed','guest_state_injection','output_roles'}
    check(set(plan)==expected and plan['schema']==PLAN and plan['phase']in('upload','ui'),'exact independent plan fields')
    check(plan['diagnostic_only']is True and all(plan[k]is False for k in ('production_acceptance_inherited',
          'guest_executed','physical_execution_allowed','new_installation_allowed','guest_state_injection')), 'diagnostic scope changed')
    parent=read(checked(plan['parent']));check(parent['paired_state']==plan['parent_pair'],'parent pair differs')
    out=Path(plan['run_directory']);check(out.is_absolute()and out==out.resolve()and
        not any(p.is_symlink()for p in(out,*out.parents)), 'run directory differs')
    check(plan['expected_child']==dict(plan['parent_pair']['NAND'],path=str(out/'media.child.raw'))and
          plan['inputs']['snapshot']==plan['parent_pair']['snapshot'],'child/snapshot role differs')
    inv=read(checked(parent['invocation']));inputs=plan['inputs']
    check(all(inputs[k]==inv['inputs'][k]for k in ('model','boot1','fixed_time'))and
          inputs['model']['sha256']==AUDIT_MODEL_SHA,'existing model/Boot1/time changed')
    profile=model_profile(inputs['model_build'],inputs['encoding_tests'],inputs['model_source_comparison'],inputs['model'])
    check(exact(profile,plan['model_transition']),'model source/profile proof differs')
    build=read(checked(revision['new_BUILD']))
    check(exact(plan['warning_byte_contract'],byte_contract(build,profile)),'actual Launcher/model CP15 byte proof differs')
    expected_candidate=next(x for x in build['artifacts']if x['path'].endswith('/launcher-live-vfs-experimental.tns'))
    check(inputs['payload']==build['paired_payload']and inputs['candidate']==expected_candidate,'BUILD payload/Launcher differs')
    roles={'model','boot1','fixed_time','snapshot','candidate','payload','model_build','encoding_tests','model_source_comparison'}
    for index,row in enumerate(plan['UI']['document_exports']):
        if 'expected'in row:
            name='document_expected_'+str(index);roles.add(name);check(inputs[name]==row['expected'],'expected export differs')
    check(set(inputs)==roles,'unexpected input role')
    for ref in inputs.values():checked(ref)
    review=read(checked(plan['review']))
    review_shape(review,plan['parent'],frame_pin(plan['parent']['path']),plan['revision'],plan['phase'],watches(revision))
    check(exact(review['UI'],plan['UI'])and plan['argv']==argv_for(plan['phase'],inputs,out,plan['UI'])and
          plan['environment']==environment(inputs,out)and plan['budgets']==BUDGET and
          plan['output_roles']==output_roles(plan),'UI/argv/environment/budget/output differs')
    if plan['phase']=='upload':
        check(plan['production_BOOT']is not None and plan['production_stock_anchor']is not None and
              plan['upload_result']is None and plan['UI_ancestry']==[], 'fresh diagnostic upload ancestry')
        a=plan['production_stock_anchor']
        check(a['production_BUILD']==revision['old_BUILD']and a['production_revision']==revision['production_revision']and
              a['completion']==revision['production_completion'],'production installation association differs')
    else:check(plan['production_BOOT']is None and plan['production_stock_anchor']is None and
               plan['upload_result']is not None,'UI cannot splice a stock anchor')


def verify_ancestry(plan,revision):
    """All historical metadata links; current and first upload full evidence separately."""
    refs=plan['UI_ancestry']
    check(type(refs)is list and 1<=len(refs)<=128 and refs[0]==plan['upload_result']and
          refs[-1]==plan['parent']and len({r['path']for r in refs})==len(refs),'exact bounded UI ancestry')
    previous=None
    for index,ref in enumerate(refs):
        result=read(checked(ref));prior=read(checked(result['plan']))
        check(result['schema']==RESULT and result['model_segment_accepted']is True and
              result['original_inputs_still_unchanged']is True and prior['revision']==plan['revision']and
              prior['source']==plan['source']and prior['UI_ancestry']==refs[:index]and
              Path(ref['path'])==Path(prior['run_directory'])/'RESULT.json','diagnostic historical metadata link differs')
        check(prior['phase']==('upload'if index==0 else'ui')and
              (index==0 or prior['parent']==previous and prior['upload_result']==refs[0]),'diagnostic ancestry order differs')
        # Bind every original root frame review without rerunning old guests or
        # silently requiring all historical raw caches to remain online.
        review=read(checked(prior['review']))
        review_shape(review,prior['parent'],frame_pin(prior['parent']['path']),prior['revision'],prior['phase'],watches(revision))
        check(exact(review['UI'],prior['UI']),'historical reviewed UI differs')
        previous=ref
