"""Separate current-r6 committed-media cold/control and ordinary UI contracts.

No r5 failed-parent constants, legacy schema rewriting or first-log-cut shortcut.
Execution is implemented separately and is never triggered by these readers.
"""
import importlib
import json
from pathlib import Path
import struct

from standard_cold_installation import (check, pin, checked, read, same_content,
    installation, ordinary_source, native_inventory, MEDIA_BYTES, MODEL_SHA, MANAGED)
from standard_cold_evidence import (delta_identity, audit_rows, read_rows, snapshot_pair,initial_dirty_blocks)

PLAN_SCHEMA = 'si34-standard-cold-control-plan/1'
RESULT_SCHEMA = 'si34-standard-cold-control-result/1'
ANCHOR_SCHEMA = 'si34-standard-cold-installed-anchor/1'
UI_PLAN_SCHEMA = 'si34-standard-cold-relaunch-plan/1'
UI_RESULT_SCHEMA = 'si34-standard-cold-relaunch-result/1'
SOURCE_FILES = ('standard_cold_installation.py','standard_cold_evidence.py',
                'standard_cold_control.py','execute_standard_cold_control.py')
OUTPUT_LIMITS = {'model.log':8 << 20, 'summary.json':2 << 20, 'trace.jsonl':64 << 20,
                 'nand.jsonl':64 << 20, 'final.snp':32 << 20,
                 'media.delta':24+1024*(4+135168), 'final.ppm':230415}
BANNERS = ['Boot Loader Stage 1 (3.00.99)','Boot Loader Stage 2 (3.10.16)',
           'System build date: Aug 14 2011, 10:56:18']


def sources():
    root = Path(__file__).resolve().parent
    return [pin(root/name, 1 << 20) for name in SOURCE_FILES]


def write_new(path, value):
    path = Path(path)
    check(not path.exists() and not path.is_symlink(), 'receipt already exists')
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')


def source_again(record):
    check(record['purpose'] == 'ordinary-committed-control' and record['log_interruption'] is False and
          record['first_format_cut_qualified'] is False, 'first-format cut is not admitted')
    actual, rows = ordinary_source(checked(record['installation']['session'], 2 << 20),
        checked(record['parent'], 2 << 20), checked(record['before_inventory'], 2 << 20), record['purpose'])
    check(actual == record, 'committed source no longer matches original evidence')
    return rows


def environment(roles, child, out):
    return dict(PN_HISTORY_SPARSE_FLAGS='1', PN_NAND_READONLY='1',
        PN_AUDIT_SNAPSHOT_FLASH=str(child), PN_AUDIT_SNAPSHOT_BOOT1=roles['boot1']['path'],
        PN_NAND_AUDIT=str(out/'nand.jsonl'), PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(out/'media.delta'), LD_PRELOAD=roles['fixed_time']['path'])


def cold_argv(roles, child, out):
    return [roles['model']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--boot1',roles['boot1']['path'],'--flash',str(child),'--entry','0',
        '--max-guest-us','60000000','--max-instructions','8000000000','--max-wall-seconds','330',
        '--no-instruction-tail','--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','0',
        '--watch-pc-limit','1','--watch-pc','0x0','--watch-pc','0x11800000','--watch-pc','0x10000000',
        '--summary',str(out/'summary.json'),'--trace',str(out/'trace.jsonl'),
        '--frame',str(out/'final.ppm'),'--snapshot-out',str(out/'final.snp')]


def prepare_cold(source, out):
    source_again(source)
    out = Path(out).absolute(); child = out/'media.child.raw'
    check(not out.exists() and out == out.resolve() and not any(p.is_symlink() for p in (out,*out.parents)),
          'new canonical output directory required')
    return dict(schema=PLAN_SCHEMA, source=source, inputs=source['roles'], run_directory=str(out),
        expected_child=dict(source['source_media'], path=str(child)), argv=cold_argv(source['roles'],child,out),
        environment=environment(source['roles'],child,out), source_pins=sources(),
        kind='fresh-Boot1', snapshot_input=None, raw_payload_input=None, ordinary_input_events=[],
        CPU_RAM_controller_from_source=False, log_interruption=False, first_format_cut_qualified=False,
        guest_executed=False, physical_execution_allowed=False,
        budgets=dict(initial_free_MiB=2200, minimum_free_MiB=1050, RSS_MiB=768,
                     external_wall_seconds=360, guest_us=60000000, instructions=8000000000))


def cold_shape(plan):
    check(plan['schema'] == PLAN_SCHEMA and plan['kind'] == 'fresh-Boot1' and
          plan['snapshot_input'] is None and plan['raw_payload_input'] is None and
          plan['ordinary_input_events'] == [] and plan['CPU_RAM_controller_from_source'] is False and
          plan['log_interruption'] is False and plan['first_format_cut_qualified'] is False and
          plan['guest_executed'] is False and plan['physical_execution_allowed'] is False,
          'not a separate committed-media cold control')
    out = Path(plan['run_directory']); child = out/'media.child.raw'; roles = plan['source']['roles']
    check(plan['source']['schema'] == 'si34-standard-committed-control-source/1' and
          plan['source']['purpose'] == 'ordinary-committed-control' and
          plan['source']['log_interruption'] is False and plan['source']['first_format_cut_qualified'] is False,
          'future first-prefill cut cannot use the control lane')
    check(set(roles) == {'model','boot1','fixed_time'} and plan['inputs'] == roles and roles['model']['sha256'] == MODEL_SHA,
          'cold model/input roles differ')
    check(plan['expected_child'] == dict(plan['source']['source_media'],path=str(child)) and
          plan['argv'] == cold_argv(roles,child,out) and plan['environment'] == environment(roles,child,out),
          'cold command/input/environment differs')
    check(plan['budgets'] == dict(initial_free_MiB=2200,minimum_free_MiB=1050,RSS_MiB=768,
        external_wall_seconds=360,guest_us=60000000,instructions=8000000000), 'cold resource bounds changed')
    check(plan['source_pins'] == sources(), 'cold readers/executor changed')


def summary_clean(summary, guest_us, cold, ui=None):
    check((summary['model'],summary['product'],summary['ram_mib'],summary['sram_bytes']) ==
          ('cm-cas',0x110,32,0x20000), 'wrong CM identity')
    check(summary['stop_reason'] == 'guest-time-limit' and summary['unsupported_accesses'] == 0 and
          summary['halted_exception'] == -1 and summary['machine_resets'] == 0 and
          summary['fault_state'] == dict(address=0,data_status=0,instruction_status=0), 'unclean segment')
    check(0 < summary['instructions'] <= (8000000000 if cold else 12000000000) and
          guest_us*1000 <= summary['guest_elapsed_ns'] <= guest_us*1000+10000000,
          'time/instruction bounds')
    check(not summary['usb_actions'] and summary['usb_actions_started'] is False and
          summary['os_transfer_progress'] == -2 and not summary['usb_descriptors'], 'unexpected USB/OS operation')
    if cold:
        check(not summary['timed_key_events'] and not summary['timed_touch_events'], 'cold input event')
        check(all(any(row['pc'] == pc and row['hits'] > 0 for row in summary['pc_watches'])
                  for pc in (0,0x11800000,0x10000000)), 'original boot entry not observed')
    else:
        expected = [dict(requested_ns=t*1000,row=r,col=c,pressed=bool(v),applied=True) for t,r,c,v in ui['keys']]
        check(summary['timed_key_events'] == expected and not summary['timed_touch_events'] and
              not summary['pc_watches'], 'ordinary UI events differ')


def configuration(rows, cold, parent_summary=None):
    configs = [r for r in rows if r['kind'] == 'configuration']
    forbidden = {'bad-access','exception-fault','injected-pc-redirection','si34-phase','memory-sample','observed-sample'}
    check(len(configs) == 1 and not any(r['kind'] in forbidden for r in rows), 'unexpected trace action/fault')
    config = configs[0]
    check((config['model'],config['product'],config['features'],config['asic_user_flags'],config['ram_mib'],
           config['nand_bytes'],config['bootrom_supplied'],config['nand_supplied']) ==
          ('cm-cas',0x110,5,3,32,MEDIA_BYTES,True,True), 'actual trace configuration differs')
    expected_entry = 0 if cold else parent_summary['pc'] | (1 if parent_summary['cpsr'] & 0x20 else 0)
    check(config['entry'] == expected_entry and config['initial_state'] == ('synthetic-reset' if cold else 'snapshot'),
          'cold/resume source kind differs')
    return config


def boot_entry_trace(rows, summary, boot1):
    selected=[r for r in rows if r['kind'] == 'pc-watch']
    check([r['pc'] for r in selected] == [0,0x11800000,0x10000000] and
          selected[0]['step'] < selected[1]['step'] < selected[2]['step'],
          'actual Boot1/Boot2/stock watch records missing or extra')
    for pc in (0,0x11800000,0x10000000):
        row=next(r for r in selected if r['pc'] == pc)
        counter=next(r for r in summary['pc_watches'] if r['pc'] == pc)
        check(row['hit'] == 1 and counter['records'] == 1 and counter['hits'] >= 1 and
              row['width'] == 4 and 0 <= row['step'] < summary['instructions'], 'boot watch accounting differs')
    first=next(r for r in selected if r['pc'] == 0)
    with checked(boot1,524288).open('rb') as stream:opcode=struct.unpack('<I',stream.read(4))[0]
    check(first['step'] == 0 and first['registers'] == [0]*16 and first['cpsr'] == 0xd3 and
          first['control'] == 0x50078 and first['ttbr'] == 0 and first['opcode'] == opcode,
          'actual first Boot1 instruction/reset CPU fields differ')
    return dict(first_Boot1_instruction_observed=True, initial_reset_CPU_fields_observed=True,
        initial_SDRAM_full_dump_performed=False, Boot2_and_stock_entry_records=selected[1:])


def episode(plan_path, result_path, parent_summary=None):
    """Internal byte verifier, including the not-yet-published OBSERVED-PAIR.

    Public Home/UI admission must call final_episode instead.
    """
    plan_ref=pin(plan_path,2 << 20); result_ref=pin(result_path,2 << 20)
    plan = read(plan_path); result = read(result_path)
    cold = plan['schema'] == PLAN_SCHEMA
    if cold:
        cold_shape(plan)
    else:
        ui_shape(plan)
    check(result['schema'] == (RESULT_SCHEMA if cold else UI_RESULT_SCHEMA) and
          result['plan'] == pin(plan_path, 2 << 20) and result['returncode'] == 0 and result['forced_stop'] is None and
          result['source_inputs_unchanged'] is True and result['child_unchanged_during_guest'] is True and
          result['log_interruption'] is False and result['physical_hardware'] is False,
          'execution receipt is not a clean control')
    invocation = read(checked(result['invocation'],2 << 20))
    check(invocation['schema'] == 'si34-standard-cold-invocation/1' and invocation['plan'] == result['plan'] and
          invocation['argv'] == plan['argv'] and invocation['environment'] == plan['environment'] and
          invocation['source_pins'] == plan['source_pins'] and invocation['inputs'] == plan['inputs'] and
          invocation['child_before'] == plan['expected_child'] and invocation['runner'] == sources()[-1],
          'actual invocation differs')
    out = Path(plan['run_directory']); pair = result['paired_state']
    check(not (out/'FAILURE.json').exists(), 'retained failed execution cannot be admitted')
    for name,limit in OUTPUT_LIMITS.items():
        check((out/name).is_file() and (out/name).stat().st_size <= limit, 'bounded output missing or oversized: '+name)
    outputs = {name:pin(out/name,limit) for name,limit in OUTPUT_LIMITS.items()}
    check(pair['snapshot'] == pin(out/'final.snp',32 << 20) and pair['NAND'] == pin(out/'media.child.raw'),
          'result pair does not name actual outputs')
    summary = read(out/'summary.json'); check(summary == result['summary'], 'summary receipt differs')
    summary_clean(summary, plan['budgets']['guest_us'], cold, plan.get('UI'))
    before_media = plan['source']['source_media'] if cold else plan['parent_pair']['NAND']
    checked(before_media)
    delta = delta_identity(before_media['path'], out/'media.delta')
    check(delta['source_sha256'] == before_media['sha256'] and delta['final_sha256'] == pair['NAND']['sha256'],
          'source/delta/final media identity differs')
    profile = importlib.import_module('live_model_profile')
    audit = audit_rows(read_rows(out/'nand.jsonl'),delta,profile.cp15_coverage,cold,
        () if cold else initial_dirty_blocks(plan['inputs']['snapshot']['path']))
    trace=read_rows(out/'trace.jsonl')
    config = configuration(trace,cold,parent_summary)
    boot=boot_entry_trace(trace,summary,plan['inputs']['boot1']) if cold else None
    serialized = snapshot_pair(pair['snapshot']['path'], before_media['path'], pair['NAND']['path'],delta,summary,
                               plan['inputs']['boot1']['path'])
    log = (out/'model.log').read_text(errors='replace')
    check('Unknown coprocessor instruction' not in log, 'unknown coprocessor instruction')
    if cold:
        check(all(x in log for x in BANNERS), 'original Boot1/Boot2/stock banners missing')
    frame = pin(out/'final.ppm',300000)
    data = Path(frame['path']).read_bytes()
    check(data.startswith(b'P6\n320 240\n255\n') and len(data) == 230415, 'final frame incomplete')
    check(outputs == {name:pin(out/name,limit) for name,limit in OUTPUT_LIMITS.items()} and
          plan_ref == pin(plan_path,2 << 20) and result_ref == pin(result_path,2 << 20),
          'execution evidence changed during verification')
    return dict(result=result_ref, plan=plan_ref, paired_state=pair, outputs=outputs,
        configuration=config, boot_entry=boot, audit=audit, snapshot=serialized, delta=delta, frame=frame,
        independently_recomputed=True, log_interruption=False, whole_system_acceptance=False)


def storage_proof(proof):
    return {k:v for k,v in proof.items() if k not in ('result','paired_state','plan')}


def final_episode(plan_path, result_path, parent_summary=None):
    """Public admission requires the final receipt and its exact stored proof."""
    plan_ref=pin(plan_path,2 << 20); result_ref=pin(result_path,2 << 20)
    plan=read(plan_path); result=read(result_path)
    check(Path(result_path).absolute() == Path(plan['run_directory'])/'RESULT.json' and
          result.get('model_segment_accepted') is True and
          result.get('original_inputs_still_unchanged') is True,
          'final accepted RESULT required; process/observed receipts are internal')
    proof=episode(plan_path,result_path,parent_summary)
    check(plan_ref == proof['plan'] and result_ref == proof['result'] and
          result.get('independent_storage_checks') == storage_proof(proof),
          'final stored independent evidence differs from recomputed bytes')
    return proof


def home_anchor(plan_path, result_path, inventory_path, review_path):
    plan = read(plan_path); cold_shape(plan)
    before_rows = source_again(plan['source'])
    proof = final_episode(plan_path,result_path)
    identity = plan['source']['installation']
    after_rows, native = native_inventory(inventory_path,proof['paired_state']['NAND'],identity,
                                         identity['frozen_tool_tree']['root'])
    check(after_rows == before_rows, 'cold control changed outer entries/file bytes; retain failure for review')
    original = importlib.import_module('ordinary_container')
    vfs = importlib.import_module('read_stock_vfs')
    result = read(result_path); build = read(checked(identity['build'],1 << 20))
    code = original.stock_endpoint(result,build)
    raw = checked(code['original_source'],16 << 20).read_bytes()
    ram, layout = vfs.read_ram(proof['paired_state']['snapshot']['path'],result['summary'])
    fields = vfs.inspect(vfs.Memory(ram,result['summary']['ttbr']),raw)
    check(any(x['letter_index'] == 0 for x in fields['mounted_volumes']) and fields['REL_drives'],
          'stock outer volume is not mounted')
    review = read(review_path)
    check(review == dict(schema='si34-standard-cold-Home-review/1',result=proof['result'],frame=proof['frame'],
        reviewer='root',direct_visual_inspection=True,original_stock_Home_visible=True,
        no_error_or_transfer_dialog=True,guest_state_modified=False), 'exact root Home frame review required')
    return dict(schema=ANCHOR_SCHEMA,source=plan['source'],cold=proof,after_inventory=pin(inventory_path,2 << 20),
        native_inventory=native,all_outer_entries_and_file_bytes_unchanged=True,
        original_stock_code=code,stock_VFS=fields,snapshot_layout=layout,visual_review=pin(review_path,1 << 20),
        allowed_target=MANAGED['candidate'],allows_only_existing_r6_Launcher_UI=True,
        current_file_UUID_or_LOGFS_parsed=False,exclusive_owner_or_lease_granted=False,
        new_installation_allowed=False,log_interruption=False,first_format_cut_qualified=False,
        physical_execution_allowed=False,whole_system_acceptance=False)


def validate_anchor(path):
    value = read(path); check(value['schema'] == ANCHOR_SCHEMA, 'new explicit cold anchor required')
    cold = value['cold']
    actual = home_anchor(checked(cold['plan'],2 << 20),checked(cold['result'],2 << 20),
        checked(value['after_inventory'],2 << 20),checked(value['visual_review'],1 << 20))
    check(value == actual, 'cold anchor no longer matches independent evidence')
    return value


def ui_argv(inputs, out, ui):
    argv = [inputs['model']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--snapshot-in',inputs['snapshot']['path'],'--max-guest-us',str(ui['seconds']*1000000),
        '--max-instructions','12000000000','--max-wall-seconds','330','--no-instruction-tail',
        '--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','0',
        '--summary',str(out/'summary.json'),'--trace',str(out/'trace.jsonl'),
        '--frame',str(out/'final.ppm'),'--snapshot-out',str(out/'final.snp')]
    for event in ui['keys']:
        argv += ['--key-at-us',*map(str,event)]
    return argv


def checked_ui(ui):
    check(set(ui) == {'seconds','keys'} and type(ui['seconds']) is int and 1 <= ui['seconds'] <= 90 and
          isinstance(ui['keys'],list) and len(ui['keys']) <= 32, 'bounded ordinary keys only')
    last = -1; down = set()
    for event in ui['keys']:
        check(isinstance(event,list) and len(event) == 4 and all(type(x) is int for x in event), 'key encoding')
        t,row,col,value = event
        check(last <= t < ui['seconds']*1000000 and t >= 0 and 0 <= row < 8 and 0 <= col < 16 and value in (0,1),
              'key timing/range')
        key=(row,col)
        check((key not in down) if value else (key in down), 'unbalanced key transition')
        if value:down.add(key)
        else:down.remove(key)
        last=t
    check(not down,'keys must be released within the segment')


def ui_shape(plan):
    check(plan['schema'] == UI_PLAN_SCHEMA and plan['guest_executed'] is False and
          plan['physical_execution_allowed'] is False and plan['log_interruption'] is False and
          plan['new_installation_allowed'] is False, 'ordinary cold UI scope')
    checked_ui(plan['UI'])
    out=Path(plan['run_directory']); child=out/'media.child.raw'; inputs=plan['inputs']
    roles={k:inputs[k] for k in ('model','boot1','fixed_time')}
    check(set(inputs) == {'model','boot1','fixed_time','snapshot'} and
          inputs['model']['sha256'] == MODEL_SHA and inputs['snapshot'] == plan['parent_pair']['snapshot'] and
          plan['expected_child'] == dict(plan['parent_pair']['NAND'],path=str(child)) and
          plan['argv'] == ui_argv(inputs,out,plan['UI']) and plan['environment'] == environment(roles,child,out),
          'UI command/parent/input changed')
    check(plan['source_pins'] == sources() and plan['budgets'] == dict(initial_free_MiB=2200,
        minimum_free_MiB=1050,RSS_MiB=768,external_wall_seconds=360,
        guest_us=plan['UI']['seconds']*1000000,instructions=12000000000), 'UI sources/bounds differ')


def review_ui(review, parent_pin, anchor_pin, frame):
    purposes={'stock-browse':'stock-home','stock-select':'stock-file-browser',
              'open-launcher':'stock-exact-r6-launcher-selected','observe':'observe-exact-r6-result'}
    check(set(review) == {'schema','parent_result','anchor','frame','reviewer','direct_visual_inspection',
                         'purpose','state','target_native_path','guest_state_modified','UI'}, 'UI review fields')
    checked_ui(review['UI'])
    check(review['schema'] == 'si34-standard-cold-UI-review/1' and review['parent_result'] == parent_pin and
          review['anchor'] == anchor_pin and review['frame'] == frame and
          review['reviewer'] == 'root' and review['direct_visual_inspection'] is True and
          review['purpose'] in purposes and review['state'] == purposes[review['purpose']] and
          review['target_native_path'] == MANAGED['candidate'] and review['guest_state_modified'] is False,
          'root actual-parent frame/UI binding differs')
    check(review['purpose'] != 'observe' or review['UI']['keys'] == [], 'observe has no inputs')


def prepare_ui(anchor_path, parent_path, review_path, out):
    anchor=validate_anchor(anchor_path); parent=read(parent_path); parent_pin=pin(parent_path,2 << 20)
    if parent_pin == anchor['cold']['result']:
        parent_proof=anchor['cold']
    else:
        check(parent['schema'] == UI_RESULT_SCHEMA, 'UI parent is not in the new cold lane')
        parent_plan=read(checked(parent['plan'],2 << 20))
        check(parent_plan['anchor'] == pin(anchor_path,2 << 20), 'UI parent belongs to another cold anchor')
        # Recursion is validated by validate_ui_plan, with a fixed depth bound.
        _validate_ui_chain(parent_plan,pin(anchor_path,2 << 20),anchor,depth=1)
        prior=read(checked(parent_plan['parent_result'],2 << 20))
        parent_proof=final_episode(Path(parent['plan']['path']),parent_path,prior['summary'])
    review=read(review_path); ui=review['UI']
    review_ui(review,parent_pin,pin(anchor_path,2 << 20),parent_proof['frame'])
    out=Path(out).absolute(); roles=anchor['source']['roles']; pair=parent_proof['paired_state']
    check(not out.exists() and out == out.resolve() and not any(p.is_symlink() for p in (out,*out.parents)),
          'new canonical UI output required')
    inputs=dict(roles,snapshot=pair['snapshot'])
    plan=dict(schema=UI_PLAN_SCHEMA,anchor=pin(anchor_path,2 << 20),parent_result=parent_pin,parent_pair=pair,
        review=pin(review_path,1 << 20),UI=ui,inputs=inputs,run_directory=str(out),source_pins=sources(),
        expected_child=dict(pair['NAND'],path=str(out/'media.child.raw')),argv=ui_argv(inputs,out,ui),
        environment=environment(roles,out/'media.child.raw',out),guest_executed=False,
        physical_execution_allowed=False,new_installation_allowed=False,log_interruption=False,
        budgets=dict(initial_free_MiB=2200,minimum_free_MiB=1050,RSS_MiB=768,
            external_wall_seconds=360,guest_us=ui['seconds']*1000000,instructions=12000000000))
    ui_shape(plan)
    return plan


def validate_ui_plan(plan,depth=0):
    anchor_ref=plan['anchor']
    anchor=validate_anchor(checked(anchor_ref,2 << 20))
    parent=_validate_ui_chain(plan,anchor_ref,anchor,depth)
    return anchor,parent


def _validate_ui_chain(plan,anchor_ref,anchor,depth):
    check(depth < 8,'ordinary cold UI ancestry exceeds explicit bound')
    ui_shape(plan)
    check(plan['anchor']==anchor_ref,'mixed cold ancestry')
    # The exact cold anchor is fully revalidated once per traversal, then held
    # by this private recursion. Every intermediate plan/result/pair is still
    # re-read and independently checked; no old accepted boolean is inherited.
    ui_input_binding(plan,anchor)
    parent=read(checked(plan['parent_result'],2 << 20))
    if plan['parent_result'] != anchor['cold']['result']:
        check(parent['schema'] == UI_RESULT_SCHEMA,'foreign UI parent')
        previous=read(checked(parent['plan'],2 << 20));check(previous['anchor']==plan['anchor'],'mixed cold ancestry')
        _validate_ui_chain(previous,anchor_ref,anchor,depth+1)
        ancestor=read(checked(previous['parent_result'],2 << 20))
        proof=final_episode(Path(parent['plan']['path']),Path(plan['parent_result']['path']),ancestor['summary'])
    else:
        proof=anchor['cold']
    check(plan['parent_pair'] == proof['paired_state'],'UI pair differs')
    review=read(checked(plan['review'],1 << 20))
    review_ui(review,plan['parent_result'],plan['anchor'],proof['frame'])
    check(review['parent_result']==plan['parent_result'] and review['anchor']==plan['anchor'] and
          review['frame']==proof['frame'] and review['UI']==plan['UI'],'UI review differs')
    return parent


def ui_input_binding(plan, anchor):
    check({k:plan['inputs'][k] for k in ('model','boot1','fixed_time')} == anchor['source']['roles'],
          'ordinary UI changed exact cold model, Boot1 or time preload')
