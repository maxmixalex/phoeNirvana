#!/usr/bin/env python3
"""CPU-only reset before the next instruction of a real Save descriptor boundary.

Restore the exact captured NAND from its verified delta, resume the matching
instruction-boundary snapshot, and invoke the existing cpu_reset() observer at
step zero. No Save instruction executes before reset. This is a paused/resumed
model experiment, not a physical RESET or committed-NAND-only cold process.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import struct
from types import SimpleNamespace

from audit_si34_power_paths import STOCK31
from si34_reset_analyze import analyze, ram_observation
from si34_reset_compact import digest, reconstructed, PAGE, PAGES, LOG
from si34_reset_integrated_baseline import source_record
from si34_reset_inventory_compare import stock_code
from si34_reset_run import plan, execute, pin
from si34_reset_save_cut import transaction_state
from validate_si34_usb_cable_model import check, exact
from verify_si2_runtime_state import Snapshot


def without_CPU(left, right):
    """Compare the whole serialization except the explicitly reset ARM/events."""
    layouts=[]
    for path in (left,right):
        s=Snapshot(path,dict(nand=4232,arm=204,cpu_events=4));s.finish();layouts.append(s.layout)
    check(layouts[0]['cpu_offset']==layouts[1]['cpu_offset'] and
          layouts[0]['decompressed_bytes']==layouts[1]['decompressed_bytes'], 'CPU reset snapshot geometry differs')
    lo=layouts[0]['cpu_offset'];hi=lo+204+4;count=0;different=0;first=[];hashes=[hashlib.sha256(),hashlib.sha256()]
    with gzip.open(left,'rb')as a,gzip.open(right,'rb')as b:
        while True:
            chunks=[a.read(65536),b.read(65536)]
            check(len(chunks[0])==len(chunks[1]),'snapshot size differs')
            if not chunks[0]:break
            start,end=max(lo,count),min(hi,count+len(chunks[0]))
            for side in range(2):
                data=bytearray(chunks[side])
                if start<end:data[start-count:end-count]=bytes(end-start)
                chunks[side]=data;hashes[side].update(data)
            if chunks[0]!=chunks[1]:
                for i,(x,y)in enumerate(zip(*chunks)):
                    if x!=y:
                        different+=1
                        if len(first)<32:first.append(count+i)
            count+=len(chunks[0])
    return dict(compared_serialized_bytes=count,excluded_only_ARM_state_and_CPU_events=dict(offset=lo,bytes=208),
        all_other_serialized_bytes_equal=different==0,differing_bytes=different,first_difference_offsets=first,
        masked_SHA256=[h.hexdigest()for h in hashes],host_pointers_or_device_state_excluded=False)


def reclaim_identical(result, original, out):
    """Preserve exact zero-block deltas before reclaiming three duplicate raws."""
    delta=out/'identical-input.pndelta.gz'
    with delta.open('xb')as f,gzip.GzipFile(filename='',mode='wb',fileobj=f,mtime=0)as z:
        z.write(b'PNDELTA1'+struct.pack('<4I',PAGE,PAGES,LOG,0))
    rows=[]
    for phase in result['phases']:
        if phase['observation']['phase']not in ('initial','before-event','after-cpu-only'):continue
        ref=phase['media'];path=Path(ref['path']);exact(ref)
        check(ref['sha256']==original['sha256'] and ref['bytes']==original['bytes'],'phase NAND differs from input')
        with path.open('rb')as f:
            for block in reconstructed(Path(original['path']),delta):check(f.read(len(block))==block,'phase reconstruction differs')
            check(not f.read(1),'phase trailing data')
        rows.append(dict(original=ref,mode=path.stat().st_mode&0o777,delta=pin(delta)))
    check(len(rows)==3,'CPU reset duplicate-phase set differs')
    receipt=dict(schema='si34-CPU-reset-identical-phase-reclaim/1',input=original,phases=rows,
        all_original_bytes_compared_to_reconstruction=True,unique_snapshots_metadata_and_final_media_retained=True,
        reclaimed_bytes=sum(x['original']['bytes']for x in rows))
    (out/'DUPLICATE-PHASE-RECLAIM.json').write_text(json.dumps(receipt,indent=2)+'\n')
    for row in rows:Path(row['original']['path']).unlink()
    return pin(out/'DUPLICATE-PHASE-RECLAIM.json')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cut','preserved','stock31','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--execute',action='store_true')
    a=p.parse_args();cut=json.loads(a.cut.read_text())
    check(cut['schema']=='si34-reset-save-cut/1' and cut['action']=='power-cycle-model' and
          cut['boundary']=='descriptor_synced_before_replay' and cut['model_action_completed'] and
          cut['input_files_unchanged'],'exact successful descriptor boundary capture required')
    exact(cut['request']);cr=json.loads(Path(cut['request']['path']).read_text())
    exact(cr['control']);control=json.loads(Path(cr['control']['path']).read_text())
    check(control['passed'] and all(control['equality'].values()),'complete original Save control required')
    exact(cr['original_request']);origin=json.loads(Path(cr['original_request']['path']).read_text())
    transition=origin['source_record']
    check(source_record(Path(transition['accepted_source_root']),Path(transition['fresh_build']['path']).parent)==transition,
          'reset model or complete source changed')
    exact(cut['segments'][0]);prior=json.loads(Path(cut['segments'][0]['path']).read_text())
    exact(prior['plan']);pp=json.loads(Path(prior['plan']['path']).read_text())
    check(pp['input_roles']['binary']==transition['to_model'],'captured boundary uses a different model')
    phase=next(x for x in prior['phases']if x['observation']['phase']=='before-event')
    for k in ('metadata','snapshot'):exact(phase[k])
    old=phase['observation']
    check(json.loads(Path(phase['metadata']['path']).read_text())==old and old['snapshot_resume_eligible'] and
          not old['inside_device_handler'] and old['pc']==0x11e03608 and
          phase['snapshot']==cut['interrupted_pair']['snapshot'] and phase['media']==cut['interrupted_pair']['NAND'],
          'boundary is not the exact resumable instruction boundary')
    roles={k:origin['inputs'][k]for k in ('boot1','fixed_time','candidate','payload')}
    roles['stock31']=pin(a.stock31)
    check(roles['stock31']['sha256']==STOCK31,'stock code reference differs')
    for ref in roles.values():exact(ref)
    tree_path=a.preserved/'TREE.json';tree=json.loads(tree_path.read_text())
    verification=json.loads((a.preserved/'VERIFIED.json').read_text())
    check(digest(tree_path)==verification['tree'],'preserved tree differs')
    relative=str(Path(phase['media']['path']).relative_to(tree['source_root']))
    entry=next(x for x in tree['entries']if x['path']==relative)
    check(entry['codec']=='PNDELTA1+gzip-relative-baseline' and
          entry['original']=={k:phase['media'][k]for k in ('bytes','sha256')},'saved boundary delta differs')
    encoded=a.preserved/entry['object']['file'];base=Path(tree['external_baseline']['path'])
    check(digest(encoded)=={k:entry['object'][k]for k in ('bytes','sha256')},'boundary delta object differs')
    check(digest(base)=={k:tree['external_baseline'][k]for k in ('bytes','sha256')},'external base differs')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    request=dict(schema='si34-CPU-reset-descriptor-request/1',original_cut=pin(a.cut),original_request=cr['original_request'],
        original_boundary=phase,original_control=cr['control'],source_record=transition,roles=roles,
        restore=dict(tree=pin(tree_path),verification=pin(a.preserved/'VERIFIED.json'),base=pin(base),delta=pin(encoded),entry=entry),
        action='cpu-only',trigger='step',trigger_value=0,guest_inputs=[],
        paused_and_resumed_instruction_boundary=True,next_original_instruction_executed_before_reset=False,
        cold_process_discarding_RAM=False,physical_hardware=False,physical_RESET_equivalence=False,runner=pin(__file__))
    (out/'REQUEST.json').write_text(json.dumps(request,indent=2)+'\n')
    if not a.execute:
        print(json.dumps(dict(request=pin(out/'REQUEST.json'),guest_executed=False)));return
    check(shutil.disk_usage(out).free>=2200*1024*1024,'2200 MiB capture resource gate')
    restored=out/'boundary-input.raw'
    with restored.open('xb')as f:
        for block in reconstructed(base,encoded):f.write(block)
    check(digest(restored)==entry['original'],'restored complete boundary NAND differs')
    restored.chmod(0o444);restored_pin=pin(restored)
    (out/'RESTORE.json').write_text(json.dumps(dict(schema='si34-exact-boundary-NAND-restore/1',
        original=phase['media'],restored=restored_pin,delta=pin(encoded),base=pin(base),tree=pin(tree_path),
        snapshot_unchanged=phase['snapshot'],all_target_bytes_SHA256_verified=True),indent=2)+'\n')
    args=SimpleNamespace(action='cpu-only',trigger='step',value=0,occurrence=1,
        binary=Path(transition['to_model']['path']),boot1=Path(roles['boot1']['path']),nand=restored,
        fixed_time=Path(roles['fixed_time']['path']),snapshot=Path(phase['snapshot']['path']),payload=None,entry=None,
        guest_us=60000000,max_instructions=4000000000,wall_seconds=180,rss_mib=768,
        watch_pc=[0,0x11800000,0x10000000,0x11e03608],key=[])
    segment=out/'segment';r=execute(plan(args,segment),segment)
    analysis_path=out/'ANALYSIS.json';analysis=analyze(segment,analysis_path)
    phases={x['observation']['phase']:x for x in r['phases']}
    check(set(phases)=={'initial','before-event','after-cpu-only','final'},'unexpected reset phases')
    initial,before,after,final=[phases[k]for k in ('initial','before-event','after-cpu-only','final')]
    io,bo,ao=[x['observation']for x in (initial,before,after)]
    active=transaction_state(before,dict(cr['selected_actual_instruction'],step=0))
    memory=[ram_observation(x['snapshot']['path'])for x in (phase,initial,before,after)]
    all_nonCPU=without_CPU(before['snapshot']['path'],after['snapshot']['path'])
    checks=dict(original_CPU_and_controller_restored=all(io[k]==old[k]for k in
        ('registers','pc','cpsr','control','ttbr','domain','nand_controller')),
        original_all_32MiB_SDRAM_preserved=all(x['SDRAM_sha256']==memory[0]['SDRAM_sha256']for x in memory),
        reset_before_any_guest_instruction=io['instructions']==bo['instructions']==ao['instructions']==0,
        reset_before_any_new_NAND_command=io['nand_mutation_ordinal']==bo['nand_mutation_ordinal']==ao['nand_mutation_ordinal']==0,
        CPU_reset_fields=not any(ao['registers'])and ao['pc']==ao['ttbr']==ao['domain']==0 and
            ao['cpsr']==0xd3 and ao['control']==0x50078,
        controller_preserved=io['nand_controller']==bo['nand_controller']==ao['nand_controller'],
        whole_machine_scheduler_counters_preserved=io['machine_resets']==bo['machine_resets']==ao['machine_resets']==0 and
            io['scheduler_resets']==bo['scheduler_resets']==ao['scheduler_resets']==0,
        all_other_serialized_state_preserved=all_nonCPU['all_other_serialized_bytes_equal'],
        NAND_unchanged_at_reset=all(x['media']['sha256']==restored_pin['sha256']for x in (initial,before,after)))
    watches=(r['summary']or{}).get('pc_watches',[])
    boot=all(any(w['pc']==pc and w['hits']for w in watches)for pc in (0,0x11800000,0x10000000))
    checks['old_descriptor_following_instruction_not_executed']=any(w['pc']==0x11e03608 and w['hits']==0 for w in watches)
    stock=stock_code(out/'REQUEST.json',dict(final_observed_pair=dict(snapshot=final['snapshot']),segments=[pin(segment/'result.json')]),a.stock31.read_bytes())
    Path(final['media']['path']).chmod(0o444)
    result=dict(schema='si34-CPU-reset-descriptor-result/1',request=pin(out/'REQUEST.json'),
        boundary='descriptor_synced_before_replay',action='cpu-only',actual_transaction=active,
        boundary_checks=checks,boundary_contract_passed=all(checks.values()),
        source_boundary_RAM=memory[0],initial_RAM=memory[1],before_RAM=memory[2],after_RAM=memory[3],
        nonCPU_serialized_comparison=all_nonCPU,segment=pin(segment/'result.json'),analysis=pin(analysis_path),
        actual_Boot1_Boot2_stock_entry_reached=boot,actual_original_stock_code_and_banners=stock,
        final_guest_segment_clean=r['normal_guest_segment_clean'],named_action_completed=r['named_action_completed'],
        source_inputs_unchanged=r['inputs_unchanged']and all(pin(x['path'])==x for x in roles.values()),
        final_pair=dict(snapshot=final['snapshot'],NAND=final['media']),
        interrupted_pair=dict(snapshot=phase['snapshot'],NAND=restored_pin),
        paused_and_resumed_boundary=True,new_guest_instructions_before_cpu_reset=bo['instructions'],
        strict_reopen_pending=True,native_files_comparison_pending=True,physical_hardware=False,
        physical_RESET_equivalence=False,whole_system_acceptance=False)
    (out/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
    # Only byte-identical raw duplicates may be reclaimed before a checkpoint.
    if all(checks.values()):reclaim=reclaim_identical(r,restored_pin,out)
    else:reclaim=None
    print(json.dumps(dict(result=pin(out/'RESULT.json'),boundary=result['boundary_contract_passed'],
        boot=boot,clean=result['final_guest_segment_clean'],reclaim=reclaim)))


if __name__=='__main__':main()
