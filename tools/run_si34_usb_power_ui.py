#!/usr/bin/env python3
"""Run the same ordinary Off/On UI on explicitly paired high/low VBUS parents.

The model, candidate and UI timing stay fixed. All observations are passive;
no PM callback, PC, register, RAM or supply flag is supplied by this runner.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import time
from elftools.elf.elffile import ELFFile
from compare_si34_usb_cable_baseline import MIN_FREE, write, cp15_coverage
from run_si2_ui_step import compile_plan
from run_si34_usb_cable_drop import power_observation
from si34_lifecycle_stock import apply_delta
from si34_usb_cable_profile import pin
from validate_si34_usb_cable_model import validate, exact, check
from verify_si2_runtime_state import Snapshot

UI=dict(seconds=18,events=[dict(at=2,keys=['ctrl','home']),dict(at=8,keys=['home']),
    dict(at=10.5,keys=['scratchpad']),dict(at=11.5,text='7*6'),dict(at=12.3,keys=['enter'])],
    frames=[1,4,7,10,14,17],samples=[6,9.5])
WATCHES=[0x10105ef0,0x10105550,0x10105e68,0x10105e10,0x10105ec0,0x10107584,
    0x10107218,0x10104ba8,0x10104b6c,0x10002480,0x10002158,0x10001df8,
    0x100754b0,0x100754c4,0x100024a0,0x10002178,0x10001f5c,0x101059bc,0x10105978,0x10105f40,
    0x10105b0c,0x10105ab0,0x10105a88,0x10105bc0,0x10105cc0,0x10a0ddd0,
    0x10429b58,0x10396060,0x10497174]


def cpu_layout(model):
    with Path(model).open('rb') as f:
        elf=ELFFile(f);check(elf.elfclass==64 and elf['e_machine']=='EM_X86_64','host ABI differs')
        for cu in elf.get_dwarf_info().iter_CUs():
            for die in cu.iter_DIEs():
                a=die.attributes
                if die.tag=='DW_TAG_structure_type' and a.get('DW_AT_name') and a['DW_AT_name'].value==b'arm_state' and 'DW_AT_byte_size'in a:
                    fields={x.attributes['DW_AT_name'].value.decode():x.attributes['DW_AT_data_member_location'].value
                        for x in die.iter_children() if x.tag=='DW_TAG_member'}
                    check(a['DW_AT_byte_size'].value==204 and fields['control']==72 and fields['translation_table_base']==76,'serialized ARM ABI differs')
                    return dict(bytes=204,fields=fields)
    raise ValueError('actual model ELF lacks arm_state ABI')


def state(snapshot,summary,runtime,raw,layout):
    snap=Snapshot(snapshot['path'],{'nand':4232,'arm':204,'cpu_events':4})
    snap.f.seek(snap.layout['cpu_offset']);cpu=snap.exact(204);events=struct.unpack('<I',snap.exact(4))[0]
    fields=layout['fields'];actual=dict(summary)
    actual.update(control=struct.unpack_from('<I',cpu,fields['control'])[0],
        ttbr=struct.unpack_from('<I',cpu,fields['translation_table_base'])[0])
    def read(a,n):
        return b''.join(snap.physical(a+i,min(65536,n-i)) for i in range(0,n,65536))
    def translated(a):
        page=next(p for p in runtime['physical_pages'] if p['va']<=a<p['va']+p['bytes'])
        return page['pa']+a-page['va']
    rs=runtime['service_symbols'];sy=runtime['symbols']
    names='initialized mounted busy fault last_sequence calls reads writes syncs lower_calls lower_completed_sectors allocation_calls allocation_failures heap_live heap_peak heap_blocks heap_blocks_peak locks_live locks_peak diagnostics'.split()
    resident=dict(zip(names,struct.unpack('<20I',read(translated(rs['pnr_stats']),80))))
    physical=list(struct.unpack('<9I',read(translated(rs['pnr_physical31_stats']),36)))
    gateway={n:struct.unpack('<I',read(sy[n],4))[0]for n in ('pnsg_fault','pnsg_busy','pnsg_closed','pnsg_ready','pnsg_calls','pnsg_last_op')}
    immutable=[dict(va=p['va'],pa=p['pa'],bytes=p['bytes'],sha256=hashlib.sha256(read(p['pa'],p['bytes'])).hexdigest())
        for p in runtime['physical_pages'] if p['permissions']=='rx']
    canary=runtime['tail_canary'];canary_ok=read(canary['address'],canary['bytes'])==bytes([canary['value']])*canary['bytes']
    memory_hash=hashlib.sha256(read(0x10000000,32*1024*1024)).hexdigest()
    snap.finish()
    power=power_observation(snapshot,actual,raw) if actual['control']&1 and actual['ttbr']==0xa4004000 else None
    return dict(snapshot=snapshot,actual_CPU=dict(control=actual['control'],ttbr=actual['ttbr'],
        pc=struct.unpack_from('<I',cpu,60)[0],cpu_events=events),power=power,
        resident=resident,physical_stats=physical,gateway=gateway,
        immutable_resident_pages=immutable,tail_canary_ok=canary_ok,DDR_SHA256=memory_hash,
        mutable_DDR_expected_to_change=True,deep_sleep_not_inferred_from_snapshot=True)


def plan(args):
    drop=json.loads(args.drop.read_text());chain=json.loads(args.chain.read_text())
    check(drop['model_segment_clean'] and chain['modeled_native_cable_path_observed'] and
          chain['result']==pin(args.drop),'verified VBUS parent required')
    dropplan=json.loads(Path(drop['plan']['path']).read_text());exact(drop['plan'])
    transition=validate(Path(dropplan['model_transition']['build']['path']),Path(dropplan['model_transition']['tests']['path']))
    check(transition['to_model']==drop['model'],'new model identity differs')
    launcher=json.loads(args.launcher.read_text());runtime_path=Path(launcher['runtime']['path']);exact(launcher['runtime'])
    runtime=json.loads(runtime_path.read_text());source=dropplan['inputs']
    check(launcher['paired_payload']==source['payload'] and source['candidate'] in launcher['artifacts'],
          'runtime/Launcher do not bind the original exact candidate')
    for row in (runtime['elf'],runtime['model_image'],runtime['capsule'],runtime['stock_raw']):exact(row)
    raw=Path(dropplan['raw']['path']).read_bytes();layout=cpu_layout(drop['model']['path'])
    if args.condition=='unplugged':
        snapshot,media=drop['outputs']['final.snp'],drop['outputs']['media.child.raw'];summary=drop['summary'];parent=pin(args.drop)
        check(drop['after_power']['provider_flags']==[0]*6,'not the inspected no-provider parent')
    else:
        old=json.loads(Path(source['parent_result']['path']).read_text());parent=source['parent_result']
        snapshot,media=source['snapshot'],source['NAND'];summary=old['summary']
        check(old['model_segment_accepted'],'high VBUS parent unqualified')
    exact(snapshot);exact(media);before=state(snapshot,summary,runtime,raw,layout)
    level=summary['usb_device']['otg_status']&0x1f00
    check(level==(0x1100 if args.condition=='unplugged' else 0xf00),'parent VBUS level differs')
    inputs=dict(parent=parent,snapshot=snapshot,NAND=media,
        **{k:source[k]for k in ('boot1','fixed_time','candidate','payload')},
        drop_result=pin(args.drop),drop_chain=pin(args.chain),launcher_build=pin(args.launcher),
        runtime=launcher['runtime'],raw=dropplan['raw'])
    for row in inputs.values():exact(row)
    capsule=json.loads(Path(runtime['capsule']['path']).read_text());exact(capsule['initial_elf'])
    with Path(capsule['initial_elf']['path']).open('rb') as f:
        elf=ELFFile(f);symbols={x.name:x['st_value']for x in elf.get_section_by_name('.symtab').iter_symbols()}
    watches=list(dict.fromkeys(WATCHES+[runtime['symbols'][n]for n in ('pnvb_sync','pnsg_shutdown','pnvb_rel_flush_bridge')]+
        [symbols[n]for n in ('pnr_service_entry','pnr_physical31_sync','pnr_physical31_flush_file','pnr_model_transport')]))
    keys=compile_plan(UI);out=args.output.resolve();child=out/'media.child.raw'
    argv=[drop['model']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--snapshot-in',snapshot['path'],'--max-guest-us',str(UI['seconds']*1000000),
        '--max-instructions','2500000000','--max-wall-seconds','120','--no-instruction-tail',
        '--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','120000',
        '--watch-pc-limit','64','--trace',str(out/'trace.jsonl'),'--summary',str(out/'summary.json'),
        '--frame',str(out/'final.ppm'),'--frame-dir',str(out),'--sample-dir',str(out),
        '--snapshot-out',str(out/'final.snp')]
    for e in keys:argv+=['--key-at-us',*map(str,e)]
    for t in UI['frames']:argv+=['--frame-at-us',str(round(t*1000000))]
    for t in UI['samples']:argv+=['--sample-at-us',str(round(t*1000000))]
    for a in watches:argv+=['--watch-pc',hex(a)]
    env=dict(PN_HISTORY_SPARSE_FLAGS='1',PN_NAND_READONLY='1',PN_AUDIT_SNAPSHOT_FLASH=str(child),
        PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],PN_NAND_AUDIT=str(out/'nand.jsonl'),
        PN_NAND_AUDIT_MAX_SITES='65536',PN_NAND_DELTA=str(out/'media.delta'),LD_PRELOAD=inputs['fixed_time']['path'])
    return dict(schema='si34-same-candidate-power-UI-plan/1',condition=args.condition,inputs=inputs,
        model=drop['model'],model_transition=transition,runner=pin(__file__),UI=UI,expanded_keys=keys,
        before=before,CPU_layout_from_actual_ELF=layout,argv=argv,environment=env,output=str(out),
        PC_watches=watches,minimum_copy_free_bytes=MIN_FREE,maximum_RSS_KiB=768*1024,
        minimum_running_free_bytes=1050*1024*1024,maximum_external_wall_seconds=150,
        historical_old1792_comparison_same_candidate=False,matching_control_uses_same_new_model=True,
        guest_state_injection=False,host_USB_actions=False,host_Reset=False,VBUS_input_events=[],
        deep_sleep_qualified=False,physical_hardware=False,guest_executed=False)


def execute(p,path):
    out=Path(p['output']);check(set(out.iterdir())=={path},'only frozen plan may exist')
    check(shutil.disk_usage(out).free>=p['minimum_copy_free_bytes'],'1400 MiB media-copy gate')
    protected=[*p['inputs'].values(),p['model'],p['runner'],pin(path)]
    for x in protected:exact(x)
    child=out/'media.child.raw';source=Path(p['inputs']['NAND']['path'])
    with source.open('rb')as a,child.open('xb')as b:shutil.copyfileobj(a,b,65536)
    child.chmod(0o444);preimage=pin(child)
    check((preimage['bytes'],preimage['sha256'])==(p['inputs']['NAND']['bytes'],p['inputs']['NAND']['sha256']),'copy differs')
    check((source.stat().st_dev,source.stat().st_ino)!=(child.stat().st_dev,child.stat().st_ino),'child aliases parent')
    env={k:v for k,v in os.environ.items()if not k.startswith(('PN_','PNR_'))and k!='LD_PRELOAD'};env.update(p['environment'])
    start=time.monotonic();peak=0;forced=None
    with(out/'model.log').open('xb')as log:
        proc=subprocess.Popen(p['argv'],env=env,stdout=log,stderr=subprocess.STDOUT)
        while proc.poll()is None:
            try:
                rows=Path(f'/proc/{proc.pid}/status').read_text().splitlines();peak=max(peak,next((int(x.split()[1])for x in rows if x.startswith('VmRSS:')),0))
            except FileNotFoundError:pass
            if peak>p['maximum_RSS_KiB']:forced='RSS bound'
            if time.monotonic()-start>p['maximum_external_wall_seconds']:forced='wall bound'
            if shutil.disk_usage(out).free<p['minimum_running_free_bytes']:forced='disk bound'
            if forced:
                proc.terminate()
                try:proc.wait(timeout=3)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
                break
            time.sleep(.1)
        rc=proc.wait()
    s=json.loads((out/'summary.json').read_text())if(out/'summary.json').exists()else None
    audit=[json.loads(x)for x in(out/'nand.jsonl').read_text().splitlines()]if(out/'nand.jsonl').exists()else[]
    coverage=cp15_coverage(audit);pending=None;ordered=True;intents=commits=0
    for e in audit:
        if e['kind']=='mutation-intent':ordered &= pending is None;pending=e;intents+=1
        elif e['kind']=='mutation-committed':ordered &= pending is not None and pending['row']==e['row'];pending=None;commits+=1
    ordered &= pending is None and intents==commits
    unchanged=all(pin(x['path'])==x for x in protected);child_unchanged=pin(child)==preimage
    materialized=None
    if ordered and unchanged and child_unchanged and sum(x['kind']=='delta-export-complete'for x in audit)==1:
        child.chmod(0o600);materialized=apply_delta(child,out/'media.delta');child.chmod(0o444)
    clean=bool(rc==0 and not forced and s and s['stop_reason']=='guest-time-limit'and
        s['guest_elapsed_ns']>=UI['seconds']*1000000000 and not s['unsupported_accesses']and
        not s['machine_resets']and not s['scheduler_resets']and not s['usb_vbus_events']and
        not s['usb_actions']and not s['usb_actions_started']and not s['timed_touch_events']and
        len(s['timed_key_events'])==len(p['expanded_keys'])and all(x['applied']for x in s['timed_key_events'])and
        all(s['exception_counts'][i]==0 for i in(1,3,4))and all(v==0 for v in s['fault_state'].values())and
        s['usb_pmu']['fault_count']==0 and coverage['passed']and ordered and unchanged and child_unchanged and materialized)
    output_pins={x.name:pin(x)for x in out.iterdir()if x.is_file()and x.name!='PLAN.json'}
    observations={};errors={};runtime=json.loads(Path(p['inputs']['runtime']['path']).read_text());raw=Path(p['inputs']['raw']['path']).read_bytes()
    for name in ('sample-000','sample-001','final'):
        if name+'.snp'not in output_pins:continue
        meta=s if name=='final'else json.loads((out/(name+'.json')).read_text())
        try:observations[name]=state(output_pins[name+'.snp'],meta,runtime,raw,p['CPU_layout_from_actual_ELF'])
        except (ValueError,KeyError)as error:errors[name]=str(error)
    retained={name:obs['immutable_resident_pages']==p['before']['immutable_resident_pages']for name,obs in observations.items()}
    result=dict(schema='si34-same-candidate-power-UI-run/1',plan=pin(path),condition=p['condition'],model=p['model'],
        inputs=p['inputs'],returncode=rc,forced_stop=forced,peak_RSS_KiB=peak,wall_seconds=time.monotonic()-start,
        model_segment_clean=clean,summary=s,source_inputs_unchanged=unchanged,child_unchanged_during_guest=child_unchanged,
        ordered_NAND_commits=bool(ordered),NAND_intents=intents,NAND_commits=commits,CP15_coverage=coverage,
        materialized=materialized,outputs=output_pins,before=p['before'],observations=observations,
        observation_errors=errors,immutable_resident_code_retained=retained,
        sample_media_base=p['inputs']['NAND'],sample_states_not_qualified_for_execution=True,
        native_power_and_visual_interpretation_pending=True,deep_sleep_qualified=False,
        guest_state_injection=False,host_Reset_requested=False,physical_hardware=False)
    write(out/'RESULT.json',result)
    print(json.dumps(dict(result=pin(out/'RESULT.json'),clean=clean,stop=s['stop_reason']if s else None,
        observations=list(observations),observation_errors=errors,immutable_pages_retained=retained)))


def main():
    a=argparse.ArgumentParser(description=__doc__)
    for n in ('drop','chain','launcher','output'):a.add_argument('--'+n,type=Path,required=True)
    a.add_argument('--condition',choices=('unplugged','powered'),required=True);a.add_argument('--execute',action='store_true');args=a.parse_args()
    p=plan(args);out=args.output.resolve();path=out/'PLAN.json'
    if out.exists():check(json.loads(path.read_text())==json.loads(json.dumps(p)),'frozen plan changed')
    else:out.mkdir(parents=True);write(path,p)
    if args.execute:execute(p,path)
    else:print(json.dumps(dict(plan=pin(path),guest_executed=False,media_copied=False)))


if __name__=='__main__':main()
