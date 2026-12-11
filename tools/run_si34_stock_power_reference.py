#!/usr/bin/env python3
"""Observe original CM 3.1 Off through normal external VBUS and keyboard inputs.

The only active inputs are the audited cable endpoint and ordinary keys. Actual
SRAM leaves are derived from the original runtime table and verified byte for
byte before freezing the plan. No low-power leaf is called by the host.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

from audit_si34_power_paths import STOCK31, code
from compare_si34_usb_cable_baseline import MIN_FREE, write, cp15_coverage
from run_si2_ui_step import compile_plan
from run_si34_usb_power_ui import UI, cpu_layout
from si34_lifecycle_stock import apply_delta
from si34_usb_cable_profile import pin
from validate_si34_usb_cable_model import check, exact, validate
from verify_si2_runtime_state import Snapshot
sys.path.insert(0,str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram, Memory

SOURCE_START=0x100b6db4
SOURCE_END=0x100b71a0
TABLE=0x10b0c898
SOURCE_SLOTS=(0x100b6eac,0x100b6dc8,0x100b6f00,0x100b6f0c,0x100b6f2c,0x100b6fa8)
LEAF_POINTS=(0x100b6dc8,0x100b6e54,0x100b6e5c,0x100b6e98,0x100b6ea8,
    0x100b6eac,0x100b6ee4,0x100b6eec,0x100b6ef8,0x100b6f00,0x100b6f04,
    0x100b6f0c,0x100b6f1c,0x100b6f2c,0x100b6f54,0x100b6f5c,0x100b6f6c,
    0x100b6f74,0x100b6f7c,0x100b6f84,0x100b6f8c,0x100b6fa0,0x100b6fa8,
    0x100b6ff8,0x100b7000,0x100b7028,0x100b7030,0x100b7088,0x100b7090,
    0x100b70b8,0x100b70bc,0x100b70c8,0x100b70d8,0x100b70e0,0x100b70f0,
    0x100b7108,0x100b7110,0x100b711c,0x100b7128,0x100b7148)


def inspect(snapshot, summary, raw, layout, require_stock=False):
    s=Snapshot(snapshot['path'],{'nand':4232,'arm':204,'cpu_events':4})
    s.f.seek(s.layout['cpu_offset']);cpu=s.exact(204);events=struct.unpack('<I',s.exact(4))[0]
    fields=layout['fields'];actual=dict(summary)
    actual.update(registers=list(struct.unpack_from('<16I',cpu)),
        control=struct.unpack_from('<I',cpu,fields['control'])[0],
        ttbr=struct.unpack_from('<I',cpu,fields['translation_table_base'])[0])
    s.f.seek(s.memory_offset+0x80000+32*1024*1024);sram=s.exact(65536)+s.exact(65536);s.finish()
    ram,abi=read_ram(snapshot['path'],actual)
    m=Memory(ram,actual['ttbr'])
    report=dict(snapshot=snapshot,actual_CPU={k:actual[k]for k in ('registers','control','ttbr')},
        CPU_events=events,ABI=abi,DDR_SHA256=hashlib.sha256(ram).hexdigest(),
        SRAM_SHA256=hashlib.sha256(sram).hexdigest(),native_contract_error=None)
    try:
        check(actual['control']&1,'stock MMU not enabled at observation')
        original=raw[0xb6680:0xb6760]
        check(m.read(0x100b6680,len(original))==original,'stock table constructor no longer resident')
        values=struct.unpack('<6I',m.read(TABLE,24));base=values[2]-(SOURCE_SLOTS[2]-SOURCE_START)
        check(0xa4000000<=base and base+SOURCE_END-SOURCE_START<=0xa4020000,'table is not inside CM SRAM')
        check(values==tuple(base+a-SOURCE_START for a in SOURCE_SLOTS),'actual original SRAM table differs')
        block=sram[base-0xa4000000:base-0xa4000000+SOURCE_END-SOURCE_START]
        check(block==raw[SOURCE_START-0x10000000:SOURCE_END-0x10000000],'actual SRAM code differs')
        report.update(SRAM_base=base,original_source_start=SOURCE_START,original_source_end=SOURCE_END,
            source_block_SHA256=hashlib.sha256(block).hexdigest(),all_original_SRAM_bytes_equal=True,
            table=TABLE,slots=[dict(offset=i*4,actual=a,source=SOURCE_SLOTS[i])for i,a in enumerate(values)])
    except ValueError as e:
        if require_stock:raise
        report['native_contract_error']=str(e)
    return report


def plan(a):
    parent=json.loads(a.parent.read_text());check(parent['model_segment_accepted'] and
        parent['source_inputs_unchanged'] and not parent['guest_registers_or_PC_changed'] and
        not parent['physical_hardware'],'accepted normal stock parent required')
    parentplan=json.loads(Path(parent['plan']['path']).read_text());exact(parent['plan'])
    check(all(e['applied']for e in parent['summary']['timed_key_events']),'parent has pending ordinary input')
    host=parent['summary']['usb_host']
    check(not host['connected'] and not host['sending'] and host['state']==host['pending_actions']==0 and
          not parent['summary']['usb_host_packet_queue'],'USB host not idle')
    usb=parent['summary']['usb_device'];check(usb['otg_status']&0x1f00==0xf00,'parent is not high VBUS')
    transition=validate(a.build,a.tests);model=transition['to_model'];layout=cpu_layout(model['path'])
    raw=a.stock31.read_bytes();check(pin(a.stock31)['sha256']==STOCK31,'original stock raw differs')
    inputs=dict(parent_result=pin(a.parent),parent_plan=parent['plan'],
        snapshot=parent['paired_state']['snapshot'],NAND=parent['paired_state']['NAND'],
        stock31=pin(a.stock31),**{k:parentplan['inputs'][k]for k in ('boot1','fixed_time','candidate','payload')})
    for row in inputs.values():exact(row)
    before=inspect(inputs['snapshot'],parent['summary'],raw,layout,True)
    points=[dict(source=x,actual=before['SRAM_base']+x-SOURCE_START)for x in LEAF_POINTS]
    watches=list(dict.fromkeys([0,0x100b67c0,0x100b6b2c,0x100b6cb0,0x100b6cfc,0x102dd578,
        0x10396060,0x1036acf4]+[x['actual']for x in points]))
    out=a.output.resolve();keys=compile_plan(UI)
    argv=[model['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--snapshot-in',inputs['snapshot']['path'],'--max-guest-us','18000000',
        '--max-instructions','2500000000','--max-wall-seconds','120','--no-instruction-tail',
        '--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','120000',
        '--watch-pc-limit','64','--usb-vbus-at-us','500000','0',
        '--trace',str(out/'trace.jsonl'),'--summary',str(out/'summary.json'),
        '--frame',str(out/'final.ppm'),'--frame-dir',str(out),'--sample-dir',str(out),
        '--snapshot-out',str(out/'final.snp')]
    for e in keys:argv+=['--key-at-us',*map(str,e)]
    for t in UI['frames']:argv+=['--frame-at-us',str(round(t*1000000))]
    for t in UI['samples']:argv+=['--sample-at-us',str(round(t*1000000))]
    for x in watches:argv+=['--watch-pc',hex(x)]
    env=dict(PN_HISTORY_SPARSE_FLAGS='1',PN_NAND_READONLY='1',PN_AUDIT_SNAPSHOT_FLASH=str(out/'media.child.raw'),
        PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],PN_NAND_AUDIT=str(out/'nand.jsonl'),
        PN_NAND_AUDIT_MAX_SITES='65536',PN_NAND_DELTA=str(out/'media.delta'),LD_PRELOAD=inputs['fixed_time']['path'])
    return dict(schema='si34-stock31-native-power-reference-plan/1',output=str(out),inputs=inputs,
        runner=pin(__file__),model=model,model_transition=transition,before=before,CPU_layout=layout,
        original_source=code(raw,{'constructor':(0x100b6680,0x100b6760),
            'SRAM_power_leaves':(SOURCE_START,SOURCE_END),'wrappers':(0x100b67c0,0x100b680c)}),
        SRAM_watch_sources=points,PC_watches=watches,UI=UI,expanded_keys=keys,argv=argv,environment=env,
        minimum_copy_free_bytes=MIN_FREE,minimum_running_free_bytes=1050*1024*1024,
        maximum_RSS_KiB=768*1024,maximum_external_wall_seconds=150,
        normal_external_VBUS_event=dict(at_us=500000,present=False),
        no_host_USB_transport=True,guest_state_injection=False,host_Reset=False,
        power_backend_executed_by_host=False,physical_hardware=False,guest_executed=False)


def execute(p,path):
    out=Path(p['output']);check(set(out.iterdir())=={path},'only frozen plan may exist')
    check(shutil.disk_usage(out).free>=p['minimum_copy_free_bytes'],'1400 MiB media-copy gate')
    protected=[*p['inputs'].values(),p['model'],p['runner'],pin(path)]
    for row in protected:exact(row)
    child=out/'media.child.raw';source=Path(p['inputs']['NAND']['path'])
    with source.open('rb')as src,child.open('xb')as dst:shutil.copyfileobj(src,dst,65536)
    child.chmod(0o444);preimage=pin(child)
    check((preimage['bytes'],preimage['sha256'])==(p['inputs']['NAND']['bytes'],p['inputs']['NAND']['sha256']),'copy differs')
    check((child.stat().st_dev,child.stat().st_ino)!=(source.stat().st_dev,source.stat().st_ino),'copy aliases parent')
    env={k:v for k,v in os.environ.items()if not k.startswith(('PN_','PNR_'))and k!='LD_PRELOAD'};env.update(p['environment'])
    peak=0;forced=None;start=time.monotonic()
    with(out/'model.log').open('xb')as log:
        proc=subprocess.Popen(p['argv'],env=env,stdout=log,stderr=subprocess.STDOUT)
        while proc.poll()is None:
            try:
                status=Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                peak=max(peak,next((int(x.split()[1])for x in status if x.startswith('VmRSS:')),0))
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
    summary=json.loads((out/'summary.json').read_text())if(out/'summary.json').exists()else None
    audit=[json.loads(x)for x in(out/'nand.jsonl').read_text().splitlines()]if(out/'nand.jsonl').exists()else[]
    coverage=cp15_coverage(audit);pending=None;ordered=True;intents=commits=0
    for e in audit:
        if e['kind']=='mutation-intent':ordered &= pending is None;pending=e;intents+=1
        elif e['kind']=='mutation-committed':ordered &= pending is not None and pending['row']==e['row'];pending=None;commits+=1
    ordered &= pending is None and intents==commits
    unchanged=all(pin(x['path'])==x for x in protected);child_unchanged=pin(child)==preimage;materialized=None
    if ordered and unchanged and child_unchanged and sum(e['kind']=='delta-export-complete'for e in audit)==1:
        child.chmod(0o600);materialized=apply_delta(child,out/'media.delta');child.chmod(0o444)
    outputs={x.name:pin(x)for x in out.iterdir()if x.is_file()and x.name!='PLAN.json'}
    observations={};errors={};raw=Path(p['inputs']['stock31']['path']).read_bytes()
    for name in ('sample-000','sample-001','final'):
        if name+'.snp'not in outputs:continue
        metadata=summary if name=='final'else json.loads((out/(name+'.json')).read_text())
        try:observations[name]=inspect(outputs[name+'.snp'],metadata,raw,p['CPU_layout'])
        except (ValueError,KeyError)as e:errors[name]=str(e)
    clean=bool(rc==0 and not forced and summary and summary['stop_reason']=='guest-time-limit' and
        summary['guest_elapsed_ns']>=18000000000 and not summary['unsupported_accesses'] and
        not any(summary['fault_state'].values()) and all(summary['exception_counts'][i]==0 for i in (1,3,4))and
        all(e['applied']for e in summary['timed_key_events'])and not summary['usb_actions']and
        not summary['usb_actions_started']and not summary['timed_touch_events']and
        len(summary['usb_vbus_events'])==1 and summary['usb_vbus_events'][0]['attempted']and
        summary['usb_vbus_events'][0]['status']==0 and summary['usb_vbus_events'][0]['present']is False and
        coverage['passed']and ordered and unchanged and child_unchanged and materialized)
    r=dict(schema='si34-stock31-native-power-reference-run/1',plan=pin(path),inputs=p['inputs'],model=p['model'],
        returncode=rc,forced_stop=forced,peak_RSS_KiB=peak,wall_seconds=time.monotonic()-start,
        model_segment_clean=clean,summary=summary,outputs=outputs,source_inputs_unchanged=unchanged,
        child_unchanged_during_guest=child_unchanged,ordered_NAND_commits=bool(ordered),
        NAND_intents=intents,NAND_commits=commits,CP15_coverage=coverage,materialized=materialized,
        observations=observations,observation_errors=errors,original_SRAM_contract=p['before'],
        guest_state_injection=False,host_Reset=False,physical_hardware=False,
        PMU_semantics_and_native_path_review_pending=True,deep_sleep_qualified=False,
        intermediate_samples_not_execution_qualified=True)
    write(out/'RESULT.json',r)
    print(json.dumps(dict(result=pin(out/'RESULT.json'),clean=clean,stop=summary['stop_reason']if summary else None)))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('parent','build','tests','stock31','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--execute',action='store_true');a=p.parse_args();frozen=plan(a);out=a.output.resolve();path=out/'PLAN.json'
    if out.exists():check(json.loads(path.read_text())==json.loads(json.dumps(frozen)),'frozen plan changed')
    else:out.mkdir(parents=True);write(path,frozen)
    if a.execute:execute(frozen,path)
    else:print(json.dumps(dict(plan=pin(path),guest_executed=False,media_copied=False)))


if __name__=='__main__':main()
