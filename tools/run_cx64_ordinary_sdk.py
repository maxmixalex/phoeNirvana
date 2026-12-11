#!/usr/bin/env python3
"""Continue the independently finalized CX3.1 public SDK probe by normal UI.

The exact historical model and byte-paired state are retained. Normal key/touch
events and bounded PUT+GET of the task-owned /cx-readonly.tns probe are accepted;
there is no CPU/RAM/device intervention.
"""
import argparse
import gzip
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import time

import cx64_cold_evidence as e
from cx64_public_abi import DISPATCH_SHA, TABLE_SHA, SERVICES
from cx64_stock_observer import observe_vfs
from verify_cx64_original_baseline import pin, require

MODEL = '14fb87d6ea47064684ac002a3ebc824a9c23a63b8002d1682bbc257c6c326c3a'
BOOT = '0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80'
TIME = '4dd13a0e6ef5fe0be45dfcd8a980b4eea3e85c1766109c753cd88018692b2428'
FINALIZATION = '29abb9cc1f40b64220dd7d883c2b828ad64cc957a436df5a007102d0fad58fda'
SNAP = 'dc59ea84d5d709d1207b1b4da0570be4c2a0d3877956eaae287841c3a5445786'
MEDIA = '0fa9b0d2a8a223a993214102373fbd5fe9855677be20f58f5cf9c6327589bdea'
PROBE = '8cbcf6484e8f07ad569c9e12cf67ee1ca440a458a415e93c2c6ce101a5a205ab'


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2)+'\n')


def checked(row):
    require(pin(row['path']) == row, 'input changed: '+row['path'])
    return Path(row['path'])


def touch_coordinate(value):
    # The pinned C++ model stores float, then prints that value with %.9g.
    return float(format(struct.unpack('<f',struct.pack('<f',value))[0],'.9g'))


def observe(snapshot, summary, delta, raw):
    with gzip.open(snapshot, 'rb') as f:
        header = f.read(1032)
    memory, layout = e.snapshot(snapshot, header[520:].split(b'\0')[0].decode(),
        header[8:520].split(b'\0')[0].decode(), summary, delta)
    vector = memory.virtual(0, 64)
    require(vector[:32] == struct.pack('<I', 0xe59ff018)*8, 'original vector changed')
    address = struct.unpack_from('<I', vector, 40)[0]
    body = memory.virtual(address, 240)
    require(e.digest(body) == DISPATCH_SHA, 'existing r914 dispatcher changed')
    table = struct.unpack('<I', memory.virtual(address+240,4))[0]
    entries = memory.virtual(table, 300)
    require(e.digest(entries) == TABLE_SHA, 'existing public service table changed')
    for number, name, entry, _ in SERVICES:
        require(struct.unpack_from('<I', entries, number*4)[0] == entry and
                memory.virtual(entry,64) == raw[entry-0x10000000:entry-0x10000000+64],
                'original CX service changed: '+name)
    vfs = observe_vfs(memory, raw)
    return dict(snapshot=layout, VFS=vfs, dispatcher=address, table=table,
                dispatcher_sha256=e.digest(body), table_sha256=e.digest(entries))


def audit(path, delta):
    rows=[json.loads(line) for line in Path(path).read_text().splitlines()]
    require(rows[0]['kind']=='audit-start', 'audit start missing')
    for seq,(kind,value) in enumerate((('snapshot-resume-begin',0),('deinitialize',0),('initialize',1)),1):
        require(rows[seq] == dict(kind=kind,seq=seq,pc_raw=0,value=value,state=0,row=0,column=0,
            dirty_blocks=0,pending_address_bytes_observed_on_previous_cx_write=0),
            'original pre-CPU resume lifecycle differs')
    require([x['kind'] for x in rows if x['kind'] in ('snapshot-resume-begin','deinitialize','initialize')]
            == ['snapshot-resume-begin','deinitialize','initialize'], 'late or duplicate resume')
    pending=None; sequence=0; intents=commits=cp_sites=cp_runs=cp_hooks=0; singles={}
    final_names={'audit-start','summary','cp15-run-coverage','delta-export-complete','audit-coverage'}
    allowed=final_names | {'initialize','deinitialize','snapshot-resume-begin','nand-command',
        'mutation-intent','mutation-committed','save-changes-attempt','save-changes-blocked',
        'snapshot-suspend','cp15-write-site','cp15-write-run','smc-write-site'}
    for row in rows:
        kind=row['kind']; require(kind in allowed, 'unknown audit record')
        if 'seq' in row:
            require(row['seq']==sequence+1, 'audit sequence gap'); sequence+=1
        if kind in final_names:
            require(kind not in singles, 'duplicate audit finalization'); singles[kind]=row
        if kind=='mutation-intent':
            require(pending is None and row['operation'] in ('program','erase') and row['write_enabled'],
                    'invalid mutation intent')
            require(0<=row['row']<e.PAGES and 0<=row['column']<e.PAGE and
                row['block']==row['row']>>e.LOG and row['raw_offset']==row['row']*e.PAGE+row['column'] and
                0<row['bytes']<=e.MEDIA_BYTES-row['raw_offset'], 'mutation outside geometry')
            pending=row; intents+=1
        elif kind=='mutation-committed':
            require(pending is not None and row['row']==pending['row'] and
                    row['value']=={'program':0x10,'erase':0xd0}[pending['operation']], 'unordered commit')
            pending=None; commits+=1
        elif kind=='cp15-write-site':
            require(row['count']>0,'empty CP15 site'); cp_sites+=row['count']
        elif kind=='cp15-write-run':
            require(row['encoding']=='mva-u32-step1024-v1' and row['insn']==0xee080f37 and
                row['stride']==1024 and 0<row['count']<=1<<22 and row['first_value']%1024==0 and
                row['last_value']==row['first_value']+1024*(row['count']-1)<=0xffffffff and
                row['observation']=='pre-effect-hook','CP15 range invalid')
            cp_runs+=1; cp_hooks+=row['count']
    require(pending is None and intents==commits and set(singles)==final_names, 'incomplete audit')
    coverage=singles['audit-coverage'];cp=singles['cp15-run-coverage'];s=singles['summary']
    require(singles['audit-start']['schema']=='cx64-nand-audit/1-mva-runs' and coverage['complete'] and
        not coverage['overflow'] and coverage['maximum_sites_per_map']==65536, 'audit coverage incomplete')
    require(cp['pending_hooks']==0 and cp['run_records']==cp_runs and cp['compressed_hooks']==cp_hooks and
        cp['observed_hooks']==cp_sites+cp_hooks, 'CP15 coverage incomplete')
    require(s['program_attempts']+s['erase_attempts']==intents and
        s['dirty_blocks']==singles['delta-export-complete']['dirty_blocks']==len(delta['dirty_blocks']) and
        singles['delta-export-complete']['raw_block_bytes']==e.BLOCK, 'delta coverage differs')
    return dict(complete=True,intents=intents,commits=commits,CP15_pre_effect_hooks=cp['observed_hooks'])


def execute(args):
    parent=json.loads(args.parent.read_text());roles={k:pin(getattr(args,k)) for k in ('model','boot1','fixed_time','raw')}
    require([roles[k]['sha256'] for k in ('model','boot1','fixed_time','raw')]==[MODEL,BOOT,TIME,e.RAW_SHA],
            'independent original CX model inputs differ')
    roles.update(parent=pin(args.parent),actions=pin(args.actions))
    if parent['schema']=='cx64-upload-parent-restoration/1':
        require(parent['original_finalization']['sha256']==FINALIZATION and
                parent['snapshot']['sha256']==SNAP and parent['output']['sha256']==MEDIA, 'wrong restored upload')
        final=json.loads(checked(parent['original_finalization']).read_text())
        require(final['status']=='INDEPENDENT_ENDED_UPLOAD_FINALIZED', 'upload never finalized')
        pair=dict(snapshot=parent['snapshot'],media=parent['output'])
        delta=final['proof']['independent_observation']['full_media_delta']
        summary=final['summary']
        parent_frame=args.parent.parent/'captured/recovery/cx64-probe-upload-request-r1/execution/final.ppm'
    else:
        require(parent['schema']=='cx64-ordinary-sdk-segment/1' and parent['accepted'], 'unaccepted ordinary parent')
        pair=parent['paired_state'];delta=parent['delta'];summary=parent['summary']
        parent_frame=args.parent.parent/'final.ppm'
    roles.update(pair)
    roles['parent_frame']=pin(parent_frame)
    for row in roles.values(): checked(row)
    raw=args.raw.read_bytes();before=observe(checked(pair['snapshot']),summary,delta,raw)
    actions=json.loads(args.actions.read_text())
    require(set(actions)<={'seconds','keys','touches','frames_us','purpose','parent_frame_sha256','probe'}, 'unexpected intervention')
    seconds=actions.get('seconds',5);require(type(seconds) is int and 1<=seconds<=90,'guest time bound')
    require(actions['parent_frame_sha256']==roles['parent_frame']['sha256'] and
            isinstance(actions['purpose'],str) and len(actions['purpose'])>=20,'parent frame review absent')
    if 'probe' in actions:
        require(not any(actions.get(k) for k in ('keys','touches','frames_us')), 'upload is a distinct ordinary USB segment')
        roles['probe']=actions['probe'];data=checked(roles['probe']).read_bytes()
        require(4<len(data)<=65536 and data[:4]==b'PRG\0','bounded ordinary SDK probe required')
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    (out/'executed-runner.py').write_bytes(Path(__file__).read_bytes())
    media=out/'media.raw';shutil.copyfile(checked(pair['media']),media);media.chmod(0o444);preimage=pin(media)
    argv=[roles['model']['path'],'--model','cx','--cx-mode','ordinary','--snapshot-in',pair['snapshot']['path'],
        '--snapshot-out',str(out/'final.snp'),'--max-instructions','12000000000','--max-guest-us',str(seconds*1000000),
        '--max-wall-seconds','330','--stop-on-bad','--stop-on-fault','--trace',str(out/'trace.jsonl'),
        '--summary',str(out/'summary.json'),'--frame',str(out/'final.ppm'),'--trace-limit','0',
        '--io-trace-limit','10000','--no-instruction-tail']
    require(len(actions.get('keys',[]))+len(actions.get('touches',[]))<=64 and len(actions.get('frames_us',[]))<=16,'event count bound')
    for us,row,col,down in actions.get('keys',[]):
        require(all(type(x) is int for x in (us,row,col,down)) and 0<=us<seconds*1000000 and
            0<=row<8 and 0<=col<11 and down in (0,1),'key event bounds')
        argv+=['--key-at-us',str(us),str(row),str(col),str(down)]
    for us,x,y,contact,down in actions.get('touches',[]):
        require(type(us) is int and 0<=us<seconds*1000000 and 0<=x<=1 and 0<=y<=1 and
                contact in (0,1) and down in (0,1),'touch event bounds')
        argv+=['--touch-at-us',str(us),str(x),str(y),str(contact),str(down)]
    if actions.get('frames_us'):
        (out/'frames').mkdir();argv+=['--frame-dir',str(out/'frames')]
        for us in actions['frames_us']:
            require(type(us) is int and 0<=us<seconds*1000000,'frame event bounds');argv+=['--frame-at-us',str(us)]
    if 'probe' in actions:
        argv+=['--usb-protocol','native','--usb-after-us','1000000','--stop-after-usb',
               '--send-file',roles['probe']['path'],'/cx-readonly.tns',
               '--get-file','/cx-readonly.tns',str(out/'probe.readback.tns')]
    environment=dict(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(out/'nand.jsonl'),PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(out/'media.delta'),PN_AUDIT_SNAPSHOT_FLASH=str(media),
        PN_AUDIT_SNAPSHOT_BOOT1=roles['boot1']['path'],LD_PRELOAD=roles['fixed_time']['path'])
    save(out/'PLAN.json',dict(inputs=roles,argv=argv,environment=environment,actions=actions,runner=pin(__file__),
                            before=before,physical_execution=False,CPU_RAM_or_device_injection=False))
    env={k:v for k,v in os.environ.items() if not k.startswith(('PN_','PNR_')) and k!='LD_PRELOAD'};env.update(environment)
    start=time.monotonic();forced=None
    with (out/'model.log').open('xb') as log:
        p=subprocess.Popen(argv,env=env,stdout=log,stderr=subprocess.STDOUT)
        try:rc=p.wait(timeout=360)
        except subprocess.TimeoutExpired:
            forced='wall bound';p.kill();p.wait();rc=p.returncode
    summary=json.loads((out/'summary.json').read_text()) if (out/'summary.json').exists() else None
    unchanged=all(pin(r['path'])==r for r in roles.values());media_unchanged=pin(media)==preimage
    expected_stop='usb-actions-complete' if 'probe' in actions else 'guest-time-limit'
    clean=bool(rc==0 and not forced and summary and summary['stop_reason']==expected_stop and
        (summary['model'],summary['product'],summary['ram_mib'])==('cx',0x100,64) and
        summary['unsupported_accesses']==0 and summary['machine_resets']==0 and
        all(summary['fault_state'][k]==0 for k in ('address','data_status','instruction_status')))
    if clean:
        expected_keys=[dict(requested_ns=t*1000,row=r,col=c,pressed=bool(d),applied=True)
                       for t,r,c,d in actions.get('keys',[])]
        expected_touch=[dict(requested_ns=t*1000,x=touch_coordinate(x),y=touch_coordinate(y),contact=bool(c),down=bool(d),applied=True)
                        for t,x,y,c,d in actions.get('touches',[])]
        clean=summary['timed_key_events']==expected_keys and summary['timed_touch_events']==expected_touch
        if 'probe' in actions:
            readback=out/'probe.readback.tns';usb=summary['usb_actions']
            clean=clean and len(usb)==2 and all(x['finished'] and x['progress']==100 for x in usb) and\
                readback.is_file() and readback.read_bytes()==checked(roles['probe']).read_bytes()
    result=dict(schema='cx64-ordinary-sdk-segment/1',accepted=False,inputs=roles,plan=pin(out/'PLAN.json'),
        returncode=rc,forced_stop=forced,clean=clean,summary=summary,host_seconds=time.monotonic()-start,
        inputs_unchanged=unchanged,media_unchanged_during_guest=media_unchanged,paired_state=None,
        physical_execution=False,CPU_RAM_or_device_injection=False,new_installation=False,
        OS64_runtime_qualified=False,SDK_semantics_qualified=False,
        scope='Original CX3.1 ordinary UI segment only; SDK content and return need independent frame/byte review.')
    if clean and unchanged and media_unchanged:
        delta=e.delta_identity(media,out/'media.delta');record=audit(out/'nand.jsonl',delta)
        observed=observe(out/'final.snp',summary,delta,raw)
        require((out/'final.ppm').stat().st_size==230415,'missing complete frame')
        paired=dict(snapshot=pin(out/'final.snp'),media=e.apply_validated_delta(media,out/'media.delta',delta))
        result.update(accepted=True,paired_state=paired,delta=delta,NAND_audit=record,stock_observation=observed)
    result['endpoint_evidence']={str(p.relative_to(out)):pin(p) for p in sorted(out.rglob('*'))
        if p.is_file() and p.name!='media.raw'}
    save(out/'RESULT.json',result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('parent','actions','model','boot1','fixed-time','raw','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=execute(a)
    print(json.dumps({k:r[k] for k in ('accepted','clean','returncode','host_seconds')}))
    return 0 if r['accepted'] else 1


if __name__=='__main__':
    raise SystemExit(main())
