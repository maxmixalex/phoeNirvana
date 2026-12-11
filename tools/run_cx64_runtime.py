#!/usr/bin/env python3
"""Ordinary CX UI/USB runtime experiment using one immutable NAND base.

Snapshots retain every cumulative dirty block; complete exported deltas are
independently hashed against that same base. No second 132MiB NAND is written.
Acceptance is only a complete, bounded model segment, never an OS success flag.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import resource
import re
import struct
import subprocess
import sys
import time
import zlib
import cx64_cold_evidence as e
from run_cx64_ordinary_sdk import audit,observe,touch_coordinate,BOOT,TIME
from verify_cx64_original_baseline import pin,require
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'host'))


def save(path,value):Path(path).write_text(json.dumps(value,indent=2)+'\n')
def checked(row):
    require(pin(row['path'])==row,'input changed: '+row['path']);return Path(row['path'])


def exact_file_equal(first,second):
    if Path(first).stat().st_size!=Path(second).stat().st_size:return False
    with Path(first).open('rb')as a,Path(second).open('rb')as b:
        while True:
            chunk=a.read(65536)
            if chunk!=b.read(65536):return False
            if not chunk:return True


def stage_record(path,tag):
    # Fastboot is serialized after CPU/RAM. Keep only the bounded device tail,
    # excluding stack copies of earlier valid diagnostic records in DRAM.
    tail=b'';device_bytes=e.SERIALIZED_CPU_AND_DEVICES-204-4-4-0x40a0000
    with gzip.open(path,'rb')as f:
        while True:
            chunk=f.read(65536)
            if not chunk:break
            tail=(tail+chunk)[-device_bytes:]
    matches=[]
    # Device serialization is packed; the original fastboot record begins at
    # offset 2 mod 4 in this tail despite its aligned guest MMIO address.
    for found in re.finditer(b'PNST',tail):
        at=found.start()
        if at+64>len(tail):continue
        words=struct.unpack_from('<16I',tail,at)
        if words[:2]!=(0x54534e50,0x00400001)or words[4:6]!=tuple(tag)or words[15]!=(((~words[14])&0xffffffff)|1):continue
        if zlib.crc32(tail[at:at+56])==words[14] and words[2] and words[3]:matches.append(words)
    require(len(matches)<=1,'ambiguous device stage record')
    return dict(words=list(matches[0]),attempt=matches[0][2],sequence=matches[0][3],stage=matches[0][6],error=matches[0][7],
        detail0=matches[0][11],detail1=matches[0][12])if matches else None


def execute(a):
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    launcher=json.loads(a.launcher.read_text());model=json.loads(a.model_build.read_text());parent=json.loads(a.parent.read_text());actions=json.loads(a.actions.read_text())
    require(launcher['schema']=='cx64-ordinary-runtime-Launcher-build/1' and model['schema']=='cx64-runtime-ordinary-transfer-model/1','explicit CX runtime builds required')
    require(parent['accepted'] and parent['schema']in('cx64-ordinary-sdk-segment/1','cx64-ordinary-runtime-segment/1'),'unaccepted CX parent')
    pair=parent['paired_state'];base=pair.get('media_base',pair.get('media'));snapshot=pair['snapshot']
    require(base and pin(base['path'])==base and pin(snapshot['path'])==snapshot,'input pair changed')
    require(parent['summary']['model']=='cx' and parent['summary']['ram_mib']==64,'parent not CX64')
    roles=dict(parent=pin(a.parent),launcher=pin(a.launcher),model_build=pin(a.model_build),actions=pin(a.actions),
        snapshot=snapshot,media_base=base,model=model['binary'],boot1=pin(a.boot1),fixed_time=pin(a.fixed_time),raw=pin(a.raw),parent_frame=pin(a.parent.parent/'final.ppm'))
    require([roles[x]['sha256']for x in ('boot1','fixed_time','raw')]==[BOOT,TIME,e.RAW_SHA],'independent original CX tuple changed')
    require(set(actions)<={'seconds','keys','touches','frames_us','purpose','parent_frame_sha256','asset'},'unknown intervention')
    require(actions['parent_frame_sha256']==roles['parent_frame']['sha256']and len(actions['purpose'])>=20,'parent frame review missing')
    seconds=actions.get('seconds',8);require(type(seconds)is int and 1<=seconds<=90,'guest time bound')
    if 'asset'in actions:
        require(not any(actions.get(k)for k in ('keys','touches','frames_us')),'separate transfer segment required')
        source=actions['asset'];remote=source['remote'];row=source['file'];operation=source.get('operation','put-get')
        require(set(source)<={'remote','file','operation'} and operation in ('put-get','put','get'),'unsupported transfer operation')
        if operation!='put-get':require(model.get('split_single_PUT_or_GET') is True,'split transfer model required')
        if operation=='get':
            previous=parent.get('asset_transfer',{})
            require(previous.get('operation')=='put' and previous.get('remote')==remote and previous.get('file')==row,'GET must verify immediate accepted PUT parent')
            require(parent['inputs']['model_build']==roles['model_build'] and parent['inputs']['model']==roles['model'],'GET model/source closure differs from PUT')
        allowed={'/cx-readonly.tns':launcher['artifact'],'/payload.pncz.tns':launcher['payload']}
        # Storage binding owns a manifest relative file; verify via its API.
        from phoeplatform.storage import verify_binding
        storage=verify_binding(launcher['storage_binding']['path'])
        require(storage['manifest']==launcher['storage_binding']and storage['storage']==launcher['storage_identity'],'storage binding changed')
        if model.get('ordinary_staging'):
            require(a.promoter_build is not None,'independent CX promoter binding required')
            promoter=json.loads(a.promoter_build.read_text())
            require(promoter['schema']=='cx64-ordinary-container-promoter-build/1' and
                promoter['inputs']['launcher_build']==roles['launcher'] and promoter['inputs']['binding']==launcher['storage_binding'] and
                promoter['inputs']['container']==storage['inputs']['container'],'CX promoter/container/Launcher binding differs')
            roles['promoter_build']=pin(a.promoter_build)
            allowed['/phoe-os.pnsc.tns']=storage['inputs']['container'];allowed['/cx-promote.tns']=promoter['artifact']
        else:allowed['/phoe-os.pnsc']=storage['inputs']['container']
        require(remote in allowed and row==allowed[remote],'unpaired ordinary asset')
        roles['asset']=row
    if parent.get('asset_transfer',{}).get('operation')=='put':
        require('asset'in actions and operation=='get','pending PUT permits only its exact GET verification')
    for row in roles.values():checked(row)
    if parent['schema']=='cx64-ordinary-runtime-segment/1':
        require(e.delta_identity(base['path'],a.parent.parent/'media.delta')==parent['delta'],'cumulative parent media differs')
    # Native resume reloads immutable base, then all dirty blocks from snapshot.
    argv=[roles['model']['path'],'--model','cx','--cx-mode','ordinary','--snapshot-in',snapshot['path'],
        '--snapshot-out',str(out/'final.snp'),'--max-instructions','12000000000','--max-guest-us',str(seconds*1000000),
        '--max-wall-seconds','330','--stop-on-bad','--stop-on-fault','--trace',str(out/'trace.jsonl'),'--summary',str(out/'summary.json'),
        '--frame',str(out/'final.ppm'),'--trace-limit','0','--io-trace-limit','10000','--no-instruction-tail']
    require(len(actions.get('keys',[]))+len(actions.get('touches',[]))<=64 and len(actions.get('frames_us',[]))<=16,'event bound')
    for us,row,col,down in actions.get('keys',[]):
        require(all(type(x)is int for x in (us,row,col,down))and 0<=us<seconds*1000000 and 0<=row<8 and 0<=col<11 and down in(0,1),'key bounds')
        argv+=['--key-at-us',str(us),str(row),str(col),str(down)]
    for us,x,y,contact,down in actions.get('touches',[]):
        require(type(us)is int and 0<=us<seconds*1000000 and 0<=x<=1 and 0<=y<=1 and contact in(0,1)and down in(0,1),'touch bounds')
        argv+=['--touch-at-us',str(us),str(x),str(y),str(contact),str(down)]
    if actions.get('frames_us'):
        (out/'frames').mkdir();argv+=['--frame-dir',str(out/'frames')]
        for us in actions['frames_us']:
            require(type(us)is int and 0<=us<seconds*1000000,'frame bounds');argv+=['--frame-at-us',str(us)]
    if 'asset'in actions:
        argv+=['--usb-protocol','native','--usb-after-us','1000000','--stop-after-usb']
        if operation in ('put-get','put'):argv+=['--send-file',roles['asset']['path'],remote]
        if operation in ('put-get','get'):argv+=['--get-file',remote,str(out/'asset.readback')]
    environment=dict(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(out/'nand.jsonl'),PN_NAND_AUDIT_MAX_SITES='65536',PN_NAND_DELTA=str(out/'media.delta'),
        PN_AUDIT_SNAPSHOT_FLASH=base['path'],PN_AUDIT_SNAPSHOT_BOOT1=roles['boot1']['path'],LD_PRELOAD=roles['fixed_time']['path'])
    save(out/'PLAN.json',dict(inputs=roles,argv=argv,environment=environment,actions=actions,runner=pin(__file__),
        cumulative_snapshot_overlay=True,physical_execution=False,CPU_RAM_or_device_injection=False))
    (out/'executed-runner.py').write_bytes(Path(__file__).read_bytes())
    if getattr(a,'prepare_only',False):
        return dict(prepared=True,accepted=False,clean=False,returncode=None,host_seconds=0,plan=pin(out/'PLAN.json'))
    env={k:v for k,v in os.environ.items()if not k.startswith(('PN_','PNR_'))and k!='LD_PRELOAD'};env.update(environment)
    start=time.monotonic();forced=None;memory_samples=[]
    def sample_memory(pid):
        values={line.split(':')[0]:int(line.split()[1])for line in Path('/proc/meminfo').read_text().splitlines()if line.startswith(('MemAvailable:','Shmem:'))}
        status=Path('/proc')/str(pid)/'status'
        try:
            values.update({line.split(':')[0]:int(line.split()[1])for line in status.read_text().splitlines()if line.startswith(('VmRSS:','VmHWM:'))})
        except FileNotFoundError:pass
        values['host_seconds']=round(time.monotonic()-start,3);memory_samples.append(values)
    with(out/'model.log').open('xb')as log:
        p=subprocess.Popen(argv,env=env,stdout=log,stderr=subprocess.STDOUT)
        while p.poll()is None:
            sample_memory(p.pid)
            if time.monotonic()-start>360:forced='wall bound';p.kill();break
            time.sleep(.5)
        rc=p.wait();sample_memory(p.pid)
    save(out/'HOST-MEMORY.json',dict(samples=memory_samples,min_available_KiB=min(x['MemAvailable']for x in memory_samples),
        max_Shmem_KiB=max(x['Shmem']for x in memory_samples),model_peak_RSS_KiB=max(x.get('VmHWM',0)for x in memory_samples),
        child_peak_RSS_KiB=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss))
    summary=json.loads((out/'summary.json').read_text())if(out/'summary.json').exists()else None
    unchanged=all(pin(row['path'])==row for row in roles.values())
    clean=bool(rc==0 and not forced and summary and summary['stop_reason']==('usb-actions-complete'if'asset'in actions else'guest-time-limit')and
        (summary['model'],summary['product'],summary['ram_mib'])==('cx',0x100,64)and summary['unsupported_accesses']==0 and summary['machine_resets']==0 and
        all(summary['fault_state'][k]==0 for k in ('address','data_status','instruction_status')))
    if clean:
        require(summary['timed_key_events']==[dict(requested_ns=t*1000,row=r,col=c,pressed=bool(d),applied=True)for t,r,c,d in actions.get('keys',[])],'key effects differ')
        require(summary['timed_touch_events']==[dict(requested_ns=t*1000,x=touch_coordinate(x),y=touch_coordinate(y),contact=bool(c),down=bool(d),applied=True)for t,x,y,c,d in actions.get('touches',[])],'touch effects differ')
        if 'asset'in actions:
            clean=len(summary['usb_actions'])==(2 if operation=='put-get'else 1) and all(x['finished']and x['progress']==100 for x in summary['usb_actions'])
            if operation!='put':clean=clean and pin(out/'asset.readback')['sha256']==roles['asset']['sha256'] and exact_file_equal(out/'asset.readback',roles['asset']['path'])
    result=dict(schema='cx64-ordinary-runtime-segment/1',accepted=False,inputs=roles,plan=pin(out/'PLAN.json'),returncode=rc,forced_stop=forced,
        clean=clean,summary=summary,host_seconds=time.monotonic()-start,inputs_unchanged=unchanged,paired_state=None,
        physical_execution=False,CPU_RAM_or_device_injection=False,OS64_runtime_qualified=False)
    if clean and unchanged:
        delta=e.delta_identity(base['path'],out/'media.delta');record=audit(out/'nand.jsonl',delta)
        with gzip.open(out/'final.snp','rb')as f:head=f.read(1032)
        memory,layout=e.snapshot(out/'final.snp',head[520:].split(b'\0')[0].decode(),head[8:520].split(b'\0')[0].decode(),summary,delta)
        del memory
        require((out/'final.ppm').stat().st_size==230415,'complete frame absent')
        try:stock=observe(out/'final.snp',summary,delta,a.raw.read_bytes())
        except ValueError as error:stock=dict(original_stock_observed=False,reason=str(error))
        result.update(accepted=True,delta=delta,NAND_audit=record,snapshot_layout=layout,stock_observation=stock,
            stage_record=stage_record(out/'final.snp',launcher['stage_build_tag_words']),
            paired_state=dict(snapshot=pin(out/'final.snp'),media_base=base,reconstructed_media_sha256=delta['final_sha256']),
            immutable_base_unchanged=True,full_NAND_copy_created=False)
    if 'asset'in actions:
        result['asset_transfer']=dict(operation=operation,remote=remote,file=roles['asset'],
            exact_readback_verified=bool(result['accepted'] and operation!='put'),
            paired_PUT_parent=roles['parent']if operation=='get'else None,
            qualification='incomplete'if not result['accepted']else 'readback pending; transfer completion only'if operation=='put'else 'exact bytes verified')
    save(out/'RESULT.json',result);return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('launcher','model-build','parent','actions','boot1','fixed-time','raw','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--promoter-build',type=Path,help='exact ordinary CX staging build for .tns container transfer')
    p.add_argument('--prepare-only',action='store_true',help='validate exact inputs and write a plan without starting a model')
    a=p.parse_args();r=execute(a);print(json.dumps({k:r[k]for k in ('accepted','clean','returncode','host_seconds')}));raise SystemExit(0 if r['accepted']or r.get('prepared')else 1)
