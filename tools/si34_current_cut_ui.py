#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Bounded ordinary UI continuation of one independently revalidated cold cut.

Default: reviewable plan only. Original failure/control/addendum and ordinary
v3 admission are unchanged. No payload, PC/register edit, reset or USB queue.
An accepted child is a separate recovery experiment, never SI5 qualification.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import shutil
import struct
from types import SimpleNamespace

ANCHOR_SCHEMA = 'si34-v3-save-storage-cut-readonly-addendum/1'
REQUEST_SCHEMA = 'si34-current-cut-ui-request/1'
RESULT_SCHEMA = 'si34-current-cut-ui-result/1'
OBSERVER_SHA = '42175d57dc9c74accb22335e030f61574ad0978ac2968c6d4c98656303841d4a'
WRAPPER_SHA = 'f0c470b3bfec3d54dbafabf55d5538351984d7f05773833d945880a669d797bd'
REQUEST_FIELDS = {'schema','anchor','parent','input_pair','roles','ui','invocation','tool'}
RESULT_FIELDS = {'schema','request','segment','final_pair','clean','SI5_qualified',
                 'strict_reopen_qualified','semantic_file_comparison_pending','physical_execution','tool','frame','console'}


def require(value, why):
    if not value:
        raise ValueError(why)


def load(path):
    def unique(rows):
        result = {}
        for k, v in rows:
            require(k not in result, 'duplicate JSON field')
            result[k] = v
        return result
    return json.loads(Path(path).read_text(), object_pairs_hook=unique)


def pin(path):
    p = Path(path).absolute()
    require(not any(x.is_symlink() for x in (p, *p.parents)) and p.is_file(), 'regular non-symlink input required')
    before=p.stat()
    with p.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    after=p.stat()
    require(all(getattr(before,k)==getattr(after,k) for k in
                ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')), 'input changed while hashing')
    return dict(path=str(p), bytes=after.st_size, sha256=digest)


def checked(row):
    require(type(row) is dict and set(row) == {'path','bytes','sha256'} and
            type(row['bytes']) is int and row['bytes'] >= 0 and
            type(row['path']) is str and Path(row['path']).is_absolute() and
            type(row['sha256']) is str and len(row['sha256']) == 64, 'exact pin required')
    require(pin(row['path']) == row, 'input pin differs')
    return Path(row['path'])


def write(path, value):
    with Path(path).open('x') as f:
        json.dump(value, f, indent=2); f.write('\n')


def integer(value, lo, hi):
    return type(value) is int and lo <= value <= hi


def ui_contract(value):
    require(type(value) is dict and set(value) <= {'seconds','wall_seconds','rss_mib',
            'usb_protocol','keys','touch','vbus','watch_pc'} and
            {'seconds','usb_protocol'} <= set(value), 'unknown or missing UI field')
    u = dict(seconds=value['seconds'], wall_seconds=value.get('wall_seconds',360),
             rss_mib=value.get('rss_mib',768), usb_protocol=value['usb_protocol'],
             keys=value.get('keys',[]), touch=value.get('touch',[]),
             vbus=value.get('vbus',[]), watch_pc=value.get('watch_pc',[]))
    require(integer(u['seconds'],1,90) and integer(u['wall_seconds'],1,360) and
            integer(u['rss_mib'],256,768), 'bounded time/memory required')
    require(u['usb_protocol'] in ('native','nnse'), 'explicit USB protocol required')
    limit = u['seconds']*1000000
    for kind, width, maximum in (('keys',4,128),('touch',5,128),('vbus',2,16)):
        rows=u[kind];require(type(rows) is list and len(rows)<=maximum,'bounded input list required')
        previous=-1
        for row in rows:
            require(type(row) is list and len(row)==width and integer(row[0],0,limit) and row[0]>=previous,
                    'ordered bounded input required')
            require(kind!='vbus' or row[0]>previous,'VBUS timestamps must strictly increase')
            previous=row[0]
            if kind=='keys':
                require(all(integer(x,0,15) for x in row[1:3]) and integer(row[3],0,1),'invalid key')
            elif kind=='touch':
                require(all(type(x) in (int,float) and math.isfinite(x) and 0<=x<=1 for x in row[1:3]) and
                        all(integer(x,0,1) for x in row[3:]),'invalid touch')
            else:require(integer(row[1],0,1),'invalid VBUS')
    watches=u['watch_pc']
    require(type(watches) is list and len(watches)<=16 and
            all(integer(x,0x10000000,0x11fffffc) and x%4==0 for x in watches) and len(set(watches))==len(watches),'invalid passive PC watches')
    require(not u['vbus'] or not (u['keys'] or u['touch']), 'VBUS is a separate ordinary segment')
    return u


def anchor_header(value):
    require(type(value) is dict and value.get('schema')==ANCHOR_SCHEMA and value.get('passed') is False,
            'independent failed-overall cold addendum required')
    for k in ('original_failure_preserved','control_full_state_comparison_recomputed',
              'cold_snapshot_full_media_delta_RAM_SRAM_Boot_suffix_verified',
              'model_cut_and_clean_cold_Boot1_completed','committed_NAND_only',
              'strict_reopen_pending','semantic_file_comparison_pending'):
        require(value.get(k) is True,'cold anchor refuses: '+k)
    for k in ('source_deletion_allowed','whole_system_durability_qualified','physical_execution',
              'guest_or_model_executed_by_revalidation','guest_memory_or_NAND_modified','original_evidence_modified'):
        require(value.get(k) is False,'cold anchor scope differs: '+k)
    require(set(value.get('final_pair',{}))=={'snapshot','media'} and
            value['final_pair']!=value.get('interrupted_pair'),'cold final pair required')


def parent_header(result, anchor):
    require(type(result) is dict and set(result)==RESULT_FIELDS and result['schema']==RESULT_SCHEMA and
            result['clean'] is True and result['SI5_qualified'] is False and
            result['strict_reopen_qualified'] is False and result['physical_execution'] is False and
            result['semantic_file_comparison_pending'] is True,'own clean unqualified UI parent required')
    request=load(checked(result['request']))
    require(set(request)==REQUEST_FIELDS and request['schema']==REQUEST_SCHEMA and request['anchor']==anchor,
            'UI request belongs to another anchor or schema')
    require(result['tool']==request['tool']==pin(__file__),'exact current UI implementation required')
    return request


def dependencies():
    import si34_reset_save_v3 as v
    import revalidate_si34_save_cut_v3 as observer
    require(pin(v.__file__)['sha256']==WRAPPER_SHA and pin(observer.__file__)['sha256']==OBSERVER_SHA,
            'original wrapper/readonly observer changed')
    return v, observer


def read_anchor(path, v, observer):
    saved=load(path);anchor_header(saved)
    require(saved['original_wrapper']==pin(v.__file__) and saved['observer']==pin(observer.__file__),
            'anchor implementation differs')
    actual=observer.revalidate(checked(saved['original_request']).parent,
                               checked(saved['source_evidence']['recovery']))
    require(actual==saved,'complete readonly anchor revalidation differs')
    cold, plan=v.verify_segment(checked(saved['segments'][-1]),'none')
    pair=saved['final_pair'];require(pair==dict(snapshot=cold['phases'][-1]['snapshot'],
        media=cold['phases'][-1]['media']),'anchor final phase differs')
    roles={k:plan['input_roles'][k] for k in ('binary','boot1','fixed_time')}
    return saved,pair,roles


def invocation(u, pair, roles, output):
    from si34_reset_run import plan
    u=ui_contract(u);out=Path(output);segment=out/'segment'
    args=SimpleNamespace(action='none',trigger='none',value=0,occurrence=1,
        binary=checked(roles['binary']),boot1=checked(roles['boot1']),fixed_time=checked(roles['fixed_time']),
        nand=checked(pair['media']),snapshot=checked(pair['snapshot']),payload=None,entry=None,
        guest_us=u['seconds']*1000000,max_instructions=8000000000,
        wall_seconds=u['wall_seconds'],rss_mib=u['rss_mib'],watch_pc=u['watch_pc'],key=u['keys'])
    p=plan(args,segment)
    # This is an anticipated independent copy until execution proves the bytes/inode.
    p['input_roles']['nand']=dict(pair['media'],path=str(out/'media.input.raw'))
    p['environment']['PN_AUDIT_SNAPSHOT_FLASH']=str(out/'media.input.raw')
    p['argv']+=['--usb-protocol',u['usb_protocol']]
    p['argv'][p['argv'].index('--watch-pc-limit')+1]='4096'
    for row in u['touch']:p['argv']+=['--touch-at-us',*map(str,row)]
    for row in u['vbus']:p['argv']+=['--usb-vbus-at-us',*map(str,row)]
    p.update(wrapper=pin(Path(__file__).with_name('si34_reset_save_v3.py')),
             continuation_tool=pin(__file__),minimum_free_MiB=2200,running_free_MiB=1050)
    return p


def inputs_applied(u, s):
    require(type(s['machine_resets']) is int and type(s['scheduler_resets']) is int and
            s['machine_resets']==s['scheduler_resets']==0 and
            all(s['exception_counts'][i]==0 for i in (1,3,4)) and s['usb_pmu']['fault_count']==0,
            'unexpected reset/exception/device fault')
    watches=s['pc_watches']
    require([x['pc'] for x in watches]==u['watch_pc'] and
            all(integer(x['hits'],0,4096) and x['hits']==x['records'] for x in watches),
            'passive PC watch list or complete capture differs')
    require(not s['usb_actions_started'] and s['usb_actions']==[], 'USB queue is not supported by this UI entry')
    require(s['usb_protocol']==('nnse' if u['usb_protocol']=='nnse' else 'navnet'),'observed USB protocol differs')
    keys=s['timed_key_events'];require(len(keys)==len(u['keys']),'key count differs')
    for x,y in zip(keys,u['keys']):
        require(x['applied'] is True and [x['requested_ns'],x['row'],x['col'],int(x['pressed'])]==[y[0]*1000,*y[1:]],
                'key not exactly applied')
    def f32(x):return float(format(struct.unpack('<f',struct.pack('<f',x))[0],'.9g'))
    touch=s['timed_touch_events'];require(len(touch)==len(u['touch']),'touch count differs')
    for x,y in zip(touch,u['touch']):
        require(x['applied'] is True and [x['requested_ns'],x['x'],x['y'],int(x['contact']),int(x['down'])]==
                [y[0]*1000,f32(y[1]),f32(y[2]),*y[3:]],'touch not exactly applied')
    events=s['usb_vbus_events'];require(len(events)==len(u['vbus']) and s['usb_vbus_events_complete'] is True,
                                      'VBUS capture differs')
    for x,y in zip(events,u['vbus']):
        require(x['requested_ns']==y[0]*1000 and x['present'] is bool(y[1]) and x['attempted'] is True and
                x['status']==0 and x['guest_state_directly_written'] is False,'VBUS not exactly applied')


def cpu_observation_matches(parsed, observation, v):
    # Frozen x86_64 arm_state is 204 bytes; its first 64 bytes are r0..r15.
    # cpu_events is serialized separately. Keep the independent full CPU/NZCV
    # observation and match the complete reread before decoding register fields.
    cpu=parsed['cpu']
    require(len(cpu)==204 and hashlib.sha256(cpu).hexdigest()==parsed['state']['CPU_SHA256'],
            'complete final CPU reread differs')
    v.cpu_matches_metadata(parsed['state'],observation)
    require(list(struct.unpack_from('<16I',cpu,0))==observation['registers'],
            'full final registers differ')
    require(struct.unpack_from('<3I',cpu,72)==
            (observation['control'],observation['ttbr'],observation['domain']),
            'final CP15 identity differs')


def verify_child(result, request, v, observer):
    p=invocation(request['ui'],request['input_pair'],request['roles'],Path(result['request']['path']).parent)
    require(request['invocation']==p,'planned invocation differs')
    segment_path=checked(result['segment'])
    require(segment_path==Path(result['request']['path']).parent/'segment/result.json','owned segment path differs')
    for key,name in (('frame','frame.ppm'),('console','console.log')):
        require(checked(result[key])==segment_path.parent/name,'owned capture path differs')
    segment,actual=v.verify_segment(segment_path,'none')
    require(actual==p and p['action']=='none' and p['trigger']=='none' and
            p['raw_payload_intervention'] is False,'actual UI invocation differs')
    inputs_applied(request['ui'],segment['summary'])
    for phase in segment['phases']:
        require(phase['observation']['machine_resets']==phase['observation']['scheduler_resets']==0,
                'phase reset differs')
    final=segment['phases'][-1];pair=dict(snapshot=final['snapshot'],media=final['media'])
    require(result['final_pair']==pair and pair!=request['input_pair'],'actual final UI pair differs')
    checked(p['input_roles']['nand'])
    require(p['input_roles']['nand']['sha256']==request['input_pair']['media']['sha256'] and
            (Path(p['input_roles']['nand']['path']).stat().st_dev,Path(p['input_roles']['nand']['path']).stat().st_ino)!=
            (Path(request['input_pair']['media']['path']).stat().st_dev,Path(request['input_pair']['media']['path']).stat().st_ino),
            'independent exact media copy required')
    roles=request['roles']
    # sched_resume restores all callbacks from initialized core symbols; no input SNP rewrite.
    parsed=observer.snapshot_data_profile(v,pair['snapshot']['path'],pair['media']['path'],
        p['input_roles']['nand']['path'],roles['boot1']['path'],roles['binary']['path'],
        segment['delta']['path'],'resumed-core')
    cpu_observation_matches(parsed,final['observation'],v)
    return pair


def lineage(anchor_path, parent_path, v, observer):
    anchor_pin=pin(anchor_path);_,pair,roles=read_anchor(anchor_path,v,observer)
    stack=[];seen=set();p=parent_path
    while p is not None:
        ref=pin(p);require(ref['path'] not in seen and len(stack)<32,'cyclic/oversize UI ancestry')
        seen.add(ref['path']);result=load(p);request=parent_header(result,anchor_pin)
        stack.append((ref,result,request));p=checked(request['parent']) if request['parent'] else None
    previous=None
    for ref,result,request in reversed(stack):
        require(request['parent']==previous and request['input_pair']==pair and request['roles']==roles,
                'exact UI parent pair/roles differ')
        pair=verify_child(result,request,v,observer);previous=ref
    return anchor_pin,previous,pair,roles


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('anchor','ui','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--parent',type=Path);p.add_argument('--execute',action='store_true')
    a=p.parse_args(argv);u=ui_contract(load(a.ui));v,observer=dependencies()
    anchor,parent,pair,roles=lineage(a.anchor,a.parent,v,observer)
    out=a.output.absolute();require(not out.exists(),'new output required')
    require(not any(x.is_symlink() for x in (out,*out.parents)),'output symlink')
    expected=invocation(u,pair,roles,out);out.mkdir(parents=True)
    request=dict(schema=REQUEST_SCHEMA,anchor=anchor,parent=parent,input_pair=pair,
                 roles=roles,ui=u,invocation=expected,tool=pin(__file__))
    write(out/'REQUEST.json',request)
    if not a.execute:
        print(json.dumps(dict(request=pin(out/'REQUEST.json'),guest_executed=False,SI5_qualified=False)));return
    try:
        require(shutil.disk_usage(out).free>=2200*1048576,'2200 MiB independent copy gate')
        source=checked(pair['media']);target=out/'media.input.raw'
        with source.open('rb') as f,target.open('xb') as g:
            shutil.copyfileobj(f,g,1<<20);g.flush()
            import os
            os.fsync(g.fileno())
        target.chmod(0o444);require(pin(target)==expected['input_roles']['nand'] and
            (target.stat().st_dev,target.stat().st_ino)!=(source.stat().st_dev,source.stat().st_ino),
            'independent input copy differs')
        segment=v.execute_segment(expected,out/'segment')
        result=dict(schema=RESULT_SCHEMA,request=pin(out/'REQUEST.json'),segment=pin(out/'segment/result.json'),
            final_pair=dict(snapshot=segment['phases'][-1]['snapshot'],media=segment['phases'][-1]['media']),
            frame=pin(out/'segment/frame.ppm'),console=pin(out/'segment/console.log'),clean=True,SI5_qualified=False,strict_reopen_qualified=False,
            semantic_file_comparison_pending=True,physical_execution=False,tool=pin(__file__))
        verify_child(result,request,v,observer)
        require(pin(a.anchor)==anchor and (parent is None or pin(a.parent)==parent),'ancestor changed during UI')
        for ref in [*pair.values(),*roles.values()]:checked(ref)
        write(out/'RESULT.json',result)
        print(json.dumps(dict(result=pin(out/'RESULT.json'),clean=True,SI5_qualified=False)))
    except BaseException as error:
        write(out/'FAILURE.json',dict(error=type(error).__name__+': '+str(error),clean=False,
            SI5_qualified=False,strict_reopen_qualified=False,original_evidence_modified=False))
        raise


if __name__=='__main__':main()
