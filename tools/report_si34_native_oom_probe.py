#!/usr/bin/env python3
"""Read diagnostic OOM endpoints and an explicit ordinary continuation chain.

Freed ledger storage is never decoded. A prior, still-owned ledger endpoint is
required to substantiate every pressure-record release after the ledger dies.
This observer does not execute guest code or authorize a failed run to resume.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from build_si34_native_oom_probe import load_module, ABI
from si34_cm24_return import check, pin, sha
from report_si34_native_save import report as save_report, read_ram, SnapshotMemory, read_sram, fields
from si34_memory_pressure import pool_list

STATE=('magic stage fault task cpsr caller_lr default_pool pool_count_before ledger record_count pressure_bytes '
       'release_count verified_release_count original_called original_returned original_request original_result '
       'original_errno current_phase current_index bound_reached ledger_free_called ledger_free_returned '
       'ledger_free_verified bypass_calls')
RECORD='pointer requested kind owner extent free_called free_returned free_verified'
PHASE='request calls allocated native_NULL errno_value'
STAGES={0:'not-entered',1:'ledger-allocation',2:'native-pressure-allocation',3:'original-52-byte-wrapper',
        4:'original-wrapper-returned',5:'pressure-release',6:'ledger-retained-after-pressure-release',
        7:'ledger-freed',8:'one-shot-completed',255:'terminal'}

def pool_inventory(memory):
    count,head=memory.p32(0x11486a5c),memory.p32(0x11486a68)
    check(0<count<=81,'bounded native pool count');a=head;seen=set();pools=[]
    for _ in range(count):
        check(a not in seen,'descriptor cycle');seen.add(a)
        raw=memory.physical(a,68);w=struct.unpack('<17I',raw)
        check(w[5]==0x44594e41 and memory.p32(w[0]+4)==a and memory.p32(w[1])==a,'descriptor reciprocal links')
        p=pool_list(memory,dict(address=hex(a),raw_hex=raw.hex(),name=raw[24:32].split(b'\0')[0].decode('ascii','replace')))
        check(p['free_list_consistent'],'native DYNA list consistency');pools.append(p);a=w[1]
    check(a==head,'descriptor list closure');fixed=[]
    for d in [0x1131bbd8+i*88 for i in range(5)]+[0x1148263c]:
        w=struct.unpack('<22I',memory.physical(d,88));check(w[3]==0x50415254 and w[9]<=65536,'PART metadata')
        a=w[11];seen=set()
        for _ in range(w[9]):
            check(a and a not in seen and w[6]<=a<=w[6]+w[7]-8 and memory.p32(a+4)==d,'PART free chain')
            seen.add(a);a=memory.p32(a)
        check(a==0,'PART free chain length')
        fixed.append(dict(address=d,base=w[6],bytes=w[7],item=w[8],available=w[9],allocated=w[10],free_headers=sorted(seen)))
    return dict(dynamic=pools,fixed=fixed)

def free_membership(record,pools):
    if record['kind']==1:
        p=next((p for p in pools['fixed'] if p['address']==record['owner']),None)
        return bool(p and record['pointer']-8 in p['free_headers'])
    p=next((p for p in pools['dynamic'] if int(p['descriptor']['address'],16)==record['owner']),None)
    return bool(p and any(n['status']==1 and n['address']+16<=record['pointer'] and
                record['pointer']+record['requested']<=n['end'] for n in p['nodes']))

def observe_one(module_path,result_path,allow_failed=False):
    module,pages,symbols=load_module(module_path)
    start=module['assigned_reservation'][0]
    save=save_report(Path(module['save_module']['path']),result_path,allow_failed)
    result=json.loads(result_path.read_text());ram,_=read_ram(save['snapshot']['path'],result['summary'])
    memory=SnapshotMemory(ram,result['summary']['ttbr'],read_sram(save['snapshot']['path']))
    verified=[]
    for load in module['loads']:
        if load['flags']!=5:continue
        a,n=load['address'],load['bytes'];data=memory.physical(a,n)
        check(data==pages[a-start:a-start+n],'diagnostic RX differs')
        verified.append(dict(address=a,bytes=n,sha256=sha(data)))
    for guard in module['original_ranges']:
        check(sha(memory.physical(guard['address'],guard['bytes']))==guard['sha256'],'native allocation/free code differs')
    a=symbols['pnmp_cm24'];state=fields(memory,a,'<25I',STATE)
    ledger=fields(memory,a+100,'<8I',RECORD)
    phases=[fields(memory,a+132+i*20,'<5I',PHASE) for i in range(6)]
    for index,phase in enumerate(phases):
        phase['allocator']=0x103292e0 if index==5 and module.get('final_pressure_allocator')=='original-wrapper' else 0x10421120
    check(state['record_count']<=ABI['capacity'],'record bound exceeded')
    issues=[];pools=None
    try:pools=pool_inventory(memory)
    except (ValueError,struct.error) as e:issues.append('pool inventory: '+str(e))
    records=[];ledger_read=False
    # Never read the former allocation once any ledger-free call began.
    if state['ledger'] and not state['ledger_free_called']:
        check(0x10000000<=state['ledger']<=0x12000000-ABI['ledger_bytes'],'ledger outside RAM')
        records=[fields(memory,state['ledger']+i*32,'<8I',RECORD) for i in range(state['record_count'])]
        ledger_read=True
        if len({v['pointer'] for v in records})!=len(records):issues.append('duplicate pressure pointer')
        if sum(v['requested'] for v in records)!=state['pressure_bytes']:issues.append('pressure byte sum')
        if sum(v['allocated'] for v in phases)!=len(records):issues.append('phase allocation count')
        for i,v in enumerate(records):
            if v['kind'] not in (1,2,3,4) or v['requested']>v['extent']:issues.append('invalid allocation identity row '+str(i))
            if v['free_verified'] and not (v['free_called']==v['free_returned']==1):issues.append('invalid free receipt row '+str(i))
            v['currently_free_in_original_native_chain']=free_membership(v,pools) if pools else None
    checkpoints=[]
    names={v:k for k,v in symbols.items() if k.startswith('pnmp_')}
    for w in save['pc_watches']['records']:
        if w['pc'] in names or w['pc'] in (0x103292e0,0x10329064):
            checkpoints.append(dict(w,name=names.get(w['pc'],'original_native_allocation_wrapper')))
    null_receipt=(state['magic']==0x504d4f50 and state['original_called']==state['original_returned']==1 and
                  state['original_request']==52 and state['original_result']==0)
    null_watch=any(w['pc']==symbols['pnmp_original_return_observed'] and w['registers'][0]==0 for w in checkpoints)
    pressure_discharged=(ledger_read and state['stage']==6 and state['fault']==0 and
        state['release_count']==state['verified_release_count']==len(records) and
        all(v['free_called']==v['free_returned']==v['free_verified']==1 and
            v['currently_free_in_original_native_chain'] for v in records) and not issues)
    if pressure_discharged:
        check(ledger['pointer']==state['ledger'] and ledger['requested']==ABI['ledger_bytes'] and
              not free_membership(ledger,pools),'retained ledger is not still owned')
    out=dict(result=pin(result_path),module=pin(module_path),trigger_attempt=module.get('trigger_attempt',1),stage=STAGES.get(state['stage'],'unknown'),
        state_address=a,state=state,ledger_record=ledger,phases=phases,pressure_records=records,
        final_pressure_allocator=module.get('final_pressure_allocator','low-level'),
        final_pressure_wrapper_NULL_observed=bool(module.get('final_pressure_allocator')=='original-wrapper' and phases[5]['native_NULL']==1),
        native_reclaim_callback_at_endpoint=memory.p32(0x11406e3c),
        pressure_domain_counts=dict(Counter(str(x['kind']) for x in records)),
        ledger_decoded_while_retained=ledger_read,freed_ledger_storage_read=False,
        all_pressure_records_freed_at_retained_ledger_endpoint=pressure_discharged,
        native_52_byte_NULL_receipt=null_receipt,native_52_byte_NULL_PC_watch=null_watch,
        allocator_checkpoints=checkpoints,verified_RX=verified,verified_native_ranges=module['original_ranges'],
        pools=pools,consistency_issues=issues,save=save)
    check(pin(result_path)==out['result'] and pin(module_path)==out['module'],'observer inputs changed')
    return out

def report(module_path,result_paths,allow_failed=False):
    check(1<=len(result_paths)<=16,'bounded explicit continuation chain required')
    observations=[observe_one(module_path,p,allow_failed) for p in result_paths]
    links=[]
    for before,after in zip(observations,observations[1:]):
        r=json.loads(Path(after['result']['path']).read_text());plan_pin=r['plan']
        check(pin(plan_pin['path'])==plan_pin,'continuation plan changed');plan=json.loads(Path(plan_pin['path']).read_text())
        check(plan['source_result']==before['result'],'continuation parent RESULT is not the prior observed endpoint')
        check(plan['inputs']['snapshot']==before['save']['snapshot'],'continuation parent snapshot differs')
        media=r['materialized_media']['before'];parent=before['save']['NAND']
        check(all(media[k]==parent[k] for k in ('bytes','sha256')),'continuation NAND identity differs')
        if before['state']['magic']:
            for k in ('magic','task','ledger','record_count','pressure_bytes','original_request','original_result','original_returned'):
                check(after['state'][k]==before['state'][k],'one-shot diagnostic identity changed across continuation')
        else:check(after['state']['magic'] in (0,0x504d4f50),'invalid first diagnostic activation')
        links.append(dict(plan=plan_pin,source_result=before['result'],destination_result=after['result'],
                          paired_parent_exact=True,guest_PC_register_injection=False))
    last=observations[-1];s=last['state']
    retained=next((o for o in observations if o['all_pressure_records_freed_at_retained_ledger_endpoint']),None)
    freed=bool(retained and s['stage']==8 and s['fault']==0 and s['ledger_free_called']==s['ledger_free_returned']==s['ledger_free_verified']==1 and
               all(last['ledger_record'][k]==1 for k in ('free_called','free_returned','free_verified')))
    cleaned=next((o for o in observations if o['save']['retryable_failure_receipt']),None)
    retry=bool(freed and cleaned and last['save']['completed_save_receipt'] and
               last['save']['receipt']['attempt']>cleaned['save']['receipt']['attempt'] and s['bypass_calls']>=1 and
               last['save']['receipt']['document']==cleaned['save']['receipt']['document'] and
               last['save']['paths']['target']['text']==cleaned['save']['paths']['target']['text'])
    null=bool(retained and retained['native_52_byte_NULL_receipt'] and retained['native_52_byte_NULL_PC_watch'])
    accepted=all(o['save']['model_segment_accepted'] for o in observations)
    return dict(schema='si34-native-OOM-probe-observation/1',module=pin(module_path),observations=observations,
        exact_continuation_links=links,real_original_52_byte_NULL_observed=null,
        all_pressure_and_ledger_free_receipts_complete=freed,
        checked_serializer_failure_cleanup_observed=bool(cleaned),later_ordinary_save_success_observed=retry,
        complete_diagnostic_sequence_observed=bool(accepted and null and freed and cleaned and retry),
        original_acceptances_preserved=True,execution_resume_permitted=False,physical_execution=False,
        production_allocator_or_whole_system_qualification=False,observer_only=True,tool=pin(__file__))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--module',type=Path,required=True)
    p.add_argument('--result',type=Path,action='append',required=True,help='ordered exact parent-to-child endpoints')
    p.add_argument('--output',type=Path,required=True);p.add_argument('--allow-failed-clean-observation',action='store_true')
    a=p.parse_args();r=report(a.module.resolve(),[p.resolve() for p in a.result],a.allow_failed_clean_observation)
    with a.output.open('x') as f:json.dump(r,f,indent=2);f.write('\n')
    print(json.dumps(dict(output=pin(a.output),complete_diagnostic_sequence_observed=r['complete_diagnostic_sequence_observed'])))

if __name__=='__main__':main()
