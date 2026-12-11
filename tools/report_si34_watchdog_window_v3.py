#!/usr/bin/env python3
"""Observe the third exact window; frozen v1/v2 remain independently replayable.

V1 remains frozen. Its trace pairing is reused; the partial-request label is
explicitly rebound to the verified new parent's request, never assumed1537.
"""
import argparse,gzip,json,struct,sys
from pathlib import Path
import report_si34_watchdog_window as V1
import report_si34_watchdog_window_v2 as V2
sys.path.insert(0,str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram,Memory
pin,load,check,save=V1.pin,V1.load,V1.check,V1.save

def prepare(previous_contract,parent_path,ui_path):
    old=load(pin(previous_contract))
    check(old['schema']=='si34-watchdog-window-contract/2','v3 requires frozen v2 contract')
    previous=V2.inspect(previous_contract,parent_path)
    p=load(previous['result']);r=load(old['runtime']);pl=load(p['plan'])
    check(pl['build']==old['build']and pl['inputs']['model']==old['model'],'mixed build/model')
    check(p['summary']['ttbr']&~0x3fff==r['private_ttbr'],'parent is not in private service')
    sn=p['paired_state']['snapshot'];check(pin(sn['path'])==sn,'snapshot changed')
    ram,_=read_ram(sn['path'],p['summary']);m=Memory(ram,r['private_ttbr'])
    names=['magic','version','op','epoch','lba','count','payload','sequence','status_word','completed']
    request=dict(zip(names,struct.unpack('<10I',m.read(r['symbols']['pnsg_request'],40))))
    calls=m.u32(r['symbols']['pnsg_calls']);busy=m.u32(r['symbols']['pnsg_busy']);fault=m.u32(r['symbols']['pnsg_fault'])
    check(request['magic']==0x33524e50 and request['version']==1 and request['op']in(1,2),'request identity')
    check(busy==1 and fault==0 and request['sequence']==calls+1 and request['status_word']==0xffffffff and request['completed']==0,'not exact in-flight request')
    check(request['payload']==r['symbols']['pnsg_payload'] and 1<=request['count']<=4 and request['lba']+request['count']<=r['sectors'],'request bounds')
    check(pin(sn['path'])==sn,'snapshot changed while reading request')
    ui=load(pin(ui_path));check(ui==load(old['UI']),'continuation UI differs')
    c={**old,'schema':'si34-watchdog-window-contract/3','tool':pin(__file__),
       'first_reader':old['first_reader'],'second_reader':old['tool'],'previous_contract':pin(previous_contract),
       'parent':previous['result'],'parent_pair':p['paired_state'],'UI':pin(ui_path),
       'initial_inflight_request':request['sequence'],'initial_request_RAM':request,
       'parent_gateway_calls':calls,'parent_private_TTBR':p['summary']['ttbr'],
       'parent_trace_reverified_without_execution':True}
    return c

def summarize(events,counts,c,anchors,end_step):
    result=V1.summarize(events,counts,c,anchors,end_step)
    # V1's numeric label is not involved in matching events or time bounds.
    # Never export that historical label for a different parent.
    for partial in result['partial_service_intervals']:
        if 'request'in partial:
            check(partial['kind'].startswith('initial_request'),'unexpected labelled partial')
            partial['request']=c['initial_inflight_request']
            partial['request_identity_source']='current parent snapshot, shared request structure'
    return result

def inspect(contract_path,result_path):
    cs=pin(contract_path);c=load(cs)
    check(c['schema']=='si34-watchdog-window-contract/3'and pin(__file__)==c['tool'],'v3 contract/tool differs')
    check(pin(V1.__file__)==c['first_reader'],'frozen v1 reader changed')
    check(pin(V2.__file__)==c['second_reader'],'frozen v2 reader changed')
    for key in ('runtime','build','gateway_ELF','resident_ELF','raw','parent','UI','model','previous_contract'):
        check(pin(c[key]['path'])==c[key],'changed contract dependency '+key)
    rs=pin(result_path);r=load(rs);p=load(r['plan']);inv=load(r['invocation'])
    check(p['source_result']==c['parent']and p['build']==c['build'],'mixed parent/build')
    check(p['inputs']['snapshot']==c['parent_pair']['snapshot']and p['inputs']['model']==c['model'],'mixed snapshot/model')
    check(inv['argv']==p['argv']and inv['plan']==r['plan'],'execution/plan differs')
    args=p['argv'];check(args[args.index('--watch-pc-limit')+1]=='64','watch limit changed')
    check([int(args[i+1],0)for i,x in enumerate(args)if x=='--watch-pc']==[x['pc']for x in c['watches']],'watch argv differs')
    check(args[args.index('--max-guest-us')+1]=='5000000','window duration changed')
    check(not any(x in args for x in ['--key-at-us','--touch-at-us','--send-file','--get-file']),'window has input/USB')
    s=r['summary'];check(r['model_segment_accepted']and r['source_inputs_unchanged']and r['clean_model_segment'],'unaccepted segment')
    check(s['machine_resets']==s['scheduler_resets']==s['unsupported_accesses']==0,'reset/unsupported: separate failure diagnosis required')
    tracepath=Path(result_path).parent/'trace.jsonl.gz'
    with gzip.open(tracepath,'rt')as f:events=[json.loads(l)for l in f]
    anchors=[(0,0)]+[(e['step'],e['applied_ns'])for e in events if e.get('kind')=='observed-frame']+[(s['instructions'],s['guest_elapsed_ns'])]
    check(anchors==sorted(anchors)and all(a[1]<=b[1]for a,b in zip(anchors,anchors[1:])),'nonmonotonic actual time anchors')
    analysis=summarize(events,{x['pc']:x for x in s['pc_watches']},c,anchors,s['instructions'])
    check(all(pin(x['path'])==x for x in r['paired_state'].values()),'changed paired endpoint')
    return dict(schema='si34-watchdog-short-window-observation/3',tool=pin(__file__),first_reader=c['first_reader'],second_reader=c['second_reader'],
       contract=cs,result=rs,invocation=r['invocation'],plan=r['plan'],trace=pin(tracepath),paired_state=r['paired_state'],
       initial_inflight_request=c['initial_inflight_request'],initial_request_RAM=c['initial_request_RAM'],
       actual_frame_time_anchors=[dict(step=x,nanoseconds=y)for x,y in anchors],analysis=analysis,
       step_to_frequency_time_conversion=False,endpoint_further_RAM_observation_required=True,
       watchdog_failure_root_cause_proven=False,guest_executed_by_reader=False,new_NAND_created_by_reader=False,
       Standard_Home_qualified=False)

def main():
    ap=argparse.ArgumentParser(description=__doc__);sub=ap.add_subparsers(dest='command',required=True)
    p=sub.add_parser('prepare')
    for key in ('previous-contract','parent','ui','output'):p.add_argument('--'+key,type=Path,required=True)
    p=sub.add_parser('read')
    for key in ('contract','result','output'):p.add_argument('--'+key,type=Path,required=True)
    a=ap.parse_args();value=prepare(a.previous_contract,a.parent,a.ui)if a.command=='prepare'else inspect(a.contract,a.result)
    print(json.dumps(save(a.output,value)))
if __name__=='__main__':main()
