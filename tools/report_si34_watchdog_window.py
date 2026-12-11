#!/usr/bin/env python3
"""Pin existing ELF watch points, then read an ordinary short-window receipt.

No guest execution. Instruction steps order observations; only actual frame
timestamps provide elapsed-time bounds. The initial in-flight request is partial.
"""
import argparse,gzip,hashlib,json,struct,sys
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
from elftools.elf.elffile import ELFFile

ROOT=Path('/path/to/private-workspace')
PARENT_SHA='670c7636fdbc7845075ba4fe077ef1998938de5c5ddaa92e458c4aea72049389'
MODEL_SHA='119a840670c477bd88eb1e5aa727c5396469691745212a8a474b90662810353a'
RUNTIME_SHA='8632b89e8c685f718aa27ec2b3c9687664ce20af05d279322a98b7e3221d3d1f'
RAW_SHA='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
BASE=0x10000000
def check(ok,message):
    if not ok:raise ValueError(message)
def pin(p):
    p=Path(p).resolve(strict=True);h=hashlib.sha256()
    with p.open('rb')as f:
        for b in iter(lambda:f.read(65536),b''):h.update(b)
    return dict(path=str(p),bytes=p.stat().st_size,sha256=h.hexdigest())
def load(spec):
    check(pin(spec['path'])==spec,'changed input '+spec['path'])
    return json.loads(Path(spec['path']).read_text())
def save(path,data):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('x')as f:json.dump(data,f,indent=2);f.write('\n')
    return pin(path)
def function(path,name):
    with Path(path).open('rb')as f:
        e=ELFFile(f);s=e.get_section_by_name('.symtab').get_symbol_by_name(name)
        check(s is not None and len(s)==1,'ELF symbol identity')
        s=s[0];sec=e.get_section(s['st_shndx']);a=s['st_value'];off=a-sec['sh_addr']
        b=sec.data()[off:off+s['st_size']]
    return a,b,list(Cs(CS_ARCH_ARM,CS_MODE_ARM).disasm(b,a))

def prepare(runtime_path,parent_path,ui_path):
    rs=pin(runtime_path);check(rs['sha256']==RUNTIME_SHA,'unexpected runtime')
    r=load(rs);parent=pin(parent_path);check(parent['sha256']==PARENT_SHA,'expected exact R2 parent')
    p=load(parent);pl=load(p['plan']);build=load(pl['build'])
    check(build['runtime']==rs and pl['inputs']['model']['sha256']==MODEL_SHA,'candidate/model mismatch')
    raw=Path(r['stock_raw']['path']).read_bytes();check(pin(r['stock_raw']['path'])==r['stock_raw'] and r['stock_raw']['sha256']==RAW_SHA,'CM24 input')
    check(pin(r['elf']['path'])==r['elf'],'gateway ELF pin')
    cap=load(r['capsule']);resident=cap['initial_elf'];check(pin(resident['path'])==resident,'resident ELF pin')
    a,b,ins=function(r['elf']['path'],'pnsg_enter');check(a==r['symbols']['pnsg_enter'],'entry symbol')
    call=[i for i in ins if i.mnemonic=='blx' and i.op_str=='ip'];check(len(call)==1,'one resident call')
    ret=call[0].address+4
    restored=[i for i in ins if i.address>ret and i.mnemonic=='mov' and i.op_str=='sp, r5'];check(len(restored)==1,'common stack restore')
    _,_,transfer=function(r['elf']['path'],'pnsi_resident_transfer')
    restores=[i for i in transfer if i.mnemonic=='msr' and i.op_str=='cpsr_c, r8'];check(len(restores)==1,'outer CPSR restore')
    transfer_return=restores[0].address+4
    service,sb,_=function(resident['path'],'pnr_service_entry');check(service==r['service_symbols']['pnr_service_entry'],'service entry symbol')
    gateway_bytes={i.address:int.from_bytes(i.bytes,'little')for i in ins+transfer}
    specs=[('native_feed',0x10338ee4,'common'),('Watch_loop',0x10338f18,'common'),
       ('legacy_fwrite_return',0x114fa180,'common'),('resident_entry',service,'private'),
       ('resident_return_private',ret,'private'),('common_restored',restored[0].address,'common'),
       ('transfer_return_restored_IF',transfer_return,'common'),('LOGFS_format_return',0x114fa458,'common')]
    rows=[]
    for name,pc,domain in specs:
        op=int.from_bytes(sb[:4],'little')if name=='resident_entry'else gateway_bytes.get(pc)
        if op is None:op=struct.unpack_from('<I',raw,pc-BASE)[0]
        rows.append(dict(name=name,pc=pc,domain=domain,ttbr=r['private_ttbr']if domain=='private'else 0xa4004000,opcode=op))
    ui=load(pin(ui_path));check(ui==dict(seconds=5,events=[],watch_pc=[x['pc']for x in rows],frames=[1,2,3,4,4.9]),'UI contract differs')
    return dict(schema='si34-watchdog-window-contract/1',tool=pin(__file__),runtime=rs,build=pl['build'],
       gateway_ELF=r['elf'],resident_ELF=resident,raw=r['stock_raw'],parent=parent,
       parent_pair=p['paired_state'],UI=pin(ui_path),model=pl['inputs']['model'],watches=rows,
       watch_record_limit=64,initial_inflight_request=1537,initial_private_interval_is_partial=True,
       service_return_derived_from='instruction following actual gateway ELF BLX ip',
       common_restore_derived_from='actual ELF MOV sp,r5 after saved TTBR/domain/cache restoration',
       transfer_return_derived_from='instruction following actual ELF MSR cpsr_c,r8',
       timing='Only actual observed-frame applied_ns anchors bound time; no step/frequency conversion',
       guest_executed=False,new_NAND_created=False)

def time_envelope(step,anchors):
    # Several frame timestamps can share one step while the CPU is idle.
    # Equal step numbers alone do not order an instruction against those frames.
    if step==0:return [0,0]
    if step==anchors[-1][0]:return [anchors[-1][1],anchors[-1][1]]
    before=[n for s,n in anchors if s<step];after=[n for s,n in anchors if s>step]
    check(before and after,'event outside time anchors')
    return [max(before),min(after)]
def interval(start,end,anchors):
    a=time_envelope(start,anchors);b=time_envelope(end,anchors)
    return dict(instruction_steps=end-start,elapsed_ns_lower=max(0,b[0]-a[1]),elapsed_ns_upper=b[1]-a[0],
        entry_time_envelope_ns=a,return_time_envelope_ns=b,exact_elapsed_time_available=False)

def summarize(events,counts,c,anchors,end_step):
    specs={x['pc']:x for x in c['watches']};names={x['name']:x['pc']for x in c['watches']}
    check(set(counts)==set(specs),'watch set differs')
    selected=[e for e in events if e.get('kind')=='pc-watch']
    check(all(e['pc']in specs for e in selected),'undeclared watch record')
    check(all(a['step']<=b['step']for a,b in zip(selected,selected[1:])),'unordered watch events')
    accounting=[]
    for pc,spec in specs.items():
        rows=[e for e in selected if e['pc']==pc];cnt=counts[pc]
        check(cnt['records']==min(cnt['hits'],64)==len(rows),'watch record count/limit differs')
        check([e['hit']for e in rows]==list(range(1,len(rows)+1)),'watch ordinal gap')
        for e in rows:
            check(e['width']==4 and e['opcode']==spec['opcode'],'watch instruction differs')
            check(e['ttbr']&~0x3fff==spec['ttbr'],'watch TTBR domain differs')
        accounting.append(dict(name=spec['name'],pc=pc,hits=cnt['hits'],records=cnt['records'],
            limit_reached=cnt['hits']>=64,truncated=cnt['hits']>cnt['records']))
    truncated=any(x['truncated']for x in accounting)
    active=None;initial_pending=True;pending_common=None;intervals=[];partial=[];transitions=[]
    # Pair only the exact recorded prefix. Truncation bars a whole-window maximum claim.
    for e in selected:
        name=specs[e['pc']]['name'];e=e|{'name':name,'time_envelope_ns':time_envelope(e['step'],anchors)}
        if name=='resident_entry':
            if active is not None:check(truncated,'unpaired resident entry')
            active=e
        elif name=='resident_return_private':
            if active is None:
                if initial_pending:
                    partial.append(dict(kind='initial_request_tail',request=1537,end=e,
                        observed_tail_bounds=interval(0,e['step'],anchors),full_call_duration_available=False))
                    initial_pending=False
                else:check(truncated,'resident return without entry')
            else:
                intervals.append(dict(entry=active,returned=e,**interval(active['step'],e['step'],anchors),
                    native_result=e['registers'][0]));active=None
            pending_common=e
        elif name=='common_restored':
            check(pending_common is not None or truncated,'common restore without service return')
            if pending_common is not None:
                transitions.append(dict(private_return_step=pending_common['step'],common_step=e['step'],
                    saved_common_ttbr=e['registers'][6]&~0x3fff,observed_ttbr=e['ttbr']&~0x3fff,
                    I_F_mask=e['cpsr']&0xc0));pending_common=None
    if initial_pending:
        partial.append(dict(kind='initial_request_still_inflight_or_unobserved',request=1537,
            observed_window_steps=end_step,full_call_duration_available=False))
    if active is not None:
        partial.append(dict(kind='final_call_head',entry=active,
            observed_head_bounds=interval(active['step'],end_step,anchors),full_call_duration_available=False))
    returns=[e for e in selected if e['pc']==names['transfer_return_restored_IF']]
    for e in returns:check(e['cpsr']&0xdf==e['registers'][8]&0xdf,'outer original mode/I/F restoration differs')
    writes=[e for e in selected if e['pc']==names['legacy_fwrite_return']]
    return dict(watch_accounting=accounting,any_watch_truncated=truncated,full_window_maximum_claim_allowed=not truncated and not partial,
        complete_recorded_service_intervals=intervals,partial_service_intervals=partial,common_transitions=transitions,
        complete_recorded_interval_max_upper_ns=max((x['elapsed_ns_upper']for x in intervals),default=None),
        original_feed_records=[e for e in selected if e['pc']==names['native_feed']],
        Watch_loop_records=[e for e in selected if e['pc']==names['Watch_loop']],
        successful_legacy_fwrite_records=[e for e in writes if e['registers'][0]==2048],
        failed_legacy_fwrite_records=[e for e in writes if e['registers'][0]!=2048],
        wrapper_returns=[dict(step=e['step'],result=e['registers'][0],I_F_mask=e['cpsr']&0xc0,
            original_saved_I_F_mask=e['registers'][8]&0xc0)for e in returns],
        format_return_records=[e for e in selected if e['pc']==names['LOGFS_format_return']])

def inspect(contract_path,result_path):
    cs=pin(contract_path);c=load(cs);check(c['schema']=='si34-watchdog-window-contract/1','contract schema')
    check(pin(__file__)==c['tool'],'reader changed after watch contract was frozen')
    for key in ('runtime','build','gateway_ELF','resident_ELF','raw','parent','UI','model'):check(pin(c[key]['path'])==c[key],'changed contract dependency '+key)
    rs=pin(result_path);r=load(rs);p=load(r['plan']);inv=load(r['invocation'])
    check(p['source_result']==c['parent'] and p['build']==c['build'],'mixed parent/build')
    check(p['inputs']['snapshot']==c['parent_pair']['snapshot'] and p['inputs']['model']==c['model'],'mixed snapshot/model')
    check(inv['argv']==p['argv'] and inv['plan']==r['plan'],'execution/plan differs')
    args=p['argv'];check(args[args.index('--watch-pc-limit')+1]=='64','watch limit changed')
    check([int(args[i+1],0)for i,x in enumerate(args)if x=='--watch-pc']==[x['pc']for x in c['watches']],'watch argv differs')
    check(args[args.index('--max-guest-us')+1]=='5000000','window duration changed')
    check(not any(x in args for x in ['--key-at-us','--touch-at-us','--send-file','--get-file']),'window has input/USB')
    s=r['summary'];check(r['model_segment_accepted'] and r['source_inputs_unchanged'] and r['clean_model_segment'],'unaccepted segment')
    check(s['machine_resets']==s['scheduler_resets']==s['unsupported_accesses']==0,'reset/unsupported: separate failure diagnosis required')
    tracepath=Path(result_path).parent/'trace.jsonl.gz'
    with gzip.open(tracepath,'rt')as f:events=[json.loads(l)for l in f]
    anchors=[(0,0)]+[(e['step'],e['applied_ns'])for e in events if e.get('kind')=='observed-frame']+[(s['instructions'],s['guest_elapsed_ns'])]
    check(anchors==sorted(anchors) and all(a[1]<=b[1]for a,b in zip(anchors,anchors[1:])),'nonmonotonic actual time anchors')
    counts={x['pc']:x for x in s['pc_watches']};analysis=summarize(events,counts,c,anchors,s['instructions'])
    check(all(pin(x['path'])==x for x in r['paired_state'].values()),'changed paired endpoint')
    return dict(schema='si34-watchdog-short-window-observation/1',tool=pin(__file__),contract=cs,result=rs,
        invocation=r['invocation'],plan=r['plan'],trace=pin(tracepath),paired_state=r['paired_state'],
        actual_frame_time_anchors=[dict(step=x,nanoseconds=y)for x,y in anchors],analysis=analysis,
        parent_request1537_was_already_inflight=True,step_to_frequency_time_conversion=False,
        endpoint_further_RAM_observation_required=True,watchdog_failure_root_cause_proven=False,
        guest_executed_by_reader=False,new_NAND_created_by_reader=False,Standard_Home_qualified=False)

def main():
    ap=argparse.ArgumentParser(description=__doc__);sub=ap.add_subparsers(dest='command',required=True)
    p=sub.add_parser('prepare')
    for key in ('runtime','parent','ui','output'):p.add_argument('--'+key,type=Path,required=True)
    p=sub.add_parser('read')
    for key in ('contract','result','output'):p.add_argument('--'+key,type=Path,required=True)
    a=ap.parse_args();value=prepare(a.runtime,a.parent,a.ui)if a.command=='prepare'else inspect(a.contract,a.result)
    print(json.dumps(save(a.output,value)))
if __name__=='__main__':main()
