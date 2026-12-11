#!/usr/bin/env python3
"""Observe accepted or failed CM32 endpoints without promoting failures to passes."""
import argparse, gzip, hashlib, json, struct
from pathlib import Path
from verify_si2_runtime_state import Snapshot, observe_pools, pin, same_pin
from si34_reset_memory import RAM, require
from si3_memory_layout import FIXED_TABLE, LITERAL


def pool_list(ram,pool):
    w=struct.unpack('<17I',bytes.fromhex(pool['raw_hex']))
    owner,base,size,head=int(pool['address'],16),w[8],w[9],w[13]
    nodes={};a=head;errors=[]
    for _ in range(65536):
        if a in nodes or a%4 or not base<=a<=base+size-24:
            errors.append('invalid node address/cycle');break
        n=struct.unpack('<6I',ram.physical(a,24))
        if n[3]!=owner or n[2] not in (0,1):errors.append('owner/status mismatch')
        length=n[0]-a-16 if n[2] else 0
        if length<0 or (n[2] and n[0]>base+size):errors.append('invalid extent');break
        nodes[a]={'address':a,'end':n[0],'status':n[2],'payload_bytes':length,'next':n[4],'previous':n[5]}
        a=n[4]
        if a==head:break
    else:errors.append('list bound exceeded')
    for a,n in nodes.items():
        if n['next'] not in nodes or n['previous'] not in nodes or nodes[n['next']]['previous']!=a or nodes[n['previous']]['next']!=a:
            errors.append('reciprocal-link mismatch');break
    free=[n for n in nodes.values() if n['payload_bytes']>0];overlap=[]
    for i,a in enumerate(free):
        for b in free[i+1:]:
            lo=max(a['address']+16,b['address']+16);hi=min(a['end'],b['end'])
            if lo<hi:overlap.append({'nodes':[hex(a['address']),hex(b['address'])],'overlap_bytes':hi-lo})
    total=sum(n['payload_bytes'] for n in nodes.values());largest=max([n['payload_bytes'] for n in nodes.values()] or [0])
    if total!=w[11]:errors.append('free-list payload sum differs from pool counter')
    if overlap:errors.append('free payload extents overlap')
    return {'descriptor':pool,'nodes':list(nodes.values()),'claimed_payload_sum':total,
        'counter_available':w[11],'claimed_largest_payload':largest,'overlaps':overlap,'errors':errors,
        'free_list_consistent':not errors,'validated_total_free_payload':None if errors else total,
        'validated_largest_free_payload':None if errors else largest,'native_allocator_peak_measured':False}


def inspect(directory):
    directory=directory.resolve(strict=True);r=json.loads((directory/'result.json').read_text())
    invocation=json.loads((directory/'invocation.json').read_text());summary=json.loads((directory/'summary.json').read_text())
    require(summary==r['summary'] and summary['ram_mib']==32,'summary mismatch')
    require(same_pin(pin(directory/'invocation.json'),r['invocation']),'invocation changed')
    artifacts={}
    for name in ('final.snp','resident.ram.bin','module.ram.bin'):
        artifacts[name]=pin(directory/name);expected=next(x for x in r['artifacts'] if Path(x['path']).name==name)
        require(same_pin(artifacts[name],expected),'artifact differs: '+name)
    runtime_path=Path(invocation['input_roles']['runtime']['path']);runtime=json.loads(runtime_path.read_text())
    require(same_pin(pin(runtime_path),invocation['input_roles']['runtime']),'runtime metadata changed')
    s=Snapshot(directory/'final.snp',{'nand':4232,'arm':204,'cpu_events':4})
    ram=RAM(b''.join(s.physical(0x10000000+i,65536) for i in range(0,32<<20,65536)))
    s.f.seek(s.memory_offset+0x80000+(32<<20));sram=s.exact(65536)+s.exact(65536);s.finish()
    def physical(address,n):
        if 0xa4000000<=address<address+n<=0xa4020000:return sram[address-0xa4000000:address-0xa4000000+n]
        return ram.physical(address,n)
    def word(address):return struct.unpack('<I',physical(address,4))[0]
    ttbr=summary['ttbr']&~0x3fff
    def translation(address):
        l1=word(ttbr+(address>>20)*4);t={'virtual':hex(address),'first_level_descriptor':hex(l1),'mapped':False}
        if l1&3==2:t.update(mapped=True,physical=(l1&0xfff00000)|(address&0xfffff))
        elif l1&3==1:
            l2=word((l1&~0x3ff)+((address>>12)&255)*4);t['second_level_descriptor']=hex(l2)
            if l2&3 in (2,3):t.update(mapped=True,physical=(l2&~4095)|(address&4095))
            elif l2&3==1:t.update(mapped=True,physical=(l2&~65535)|(address&65535))
        return t
    pools=[pool_list(ram,p) for p in observe_pools(ram)['pools']]
    fixed=[]
    for i in range(6):
        address=FIXED_TABLE+i*0x58 if i<5 else 0x1148263c
        data=ram.physical(address,88);w=struct.unpack('<22I',data)
        require(w[3]==0x50415254,'fixed pool magic')
        fixed.append({'name':data[16:24].split(b'\0')[0].decode(),'base':hex(w[6]),'bytes':w[7],
            'partition_bytes':w[8],'available_partitions':w[9],'allocated_partitions':w[10]})
    start,end=runtime['reserved_start'],runtime['reserved_end'];private=ram.physical(start,end-start)
    require(private==(directory/'resident.ram.bin').read_bytes(),'private snapshot/dump mismatch')
    require(ram.physical(0x11538000,0x4000)==(directory/'module.ram.bin').read_bytes(),'shared snapshot/dump mismatch')
    canary=runtime['tail_canary'];tail=ram.physical(canary['address'],canary['bytes'])
    stack=[];sp=summary['registers'][13]
    for off in range(0,256,4):
        t=translation(sp+off)
        if not t['mapped']:break
        stack.append({'virtual':hex(sp+off),'physical':hex(t['physical']),'word':hex(word(t['physical']))})
    trace=directory/'trace.jsonl.gz';events=[]
    with gzip.open(trace,'rt') as f:
        for line in f:
            j=json.loads(line)
            if j.get('kind') in ('cpu-exception','si2-heap-sample'):events.append(j)
    fault_pc=summary.get('last_instruction_pc',summary['pc'])
    fault_events=[x for x in events if x['kind']=='cpu-exception' and x['vector']==4]
    if fault_events:fault_pc=fault_events[-1]['last_instruction_pc']
    code_pa=translation(fault_pc);disassembly=[]
    if code_pa['mapped']:
        code=physical(code_pa['physical']-32,68)
        try:
            from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
            disassembly=[{'pc':hex(i.address),'bytes':i.bytes.hex(),'mnemonic':i.mnemonic,'operands':i.op_str}
                for i in Cs(CS_ARCH_ARM,CS_MODE_ARM).disasm(code,fault_pc-32)]
        except ImportError:pass
    return {'schema':'si34-CM32-memory-pressure-endpoint/1','run_result':pin(directory/'result.json'),
        'original_run_accepted':r['model_segment_accepted'],'original_failure_reasons':r['execution_failure_reasons'],
        'failure_not_promoted_to_pass':True,'artifacts':artifacts,'runtime':pin(runtime_path),
        'native_first_free':hex(ram.u32(LITERAL)),'pools':pools,'fixed_pools':fixed,
        'resident':{'service_counters':r['resident_checks']['service'],'reservation_bytes':end-start,
            'used_resident_bytes':runtime['used_resident_bytes'],'tail_bytes':canary['bytes'],
            'tail_changed_bytes':sum(b!=canary['value'] for b in tail),'snapshot_dumps_equal':True},
        'cpu':{'summary':summary,'fault_instruction_PC':hex(fault_pc),'fault_address_translation':translation(summary['fault_state']['address']),
            'stack_pointer_translation':translation(sp),'stack_words_not_a_symbolic_backtrace':stack,'instruction_window':disassembly},
        'allocator_samples':events,'allocator_request_failure_trace_available':False,
        'true_native_allocator_highwater_measured':False,'corruption_cause_established':False,
        'unclassified_memory_reclaimed_bytes':0,'tool':pin(__file__)}


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--run',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
    args=ap.parse_args();report=inspect(args.run);args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x') as f:json.dump(report,f,indent=2);f.write('\n')
    print(json.dumps({'output':str(args.output),'original_accepted':report['original_run_accepted'],
        'pools':[(x['descriptor']['name'],x['validated_total_free_payload'],x['validated_largest_free_payload'],x['errors']) for x in report['pools']]}))

if __name__=='__main__':main()
