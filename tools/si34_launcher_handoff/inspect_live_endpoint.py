#!/usr/bin/env python3
"""Read the actual ordinary-launch endpoint, without inheriting model observers."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import check,read_json,pinned,file_pin
from si34_resident_state import inspect_private_state
from si3_runtime_evidence import STATS
from read_stock_vfs import read_ram
from live_model_profile import cp15_coverage,AUDIT_MODEL_SHA


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--build',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();result=read_json(args.run);build=read_json(args.build)
    check(result['model_segment_accepted'] is True and result['returncode']==0 and
        result['source_inputs_unchanged'] is True,'incomplete ordinary execution')
    plan=read_json(pinned(result['plan'],1024*1024))
    check(plan['build']==file_pin(args.build),'candidate identity differs')
    check(plan['inputs']['model']['sha256']==AUDIT_MODEL_SHA,'wrong actual model')
    runtime_path=pinned(build['runtime'],1024*1024);runtime=read_json(runtime_path)
    snapshot=pinned(result['paired_state']['snapshot'],32*1024*1024)
    before=[file_pin(p)for p in (args.run,args.build,runtime_path,snapshot)]
    audit_path=args.run.parent/'nand.jsonl.gz'
    events=[json.loads(line)for line in gzip.open(audit_path,'rt')]
    audit=cp15_coverage(events);check(audit['passed'] is True,'invalid complete audit')
    ram,layout=read_ram(snapshot,result['summary'])
    def physical(address,count):
        check(type(count)is int and 0<=count<=len(ram) and
            0x10000000<=address<=0x10000000+len(ram)-count,'physical read bounds')
        return ram[address-0x10000000:address-0x10000000+count]
    start,end=runtime['reserved_start'],runtime['reserved_end']
    check(end-start==1792*1024,'unexpected physical reservation')
    private=physical(start,end-start);shared=physical(0x11538000,0x4000)
    pages={row['va']:row for row in runtime['physical_pages']}
    def service_bytes(address,count):
        check(type(count)is int and 0<=count<=786432,'service read bounds')
        out=bytearray()
        while count:
            row=pages[address&~4095];check(row['mapped'],'unmapped service page')
            size=min(count,4096-(address&4095));pa=row['pa']+(address&4095)
            check(start<=pa<=end-size,'service page outside reservation')
            out.extend(physical(pa,size));address+=size;count-=size
        return bytes(out)
    def gateway_word(name):
        address=runtime['symbols']['pnsg_'+name]
        check(0x11538000<=address<=0x1153bffc,'gateway symbol bounds')
        return struct.unpack('<I',physical(address,4))[0]
    gateway={name:gateway_word(name)for name in ('calls','ready','busy','fault','closed','last_op','last_lba')}
    stats=dict(zip(STATS,struct.unpack('<20I',service_bytes(runtime['service_symbols']['pnr_stats'],80))))
    names=('state','failure_stage','fim','fml','vbf','capacity_bytes','sectors','syncs','format_denials')
    ps=dict(zip(names,struct.unpack('<9I',service_bytes(runtime['service_symbols']['pnr_physical31_stats'],36))))
    check(ps['vbf']==0x10b22ca8,'original VBF handle slot differs')
    vbf=struct.unpack('<I',service_bytes(ps['vbf'],4))[0]
    private_state=inspect_private_state(runtime,private,service_bytes,stats)
    check(private_state['passed'] is True,'invalid private memory: '+str(private_state['failures']))
    allocated=private_state['heap']['allocated_payload_starts']
    handles=dict(fim=ps['fim'],fml=ps['fml'],vbf_slot=ps['vbf'],vbf_target=vbf)
    handle_membership=all(pointer in allocated for pointer in (ps['fim'],ps['fml'],vbf))
    canary=runtime['tail_canary'];tail=physical(canary['address'],canary['bytes'])
    canary_ok=tail==bytes((canary['value'],))*canary['bytes']
    quiescent=(gateway['ready']==1 and gateway['busy']==gateway['fault']==gateway['closed']==0 and
        gateway['calls']>1 and stats['initialized']==stats['mounted']==1 and stats['busy']==stats['fault']==0 and
        stats['reads']>0 and stats['writes']>0 and stats['allocation_failures']==0 and
        ps['state']==1 and ps['failure_stage']==ps['format_denials']==0 and
        ps['sectors']==59008 and ps['capacity_bytes']==120930304 and
        result['summary']['ttbr']!=runtime['private_ttbr'])
    intents=[e for e in events if e['kind']=='mutation-intent']
    prefix_untouched=all(type(e['raw_offset'])is int and type(e['bytes'])is int and
        e['bytes']>0 and 2048*2112<=e['raw_offset']<=138412032-e['bytes'] for e in intents)
    check(before==[file_pin(p)for p in (args.run,args.build,runtime_path,snapshot)],'source changed')
    report=dict(schema='si34-ordinary-live-endpoint-memory/1',
        passed=quiescent and handle_membership and canary_ok and prefix_untouched,
        inputs=before,audit=file_pin(audit_path),runtime=build['runtime'],snapshot_layout=layout,
        snapshot_and_summary_match=True,sources_unchanged=True,gateway=gateway,service=stats,
        physical_service=ps,physical_handles=handles,handles_are_allocated_payload_starts=handle_membership,
        private_state=private_state,tail_canary_unchanged=canary_ok,
        reserved_physical_bytes=end-start,resident_ram_sha256=hashlib.sha256(private).hexdigest(),
        gateway_ram_sha256=hashlib.sha256(shared).hexdigest(),CP15_audit=audit,
        NAND_mutation_count=len(intents),all_NAND_intents_outside_reserved_prefix=prefix_untouched,
        physical_mutation_owner_observer_available=False,gateway_return_observer_available=False,
        cross_context_register_preservation_verified=False,full_static_closure=False,
        interpretation='Actual stopped snapshot state. This model has no SI34 mutation-owner or gateway-return observer; those per-call claims are not inherited from a different executable.',
        new_guest_execution=False,physical_hardware=False,tool=file_pin(Path(__file__)),
        helper_sources=[file_pin(Path(__file__).with_name('read_stock_vfs.py')),
            file_pin(Path(__file__).resolve().parents[1]/'si34_resident_state.py'),
            file_pin(Path(__file__).resolve().parents[1]/'si3_runtime_evidence.py')])
    with args.output.open('x')as stream:stream.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=file_pin(args.output),passed=report['passed'],gateway=gateway,service=stats,
        physical_service=ps,immutable_pages=private_state['immutable_pages_verified'],
        tables_unchanged=private_state['translation_tables_unchanged'],tail_canary=canary_ok)))


if __name__=='__main__':main()
