#!/usr/bin/env python3
"""Read original loaded Boot2 and prepare a separate bounded observation.

Host-only: no subprocess/model launch, media copy, snapshot resume or execution
option. Existing frozen model/source and prior Boot1 contract stay unchanged.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from si34_cold_dma_observe import (prepare as boot1_prepare, trace_report,
    scan_delta, audit_report, snapshot_delta_match, FREE_GATE, OUTPUT_BOUND, FILE_BOUND,
    WATCHES as BOOT1_WATCHES)
from si34_reset_run import pin
from validate_si34_usb_cable_model import check, exact

OLD_RESULT_SHA='41f2d72af330af72c46f1b08e9eee64697805a7ea7ede4dfacde792b24521f67'
OLD_SNP_SHA='9fe0d9c0cd0c4891ff6cefdcdeae193efb9ca7bd404527eebb80149cfca56730'
STOCK_SHA='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
BOOT2=0x11800000
STOCK_ENTRY=0x10000000
# Exact opcodes are checked against the retained Boot1-produced SDRAM. These
# are watches, not PC rewrites, code patches or claims each site will execute.
WATCH_WORDS={
    0x11800000:0xe59ff018, 0x1189ba20:0xee110f10,
    0x118c5944:0xe92d4008, 0x118c5948:0xebffdaa8,
    0x118c5958:0xe5903018, 0x118c595c:0xe3130c01,
    0x118c5968:0xe591000c, 0x118c5974:0xe59c2018,
    0x118c5978:0xe3120302, 0x118c5984:0xe593e01c,
    0x118c5990:0xe3a00000, 0x118c5a24:0xebffffc6,
    0x118c5a60:0xebffffb7, 0x118c4af0:0xe59321a4,
    0x118c72a8:0xeb000634, 0x118c72b0:0xe592601c,
    0x118c72b4:0xe3160003,
}
RANGES=[(0x11800000,0x11800040),(0x1189ba20,0x1189badc),
        (0x118bc3f0,0x118bc414),(0x118c4aec,0x118c4b04),
        (0x118c5944,0x118c599c),(0x118c5a20,0x118c5aa0),
        (0x118c6e50,0x118c6e70),(0x118c72a8,0x118c72c0)]


def branch_target(pc,word):
    if word&0x0e000000!=0x0a000000:return None
    d=(word&0xffffff)<<2
    if d&(1<<25):d-=1<<26
    return (pc+8+d)&0xffffffff


def source_observation(workspace):
    w=workspace.resolve();root=w/'cold-dma-r1/plan-r2/future-execution'
    check(pin(root/'RESULT.json')['sha256']==OLD_RESULT_SHA,'wrong retained Boot1 observation')
    run=json.loads((root/'RESULT.json').read_text());exact(run['request'])
    request=json.loads(Path(run['request']['path']).read_text())
    check(run['observation_complete'] and not run['final_snapshot_resume_qualified'],'prior scope differs')
    for row in request['roles'].values():exact(row)
    # The duplicate child was durably saved and reclaimed. Do not reconstruct
    # it just to inspect the existing snapshot. Recheck retained COW against
    # the exact protected source, and retain its original serialized pathname.
    for row in run['artifacts']:
        if Path(row['path']).name!='media.input.raw':exact(row)
    check(pin(root/'final.snp')['sha256']==OLD_SNP_SHA,'retained SNP differs')
    with Path(request['roles']['source_NAND']['path']).open('rb')as base,(root/'media.delta').open('rb')as delta:
        media=scan_delta(base,delta)
    check(media==run['media'] and not media['dirty_blocks'] and media['changed_bytes']==0,'original empty COW differs')
    check(audit_report(root/'nand.jsonl',media)==run['audit'],'original audit differs')
    check(snapshot_delta_match(root/'final.snp',Path(run['child']['path']),media,run['summary'])==run['snapshot'],'snapshot overlay/layout differs')
    trace=trace_report(root/'trace.jsonl',run['summary'])
    check(trace==run['trace'] and trace['outcome']=='Boot2-handoff-before-first-BC','prior trace scope differs')
    with gzip.open(root/'final.snp','rb')as f:
        f.seek(run['snapshot']['layout']['sdram_offset']);ram=f.read(32*1024*1024)
    check(len(ram)==32*1024*1024,'short original SDRAM')
    # Scan exactly the first 1MiB at loaded Boot2; do not label all bytes code.
    b=ram[0x1800000:0x1900000]
    def word(a):return struct.unpack_from('<I',ram,a-STOCK_ENTRY)[0]
    check(word(BOOT2)==0xe59ff018 and word(BOOT2+0x20)==0x1189ba20,'original Boot2 vector differs')
    for pc,opcode in WATCH_WORDS.items():check(word(pc)==opcode,'watch opcode differs at '+hex(pc))
    check(word(0x118c5998)==0x900b0000,'DMA gate PMU literal differs')
    code=[];md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
    for lo,hi in RANGES:
        data=ram[lo-STOCK_ENTRY:hi-STOCK_ENTRY]
        code.append(dict(start=lo,end=hi,hex=data.hex(),sha256=hashlib.sha256(data).hexdigest(),
            aligned_words=[dict(pc=lo+i,hex=data[i:i+4].hex(),decode=[x.mnemonic+' '+x.op_str for x in md.disasm(data[i:i+4],lo+i)])for i in range(0,len(data),4)]))
    direct={a:[]for a in (0x118c5944,0x118c4aec,0x118c72a8)};bc=[]
    for off in range(0,len(b),4):
        v=struct.unpack_from('<I',b,off)[0];pc=BOOT2+off;t=branch_target(pc,v)
        if t in direct:direct[t].append(dict(pc=pc,opcode=v))
        if v&0x0fe00fff==0x03a0032f:bc.append(dict(pc=pc,opcode=v))
    check([x['pc']for x in bc]==[0x118c5964,0x118c5980,0x118c72ac],'bounded BC constant candidates differ')
    stock=w/'recovery/inputs/stock31/stock31-component/inputs/cm31-snapshot107-main.bin'
    check(pin(stock)['sha256']==STOCK_SHA,'original stock entry source differs')
    stock_raw=stock.read_bytes();stock_head=stock_raw[:64]
    stock_ranges=[]
    for lo,hi in ((0x100b3110,0x100b3128),(0x100b3f8c,0x100b3fe4),(0x100b58f0,0x100b5908)):
        data=stock_raw[lo-STOCK_ENTRY:hi-STOCK_ENTRY]
        stock_ranges.append(dict(start=lo,end=hi,hex=data.hex(),sha256=hashlib.sha256(data).hexdigest(),
            aligned_words=[dict(pc=lo+i,hex=data[i:i+4].hex(),decode=[x.mnemonic+' '+x.op_str for x in md.disasm(data[i:i+4],lo+i)])for i in range(0,len(data),4)]))
    check(stock_raw[0xb3110:0xb3128]==ram[0x18c4aec:0x18c4b04],'OTG query bytes differ')
    return dict(schema='cm-loaded-Boot2-DMA-source/1',result=pin(root/'RESULT.json'),request=run['request'],
        source_snapshot=pin(root/'final.snp'),source_NAND=request['roles']['source_NAND'],
        raw_3_1=pin(stock),stock_entry_hex=stock_head.hex(),original_3_1_comparison=stock_ranges,
        OTG_query_Boot2_original3_1_all24_bytes_equal=True,
        loaded_image_scan=dict(start=BOOT2,bytes=len(b),sha256=hashlib.sha256(b).hexdigest()),
        origin='Original Boot1 output at its actual pre-Boot2 instruction stop; not an independently supplied pristine Boot2 raw.',
        source_model=request['roles']['model'],source_trace=pin(root/'trace.jsonl'),prior_media_reverified=media,
        prior_boot1_outcome=trace['outcome'],prior_GPIO_alias_defect_present=True,
        original_vector_target=0x1189ba20,watch_words=[dict(pc=p,opcode=v)for p,v in WATCH_WORDS.items()],
        code_ranges=code,bounded_direct_branch_candidates=[dict(target=k,callers=v)for k,v in direct.items()],
        bounded_ARM_BC_MOV_candidates=bc,scan_is_complete_control_flow_or_all_DMA_programming_proof=False,
        prior_snapshot_resume_qualified=False,controller_subtype_established=False,
        physical_gate_semantics_verified=False,guest_executed=False,NAND_copied=False,
        tools=[pin(__file__),pin(Path(boot1_prepare.__code__.co_filename))])


def validate_static_contract(plan):
    check(plan['schema']=='cm-Boot2-DMA-host-plan/1','schema')
    check(plan['execution_enabled'] is False and plan['executor_present'] is False,'host-only contract')
    check(plan['source_model_GPIO_fix_included'] is False,'frozen source model changed')
    argv=plan['proposed_argv'];env=plan['environment']
    flags={'--model','--cm-identity-profile','--boot1','--flash','--entry',
        '--max-instructions','--max-guest-us','--max-wall-seconds','--stop-pc',
        '--trace-limit','--io-trace-limit','--watch-pc-limit','--trace','--summary',
        '--snapshot-out','--watch-pc'}
    booleans={'--stop-on-bad','--stop-on-fault','--no-instruction-tail'}
    i=1
    while i<len(argv):
        flag=argv[i];check(flag in flags|booleans,'unreviewed argument: '+flag)
        if flag in booleans:check(argv.count(flag)==1,'duplicate boolean');i+=1
        else:
            check(i+1<len(argv) and not argv[i+1].startswith('--'),'missing argument')
            if flag!='--watch-pc':check(argv.count(flag)==1,'duplicate argument')
            i+=2
    check('--snapshot-in'not in argv and '--payload'not in argv and '--redirect-pc'not in argv,'resume/injection forbidden')
    check(argv.count('--entry')==1 and argv[argv.index('--entry')+1]=='0','cold entry only')
    check(argv.count('--stop-pc')==1 and argv[argv.index('--stop-pc')+1]==hex(STOCK_ENTRY),'stock stop differs')
    for flag,value in (('--max-instructions','200000000'),('--max-guest-us','10000000'),('--max-wall-seconds','90'),('--io-trace-limit','1000000'),('--trace-limit','0'),('--watch-pc-limit','8')):
        check(argv.count(flag)==1 and argv[argv.index(flag)+1]==value,'observation bound changed: '+flag)
    check('--stop-on-bad'in argv and '--stop-on-fault'in argv,'unknown state may continue')
    observed=[int(argv[i+1],0)for i,s in enumerate(argv)if s=='--watch-pc']
    check(set(observed)==set(WATCH_WORDS)|set(BOOT1_WATCHES) and len(observed)==len(set(observed)),'watch missing/duplicated/unreviewed')
    check(argv[argv.index('--model')+1]=='cm-cas' and argv[argv.index('--cm-identity-profile')+1]=='observed-cm-cas-20261205','model identity changed')
    check(set(env)=={'PN_HISTORY_SPARSE_FLAGS','PN_NAND_READONLY','PN_AUDIT_SNAPSHOT_FLASH',
        'PN_AUDIT_SNAPSHOT_BOOT1','PN_NAND_AUDIT','PN_NAND_AUDIT_MAX_SITES','PN_NAND_DELTA','LD_PRELOAD'},'unreviewed environment')
    check(env['PN_NAND_READONLY']=='1' and 'PN_SI34_PHASE_DIR'not in env,'media contract changed')
    check(plan['resource_limits']['initial_free_bytes']==FREE_GATE and plan['resource_limits']['raw_copies']==1,'resource gate changed')
    limits=plan['resource_limits']
    check(limits['output_tree_bytes']==OUTPUT_BOUND and limits['individual_file_bytes']==FILE_BOUND
        and limits['rss_mib']==768 and limits['external_wall_seconds']==120
        and limits['remaining_free_bytes']==1050*1024*1024,'resource bounds changed')
    check(plan['pre_OS_stop_scope']=='exact expected stock entry only; alternate-PC range guard absent','stop scope overstated')
    check(plan['strict_no_OS_execution_admission_pending'] is True,'unreviewed execution admission')
    return True


def prepare(workspace,output):
    source=source_observation(workspace)
    base=boot1_prepare(workspace,output)
    argv=list(base['argv']);argv[argv.index('--stop-pc')+1]=hex(STOCK_ENTRY)
    for pc in WATCH_WORDS:argv+=['--watch-pc',hex(pc)]
    plan=dict(schema='cm-Boot2-DMA-host-plan/1',source_observation=source,
        source_record=base['source_record'],roles=base['roles'],proposed_argv=argv,environment=base['environment'],
        future_output=base['future_output'],child=base['child'],resource_limits=base['resource_limits'],
        execution_enabled=False,executor_present=False,source_model_GPIO_fix_included=False,
        frozen_Boot1_plan_changed=False,final_snapshot_resume_qualified=False,
        pre_OS_stop_scope='exact expected stock entry only; alternate-PC range guard absent',
        strict_no_OS_execution_admission_pending=True,
        required_before_execution='Independent executor/admission with a reviewed pre-OS control-flow stop contract; do not invoke the old Boot1 executor with this schema.',
        stop_outcomes=['first BC unsupported; reject returned value as hardware state',
            'earlier unsupported/fault; no continuation','exact stock entry before execution',
            '200M total instruction or10s total guest bound; scope only this window'],
        conservation='One fresh independent readonly child, complete COW/audit, streamed final-media SHA; no phase full raw exports.',
        limitations=['Boot1 consumes part of the total200M/10s budget.',
            '1M MMIO cap must equal full summary count or observation fails.',
            'A stopped unsupported instruction may complete its handler; no following instruction may execute.',
            'No public peripheral manual resolves TI CM subtype or gated electrical accessibility.'],
        tools=[pin(__file__),*base['tools']])
    validate_static_contract(plan)
    return plan


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--workspace',type=Path,required=True)
    ap.add_argument('--output',type=Path)
    ap.add_argument('--validate',type=Path)
    a=ap.parse_args();check(bool(a.output)!=bool(a.validate),'choose prepare output or validate')
    if a.validate:
        old=json.loads(a.validate.read_text());validate_static_contract(old)
        check(prepare(a.workspace,a.validate.parent)==old,'plan/source/argv/env identity differs')
        print(json.dumps(dict(valid=True,request=pin(a.validate),guest_executed=False)))
    else:
        plan=prepare(a.workspace,a.output);a.output.mkdir(parents=True,exist_ok=False)
        path=a.output/'REQUEST.json'
        with path.open('x')as f:f.write(json.dumps(plan,indent=2)+'\n')
        print(json.dumps(dict(request=pin(path),guest_executed=False,execution_enabled=False)))


if __name__=='__main__':main()
