#!/usr/bin/env python3
"""Read and verify logger pause/resume receipts from ordinary model evidence."""
import argparse
import gzip
import json
from pathlib import Path
import struct
import sys
from si34_cm24_return import load_module,pin,check,START,LOG_SITE
sys.path.insert(0,str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram,Memory

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('module','result','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--phase',choices=('paused','resumed'),required=True);a=p.parse_args()
    result=json.loads(a.result.read_text());before=pin(a.result)
    check(result['model_segment_accepted'] and result['source_inputs_unchanged'] and
          result['physical_hardware'] is False and result.get('guest_registers_or_PC_changed')is False,
          'accepted ordinary native result required')
    m,page,s=load_module(a.module);check(m.get('logger_pause_probe')is True,'explicit logger diagnostic required')
    snapshot=result['paired_state']['snapshot'];check(pin(snapshot['path'])==snapshot,'snapshot pin differs')
    ram,_=read_ram(snapshot['path'],result['summary']);mem=Memory(ram,result['summary']['ttbr'])
    for load in m['loads']:
        if load['flags']==5:
            start=load['address'];n=load['bytes']
            check(mem.physical(start,n)==page[start-START:start-START+n],'native executable changed')
    check(mem.physical(LOG_SITE,8)==struct.pack('<II',0xe51ff004,s['pnlog_cm24_close_stream']),
          'actual native close hook differs')
    receipt=dict(zip(('state','task','close_before','close_after','paused_events','paused_task_state',
        'pause_status','resume_status','result'),struct.unpack('<6I3i',mem.physical(s['pnret_cm24_log_receipt'],36))))
    closes=dict(zip(('calls','sticky_error','flush_status','close_status'),
        struct.unpack('<2I2i',mem.physical(s['pnlog_cm24_closes'],16))))
    closed,events=mem.p32(0x113d6670),mem.p32(0x1147fa58)
    state=mem.physical(0x114aeca8,1)[0];cleanup=mem.p32(0x114aecf8)
    check(receipt['result']==receipt['pause_status']==0 and receipt['close_after']==receipt['close_before']+1 and
          receipt['paused_task_state']==7 and not receipt['paused_events']&1 and
          closes['sticky_error']==closes['flush_status']==closes['close_status']==0,'logger barrier failed')
    if a.phase=='paused':
        check(receipt['state']==2 and closed==1 and not events&1 and state==7 and
              result['summary']['stop_reason']=='stop-pc' and result['summary']['pc']==s['pnlog_cm24_resume'] and
              mem.p32(0x1149a060)==mem.p32(0x1149a068)==receipt['task'],'not the natural paused GUI point')
    else:
        check(receipt['state']==4 and receipt['resume_status']==0 and closed==0 and events&1 and
              mem.p32(0x11459494) and state==4,'logger did not resume normally')
    trace=a.result.parent/'trace.jsonl.gz'
    with gzip.open(trace,'rt')as f:watches=[x for l in f if(x:=json.loads(l)).get('kind')=='pc-watch']
    required=([s['pnlog_cm24_pause'],s['pnlog_cm24_close_stream'],0x100b1244,0x100b126c,0x100b11c0]
              if a.phase=='paused' else [s['pnlog_cm24_resume'],0x100adcac,0x100adb9c,0x100b04b0])
    check(set(required)<={x['pc']for x in watches},'native worker path is not fully observed')
    check(before==pin(a.result),'result changed while reading')
    report=dict(schema='si34-native-logger-observation/1',phase=a.phase,result=before,module=pin(a.module),
        snapshot=snapshot,NAND=result['paired_state']['NAND'],trace=pin(trace),
        receipt_address=s['pnret_cm24_log_receipt'],close_record_address=s['pnlog_cm24_closes'],
        receipt=receipt,closes=closes,native_closed=closed,native_events=events,
        native_FILE=mem.p32(0x11459494),current_TASK=mem.p32(0x1149a060),execute_TASK=mem.p32(0x1149a068),
        logger_TASK_state=state,logger_TASK_cleanup=cleanup,NAND_commits=result['NAND_commits'],
        trace_pc_watches=watches,actual_module_RX_and_hook_verified=True,
        model_segment_accepted=True,guest_PC_register_memory_injected=False,completed_exit=False,
        namespace_mutation_durability_proved=False,physical_execution=False,tool=pin(__file__))
    a.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),phase=a.phase,verified=True)))

if __name__=='__main__':main()
