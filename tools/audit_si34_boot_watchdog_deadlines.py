#!/usr/bin/env python3
"""Read exact Standard snapshots' watchdog/scheduler state; execute no guest."""
import argparse,gzip,hashlib,json,struct,sys
from fractions import Fraction
from pathlib import Path
from elftools.elf.elffile import ELFFile
from verify_si2_runtime_state import Snapshot
sys.path.insert(0,str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import pin,check,read_ram,Memory

def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--workspace',type=Path,required=True);ap.add_argument('--output',type=Path,required=True);args=ap.parse_args();b=args.workspace.resolve()
 model_root=b/'recovery/ordinary-base/cp15-model';model=model_root/'headless-usb-pmu-pl022-v2/phoe-harness';core=model_root/'core-usb-pmu-pl022-v2'
 with model.open('rb')as f:
  elf=ELFFile(f);sizes={s.name:int(s['st_size'])for s in elf.get_section_by_name('.symtab').iter_symbols()}
 expected=dict(memctl_cx=12,gpio=48,timer=102,fastboot=4096,watchdog=12,rtc=8,pmu=24,sched=152)
 check(all(sizes[n]==v for n,v in expected.items()),'model struct ABI differs')
 runtime=json.loads((b/'builds/integrated-standard-r5/runtime/runtime.json').read_text());gateway=Path(runtime['elf']['path'])
 check(pin(gateway)==runtime['elf'],'gateway ELF identity')
 with gateway.open('rb')as f:
  elf=ELFFile(f);sym=next(s for s in elf.get_section_by_name('.symtab').iter_symbols()if s.name=='pnsg_enter');va=int(sym['st_value']);n=int(sym['st_size']);section=elf.get_section(sym['st_shndx']);code=section.data()[va-int(section['sh_addr']):va-int(section['sh_addr'])+n]
 inputs={'model':pin(model),'gateway':pin(gateway),'reporter':pin(Path(__file__))}
 for name in ('misc.c','schedule.c','schedule.h','emu.cpp'):inputs[name]=pin(core/name)
 inputs['frontend']=pin(model_root/'headless-usb-pmu-pl022-v2/main.cpp')
 endpoints={}
 for run in ('r1','r2'):
  seg=b/f'runs/integrated-standard-r5/installed-standard-boot-{run}/segment';s=json.loads((seg/'RESULT.json').read_text())['summary'];path=seg/'final.snp'
  inputs[run+'_result']=pin(seg/'RESULT.json');inputs[run+'_snapshot']=pin(path)
  reader=Snapshot(path,{'nand':4232,'arm':204,'cpu_events':4});offset=reader.memory_offset+65*1024*1024+sum(expected[k]for k in ('memctl_cx','gpio','timer','fastboot'));reader.f.seek(offset);wd_raw=reader.exact(12);wd=dict(zip(('load','latched_value','control','RIS','locked'),struct.unpack('<IIBBBx',wd_raw)));reader.finish();length=reader.layout['decompressed_bytes']
  with gzip.open(path,'rb')as f:
   f.seek(length-536);tail=f.read(536);check(len(tail)==536 and f.read(1)==b'','snapshot tail')
  items=[]
  for i in range(5):
   clock,second,tick,cputick,callback=struct.unpack_from('<iiIIQ',tail,i*24);items.append(dict(index=i,clock=clock,second=second,tick=tick,cputick=cputick,callback_present=bool(callback)))
  rates=list(struct.unpack_from('<6I',tail,120));next_cpu,index=struct.unpack_from('<Ii',tail,144)
  phase=list(struct.unpack('<16I',tail[-64:]));delta=struct.unpack('<i',tail[-48:-44])[0]
  check(phase[:4]==[0x48504e50,1,64,1] and not any(phase[9:]),'phase extension')
  check(items==s['schedule']['items'] and rates==s['schedule']['clock_rates'] and next_cpu==s['schedule']['next_cputick'] and index==s['schedule']['next_index'],'raw schedule vs summary differs')
  check(delta==s['schedule']['cycle_delta'] and next_cpu+delta==phase[5]==s['scheduler_phase']['ticks'],'raw phase differs')
  w=items[4];check(w['clock']==2 and w['callback_present'] and w['second']>=0 and wd['control']==3 and wd['RIS']==0,'watchdog contract differs')
  current_apb=phase[5]*rates[2]//rates[0]
  remaining=w['second']*rates[2]+w['tick']-current_apb
  exact=Fraction(w['second']*rates[0]+w['cputick']-phase[5],rates[0]);reset=exact+Fraction(wd['load'],rates[2])
  ram,layout=read_ram(path,s);memory=Memory(ram,s['ttbr']);actual=memory.read(va,n);check(actual==code,'actual gateway code differs')
  endpoints[run]=dict(watchdog=wd,watchdog_raw_hex=wd_raw.hex(),watchdog_offset=offset,scheduler_raw_hex=tail[:152].hex(),phase_raw_hex=tail[-64:].hex(),phase_words=phase,phase_delta=delta,schedule=s['schedule'],remaining_APB_ticks=remaining,
   first_expiry_seconds_fraction=str(exact),first_expiry_seconds=float(exact),first_expiry_ns_floor=exact.numerator*1000000000//exact.denominator,
   second_expiry_reset_seconds_fraction=str(reset),second_expiry_reset_seconds=float(reset),
   validity='Only if no subsequent watchdog reload/control/load or clock changes; not a promise of the next observed deadline.',
   observed_WDT_event_count=s['scheduler_event_counts'][4],machine_resets=s['machine_resets'],
   endpoint_CPSR=s['cpsr'],endpoint_IRQ_masked=bool(s['cpsr']&0x80),endpoint_FIQ_masked=bool(s['cpsr']&0x40),
   gateway=dict(va=hex(va),bytes=n,sha256=hashlib.sha256(code).hexdigest(),snapshot_byte_equal=True),
   latched_value_is_not_current_remaining='misc.c reads event_ticks_remaining when enabled; value only snapshots countdown when disabling.')
  del memory,ram
 seg=b/'runs/integrated-standard-r5/installed-standard-boot-r3/segment';trace=[json.loads(x)for x in gzip.open(seg/'trace.jsonl.gz','rt')];i=next(i for i,x in enumerate(trace)if x['kind']=='scheduler-phase-real-reset');next_power=next(x for x in trace[i+1:]if x['kind']=='power-state');frame=json.loads((seg/'frame-000.json').read_text());r3=json.loads((seg/'RESULT.json').read_text())['summary']
 for name in ('trace.jsonl.gz','RESULT.json','frame-000.json','model.log'):inputs['r3_'+name]=pin(seg/name)
 out=dict(schema='si34-standard-watchdog-deadlines/1',guest_executed=False,model_modified=False,inputs=inputs,model_ELF_sizes=expected,endpoints=endpoints,
  r3_observations=dict(reset_record=trace[i],first_post_reset_power=next_power,
   first_frame=dict(guest_ns=frame['guest_elapsed_ns'],WDT_events=frame['scheduler_event_counts'][4],machine_resets=frame['machine_resets'],PC=hex(frame['pc'])),
   total_WDT_events=r3['scheduler_event_counts'][4],total_resets=r3['machine_resets'],
   reset_time_upper_bound_ns=next_power['guest_ns'],
   exact_feed_timestamps_available=False,
   interpretation='One WDT event by15s and reset before first post-reset observation24.821425090s. Sparse trace does not supply the actual reload sequence or first expiry timestamp.'),
  bounded_next_observation=dict(parent='installed-standard-boot-r2 exact SNP+NAND',stop_guest_us=5000000,
   initial_deadline_margin_ns=endpoints['r2']['first_expiry_ns_floor']-5000000000,
   proposed_PC_observations=['Common6.4 original watchdog feed10338ee4 and return10338f08 with TTBR/code identity','actual pnsg_enter and its return; per-call timing and request sequence','Watch task10338f14 with Common TTBR'],
   required_state=['new endpoint full serialized watchdog+schedule+phase','CPSR/TTBR and pending IRQ','resident sequence/tx/stack and task scheduler count'],
   scope='single independent child, original stop-on-bad/fault and storage gates; plan only, no execution here'),
  findings=['R2 reports zero WDT callbacks during90 seconds even though its starting R1 snapshot has a3.845617545s deadline. Some rearm/control/clock intervention occurred during R2; endpoint state alone does not name each intervention.',
   'The gateway masks IRQ/FIQ during each resident call and restores them on return. This is not evidence that initialization never returns or never feeds the watchdog.',
   'A long individual resident service is one hypothesis; accumulated scheduling delay or a later interval must be distinguished using bounded entry/return/feed observations.',
   'The serialized watchdog.value is stale while enabled; deadline comes from sched item4 plus exact saved phase.'],
  limits=['No DMA, power-loss, deep-sleep or UI success is added.','Conditional deadline is not a measured future event; subsequent guest actions can rearm it.','No inference that delayed IRQ alone explains the exact failed interval.'])
 args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(dict(report=pin(args.output),deadlines={k:v['first_expiry_seconds']for k,v in endpoints.items()},next_stop_us=5000000)))
if __name__=='__main__':main()
