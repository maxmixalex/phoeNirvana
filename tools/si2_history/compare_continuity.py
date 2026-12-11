#!/usr/bin/env python3
"""Compare actual storage/CPU endpoints without hiding segment/stop differences."""
from pathlib import Path
import json,gzip,hashlib
from history import ROOT,SI1,pin,exclusive

def events(path):return[json.loads(s)for s in gzip.open(path,'rt')]
def mutations(xs):return[{k:v for k,v in x.items()if k!='seq'}for x in xs if x['kind']in('mutation-intent','mutation-committed')]

def main():
 d=ROOT/'runs/cm24-continuity-r3';prior=SI1/'cm24_replay';name='cm24-full-r4-serialized-nowatch-endpoint'
 r=json.loads((d/'result.json').read_text());old=json.loads((prior/(name+'.result.json')).read_text());capture=json.loads((ROOT/'runs/common-entry-r3/result.json').read_text())
 a=r['summary'];b=old['emulator_summary'];c=capture['summary']
 keys=['pc','cpsr','control','ttbr','registers','fault_state','schedule','cx_timers','power_state','usb_device','lcd_cursor']
 equal={k:a[k]==b[k]for k in keys}
 counter_keys={'pwm':['reads_this_run','actual_word_writes_this_run','trace_count'],'pl022':['frames_completed_in_model','unknown_rx_reads','asic_cpu_writes','trace_count']}
 counter_equality={};device_state={}
 for group,fields in counter_keys.items():
  counter_equality[group]={f:{'capture':c[group][f],'resume':a[group][f],'uninterrupted':b[group][f],'sum_equal':c[group][f]+a[group][f]==b[group][f]}for f in fields}
  device_state[group]={k:a[group][k]==b[group][k]for k in a[group]if k not in fields}
 interrupt_fields={k:a['interrupt_state'][k]==b['interrupt_state'][k]for k in a['interrupt_state']if k!='cpu_events'}
 wait_difference={'resume':a['interrupt_state']['cpu_events'],'uninterrupted':b['interrupt_state']['cpu_events'],'resume_stop':a['stop_reason'],'uninterrupted_stop':b['stop_reason'],'known':a['interrupt_state']['cpu_events']==0 and b['interrupt_state']['cpu_events']==16,'source':'emu.h defines EVENT_WAITING16; instruction-limit stops before waiting, guest-time-limit may finish while waiting. No claim that this flag is identical.'}
 new_events=events(d/'nand.jsonl.gz');old_events=events(prior/(name+'.nand.jsonl.gz'));same_mutations=mutations(new_events)==mutations(old_events)
 files={}
 for n in('initial.pages','final.pages','before.delta','after.delta'):
  x=gzip.open(d/(n+'.gz'),'rb').read();y=gzip.open(prior/(name+'.'+n+'.gz'),'rb').read();files[n]={'equal':x==y,'uncompressed_sha256':hashlib.sha256(x).hexdigest(),'bytes':len(x)}
 checks={'complete_capture_and_resume_and_reference':capture['complete']and r['complete']and old['complete_footer'],'same_ordered_mutation_records':same_mutations,'same_all_pages_and_deltas':all(v['equal']for v in files.values()),'same_recorded_CPU_clock_and_device_state':all(equal.values())and all(interrupt_fields.values())and all(all(x.values())for x in device_state.values()),'split_observation_counters_add_to_uninterrupted':all(v['sum_equal']for g in counter_equality.values()for v in g.values()),'instruction_total_equal':c['instructions']+a['instructions']==b['instructions'],'guest_time_total_equal':c['guest_elapsed_ns']+a['guest_elapsed_ns']==b['guest_elapsed_ns'],'stop_flag_difference_explicit':wait_difference['known']}
 failed=[pin(p)for p in sorted((ROOT/'runs').glob('cm24-continuity*/result.json'))if not json.loads(p.read_text())['complete']]
 report={'schema':'si2-entry-resume-observed-equivalence/3','fresh_capture_and_resume_after_tmp_reset':True,'passed_declared_comparisons':all(checks.values()),'claim':'Identical recorded CPU/register/MMU/clock/device state, exact ordered storage effects, all65536 initial/final pages and full touched-block deltas. Observation counters add across segments. Host waiting flag differs at intentionally different termination mechanism; no every-bit state identity claim.','checks':checks,'captured_prefix':pin(ROOT/'runs/common-entry-r3/result.json'),'resume':pin(d/'result.json'),'uninterrupted':pin(prior/(name+'.result.json')),'uninterrupted_reference_is_surviving_SI1_raw_evidence':True,'same_CPU_and_device_fields':equal,'same_interrupt_fields_except_wait_flag':interrupt_fields,'same_device_fields_except_counters':device_state,'observation_counter_partition':counter_equality,'host_wait_flag_difference':wait_difference,'page_and_delta_files':files,'ordered_mutation_records_compared':len(mutations(new_events)),'total_instructions':b['instructions'],'total_guest_ns':b['guest_elapsed_ns'],'fresh_incomplete_attempt_receipts':failed,'lost_prior_failed_attempts_are_memory_ledger_only':['cm24-continuity-r1','cm24-continuity-r2'],'reproduction_tool':pin(Path(__file__))}
 exclusive(ROOT/'CONTINUITY-v2.json',report);print(json.dumps(checks,indent=2))

if __name__=='__main__':main()
