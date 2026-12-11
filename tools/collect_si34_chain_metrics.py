#!/usr/bin/env python3
"""Read-only metrics from an explicit completed ordinary segment chain; no raw/SNP or guest."""
import argparse,collections,gzip,hashlib,json
from pathlib import Path

def require(ok,why):
 if not ok:raise ValueError(why)
def pin(p):
 p=Path(p).resolve(strict=True);h=hashlib.sha256()
 with p.open('rb')as f:
  for b in iter(lambda:f.read(1<<20),b''):h.update(b)
 return dict(path=str(p),bytes=p.stat().st_size,sha256=h.hexdigest())
def read(p):return json.loads(Path(p).read_text())
def same(row):
 r=pin(row['path']);require(r==row,'input pin differs');return r

def audit(events):
 counts=collections.Counter();operations={};pending=None;commits=0;coverage=[];export=[]
 for e in events:
  k=e['kind'];counts[k]+=1
  if k=='mutation-intent':
   require(pending is None and e['operation']in ('program','erase'),'overlapping/unknown mutation');pending=e
   require(e['write_enabled']is True,'noncommitting write intent')
  elif k=='mutation-committed':
   require(pending is not None and e['seq']==pending['seq']+1 and e['row']==pending['row'],'unmatched/misordered commit')
   o=operations.setdefault(pending['operation'],collections.Counter());o['count']+=1
   for field in ('bytes','predicted_changed_bytes','predicted_main_changed','predicted_oob_changed','attempted_zero_to_one_bytes'):o[field]+=pending.get(field,0)
   o['transfer_size_'+str(pending['bytes'])+'_count']+=1;commits+=1;pending=None
  elif k=='audit-coverage':coverage.append(e)
  elif k=='delta-export-complete':export.append(e)
 require(pending is None and counts['mutation-intent']==commits,'unfinished mutation')
 require(len(coverage)==1 and coverage[0].get('complete')is True and not coverage[0].get('overflow'),'incomplete NAND audit')
 require(len(export)==1 and export[0]['raw_block_bytes']==135168,'missing exact export')
 return dict(commits=commits,counts=dict(counts),operations={k:dict(v)for k,v in operations.items()},cumulative_export_blocks=export[0]['dirty_blocks'])

def collect(spec_path):
 spec=read(spec_path);require(spec['schema']=='si34-ordinary-chain-metrics-input/1','input schema');rows=[];previous=None;pins=[pin(spec_path)]
 for item in spec['segments']:
  rp=Path(item['result']['path']);same(item['result']);r=read(rp);p=read(r['plan']['path']);iv=read(r['invocation']['path']);s=r['summary']
  require(r['model_segment_accepted']is True and r['clean_model_segment']is True,'only completed clean accepted segments')
  require(p['build']==spec['build']and r['installed_launcher']['runtime_revision']==spec['revision'],'different candidate/revision')
  require(iv['plan']==r['plan']and iv['argv']==p['argv']and iv['environment']==p['environment'],'PLAN/EXEC mismatch')
  if previous:require(p['source_result']==previous,'noncontiguous actual chain')
  previous=item['result'];inputs=[item['result'],same(r['plan']),same(r['invocation'])]
  summary_path=rp.parent/'summary.json';require(read(summary_path)==s,'summary differs from RESULT');inputs.append(pin(summary_path))
  ap=rp.parent/'nand.jsonl.gz';tp=rp.parent/'trace.jsonl.gz';inputs.extend([pin(ap),pin(tp)])
  with gzip.open(ap,'rt')as f:a=audit(json.loads(x)for x in f)
  require(a['commits']==r['NAND_commits']==r['NAND_mutation_intents'],'audit/result count differs')
  expected_export_bytes=24+a['cumulative_export_blocks']*(4+135168);require(expected_export_bytes==r['materialized_media']['delta']['bytes'],'cumulative export receipt differs')
  watches=collections.defaultdict(list);frames=[]
  with gzip.open(tp,'rt')as f:
   for line in f:
    e=json.loads(line)
    if e['kind']=='pc-watch':watches[e['pc']].append(e)
    elif e['kind']=='observed-frame':frames.append(e)
  watch=[]
  for w in s['pc_watches']:
   records=watches[w['pc']];require(len(records)==w['records']<=w['hits'],'watch record count differs')
   watch.append(dict(pc=hex(w['pc']),hits=w['hits'],retained_records=w['records'],records_complete=w['hits']==w['records']))
  known={w['pc']:w['hits']for w in s['pc_watches']};page=known.get(0x114fa180)
  if page is not None:require(page==known.get(0x116d4000),'page success/feed count mismatch')
  fmt=watches.get(0x114fa458,[])
  row=dict(name=item['name'],phase=item['phase'],inputs=inputs,guest_seconds=s['guest_elapsed_ns']/1e9,model_execution_host_seconds=s['host_elapsed_ns']/1e9,monitored_model_process_wall_seconds=r['elapsed_seconds'],outside_model_execution_process_seconds=r['elapsed_seconds']-s['host_elapsed_ns']/1e9,prepare_copy_and_validation_wall_seconds=None,executor_preflight_and_postflight_wall_seconds=None,time_measurement_status='Historical PLAN/EXEC did not record those two host-only phase timers. Unknown; do not substitute file mtimes or process-minus-model time.',instructions=s['instructions'],UI=p['UI'],NAND=a,cumulative_original_export=r['materialized_media']['delta'],export_is_incremental_per_segment=False,watch=watch,completed_2048_byte_fill_calls=page,fill_payload_bytes=page*2048 if page is not None else None,original_LOGFS_format_return_statuses=[e['registers'][0]for e in fmt],frames=frames)
  rows.append(row);require(all(pin(x['path'])==x for x in inputs),'input changed during analysis');pins.extend(inputs)
 totals={k:sum(r[k]for r in rows)for k in ('guest_seconds','model_execution_host_seconds','monitored_model_process_wall_seconds','outside_model_execution_process_seconds','instructions')}
 totalops={}
 for r in rows:
  for op,values in r['NAND']['operations'].items():
   out=totalops.setdefault(op,collections.Counter());out.update(values)
 totals['NAND_commits']=sum(r['NAND']['commits']for r in rows);totals['operations']={k:dict(v)for k,v in totalops.items()};totals['fill_success_calls_observed']=sum(r['completed_2048_byte_fill_calls']or 0 for r in rows);totals['fill_payload_bytes_observed']=totals['fill_success_calls_observed']*2048
 totals['cumulative_export_sizes_sum_is_not_new_data']=sum(r['cumulative_original_export']['bytes']for r in rows)
 return dict(schema='si34-ordinary-chain-metrics/1',tool=pin(__file__),input=pin(spec_path),segments=rows,totals=totals,clock_definitions=spec['clock_definitions'],comparison_scope=spec['comparison_scope'],qualification=spec['qualification'],raw_or_snapshot_opened=False,guest_executed=False,input_files_modified=False)

def main():
 a=argparse.ArgumentParser(description=__doc__);a.add_argument('--spec',type=Path,required=True);a.add_argument('--output',type=Path,required=True);args=a.parse_args();require(not args.output.exists(),'new output required');r=collect(args.spec)
 with args.output.open('x')as f:json.dump(r,f,indent=2);f.write('\n')
 print(json.dumps(dict(report=pin(args.output),totals=r['totals']),indent=2))
if __name__=='__main__':main()
