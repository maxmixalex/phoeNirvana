#!/usr/bin/env python3
"""Summarize complete same-state runs; prove sampled resource bytes independently."""
from pathlib import Path
import argparse,collections,gzip,hashlib,io,json,zipfile
from history import ROOT,OLD,pin,exclusive
from run_selection import select_runs,version_of

def lines(p):
 return [json.loads(s)for s in gzip.open(p,'rt')]

def analyze(directory,archive):
 r=json.loads((directory/'result.json').read_text());assert r['complete'],directory
 events=lines(directory/'history.jsonl.gz');calls={x['id']:x for x in events if x['kind']=='call'};returns={x['id']:x for x in events if x['kind']=='return'}
 assert events[-1]['kind']=='history-summary'
 counts={x['name']:x for x in events[-1]['counts']}
 mounts=[];resources=[];init=[];backing_stats=[]
 for id,c in calls.items():
  ret=returns.get(id)
  if c['name']in('FS_startup','VFS_init','NTM_create','BBM_create','BBM_mount','FIM_create','FML_create','VBF_mount','REL_init','REL_mount','ZIPFS_register','FFX_worker_create'):
   init.append({'name':c['name'],'entry_ns':c['guest_ns'],'return':ret['r0']if ret else None,'returned':ret is not None})
  if c['name']in('generic_mount','ZIPFS_mount'):
   mounts.append({'api':c['name'],'arguments':c['strings'][:3],'entry_ns':c['guest_ns'],'return':ret['r0']if ret else None,'return_ns':ret['guest_ns']if ret else None})
  if c['name']=='VFS_stat'and c['strings'][0]in('A:/phoe-os.tcc2','E:/embedresources.zip','A:/phoe-embed.zip','TI-Nspire.tno'):
   backing_stats.append({'path':c['strings'][0],'entry_ns':c['guest_ns'],'return':ret['r0']if ret else None,'signed_return':ret['r0']-(1<<32)if ret and ret['r0']&(1<<31)else ret['r0']if ret else None,'returned':ret is not None,'errno_captured':False})
  if c['name']=='I_resource_get':
   name=c['strings'][0];found=name in archive.namelist();data=archive.read(name)if found else None;expected=hashlib.sha256(data).hexdigest()if found else None
   resources.append({'path':name,'requested_bytes':c['args'][2],'archive_contains':found,'expected_bytes':len(data)if found else None,'expected_sha256':expected,'returned':ret is not None,'return':ret['r0']if ret else None,'observed_sha256':ret.get('buffer_sha256')if ret else None,'matched':bool(ret and ret['r0']==1 and found and len(data)==c['args'][2] and ret.get('buffer_sha256')==expected),'entry_ns':c['guest_ns'],'return_ns':ret['guest_ns']if ret else None})
 assert counts.get('I_resource_get',{}).get('entries',0)==len(resources),'resource sampling limit reached; cannot claim complete getter coverage'
 nand=lines(directory/'nand.jsonl.gz');mut=[x for x in nand if x['kind']=='mutation-committed'];intent=[x for x in nand if x['kind']=='mutation-intent'];foot=next(x for x in nand if x['kind']=='summary')
 assert len(mut)==len(intent)==foot['program_attempts']+foot['erase_attempts']
 fmt=[x for x in events if x['kind']=='call'and x['name'].endswith('_format_entry')]
 first={name:next((x for x in events if x['kind']=='call'and x['name']==name),None)for name in('FFX_worker','VBF_compaction','NTM_page_program','NTM_block_erase')}
 return {'run':directory.name,'result':pin(directory/'result.json'),'complete':True,'raw_intervention':pin(ROOT/'variants'/(version_of(directory.name,'real-'if directory.name.startswith('real-')else 'matrix-')+'.intervention.json'))if directory.name.startswith(('matrix-','real-'))else None,'guest_ns':r['summary']['guest_elapsed_ns'],'instructions':r['summary']['instructions'],'stop_reason':r['summary']['stop_reason'],'max_RSS_KiB':r['peak_RSS_KiB'],'init':init,'mounts':mounts,'sampled_backing_file_stat':backing_stats,'resource_reads':resources,'resource_summary':{'total':len(resources),'success_matches':sum(x['matched']for x in resources),'expected_missing':sum(x['return']==0 and not x['archive_contains']for x in resources),'unexpected_failure':sum(x['archive_contains']and not x['matched']for x in resources),'unexpected_success':sum(x['return']not in(None,0)and not x['archive_contains']for x in resources),'all_returned':all(x['returned']for x in resources)},'exact_entry_counts':counts,'first_path_entries':first,'programs':foot['program_attempts'],'erases':foot['erase_attempts'],'format_entry_calls':fmt,'initial_nand_sha256':r['endpoints'][0]['sha256_raw'],'final_nand_sha256':r['endpoints'][1]['sha256_raw'],'mutated_blocks':sorted({x['block']for x in intent}),'frame':pin(directory/'frame.ppm'),'limitations':['Observed specific format entries only; zero hits is not proof of every possible format-like operation.','No user document enumeration/application interaction was issued after common entry.','Resource buffers verified at native getter return; does not independently prove final LCD rendering or all UI/application behavior.']}

def main():
 ap=argparse.ArgumentParser();ap.add_argument('--series',choices=['synthetic','post-reinstall'],default='synthetic');ap.add_argument('--resource',type=Path);ap.add_argument('--output',type=Path);a=ap.parse_args();real=a.series=='post-reinstall'
 resource=a.resource or OLD/'cm24-work/build/host-r1/resource.pnrs.tns'
 assert pin(resource)['sha256']=='d8d75feb8accbed263af3450f423205c267b300aef67387e4b18fb26755f64b8','resource oracle must match the pinned historical CM24 package'
 with zipfile.ZipFile(resource)as z:embed=z.read('embedresources.zip')
 with zipfile.ZipFile(io.BytesIO(embed))as archive:
  selected,incomplete=select_runs('real-'if real else 'matrix-')
  runs=[analyze(p,archive)for p in selected]
  control=analyze(ROOT/'runs/cm24-continuity-r3',archive)if not real else None
 if real:
  for row in runs:
   summary=row['resource_summary'];summary['package_member_not_read']=summary.pop('unexpected_failure');summary['oracle_scope']='Archive membership describes the supplied CM package, not a claim that post-reinstall media contains its backing files.'
 planned=['CM20','CM21-r1','CM21-final','CM22-r1','CM22-r2','CM23-r1','CM23-r2','CM24'];completed=sorted(version_of(x['run'],'real-'if real else 'matrix-')for x in runs);missing=[v for v in planned if v not in completed]
 report={'schema':'si2-controlled-cm-history-results/2','resource_oracle':pin(resource),'common_known_entry':pin(ROOT/'KNOWN-ENTRY.json'),'same_initial_storage':len({x['initial_nand_sha256']for x in runs})==1 if runs else None,'planned_versions':planned,'completed_versions':completed,'unrun_versions':missing,'fully_completed_eight_version_matrix':not missing,'runs':runs,'incomplete_attempts':incomplete,'continuation_control':control,'physical_incident_causality_claimed':False,'post_reinstall_backup_copy_used':real,'physical_device_accessed':False,'storage_role':a.series,'entry_counterfactual_proof':pin(ROOT/'REAL-ENTRY.json')if real else None}
 target=a.output or ROOT/('REAL-RESULTS.json'if real else 'RESULTS.json');assert not target.exists();exclusive(target,report)
 print(json.dumps([{'version':x['run'],'programs':x['programs'],'erases':x['erases'],'resources':x['resource_summary'],'format_calls':len(x['format_entry_calls'])}for x in runs],indent=2))

if __name__=='__main__':main()
