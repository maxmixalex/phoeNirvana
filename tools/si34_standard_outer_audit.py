"""Exact ec552 readonly lifecycle; derived unchanged from reviewed44417 audit.
No alternate119a profile is admitted through this reader.
"""
import json,struct
from pathlib import Path
from si34_standard_return_context import check as require

START=dict(kind='audit-start',schema='legacy-cm-nand-audit/2-mva-runs',scope='legacy-cx-cm-nand',
 pc_convention='raw-arm-reg15-at-hook-not-normalized',mutation_semantics_changed=False,
 physical_equivalence_claimed=False,trace_reads='command-count-only',spi_cx2_covered=False)

COVER=dict(kind='audit-coverage',complete=True,overflow=False,maximum_sites_per_map=65536)

CP15=dict(kind='cp15-run-coverage',encoding='mva-u32-step1024-v1',observed_hooks=0,
 compressed_hooks=0,run_records=0,pending_hooks=0,scope='pre-effect-observations-not-confirmed-execution',guest_semantics_changed=False)

SMC={(272141140,0x8fff1008,1,1),(272141160,0x8fff1014,2403191,1),
     (272141180,0x8fff1018,0,1),(272141200,0x8fff1010,12582912,1)}

def exact(a,b):return json.dumps(a,sort_keys=True,separators=(',',':'))==json.dumps(b,sort_keys=True,separators=(',',':'))

def integer(x,lo=0,hi=0xffffffff):return type(x)is int and lo<=x<=hi

def audit(path,delta_path):
 rows=[json.loads(line)for line in Path(path).read_text().splitlines()]
 require(len(rows)>=10 and exact(rows[0],START) and exact(rows[-1],COVER),'exact complete audit framing required')
 allowed={'audit-start','initialize','nand-command','delta-export-complete','summary','smc-write-site','cp15-run-coverage','audit-coverage'}
 require(all(x.get('kind')in allowed for x in rows),'unexpected/mutating audit event')
 counts={k:sum(x['kind']==k for x in rows)for k in allowed}
 require(all(counts[k]==1 for k in allowed-{'nand-command','smc-write-site'})and counts['nand-command']>=1 and counts['smc-write-site']==4,
  'unique lifecycle/summary/footer required')
 d=next(i for i,x in enumerate(rows)if x['kind']=='delta-export-complete')
 require([x['kind']for x in rows[1:d]]==['initialize']+['nand-command']*(d-2),
  'unexpected lifecycle ordering')
 event_keys={'kind','seq','pc_raw','value','state','row','column','dirty_blocks','pending_address_bytes_observed_on_previous_cx_write'}
 for i,x in enumerate(rows[1:d],1):
  require(set(x)==event_keys and all(integer(v)for k,v in x.items()if k!='kind')and
   x['seq']==i and x['dirty_blocks']==0 and x['pending_address_bytes_observed_on_previous_cx_write']==0,
   'lifecycle sequence or state differs')
  if i==1:require(x==dict(kind='initialize',seq=1,pc_raw=0,value=1,state=0,row=0,column=0,dirty_blocks=0,pending_address_bytes_observed_on_previous_cx_write=0),'fresh diagnostic initialization required')
  else:require(x['value']==255,'write/erase command forbidden')
 require(rows[d]==dict(kind='delta-export-complete',dirty_blocks=0,raw_block_bytes=135168),'exact zero-dirty export required')
 summary=rows[d+1]
 require(set(summary)=={'kind','seq','program_attempts','erase_attempts','dirty_blocks','commands'}and
  summary['kind']=='summary'and summary['seq']==d and
  all(type(summary[k])is int and summary[k]==0 for k in ('program_attempts','erase_attempts','dirty_blocks')),
  'unique sequential zero-program/erase summary required')
 commands=summary['commands'];require(type(commands)is dict and set(commands)=={'00','30','70','90','ff'}and
  all(integer(n,1,0xffffffffffffffff)for n in commands.values())and commands['ff']==counts['nand-command'],
  'readonly native command set/counts differ')
 suffix=rows[d+2:-2];require(len(suffix)==4 and all(x['kind']=='smc-write-site'for x in suffix),'site footer order differs')
 observed=[]
 for x in suffix:
  require(set(x)=={'kind','pc_raw','address','value','count'}and all(integer(v)for k,v in x.items()if k!='kind'),'controller site record differs')
  observed.append((x['pc_raw'],x['address'],x['value'],x['count']))
 require(set(observed)==SMC and len(set(observed))==4,'original controller initialization sites differ')
 require(exact(rows[-2],CP15),'unexpected CP15 execution/coverage')
 # The native exporter always writes this 24-byte header, including zero dirty
 # blocks. Empty files and any trailing/malformed block data are not accepted.
 expected=b'PNDELTA1'+struct.pack('<4I',2112,65536,6,0)
 require(Path(delta_path).read_bytes()==expected,'exact empty PNDELTA1 required')
 return dict(events=len(rows),complete=True,mutation_intents=0,mutation_commits=0,
  program_attempts=0,erase_attempts=0,dirty_blocks=0,delta_bytes=24,
  lifecycle_sequence_complete=True,read_only_commands=commands)
