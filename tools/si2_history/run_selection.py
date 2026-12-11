"""Keep failed attempts visible while selecting only complete observations."""
import json,re
from history import ROOT,pin

def version_of(name,prefix='matrix-'):
 assert name.startswith(prefix)
 return re.sub(r'-attempt[0-9]+$','',name[len(prefix):])

def select_runs(prefix='matrix-'):
 completed={};incomplete=[]
 for p in sorted((ROOT/'runs').glob(prefix+'*')):
  if not(p/'result.json').exists():continue
  r=json.loads((p/'result.json').read_text());v=version_of(p.name,prefix)
  if r['complete']:
   assert v not in completed,('multiple completed attempts; select explicitly',v)
   completed[v]=p
  else:incomplete.append({'run':p.name,'version':v,'receipt':pin(p/'result.json'),'complete':False,'coverage':'Partial observations only; excluded from complete-run comparison. Inputs and termination remain in receipt.'})
 return list(completed.values()),incomplete
