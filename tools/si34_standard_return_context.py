"""Pinned, read-only access to the frozen Standard r6 return contract.

This module never invokes prepare_live_run, a model or a media copier. The
historical binder/helper trees stay at their original absolute paths.
"""
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
WORK=ROOT.parent
FROZEN=WORK/'phoe-roundtrip-plan/tools/plan_standard_roundtrip.py'
FROZEN_SHA='7a19f06ee3ed27c1c50354979dfd8f850924fa464ac62ca9de330e5ebc35e74d'
SESSION=WORK/'recovery/standard-r6-roundtrip-plan-r1/SESSION.json'
SESSION_SHA='7d583bd669d56a9ec82aee66c2f4300de62c7946b3bff97e48e75a1e3c3737c2'
EC_MODEL='ec55244f4a56abfab0b864c12d36474b5296e195e109a8780479fce9345d34e6'
LIVE_MODEL='119a840670c477bd88eb1e5aa727c5396469691745212a8a474b90662810353a'
STOCK_RAW='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'

def check(ok,why):
 if not ok:raise ValueError(why)

def pin(path):
 p=Path(path).resolve(strict=True)
 with p.open('rb')as f:h=hashlib.file_digest(f,'sha256').hexdigest()
 return dict(path=str(p),bytes=p.stat().st_size,sha256=h)

def checked(ref):
 check(type(ref)is dict and set(ref)=={'path','bytes','sha256'}and pin(ref['path'])==ref,'exact file pin differs')
 return Path(ref['path'])

def read(path):return json.loads(Path(path).read_text())

def fixed(relative,sha):
 p=WORK/relative;check(pin(p)['sha256']==sha,'fixed source/receipt changed: '+relative)
 return p

def load(path,name):
 path=Path(path).resolve(strict=True)
 if name in sys.modules:
  check(Path(sys.modules[name].__file__).resolve()==path,'wrong already-loaded module: '+name)
  return sys.modules[name]
 spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec)
 sys.modules[name]=module
 try:spec.loader.exec_module(module)
 except BaseException:sys.modules.pop(name,None);raise
 return module

def frozen():
 fixed('phoe-roundtrip-plan/tools/plan_standard_roundtrip.py',FROZEN_SHA)
 # Its modules() uses normal imports. Reject a prior import from a different
 # tree rather than reusing or replacing that module silently.
 handoff={'installed_launcher','read_stock_vfs'}
 names=('installed_launcher','si34_cm24_outer_return','si34_cm24_inner_return',
  'si34_native_return_observe','read_stock_vfs','verify_si2_runtime_state',
  'report_si34_native_watch_sleep','run_si2_ui_step','report_si34_return_inventory',
  'si34_reset_memory','si34_memory_pressure')
 for name in names:
  if name in sys.modules:
   expected=WORK/'phoe-lean/tools'/('si34_launcher_handoff'if name in handoff else '')/(name+'.py')
   check(Path(sys.modules[name].__file__).resolve()==expected.resolve(),'frozen reader module collision: '+name)
 return load(FROZEN,'_si34_frozen_standard_roundtrip')

def context(session=SESSION):
 check(pin(session)==pin(SESSION)and pin(session)['sha256']==SESSION_SHA,'exact frozen session required')
 m=frozen();value,loaded=m.verify_session(Path(session))
 return m,value,loaded

def recheck_context(ctx):
 m,value,_=ctx
 check(pin(FROZEN)['sha256']==FROZEN_SHA and m.tool_tree(value['tool_tree']['root'])==value['tool_tree'],
  'frozen source tree changed during read')

def current_stock(ctx,parent_path,boot_path):
 input_pins=[pin(parent_path),pin(boot_path)]
 m,value,loaded=ctx
 parent,plan=m.parent_contract(Path(parent_path),value,loaded)
 boot=m.recheck_native_report(Path(boot_path),'boot',value,loaded)
 anchor=read(checked(boot['result']))
 # A stock-browse/selection endpoint may differ from the first stock frame;
 # candidate/revision and each actual ordinary parent remain independently
 # checked. The relaunch binder additionally requires the real old STEP chain.
 m.parent_contract(checked(boot['result']),value,loaded)
 check(parent['installed_launcher']==anchor['installed_launcher'],'different returned candidate/revision')
 ancestry=[];cursor=pin(parent_path);seen=set()
 while cursor!=boot['result']:
  check(cursor['path']not in seen and len(ancestry)<8,'bounded stock UI ancestry required')
  seen.add(cursor['path']);row,row_plan=m.parent_contract(checked(cursor),value,loaded)
  check(row_plan['phase']=='ui'and row_plan.get('readbacks',{})=={},'only ordinary UI after return anchor')
  ancestry.append(dict(result=cursor,plan=row['plan'],source_result=row_plan['source_result']))
  cursor=row_plan['source_result'];checked(cursor)
 original=loaded['read_stock_vfs'];ram,_=original.read_ram(checked(parent['paired_state']['snapshot']),parent['summary'])
 memory=original.Memory(ram,parent['summary']['ttbr'])
 vfs=original.inspect(memory,checked(value['original_stock_raw']).read_bytes())
 # Reuse original-code byte closure too, never a label that merely says stock.
 import importlib
 ordinary=importlib.import_module('ordinary_container')
 check(Path(ordinary.__file__).resolve()==WORK/'phoe-lean/tools/si34_launcher_handoff/ordinary_container.py',
  'wrong original-code observer module')
 code=ordinary.stock_endpoint(parent,read(checked(value['build'])))
 media=checked(parent['paired_state']['NAND'])
 check(media.stat().st_mode&0o222==0,'source NAND must already be readonly')
 check(input_pins==[pin(parent_path),pin(boot_path)],'stock parent/boot changed during read')
 recheck_context(ctx)
 return parent,plan,dict(parent=pin(parent_path),boot=pin(boot_path),boot_anchor=boot['result'],stock_UI_ancestry=ancestry,
  paired_state=parent['paired_state'],original_stock_code=code,VFS=vfs,
  diagnostic_CPU_not_resumed_from_this_snapshot=True)
