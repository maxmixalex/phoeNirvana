"""Strict role pairing for resuming the accepted native31 nested service."""
from pathlib import Path
import json
from si2_nested_contract import load_ready,pin,read_pinned,require

def pins_unchanged(records):
 try:return all(pin(record['path'])==record for record in records)
 except (OSError,ValueError):return False

def rewrite_outputs(argv,output):
 """Rewrite only explicit output roles, including when inputs share their dir."""
 args=list(argv);output=Path(output).resolve()
 for flag,name in [('--trace','trace.jsonl'),('--summary','summary.json'),('--frame','final.ppm'),('--frame-dir',''),('--snapshot-out','final.snp')]:
  require(args.count(flag)<=1,'duplicate output '+flag)
  if flag in args:args[args.index(flag)+1]=str(output/name)
 for i,item in enumerate(args):
  if item=='--dump':
   require(i+3<len(args),'incomplete dump output')
   name=Path(args[i+3]).name
   require(name in ['module.ram.bin','mounts.ram.bin'],'unhandled dump output role')
   args[i+3]=str(output/name)
 return args

def preflight_resume(config,ready_path):
 ready=load_ready(ready_path)
 require(ready.get('schema')=='si2-nested-stock31-accepted-system/1','UI resume requires accepted complete-system state')
 acceptance=ready['acceptance'];invocation=read_pinned(acceptance['invocation'])
 argv=invocation['argv'];env=invocation['environment'];inputs=invocation['inputs']
 roles={name:pin(config[name])for name in ['binary','runtime','nand','boot1']}
 require(roles['runtime']==acceptance['runtime'],'resume runtime role mismatch')
 for name,actual in [('binary',argv[0]),('nand',env['PN_AUDIT_SNAPSHOT_FLASH']),('boot1',env['PN_AUDIT_SNAPSHOT_BOOT1'])]:
  require(roles[name]==pin(actual)and roles[name]in inputs,'resume '+name+' role mismatch')
 require(env.get('PN_NAND_READONLY')=='1','parent NAND read-only guard missing')
 if config.get('fixed_time'):
  roles['fixed_time']=pin(config['fixed_time'])
  require(roles['fixed_time']==pin(env.get('LD_PRELOAD'))and roles['fixed_time']in inputs,'resume clock role mismatch')
 else:require(not env.get('LD_PRELOAD'),'unbound parent clock')
 roles.update(snapshot=acceptance['snapshot'],outer=ready['outer'],oracle=ready['oracle'])
 for name in ['snapshot','outer','oracle']:require(pin(roles[name]['path'])==roles[name],'resume '+name+' pair changed')
 for flag in ['--snapshot-in','--snapshot-out','--max-guest-us','--max-wall-seconds','--frame-dir']:
  require(argv.count(flag)==1,'expected one parent argument '+flag)
 for flag,name in [('--nand','nand'),('--bootrom','boot1')]:
  require(argv.count(flag)<=1,'duplicate parent input '+flag)
  if flag in argv:require(pin(argv[argv.index(flag)+1])==roles[name],'parent argv '+name+' role mismatch')
 require(argv.count('--payload')<=1,'duplicate parent payload')
 require(not any(flag in argv for flag in ['--send-file','--send-os']),'unhandled parent transport input')
 return ready,invocation,roles

def make_argv(invocation,ready,output,seconds,wall_seconds,keys,frames,touch):
 """Retain model/profile/guards, replace outputs, remove every old timed event."""
 output=str(Path(output).resolve())
 args=[];source=iter(invocation['argv'])
 for item in source:
  remove={'--payload':1,'--key':1,'--touch':1,'--frame-at-us':1,'--key-at-us':4,'--touch-at-us':5}.get(item)
  if remove:
   for _ in range(remove):next(source)
   continue
  args.append(item)
 def put(flag,value):
  require(args.count(flag)==1,'missing/repeated required model option '+flag);args[args.index(flag)+1]=str(value)
 put('--snapshot-in',ready['acceptance']['snapshot']['path']);put('--snapshot-out',str(Path(output)/'final.snp'))
 put('--max-guest-us',seconds*1000000);put('--max-wall-seconds',wall_seconds)
 args=rewrite_outputs(args,output)
 require('--payload'not in args,'resume payload reload forbidden')
 for event in keys:args+=['--key-at-us',*map(str,event)]
 for t in frames:args+=['--frame-at-us',str(round(t*1000000))]
 for event in touch:args+=['--touch-at-us',*map(str,[round(event[0]*1000000),*event[1:]])]
 return args
