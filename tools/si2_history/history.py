#!/usr/bin/env python3
"""Counterfactual CM history experiment; host-only, immutable inputs/private NAND.

Creates no physical-device deliverable and offers no hardware transport.
"""
from pathlib import Path
import argparse,collections,datetime,gzip,hashlib,json,lzma,os,shutil,struct,subprocess,time,zlib

ROOT=Path(os.environ.get('PHOE_HISTORY_ROOT',str(Path(__file__).resolve().parent))).resolve()
OLD=Path(os.environ.get('PHOE_HISTORY_OLD','/path/to/private-workspace'))
SI1=Path(os.environ.get('PHOE_HISTORY_SI1','/path/to/private-workspace'))
WORK=OLD/'recovery/cm21-model-work/work'
SNP=Path(os.environ.get('PHOE_HISTORY_SNAPSHOT',str(WORK/'phoe-cm-observed-identity-model-r1/runs/observed-cm-cas-20261205/cm24-select-launcher.snp')))
BASE=Path(os.environ.get('PHOE_HISTORY_BASE',str(WORK/'phoe-cm-v15-native-nand-export-r1/native-os31-v15.bin')))
BOOT=Path(os.environ.get('PHOE_HISTORY_BOOT1',str(WORK/'phoeNirvana-known05-v9-replay-r1/original-cm-baseline-r1/inputs/old-dump/boot1.img')))
FIXED=Path(os.environ.get('PHOE_HISTORY_CLOCK',str(ROOT/'inputs/fixed_time.so')))
BIN=Path(os.environ.get('PHOE_HISTORY_BINARY',str(ROOT/'model/headless-usb-pmu-pl022-v2/phoe-harness-residency-r3')))

def pin(p):
 p=Path(p);h=hashlib.sha256()
 with p.open('rb')as f:
  for b in iter(lambda:f.read(1<<20),b''):h.update(b)
 return {'path':str(p.resolve()),'bytes':p.stat().st_size,'sha256':h.hexdigest()}

def exclusive(p,obj):
 with Path(p).open('x')as f:json.dump(obj,f,indent=2);f.write('\n')

def decode(b):
 h=struct.unpack_from('<4sHH8I32s32s6I',b)
 magic,ver,hs,flags,pn,rn,load,entry,dic,rc,pc,rs,ps,hc,model,stack,ea,ram,reserved=h
 assert (magic,ver,hs,flags,load,entry,dic,ea,reserved)==(b'PNCZ',1,128,0,0x10000000,0,1<<23,0x10000000,0)
 assert model==2 and ram==1<<25 and stack==0x12000000
 assert pn==len(b)-128 and zlib.crc32(b[:104]+bytes(4)+b[108:128])==hc
 p=b[128:];assert hashlib.sha256(p).digest()==ps and zlib.crc32(p)==pc
 d=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE);r=d.decompress(p)
 assert d.eof and not d.unused_data and len(r)==rn and hashlib.sha256(r).digest()==rs and zlib.crc32(r)==rc
 return r

def inventory():
 line=json.loads((SI1/'forensics/verified-lineage.json').read_text())
 inputs=ROOT/'inputs';inputs.mkdir(exist_ok=True)
 out={'schema':'si2-history-input-map/1','prior_lineage':pin(SI1/'forensics/verified-lineage.json'),'versions':{}}
 for name,v in line['versions'].items():
  if not name.startswith('CM'):continue
  p=Path(v['artifacts']['payload']['path']);assert pin(p)['sha256']==v['artifacts']['payload']['sha256']
  raw=decode(p.read_bytes());assert hashlib.sha256(raw).hexdigest()==v['decoded_raw']['sha256']
  target=inputs/(name+'.raw')
  if target.exists():assert target.read_bytes()==raw
  else:
   with target.open('xb')as f:f.write(raw)
   target.chmod(0o444)
  out['versions'][name]={'payload':pin(p),'raw':pin(target),'source_roots':v['sources'],'runtime_manifest':v['runtime_manifest']}
 out['common_start_source']={'snapshot':pin(SNP),'synthetic_base':pin(BASE),'boot1':pin(BOOT)}
 out['prior_comparison_confounded']=json.loads((SI1/'cm24_replay/INITIAL-SNAPSHOT-COMPARISON.json').read_text())
 exclusive(ROOT/'INPUTS.json',out)
 return out

def run(name,snapshot=SNP,raw=None,capture=False,observe=False,guest_us=150000000,binary=BIN,extra=(),endpoint=False,base=BASE,reclaim_identical=False,shared_readonly_base=False,storage_role="synthetic"):
 runroot=ROOT/'runs';runroot.mkdir(exist_ok=True);d=runroot/name;d.mkdir()
 copy=base if shared_readonly_base else d/'private-synthetic.raw'
 assert storage_role in('synthetic','post-reinstall-counterfactual')
 src=pin(base)
 real=storage_role=='post-reinstall-counterfactual'
 if real:
  entry=json.loads((ROOT/'REAL-ENTRY.json').read_text());receipt=json.loads((ROOT/'REAL-COPY.json').read_text())
  assert src==receipt['copy'] and pin(snapshot)==entry['outputs'][1]
  assert shared_readonly_base and not capture and raw is not None
  assert str(Path(base).resolve()).startswith(str(ROOT/'inputs')+'/')
 else:assert src['sha256']in('7e21d93b5306e212c015ca7a34ac2981c36673cfab1732d368d454cea5e20100','3ffade78d99d5f13ab1f3a02666fd65842f243b422a5245c5bc9c9dbd250c547')
 if not shared_readonly_base:shutil.copyfile(base,copy);copy.chmod(0o444)
 assert pin(copy)['sha256']==src['sha256']and copy.stat().st_mode&0o222==0
 before=[pin(x)for x in(snapshot,base,BOOT,FIXED,copy,binary,*([raw]if raw else []),*([receipt['original']['path']]if real else []))]
 if not real:
  for x in before:assert x['sha256']!='0c0f70748af6d8f92c73033093231601301f46a1fed5588e71c070315de5787c','post-reinstall NAND requires explicit separately labeled experiment role'
 else:assert pin(receipt['original']['path'])==receipt['original']
 env=dict(os.environ,PN_NAND_READONLY='1',PN_AUDIT_SNAPSHOT_FLASH=str(copy),PN_AUDIT_SNAPSHOT_BOOT1=str(BOOT),PN_NAND_AUDIT=str(d/'nand.jsonl'),PN_NAND_AUDIT_MAX_SITES='65536',LD_PRELOAD=str(FIXED))
 for key in list(env):
  if key.startswith('PN_NAND_') and key not in ('PN_NAND_READONLY','PN_NAND_AUDIT','PN_NAND_AUDIT_MAX_SITES'):env.pop(key)
 env['PN_HISTORY_TRACE']=str(d/'history.jsonl')
 env['PN_HISTORY_SPARSE_FLAGS']='1'
 if reclaim_identical:env['PN_HISTORY_RECLAIM_IDENTICAL_DIRTY']='1'
 if endpoint:
  env.update(PN_NAND_INITIAL_PAGES=str(d/'initial.pages'),PN_NAND_FINAL_PAGES=str(d/'final.pages'),PN_NAND_BEFORE_DELTA=str(d/'before.delta'),PN_NAND_DELTA=str(d/'after.delta'),PN_NAND_TOUCHED_DELTA='1')
 argv=[str(binary),'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205','--snapshot-in',str(snapshot),'--max-guest-us',str(guest_us),'--max-instructions','14000000000','--max-wall-seconds','240','--no-instruction-tail','--trace-limit','0','--io-trace-limit','0','--stop-on-bad','--stop-on-fault','--trace',str(d/'trace.jsonl'),'--summary',str(d/'summary.json'),'--frame',str(d/'frame.ppm')]
 if capture:
  argv+=['--key-at-us','500000','0','1','1','--key-at-us','620000','0','1','0','--stop-pc','0x10000000','--snapshot-out',str(d/'pre-entry.snp'),'--dump','0x10000000','0x1600000',str(d/'pre-entry-raw-window.bin')]
 if raw:argv+=['--load','0x10000000',str(raw)]
 if observe:argv+=['--observe-only']
 argv+=list(extra)
 exclusive(d/'plan.json',{'argv':argv,'environment':{k:v for k,v in env.items()if k.startswith('PN_')or k=='LD_PRELOAD'},'inputs_before':before,'storage_role':storage_role,'storage_isolation':'independent process MAP_PRIVATE COW over verified readonly task base; host save fenced'if shared_readonly_base else 'literal task-owned readonly synthetic copy plus independent MAP_PRIVATE COW; host save fenced','scope':('Post-reinstall OS3.1 media substituted at common synthetic OS-entry; NOT pre-incident state, launcher replay or physical causality.'if real else 'host-only controlled counterfactual runtime replacement at common pre-entry checkpoint; not physical incident replay')})
 start=time.monotonic();resources=[];forced=None
 with (d/'console.log').open('xb')as f:
  p=subprocess.Popen(argv,env=env,stdout=f,stderr=subprocess.STDOUT)
  while p.poll()is None:
   try:
    s=Path(f'/proc/{p.pid}/status').read_text().splitlines()
    rss=next((int(x.split()[1])for x in s if x.startswith('VmRSS:')),0)
   except FileNotFoundError:rss=0
   resources.append({'seconds':round(time.monotonic()-start,3),'RSS_KiB':rss})
   if rss>900000:forced='RSS exceeded 900000 KiB bound'
   if time.monotonic()-start>260:forced='external 260s wall deadline'
   if forced:
    p.terminate()
    try:p.wait(timeout=3)
    except subprocess.TimeoutExpired:p.kill();p.wait()
    break
   time.sleep(.25)
  rc=p.wait()
 events=[]
 if (d/'nand.jsonl').exists():
  for s in (d/'nand.jsonl').read_text().splitlines():
   try:events.append(json.loads(s))
   except json.JSONDecodeError:events.append({'kind':'torn-final-line'})
 sm=json.loads((d/'summary.json').read_text())if(d/'summary.json').exists()else None
 kinds=collections.Counter(x['kind']for x in events);muts=[x for x in events if x['kind']=='mutation-committed']
 footer=[x for x in events if x['kind']=='summary']
 after=[pin(x['path'])for x in before]
 report={'schema':'si2-history-run/1','name':name,'returncode':rc,'forced_stop':forced,'wall_seconds':time.monotonic()-start,'peak_RSS_KiB':max(x['RSS_KiB']for x in resources),'resources':resources,'inputs_unchanged':before==after,'summary':sm,'kinds':dict(kinds),'footer':footer,'first_mutations':muts[:5],'inputs':before,'source_snapshot_identity':pin(snapshot),'host_only':True,'storage_role':storage_role,'counterfactual':bool(raw)or real,'complete':rc==0 and bool(footer)and not kinds['audit-capacity-exceeded']and before==after and sm and sm['stop_reason']in('stop-pc','instruction-limit','guest-time-limit')}
 report['endpoints']=[x for x in events if x['kind']=='nand-endpoint-hash']
 report['outputs']=[]
 for n in ('trace.jsonl','nand.jsonl','history.jsonl','initial.pages','final.pages','before.delta','after.delta'):
  p=d/n
  if p.exists():
   rawpin=pin(p)
   with p.open('rb')as f,gzip.open(str(p)+'.gz','xb')as g:shutil.copyfileobj(f,g,1<<20)
   report['outputs'].append({'raw':rawpin,'compressed':pin(str(p)+'.gz')})
   p.unlink()
 if not capture and not shared_readonly_base:
  assert pin(copy)['sha256']==src['sha256'];copy.unlink()
  report['private_copy_cleanup']='Own unchanged disposable copy removed after hashing; source and all frozen inputs retained.'
 exclusive(d/'result.json',report)
 print(json.dumps({k:report[k]for k in ('name','returncode','complete','wall_seconds','peak_RSS_KiB','inputs_unchanged','kinds')},indent=2),flush=True)
 return report

if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('command',choices=['inventory','capture','run']);p.add_argument('--name');p.add_argument('--snapshot',type=Path);p.add_argument('--raw',type=Path);p.add_argument('--binary',type=Path);p.add_argument('--guest-us',type=int,default=150000000);a=p.parse_args()
 if a.command=='inventory':inventory()
 else:run(a.name or a.command,snapshot=a.snapshot or SNP,raw=a.raw,capture=a.command=='capture',guest_us=a.guest_us,binary=a.binary or BIN)
