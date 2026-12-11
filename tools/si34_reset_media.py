#!/usr/bin/env python3
"""Rebuild two unique historical NAND endpoints into independent model media.

Only separate task-owned outputs are written. The protected source is hash
checked before and after. A derived image is not an original device backup.
"""
from pathlib import Path
import argparse,gzip,hashlib,json,os,shutil,struct
BASE_SHA='0c0f70748af6d8f92c73033093231601301f46a1fed5588e71c070315de5787c'
GEOMETRY=(2112,65536,6)
RAW_BYTES=138412032
def pin(p):
 p=Path(p).resolve();h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(1<<20),b''):h.update(b)
 return {'path':str(p),'bytes':p.stat().st_size,'sha256':h.hexdigest()}
def blocks(p):
 b=gzip.open(p,'rb').read()
 if b[:8]!=b'PNDELTA1' or len(b)<24:raise ValueError('delta header')
 page,pages,log,count=struct.unpack_from('<4I',b,8)
 if (page,pages,log)!=GEOMETRY or count>1024:raise ValueError('delta geometry')
 n=page*(1<<log)
 if len(b)!=24+count*(4+n):raise ValueError('delta length')
 out={};off=24
 for _ in range(count):
  idx=struct.unpack_from('<I',b,off)[0];off+=4
  if idx>=1024 or idx in out:raise ValueError('invalid/duplicate block')
  out[idx]=b[off:off+n];off+=n
 return out
def materialize(base,run,dest):
 j=json.loads((run/'result.json').read_text())
 if not j.get('complete') or not j.get('inputs_unchanged'):raise ValueError('incomplete historical run')
 if j['endpoints'][0]['sha256_raw']!=BASE_SHA:raise ValueError('historical base differs')
 before,after=[blocks(run/(n+'.delta.gz')) for n in ('before','after')]
 if before.keys()!=after.keys():raise ValueError('delta block sets differ')
 if dest.exists():raise FileExistsError(dest)
 h=hashlib.sha256()
 with base.open('rb') as src,dest.open('xb') as dst:
  for i in range(1024):
   b=src.read(135168)
   if len(b)!=135168:raise ValueError('short protected source')
   if i in before and b!=before[i]:raise ValueError('delta preimage differs')
   final=after.get(i,b);dst.write(final);h.update(final)
  if src.read(1):raise ValueError('trailing source bytes')
  dst.flush();os.fsync(dst.fileno())
 if h.hexdigest()!=j['endpoints'][1]['sha256_raw']:raise ValueError('reconstructed endpoint differs')
 dest.chmod(0o444)
 return {'image':pin(dest),'historical_result':pin(run/'result.json'),
  'before_delta':pin(run/'before.delta.gz'),'after_delta':pin(run/'after.delta.gz'),
  'touched_blocks':sorted(after),'historical_machine_resets':j['summary']['machine_resets'],
  'reconstructed_from_verified_delta':True}
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--base',type=Path,required=True)
 ap.add_argument('--history-evidence',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
 a=ap.parse_args();a.base=a.base.resolve(strict=True);p=pin(a.base)
 if (p['bytes'],p['sha256'])!=(RAW_BYTES,BASE_SHA):raise ValueError('protected raw capture differs')
 out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
 control=out/'control-post-reinstall.raw'
 with a.base.open('rb') as src,control.open('xb') as dst:
  shutil.copyfileobj(src,dst,1<<20);dst.flush();os.fsync(dst.fileno())
 control.chmod(0o444);assert pin(control)['sha256']==BASE_SHA
 records={'control':{'image':pin(control),'meaning':'independent clone of post-incident, post-reinstall stock3.1 capture'}}
 for name,label in [('real-CM20','historical-cm20-through-cm23-r2'),('real-CM24','historical-cm24')]:
  hits=[p.parent for p in a.history_evidence.rglob('result.json') if p.parent.name==name]
  if len(hits)!=1:raise ValueError('historical result not unique: '+name)
  records[label]=materialize(a.base,hits[0],out/(label+'.raw'))
 if pin(a.base)!=p:raise ValueError('protected source changed')
 inodes=[os.stat(a.base).st_ino,*[os.stat(r['image']['path']).st_ino for r in records.values()]]
 if len(set(inodes))!=4:raise ValueError('media clones unexpectedly share inode')
 report={'schema':'si34-historical-media-cases/1','protected_source':p,'cases':records,
  'all_output_modes':'0444','independent_inodes':True,'source_unchanged':True,'guest_executed':False,
  'meaning':'Boot2 comparison media, not a newly observed reset or original preincident backup',
  'historical_first_group':['CM20','CM21-r1','CM21-final','CM22-r1','CM22-r2','CM23-r1','CM23-r2']}
 (out/'MEDIA.json').write_text(json.dumps(report,indent=2)+'\n');print(out/'MEDIA.json')
if __name__=='__main__':main()

