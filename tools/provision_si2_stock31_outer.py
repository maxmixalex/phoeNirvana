#!/usr/bin/env python3
"""Provision a new independent64MiB native31 filesystem containing the upper OS disk."""
from pathlib import Path
import argparse,hashlib,json,sys,time,traceback
from si2_stock31_service import *

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['history','elf','inner-volume','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();H=a.history.resolve(strict=True);sys.path.insert(0,str(H/'recovery/review-python-deps'))
 O=a.output.resolve();O.mkdir(parents=True,exist_ok=False)
 inputs=[pin(x)for x in [a.elf,a.inner_volume,H/'cm21-work/review/nand-physical-model-r1/cm31-snapshot107-main.bin',Path(__file__),ROOT/'tools/si2_stock31_service.py',ROOT/'tools/verify_si2_stock31_container.py',ROOT/'host/phoedisk/store.py']]
 assert pin(a.inner_volume)['sha256']==INNER_SOURCE_SHA
 src=VirtualDisk(a.inner_volume,readonly=True);assert src.sectors==INNER_SECTORS
 report=dict(schema='si2-nested-stock31-provision/1',pass_=False,inputs=inputs,model_only=True,physical_FFX_NTM=False,format_scope='new independent blank64MiB volume only',phases={})
 b=m=None;start=time.monotonic()
 try:
  b=OuterBackend(O/'outer.sqlite',create=True);m=ServiceMachine(H,a.elf,b,O,format_new=True);m.mount()
  assert m.manifest()==[]
  canaries=[]
  for name,size,seed in [('A:\\outside-1.bin',16517,37),('A:\\outside-2.bin',509,73)]:
   chunks=(bytes(((off+i)*seed+11)&255 for i in range(min(8192,size-off)))for off in range(0,size,8192))
   canaries.append(m.create_stream(name,size,chunks))
  outside=m.manifest();assert [{k:r[k]for k in ['path','bytes','sha256']}for r in outside]==canaries
  expected_hash=expected_container_hash(src)
  def chunks():
   yield header()
   for i,data in enumerate(stream_disk(src)):
    if i%256==0:print(json.dumps(dict(imported_logical_bytes=i*8192)),flush=True)
    yield data
  created=m.create_stream(PATH,2048+INNER_SECTORS*2048,chunks());assert created['sha256']==expected_hash
  m.bind();m.transfer(3);m.unbind()
  after=m.manifest();assert [r for r in after if r['path']!=PATH]==outside
  container=next(r for r in after if r['path']==PATH);assert container['sha256']==expected_hash and container['bytes']==2048+INNER_SECTORS*2048
  report['phases']['create']=dict(native=m.finish(),outer=b.finish(),outside=outside,container=container)
  m=b=None
  create=report['phases']['create'];filepin=create['outer']['file']
  fresh=O/'fresh';fresh.mkdir()
  b=OuterBackend(O/'outer.sqlite',readonly=True,expected_sha=filepin['sha256'],expected_uuid=create['outer']['after']['uuid'])
  m=ServiceMachine(H,a.elf,b,fresh);m.mount();m.bind(epoch=82)
  payload_hash=hashlib.sha256();whole_hash=hashlib.sha256(header())
  for lba in range(0,INNER_SECTORS,4):
   count=min(4,INNER_SECTORS-lba);got=m.transfer(1,lba,count);want=src.read(lba,count);assert got==want,lba
   payload_hash.update(got);whole_hash.update(got)
  assert whole_hash.hexdigest()==expected_hash
  m.unbind();fresh_manifest=m.manifest();assert fresh_manifest==after
  report['phases']['fresh']=dict(native=m.finish(),outer=b.finish(),manifest=fresh_manifest,payload_sha256=payload_hash.hexdigest(),container_sha256=whole_hash.hexdigest())
  m=b=None
  assert report['phases']['fresh']['outer']['file']['sha256']==filepin['sha256']
  assert not report['phases']['fresh']['outer']['counts'].get('write',0)
  src.close();src=None
  assert all(pin(x['path'])==x for x in inputs)
  report.update(pass_=True,source_inputs_unchanged=True,seconds=time.monotonic()-start)
  report['pass']=report.pop('pass_');write_json(O/'RESULT.json',report)
  ready=dict(schema='si2-nested-stock31-ready/1',outer=pin(O/'outer.sqlite'),outer_state=create['outer']['after'],identity=IDENTITY,container_path=PATH,container_entry=container,outside=outside,logical_generation=0,oracle=pin(a.inner_volume),payload_sha256=payload_hash.hexdigest(),result=pin(O/'RESULT.json'),model_only=True,original_stock_media=False)
  write_json(O/'READY.json',ready)
  print(json.dumps(dict(pass_=True,seconds=report['seconds'],ready=str(O/'READY.json'),outer=ready['outer'],payload_sha256=ready['payload_sha256'])),flush=True)
 except BaseException as e:
  report.update(error=repr(e),traceback=traceback.format_exc(),seconds=time.monotonic()-start)
  if m:
   m.summarize();m.report['calls']=m.call_log.finish();m.report['transport']=m.transport_log.finish();report['failed_native']=m.report
  if b:
   try:report['failed_backend']=b.finish()
   except BaseException as err:report['close_error']=repr(err)
  if src:src.close()
  report['pass']=False;report.pop('pass_',None)
  if not (O/'RESULT.json').exists():write_json(O/'RESULT.json',report)
  print(json.dumps(dict(pass_=False,error=report['error'])),flush=True);raise SystemExit(1)
if __name__=='__main__':main()
