#!/usr/bin/env python3
"""New original31 ARM instance verifies a completed nested-volume receipt read-only."""
from pathlib import Path
import argparse,hashlib,json,shutil,struct,sys,time,traceback
from si2_stock31_service import *
from si2_nested_contract import load_ready

def namespace(m,container_sha):
 entries=[];queue=['A:\\']
 while queue:
  directory=queue.pop(0);m.u.mem_write(native.INFO,bytes(0x140))
  status=m.call('find_first',native.INFO,m.path(directory+'*'))
  if status==0:
   while True:
    raw=bytes(m.u.mem_read(native.INFO,0x140));base=raw[13:269].split(b'\0')[0].decode('utf-8')
    assert base and not any(x in base for x in '\\/\0')
    if base not in('.','..'):
     row=dict(path=directory+base,attr=raw[0x10d],bytes=struct.unpack_from('<I',raw,0x120)[0],metadata_tail_hex=raw[0x10e:0x124].hex())
     entries.append(row);assert len(entries)<=10000
     if row['attr']&16:queue.append(row['path']+'\\')
    status=m.call('find_next',native.INFO)
    if status:break
   m.call('find_close',native.INFO,expected=0)
  assert status==0xfffff430
 for row in entries:
  if not(row['attr']&16):row['sha256']=container_sha if row['path']==PATH else m.read_file(row['path'],row['bytes'])
 return sorted(entries,key=lambda x:x['path'])

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['ready','history','elf','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();sys.path.insert(0,str(a.history/'recovery/review-python-deps'))
 O=a.output.resolve();O.mkdir(parents=True,exist_ok=False)
 prior=load_ready(a.ready);assert prior['identity']==IDENTITY
 inputs=[pin(a.ready),pin(a.elf),pin(Path(__file__)),prior['outer'],prior['oracle']]
 inputs += [pin(ROOT/'tools'/name)for name in ['si2_stock31_service.py','si2_stock31_stream.py','si2_nested_contract.py','verify_si2_stock31_container.py']]
 inputs += [pin(ROOT/'host/phoedisk/store.py'),pin(a.history/'cm21-work/review/nand-physical-model-r1/cm31-snapshot107-main.bin')]
 assert all(pin(x['path'])==x for x in inputs)
 frozen=O/'executed-source';frozen.mkdir()
 for item in inputs:
  source=Path(item['path'])
  if source.suffix=='.py':shutil.copyfile(source,frozen/source.name)
 write_json(frozen/'MANIFEST.json',dict(files=[x for x in inputs if Path(x['path']).suffix=='.py']))
 report=dict(schema='si2-nested-stock31-fresh-ready-verification/1',pass_=False,model_only=True,inputs=inputs,whole_container_hash_method='actual original31 read of full2048B envelope prefix + complete pnsc_transfer payload stream; no assumed padding bytes',outside_method='native namespace metadata plus original31 full file_read hashes')
 b=m=oracle=None;start=time.monotonic()
 try:
  b=OuterBackend(prior['outer']['path'],readonly=True,expected_sha=prior['outer']['sha256'],expected_uuid=prior['outer_state']['uuid'])
  oracle=VirtualDisk(prior['oracle']['path'],readonly=True,sectors=INNER_SECTORS)
  m=ServiceMachine(a.history,a.elf,b,O);m.mount();m.bind(epoch=93)
  fd=m.call('open',0,m.path(PATH),0,0x100);assert fd<0x80000000
  m.call('read',fd,native.BUFFER,2048,expected=2048);prefix=bytes(m.u.mem_read(native.BUFFER,2048));assert prefix==header()
  m.call('close',fd,expected=0)
  full=hashlib.sha256(prefix);payload=hashlib.sha256()
  for lba in range(0,INNER_SECTORS,4):
   count=min(4,INNER_SECTORS-lba);data=m.transfer(1,lba,count);assert data==oracle.read(lba,count),lba
   full.update(data);payload.update(data)
   if lba%1024==0:print(json.dumps(dict(verified_sectors=lba)),flush=True)
  assert full.hexdigest()==prior['container_entry']['sha256']
  m.unbind();listing=namespace(m,full.hexdigest())
  assert [r for r in listing if r['path']!=PATH]==prior['outside']
  assert next(r for r in listing if r['path']==PATH)==prior['container_entry']
  report.update(native=m.finish(),outer=b.finish(),manifest=listing,payload_sha256=payload.hexdigest(),container_sha256=full.hexdigest(),all_upper_sectors_compared=INNER_SECTORS)
  m=b=None;oracle.close();oracle=None
  assert not report['outer']['counts'].get('write',0)
  assert all(pin(x['path'])==x for x in inputs)
  report.update(pass_=True,inputs_unchanged=True,seconds=time.monotonic()-start)
 except BaseException as e:
  report.update(error=repr(e),traceback=traceback.format_exc(),seconds=time.monotonic()-start)
  if m:
   m.summarize();m.report['calls']=m.call_log.finish();m.report['transport']=m.transport_log.finish();report['failed_native']=m.report
  if b:
   try:report['failed_outer']=b.finish()
   except BaseException as e:report['close_error']=repr(e)
  if oracle:oracle.close()
 report['pass']=report.pop('pass_');write_json(O/'RESULT.json',report)
 print(json.dumps({k:v for k,v in report.items()if k not in['native','outer','manifest','inputs','failed_native','failed_outer']}))
 if not report['pass']:raise SystemExit(1)
if __name__=='__main__':main()
