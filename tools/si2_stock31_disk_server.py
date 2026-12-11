#!/usr/bin/env python3
"""PNVB pipe -> ARM stock_container -> original31 REL -> independent outer disk.

A separately cloned SQLite oracle verifies every upper read and records upper
writes; it never supplies the reply bytes. No recursive emulation or hardware.
"""
from pathlib import Path
import argparse,collections,hashlib,json,os,secrets,shutil,struct,sys,time,traceback
from si2_stock31_service import *
from si2_nested_contract import load_ready,advance_generation
HEADER=struct.Struct('<8I');MAGIC=0x32534e50

def exact(conn,n):
 data=bytearray()
 while len(data)<n:
  b=conn.read(n-len(data))
  if not b:
   if not data:return None
   raise EOFError('partial pipe frame')
  data.extend(b)
 return bytes(data)

def clone_locked(source,dest,sectors):
 p=Path(source['path']);assert pin(p)==source
 locked=VirtualDisk(p,readonly=True,sectors=sectors)
 assert pin(p)==source
 with p.open('rb')as a,Path(dest).open('xb')as b:shutil.copyfileobj(a,b,65536);b.flush();os.fsync(b.fileno())
 assert pin(dest)['sha256']==source['sha256'] and pin(p)==source
 return locked

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['ready','history','elf','output','report']:p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--write-barrier',choices=['full-unmount','native-file-flush'],default='full-unmount',help='Qualified native file flush retains the fd; full-unmount keeps the original conservative behavior')
 a=p.parse_args();sys.path.insert(0,str(a.history/'recovery/review-python-deps'))
 O=a.output.resolve();O.mkdir(parents=True,exist_ok=False)
 prior=load_ready(a.ready);assert prior['identity']==IDENTITY and prior['container_path']==PATH
 generation=prior['logical_generation'];assert type(generation)is int and 0<=generation<=0xffffffff
 input_pins=[pin(a.ready),pin(a.elf),pin(Path(__file__)),pin(ROOT/'tools/si2_stock31_service.py'),pin(ROOT/'tools/si2_stock31_stream.py'),pin(ROOT/'tools/verify_si2_stock31_container.py'),pin(ROOT/'host/phoedisk/store.py'),pin(ROOT/'tools/si2_nested_contract.py'),pin(a.history/'cm21-work/review/nand-physical-model-r1/cm31-snapshot107-main.bin')]
 b=m=oracle=None;locks=[];error=state_error=close_error=None;sequence=acknowledged=0;counts=collections.Counter();samples={};first=[];last=None;start=time.monotonic();final_ready=None
 barrier_description={'full-unmount':'native close/unmount/lower sync/remount/reopen','native-file-flush':'native file flush: observed flags0xfa7, helper mask0x20, commit; lower sync; keep fd'}[a.write_barrier]
 report=dict(schema='si2-original31-container-disk-server/1',before=dict(logical_generation=generation,identity=IDENTITY,outer=prior['outer'],oracle=prior['oracle']),model_only=True,physical_execution=False,upper_read_reply_source='ARM pnsc_transfer -> original31 native REL file_read',oracle_role='independent verification only; never supplies upper reply data',write_barrier=a.write_barrier,write_ack_policy='native wrapper write + '+barrier_description+' + oracle durable write + fsynced upper generation receipt',explicit_sync_policy='full-unmount',failed_write_may_have_committed=False,automatic_replay=False,multi_object_atomicity=False,crash_recovery_implemented=False,failure_boundary='Outer may be durable before oracle or upper receipt commits; fail-stop, no automatic retry or reconstruction of READY from bare databases; only parent accepted envelope is consumable')
 receipts=(O/'write-receipts.jsonl').open('x')
 try:
  locks.append(clone_locked(prior['outer'],O/'outer.sqlite',OUTER_SECTORS))
  locks.append(clone_locked(prior['oracle'],O/'oracle.sqlite',INNER_SECTORS))
  b=OuterBackend(O/'outer.sqlite',expected_sha=prior['outer']['sha256'],expected_uuid=prior['outer_state']['uuid'])
  oracle=VirtualDisk(O/'oracle.sqlite',sectors=INNER_SECTORS)
  m=ServiceMachine(a.history,a.elf,b,O);m.mount();m.bind(epoch=secrets.randbelow(0x7ffffffe)+1)
  b.allow('upper PNVB writes inside the already identified container only')
  def transfer(op,lba=0,n=0,payload=None):
   # Record sample dispatch events from original-image ARM instructions;
   # host-intercept boundary events may be included, not hardware cycles.
   label=str(op);token=None;sample={'original_image_instruction_events':0}
   if label not in samples:
    def instruction(uc,pc,size,unused):sample['original_image_instruction_events']+=1
    token=m.u.hook_add(m.un.UC_HOOK_CODE,instruction,begin=0x10000000,end=0x10bfffff)
   t=time.monotonic()
   try:return m.transfer(op,lba,n,payload)
   finally:
    if token is not None:
     m.u.hook_del(token);sample.update(seconds=time.monotonic()-t,scope='one first request of this operation; dispatch events include intercepted boundaries; no hardware cycle claim');samples[label]=sample
  conn=sys.stdin.buffer
  while True:
   raw=exact(conn,HEADER.size)
   if raw is None:break
   magic,version,seq,op,lba,n,nb,reserved=HEADER.unpack(raw)
   if magic!=MAGIC or version!=1 or seq!=sequence+1 or reserved or op not in (1,2,3,4):raise ValueError('invalid pipe header/sequence')
   if op<=2:
    if not 1<=n<=4 or nb!=2048*n or lba>=INNER_SECTORS or n>INNER_SECTORS-lba:raise ValueError('upper transfer bound')
   elif lba or n or nb:raise ValueError('invalid sync/status')
   result=b'';payload=None;t=time.monotonic()
   if op==1:
    result=transfer(op,lba,n);assert result==oracle.read(lba,n),'native upper read differs from independent oracle'
   elif op==2:
    next_generation=advance_generation(generation)
    payload=exact(conn,nb)
    if payload is None:raise EOFError('missing write payload')
    transfer(op,lba,n,payload)
    if a.write_barrier=='native-file-flush':m.native_file_flush()
    else:transfer(3)
    oracle.write(lba,payload);oracle.sync()
    generation=next_generation
    row=dict(seq=seq,generation=generation,lba=lba,sectors=n,payload_sha256=hashlib.sha256(payload).hexdigest(),outer_generation=b.db.generation,oracle_generation=oracle.generation,native_barrier_completed=True,write_barrier=a.write_barrier,acknowledgement_delivery_not_proven=True)
    receipts.write(json.dumps(row)+'\n');receipts.flush();os.fsync(receipts.fileno())
   else:transfer(op)
   sequence=seq;counts[str(op)]+=1
   event=dict(seq=seq,op=op,lba=lba,sectors=n,generation=generation,seconds=time.monotonic()-t)
   if payload is not None:event['payload_sha256']=hashlib.sha256(payload).hexdigest()
   if len(first)<64:first.append(event)
   last=event
   sys.stdout.buffer.write(HEADER.pack(MAGIC,1,seq,0,len(result),generation,0,0)+result);sys.stdout.buffer.flush();acknowledged=seq
  transfer(3);m.unbind()
  after=m.manifest();outside=[r for r in after if r['path']!=PATH]
  assert outside==prior['outside'],'outside native files changed'
  container=next(r for r in after if r['path']==PATH)
  assert container['sha256']==expected_container_hash(oracle),'whole native container differs from reference disk'
  report['native']=m.finish();m=None
  report['outer']=b.finish();b=None
  oracle_state=oracle.state();oracle.close();oracle=None
  report['after']=dict(logical_generation=generation,identity=IDENTITY,outer=report['outer']['after'],oracle=oracle_state,container=container,outside=outside)
  final_ready=dict(schema='si2-nested-stock31-storage-candidate/1',outer=pin(O/'outer.sqlite'),outer_state=report['outer']['after'],identity=IDENTITY,container_path=PATH,container_entry=container,outside=outside,logical_generation=generation,oracle=pin(O/'oracle.sqlite'),model_only=True,original_stock_media=False,parent_ready=pin(a.ready))
  report['candidate_media']={k:final_ready[k]for k in ['outer','oracle','outer_state','identity','logical_generation','container_entry','outside']}
 except BaseException as e:
  error=repr(e);report['traceback']=traceback.format_exc();report['failed_write_may_have_committed']=True
  try:sys.stdout.buffer.close()
  except BaseException:pass
 finally:
  receipts.close()
  if m:
   try:
    m.summarize();m.report['calls']=m.call_log.finish();m.report['transport']=m.transport_log.finish();report['failed_native']=m.report
   except BaseException as e:state_error=repr(e)
  if b:
   try:report['failed_outer']=b.finish()
   except BaseException as e:close_error=repr(e)
  if oracle:
   try:oracle.close()
   except BaseException as e:close_error=repr(e)
  for locked in locks:
   try:locked.close()
   except BaseException as e:close_error=repr(e)
  source_unchanged=all(pin(i['path'])==i for i in input_pins+[prior['outer'],prior['oracle']])
  if not source_unchanged:error=error or 'protected input changed'
  error=error or state_error or close_error
  report.update(requests=sequence,acknowledgements_written=acknowledged,counts=dict(counts),first=first,last=last,instruction_samples=samples,error=error,state_error=state_error,close_error=close_error,inputs_unchanged=source_unchanged,inputs=input_pins,seconds=time.monotonic()-start,acknowledgement_delivery_not_proven=True,completion='transport_closed'if error is None else'failed')
  write_json(a.report,report)
  if error is None and final_ready:
   final_ready['server_report']=pin(a.report);write_json(O/'STORAGE-CANDIDATE.json',final_ready)
 if error:raise SystemExit(error)
if __name__=='__main__':main()
