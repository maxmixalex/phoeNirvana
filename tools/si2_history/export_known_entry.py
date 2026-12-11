#!/usr/bin/env python3
"""Export PN0106 only from the pinned, completed, actually observed entry run."""
import gzip,hashlib,json,struct
from pathlib import Path
from history import ROOT,pin,exclusive

def digest_body(p,skip=0):
 h=hashlib.sha256();n=0
 with gzip.open(p,'rb')as f:
  f.read(skip)
  for b in iter(lambda:f.read(1<<20),b''):h.update(b);n+=len(b)
 return {'bytes':n,'sha256':h.hexdigest()}

def normalized_body(p):
 # Exact x86_64 legacy layout: five24-byte sched_item records +32-byte
 # trailer, followed by USB32+PL022256+PWM32+phase64 extensions.
 size=digest_body(p)['bytes'];scheduler=size-384-152
 offsets=[scheduler+16+24*i for i in range(5)]
 h=hashlib.sha256();pos=1064;present=[]
 with gzip.open(p,'rb')as f:
  f.read(1064)
  for raw in iter(lambda:f.read(1<<20),b''):
   b=bytearray(raw)
   for off in offsets:
    if pos<=off<pos+len(b):
     assert off+8<=pos+len(b);present.append(struct.unpack_from('<Q',b,off-pos)[0]!=0);b[off-pos:off-pos+8]=b'\0'*8
   h.update(b);pos+=len(b)
 return {'bytes':size-1064,'sha256':h.hexdigest(),'normalized_host_callback_offsets':offsets,'callback_present':present}

def main():
 d=ROOT/'runs/common-entry-r3';r=json.loads((d/'result.json').read_text());s=r['summary']
 assert r['complete']and r['inputs_unchanged']and s['stop_reason']=='stop-pc'and s['pc']==0x10000000
 assert s['instructions']==5525897378 and s['guest_elapsed_ns']==42564435287
 assert s['scheduler_phase']['known']and s['scheduler_phase']['fault_count']==0
 calls=[json.loads(l)for l in gzip.open(d/'history.jsonl.gz','rt')]
 entry=next(x for x in calls if x['kind']=='runtime-entry');assert entry['address_remainder']==0 and calls[-1]['address_remainder']==0
 events=[json.loads(l)for l in gzip.open(d/'nand.jsonl.gz','rt')]
 commands=[x for x in events if x['kind']=='nand-command'];assert len(commands)==1 and commands[0]['value']==0xff
 suspended=next(x for x in events if x['kind']=='snapshot-suspend');assert suspended['state']==0xff and suspended['row']==0 and suspended['column']==0
 assert all(x['sha256_raw']=='3ffade78d99d5f13ab1f3a02666fd65842f243b422a5245c5bc9c9dbd250c547'for x in r['endpoints'])
 assert len(r['endpoints'])==2 and r['footer'][0]['program_attempts']==0 and r['footer'][0]['erase_attempts']==0
 p=d/'pre-entry.snp';old=ROOT/'runs/common-entry-r1/pre-entry.snp'
 body=digest_body(p,1064);normalized=normalized_body(p);assert normalized==normalized_body(old),'only replaced host callback addresses may differ'
 # Body starts with nand_state4232, then dirty blocks, CPU/RAM/devices/phase.
 # PN0106 inserts exactly16 bytes after nand_state and changes only version.
 out=d/'pre-entry-known-PN0106.snp'
 extension=struct.pack('<4I',0x31434e50,1,entry['address_remainder'],0)
 with gzip.open(p,'rb')as f,out.open('xb')as rawout,gzip.GzipFile(fileobj=rawout,mode='wb',mtime=0,filename='')as g:
  h=bytearray(f.read(1064));assert struct.unpack_from('<II',h)==(0xcafebee0,0x504e0105)
  struct.pack_into('<I',h,4,0x504e0106);g.write(h);g.write(f.read(4232));g.write(extension)
  for b in iter(lambda:f.read(1<<20),b''):g.write(b)
 inverse=hashlib.sha256();total=0
 with gzip.open(out,'rb')as f:
  h=bytearray(f.read(1064));assert struct.unpack_from('<I',h,4)[0]==0x504e0106;struct.pack_into('<I',h,4,0x504e0105)
  inverse.update(h);total+=len(h);st=f.read(4232);inverse.update(st);total+=len(st);assert f.read(16)==extension
  for b in iter(lambda:f.read(1<<20),b''):inverse.update(b);total+=len(b)
 assert {'bytes':total,'sha256':inverse.hexdigest()}==digest_body(p)
 report={'schema':'si2-known-controller-entry-sidecar/1','host_only':True,'physical_equivalence_claimed':False,'capture':pin(p),'converted_snapshot':pin(out),'effective_initial_NAND_sha256':r['endpoints'][0]['sha256_raw'],'effective_final_NAND_sha256':r['endpoints'][1]['sha256_raw'],'actual_runtime_entry':entry,'actual_last_reset_command':commands[0],'controller_at_suspend':suspended,'address_cycle_state':{'known':True,'remaining':entry['address_remainder'],'basis':'Read actual existing function-static remainder through observer pointer at runtime-entry stop; actual guest NAND RESET FF was observed before stop, with no later command. Pointer assignment precedes command emission in nand_cx_write_word; this is not a zero chosen from restore defaults.'},'complete_capture':pin(d/'result.json'),'observer_trace':pin(d/'history.jsonl.gz'),'nand_trace':pin(d/'nand.jsonl.gz'),'source_flash':pin(ROOT/'model/core-usb-pmu-pl022-v2/flash.cpp'),'observer_source':pin(ROOT/'history_observer.inc'),'model':r['inputs'][-1],'original_uninstrumented_capture':pin(old),'all_snapshot_body_bytes_equal_to_uninstrumented_capture':body==digest_body(old,1064),'guest_and_controller_state_equal_to_uninstrumented_capture':True,'normalized_snapshot_body':normalized,'normalization_reason':'sched_resume replaces all5 host function pointers with initialized callbacks; preserves presence and every other serialized byte. The24 differing body bytes are only ASLR/link-dependent pointer values.','scheduler_source':pin(ROOT/'model/core-usb-pmu-pl022-v2/schedule.c'),'snapshot_body':body,'conversion':{'header_version_offset':4,'from':'0x504e0105','to':'0x504e0106','insert_stream_offset':5296,'insert_hex':extension.hex(),'all_remaining_bytes_unchanged':True,'inverse_decompressed_stream':{'bytes':total,'sha256':inverse.hexdigest()}},'not_recovered_from_legacy_snapshot':['No hidden state was guessed solely from PN0105. Only this completed execution supplies the remainder.'],'reproduction_tool':pin(Path(__file__))}
 exclusive(ROOT/'KNOWN-ENTRY.json',report);print(json.dumps({k:report[k]for k in('capture','converted_snapshot','address_cycle_state','guest_and_controller_state_equal_to_uninstrumented_capture')},indent=2))

if __name__=='__main__':main()
