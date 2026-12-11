#!/usr/bin/env python3
"""Bounded offline OS3.1 REL file service for an independently owned outer volume.

The full OS is a separate process. This module enters Unicorn only at top-level
requests; no emu_start is called from a hook. No physical NAND path exists.
"""
from pathlib import Path
import collections,gzip,hashlib,json,os,shutil,struct,sys,zlib
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'host'))
from phoedisk import VirtualDisk
import verify_si2_stock31_container as native
from si2_stock31_stream import stream_request,TransferFailure

OUTER_SECTORS=32768
INNER_SECTORS=15555
INNER_SOURCE_SHA='03b8b8603e42df0a0ac651c67ec3222b67e635ed6e87d7f61ff206dd46fbc334'
ELF_SHA='0e81d171677ab74b61fd56541b7347c4bc5aae7fc09c88842c3222e6904ed910'
PATH='A:\\phoe-os.pnsc'
IDENTITY={'uuid':'a0ec006b9a6d4fdc9ef123ff192b4b23','generation':1,'sectors':INNER_SECTORS}
FORMAT=0x10395294

def pin(path):
 path=Path(path)
 with path.open('rb')as f:h=hashlib.file_digest(f,'sha256').hexdigest()
 return dict(path=str(path.resolve()),bytes=path.stat().st_size,sha256=h)

def write_json(path,value):
 with Path(path).open('x')as f:json.dump(value,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
 fd=os.open(Path(path).parent,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)

def header(identity=IDENTITY):
 b=bytearray(2048);b[:8]=b'PNSCDSK2'
 struct.pack_into('<6I',b,8,2,64,2048,2048,identity['sectors'],identity['generation'])
 b[32:48]=bytes.fromhex(identity['uuid']);struct.pack_into('<I',b,56,zlib.crc32(b[:64]))
 return bytes(b)

class StreamLog:
 def __init__(self,path):
  self.path=Path(path);self.file=gzip.open(self.path,'xt');self.count=0
 def append(self,item):
  if self.count>=1000000:raise RuntimeError('bounded audit event limit exceeded')
  self.file.write(json.dumps(item,separators=(',',':'))+'\n');self.count+=1
 def finish(self):
  self.file.close();return dict(**pin(self.path),events=self.count)

class OuterBackend:
 """Strict host block store beneath original31 REL, never the upper disk API."""
 def __init__(self,path,*,create=False,readonly=False,expected_sha=None,expected_uuid=None):
  self.path=Path(path);self.created=create;self.readonly=readonly;self.allowed=False
  self.sectors=OUTER_SECTORS;self.sector_bytes=2048;self.counts=collections.Counter()
  if not create:
   if not expected_sha or pin(self.path)['sha256']!=expected_sha:raise ValueError('outer volume SHA pin mismatch')
  self.db=VirtualDisk(self.path,create=create,readonly=readonly,sectors=self.sectors,expected_uuid=expected_uuid)
  if not create and pin(self.path)['sha256']!=expected_sha:raise ValueError('outer changed during lock')
  self.before=self.db.state();self.initial_sha=pin(self.path)['sha256'];self.fault=None
  if create:assert self.before['generation']==self.before['stored_sectors']==0 and self.before['base_sha256']is None
 def allow(self,reason):
  if self.readonly or not reason:raise ValueError('mutation gate rejected')
  self.allowed=True
 def read(self,lba,count=1):
  if self.fault:raise RuntimeError('outer backend faulted')
  if not 0<count<=4:raise ValueError('outer transfer bound')
  try:data=self.db.read(lba,count)
  except BaseException as e:self.fault=repr(e);raise
  self.counts['read']+=1;return data
 def write(self,lba,payload):
  if self.fault or not self.allowed or self.readonly:raise RuntimeError('outer write gate closed')
  if not payload or len(payload)>8192 or len(payload)%2048:raise ValueError('outer write bound')
  try:self.db.write(lba,payload)
  except BaseException as e:self.fault=repr(e);raise
  self.counts['write']+=1
 def sync(self):
  if self.fault:raise RuntimeError('outer backend faulted')
  try:self.db.sync()
  except BaseException as e:self.fault=repr(e);raise
  self.counts['sync']+=1
 def finish(self):
  state=self.db.state();self.db.close();after=pin(self.path)
  if self.readonly:assert after['sha256']==self.initial_sha and state==self.before
  return dict(before=self.before,after=state,file=after,readonly=self.readonly,counts=dict(self.counts),error=self.fault)

class ServiceMachine(native.Machine):
 def __init__(self,history,elf,backend,out,*,format_new=False):
  self.format_authorized=format_new;self.format_entries=0;self.bound=False;self.out=Path(out)
  self.flush_window=False;self.flush_qualified=False;self.flush_commit_seen=False
  if format_new:
   assert backend.created and backend.before['generation']==backend.before['stored_sectors']==0
  assert pin(elf)['sha256']==ELF_SHA
  self.report={}
  super().__init__(history,elf,backend,self.report)
  self.call_log=StreamLog(self.out/'native-calls.jsonl.gz');self.transport_log=StreamLog(self.out/'outer-transport.jsonl.gz')
  self.report['calls']=self.call_log;self.report['transport']=self.transport_log
  self.report['media']='new independent64MiB synthetic outer volume; actual OS3.1 REL; no physical FFX/NTM'
  self.report['native_file_flushes']=0;self.report['aggregate_requests']=0
  for pc in [0x10399f98,0x1039c880]:self.u.hook_add(self.un.UC_HOOK_CODE,self.flush_observer,begin=pc,end=pc)
 def flush_observer(self,uc,pc,size,unused):
  if not self.flush_window:return
  try:
   if pc==0x10399f98:
    context,mask=[uc.reg_read(x)for x in self.regs[:2]]
    if mask==0x20:
     flags=struct.unpack('<H',uc.mem_read(context+12,2))[0]
     assert flags==0xfa7,'native flush mount flags outside qualified profile'
     self.flush_qualified=True;self.report['qualified_flush_flags']=flags
   else:
    assert self.flush_qualified,'commit occurred without qualified flush helper'
    self.flush_commit_seen=True
  except BaseException as e:
   self.error=repr(e);self.report['flush_guard_failure']=dict(pc=hex(pc),error=self.error);uc.emu_stop()
 def hook(self,uc,pc,size,unused):
  if self.flush_window and pc==native.API['unmount']:
   self.error='native unmount forbidden inside file-flush barrier';self.report['flush_guard_failure']=dict(pc=hex(pc),error=self.error);uc.emu_stop();return
  if pc in(native.READ,native.WRITE)and uc.reg_read(self.regs[2])>4:
   args=[uc.reg_read(x)for x in self.regs];_,lba,count,buffer=args
   self.report['native_entries'][hex(pc)]+=1;self.report['aggregate_requests']+=1
   def record(operation,at,n,data,done):
    self.report['transport'].append(dict(operation=operation,lba=at,count=n,sha256=hashlib.sha256(data).hexdigest(),aggregate_lba=lba,aggregate_count=count,completed_before=done,cross_chunk_atomicity=False))
   try:self.ret(stream_request(uc,self.backend,'read'if pc==native.READ else'write',lba,count,buffer,record))
   except TransferFailure as e:
    self.error=repr(e);self.report['hook_failure']=dict(pc=hex(pc),args=args,completed_sectors=e.completed_sectors,error=self.error,no_aggregate_success_ack=True);uc.emu_stop()
   return
  if pc==FORMAT and self.format_authorized and self.format_entries==0:
   self.format_entries+=1;self.report['native_entries'][hex(pc)]+=1
   return # Execute original format ARM, only this new blank namespace.
  return super().hook(uc,pc,size,unused)
 def mount(self):
  disk,driver,private=0x11006000,0x11007000,0x11007100
  descriptor,registry,mount=0x10bbeb9c,0x10bbed54,0x10bbe804
  self.put(driver+8,disk);self.put(0x10bbeebc,driver);self.put(disk+0x28,2048)
  self.call(0x1037e1fc,disk+0x34,self.backend.sectors,expected=1)
  self.u.mem_write(descriptor,struct.pack('<11I',0x10370274,0x1037031c,0x103703f8,0x103704f4,0x103706d4,0,1,0,0,0,0))
  self.u.mem_write(descriptor+0x24,b'fx0\0fx\0')
  self.u.mem_write(registry,struct.pack('<7I',1,0,0,0,private,descriptor,0)+b'fx0\0'+bytes(4))
  self.u.mem_write(mount,bytes(40));self.put(mount+12,1)
  self.call(0x1036d870,expected=0);self.call('init',expected=0)
  if self.format_authorized:
   self.backend.allow('format only fresh independent blank namespace')
   self.put(native.INFO,native.INFO+8);self.put(native.INFO+8,2048)
   self.call(FORMAT,0,native.INFO,expected=0)
   self.format_authorized=False
  self.call('mount',0,0,expected=0);self.report['original31_REL_executed']=True
 def create_stream(self,path,total,chunks):
  fd=self.call('open',0,self.path(path),0x102,0x100);assert fd<0x80000000
  h=hashlib.sha256();written=0
  for data in chunks:
   assert 0<len(data)<=8192
   self.u.mem_write(native.BUFFER,data);self.call('write',fd,native.BUFFER,len(data),expected=len(data))
   written+=len(data);h.update(data)
  assert written==total
  self.call('flush',fd,expected=0);self.call('close',fd,expected=0)
  return dict(path=path,bytes=written,sha256=h.hexdigest())
 def bind(self,identity=IDENTITY,epoch=81):
  self.identity=dict(identity);self.epoch=epoch
  self.u.mem_write(native.CONTEXT,bytes(self.call('pnsc_context_bytes')))
  self.call('pnsc_rel31_configure',native.API_TABLE,native.OWNER,native.HOST_SYNC,native.LOWER_TOKEN,epoch,expected=0)
  self.u.mem_write(native.IDENTITY,bytes.fromhex(identity['uuid'])+struct.pack('<II',identity['generation'],identity['sectors']))
  self.path(PATH,native.FILE_PATH)
  self.call('pnsc_init',native.CONTEXT,native.API_TABLE,native.OWNER,native.FILE_PATH,native.IDENTITY,epoch,native.BUFFER,native.BUFFER+8192,expected=0)
  self.call('pnsc_bind',native.BINDING,native.CONTEXT,epoch,expected=0);self.bound=True
 def transfer(self,op,lba=0,count=0,payload=None):
  assert self.bound and op in (1,2,3,4)
  if op<=2:assert 1<=count<=4 and 0<=lba<self.identity['sectors'] and count<=self.identity['sectors']-lba
  else:assert lba==count==0
  if op==2:
   assert payload is not None and len(payload)==count*2048
   self.u.mem_write(native.BUFFER,payload)
  self.call('pnsc_transfer',native.BINDING,op,lba,native.BUFFER if op<=2 else 0,count,expected=0)
  return bytes(self.u.mem_read(native.BUFFER,count*2048)) if op==1 else b''
 def native_file_flush(self):
  # Profile-pinned ARM32 pnsc_context layout: fd at60, state44, busy48.
  # This helper retains the file handle and never reconstructs the old owner.
  assert self.bound and self.word(native.CONTEXT+44)==1 and self.word(native.CONTEXT+48)==0
  assert self.word(native.OWNER)==self.epoch and self.word(native.OWNER+4)==1 and self.word(native.OWNER+8)==0
  fd=self.word(native.CONTEXT+60);assert fd<0x80000000
  self.flush_qualified=self.flush_commit_seen=False;self.flush_window=True
  try:self.call('pnsc_rel31_flush_file',fd,expected=0)
  finally:self.flush_window=False
  assert self.flush_qualified and self.flush_commit_seen,'qualified native commit path not executed'
  assert self.word(native.CONTEXT+60)==fd
  self.backend.sync();self.report['native_file_flushes']+=1
 def unbind(self):
  if self.bound:self.call('pnsc_shutdown',native.CONTEXT,self.epoch,expected=0);self.bound=False
 def finish(self):
  self.unbind();self.call('unmount',0,expected=0);self.summarize()
  self.report['calls']=self.call_log.finish();self.report['transport']=self.transport_log.finish()
  self.report['format_entries']=self.format_entries
  self.report['native_ELF_sha256']=ELF_SHA
  self.report['bounded_buffers']=dict(wrapper_bounce_bytes=8192,shared_guest_IO_bytes=8192,host_per_transfer_bytes=8192,SQLite_cache_KiB=VirtualDisk.CACHE_KIB,TCG_bytes=4*1024*1024)
  return self.report

def stream_disk(disk):
 for lba in range(0,disk.sectors,4):yield disk.read(lba,min(4,disk.sectors-lba))

def expected_container_hash(disk,identity=IDENTITY):
 h=hashlib.sha256(header(identity))
 for b in stream_disk(disk):h.update(b)
 return h.hexdigest()
