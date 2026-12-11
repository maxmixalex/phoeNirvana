"""Bounded old-REL aggregate adapter; no cross-chunk atomicity or retry."""
class TransferFailure(RuntimeError):
 def __init__(self,completed,error):
  super().__init__(str(error));self.completed_sectors=completed

def stream_request(memory,backend,operation,lba,count,buffer,record):
 done=0
 try:
  if operation not in('read','write')or not(type(lba)is int and type(count)is int and 0<count<=backend.sectors and 0<=lba<backend.sectors and count<=backend.sectors-lba):raise ValueError('aggregate sector range')
  total=count*2048
  if not 0x10000000<=buffer<0x11400000 or total>0x11400000-buffer:raise ValueError('aggregate guest span')
  cursor=buffer;required_permission=2 if operation=='read'else 1
  for lo,hi,permission in sorted(memory.mem_regions()):
   if lo<=cursor<=hi:
    if not(permission&required_permission):raise ValueError('aggregate guest permission')
    cursor=min(buffer+total,hi+1)
    if cursor==buffer+total:break
  if cursor!=buffer+total:raise ValueError('unmapped aggregate span')
  while done<count:
   n=min(4,count-done)
   if operation=='read':
    data=backend.read(lba+done,n)
    if len(data)!=n*2048:raise ValueError('short aggregate chunk read')
    memory.mem_write(buffer+done*2048,data)
   else:
    data=bytes(memory.mem_read(buffer+done*2048,n*2048))
    if len(data)!=n*2048:raise ValueError('short guest chunk')
    backend.write(lba+done,data)
   before=done;done+=n
   # This count means backend returned successfully for the prefix. A failing
   # backend call may itself have committed an additional unknown chunk.
   record(operation,lba+before,n,data,before)
  return done
 except BaseException as e:raise TransferFailure(done,e)from e
