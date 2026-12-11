"""Complete bounded gzip SEM ledger for this comparison; no guest writes or return stubs."""
import collections
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
from si34_native_sem import NativeSem as OriginalSem, need, verify_event, registry_rows

NAME='native-sem.jsonl.gz'
SCHEMA='si34-original-native-SEM-stream/1'
MAX_EVENTS=32768
MAX_LINE=128*1024
MAX_DECODED=192*1024**2
LIMITS=dict(events=MAX_EVENTS,line_bytes=MAX_LINE,decoded_bytes=MAX_DECODED)

def canonical(row):
    return (json.dumps(row,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()

def pin(path):
    path=Path(path);before=path.lstat();need(stat.S_ISREG(before.st_mode),'regular SEM ledger')
    with path.open('rb')as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
    after=path.lstat();fields=('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
    need(all(getattr(before,k)==getattr(after,k)for k in fields),'SEM ledger changed while hashing')
    return dict(name=NAME,bytes=before.st_size,sha256=digest)

class Ledger:
    def __init__(self,directory):
        self.path=Path(directory)/NAME
        self.file=self.path.open('xb')
        try:self.gz=gzip.GzipFile(filename='',fileobj=self.file,mode='wb',compresslevel=6,mtime=0)
        except BaseException:self.file.close();raise
        self.count=0;self.decoded=0;self.digest=hashlib.sha256();self.ops=collections.Counter();self.closed=False
    def append(self,row):
        need(not self.closed,'SEM ledger already closed')
        need(self.count<MAX_EVENTS,'native SEM event limit exceeded')
        need(type(row['index'])is int and row['index']==self.count,'contiguous SEM ledger index')
        line=canonical(row)
        need(len(line)<=MAX_LINE,'native SEM ledger row limit exceeded')
        need(self.decoded+len(line)<=MAX_DECODED,'native SEM ledger decoded byte limit exceeded')
        self.gz.write(line)
        self.digest.update(line);self.decoded+=len(line);self.count+=1;self.ops[row['operation']]+=1
    def close(self):
        if not self.closed:
            try:self.gz.close();self.file.flush();os.fsync(self.file.fileno())
            finally:self.file.close();self.closed=True
        return dict(**pin(self.path),events=self.count,decoded_bytes=self.decoded,
                    decoded_sha256=self.digest.hexdigest(),operations=dict(sorted(self.ops.items())),closed=True)

def scan(directory,expected):
    """Recompute every event, including full before/after registries, in constant ledger memory."""
    path=Path(directory)/NAME
    need(type(expected)is dict and set(expected)=={'name','bytes','sha256','events','decoded_bytes','decoded_sha256','operations','closed'},'exact SEM ledger receipt')
    need(expected['closed']is True and expected['name']==NAME,'closed fixed SEM ledger role')
    for key,limit in [('events',MAX_EVENTS),('decoded_bytes',MAX_DECODED),('bytes',128*1024**2)]:
        need(type(expected[key])is int and 0<expected[key]<=limit,'bounded SEM ledger '+key)
    need(pin(path)=={k:expected[k]for k in ('name','bytes','sha256')},'SEM ledger compressed pin')
    count=0;size=0;digest=hashlib.sha256();ops=collections.Counter();live={};last_registry=[];last_call=-1
    with gzip.open(path,'rb')as f:
        while True:
            line=f.readline(MAX_LINE+1)
            if not line:break
            need(count<MAX_EVENTS and len(line)<=MAX_LINE and line.endswith(b'\n'),'bounded complete SEM ledger line')
            size+=len(line);need(size<=MAX_DECODED,'decoded SEM ledger total limit')
            row=json.loads(line);need(type(row)is dict and canonical(row)==line,'canonical complete SEM event')
            need(type(row['index'])is int and row['index']==count,'SEM ledger event order')
            need(type(row['call_index'])is int and row['call_index']>=last_call,'SEM top-call order')
            live=verify_event(row,live);last_registry=row['registry_after'];last_call=row['call_index']
            if count==0:need(row['operation']=='init','SEM original init first')
            count+=1;digest.update(line);ops[row['operation']]+=1
    actual=dict(**pin(path),events=count,decoded_bytes=size,decoded_sha256=digest.hexdigest(),operations=dict(sorted(ops.items())),closed=True)
    need(actual==expected,'entire SEM stream receipt mismatch')
    need(ops['init']==1,'one original SEM initializer')
    return dict(events=count,decoded_bytes=size,operations=actual['operations'],final_registry=last_registry,
                live_objects=len(live),last_call=last_call)

def validate(record,directory):
    need(record['schema']==SCHEMA and record['error']is None and record['pending']is None and
         record['initialized']is True and record['events']==[] and record['limits']==LIMITS,'completed streamed SEM lifecycle')
    need(type(record['success_return_stubs'])is int and record['success_return_stubs']==0 and
         record['objects_copied_from_snapshot']is False,'original native-only SEM')
    actual=scan(directory,record['ledger'])
    need(actual['final_registry']==record['final_registry'],'final exact SEM registry')
    need(all(actual['operations'].get(op,0)>0 for op in ('create','obtain','release','delete','information')),'complete original primitive coverage')
    return {k:v for k,v in actual.items()if k!='final_registry'}|dict(native_SEM=True,scheduler=False,complete_stream=True)

class NativeSem(OriginalSem):
    def __init__(self,u,state,raw,directory):
        super().__init__(u,state,raw)
        self.ledger=Ledger(directory)
        self.record.update(schema=SCHEMA,limits=dict(LIMITS),ledger=None)
    def event_count(self):return self.ledger.count
    def event_limit(self):return MAX_EVENTS
    def record_event(self,row):self.ledger.append(row)
    def close_ledger(self):
        self.record['ledger']=self.ledger.close()
        return self.record['ledger']
    def final(self):
        need(self.frame is None and registry_rows(self.registry())==self.live,'final original SEM identity')
        self.close_ledger()
        self.record['validation']=validate(self.record,self.ledger.path.parent)
        return self.record['validation']
