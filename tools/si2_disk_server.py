#!/usr/bin/env python3
"""One offline interpreter connection to a bounded persistent logical disk."""
import argparse,collections,hashlib,json,os,struct,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'host'))
from phoedisk import VirtualDisk
HEADER=struct.Struct('<8I');MAGIC=0x32534e50
def exact(conn,n):
    data=bytearray()
    while len(data)<n:
        b=conn.read(n-len(data))
        if not b:
            if not data:return None
            raise EOFError('partial request')
        data.extend(b)
    return bytes(data)
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for x in ['volume','report']:ap.add_argument('--'+x,type=Path,required=True)
    ap.add_argument('--uuid',required=True);a=ap.parse_args()
    counts=collections.Counter();first=[];last=None;error=None;sequence=0
    db=None;start=None;end=None;state_error=None;close_error=None
    acknowledged=0;t=time.monotonic()
    try:
        db=VirtualDisk(a.volume,expected_uuid=a.uuid)
        start=db.state()
        conn=sys.stdin.buffer
        while True:
            raw=exact(conn,HEADER.size)
            if raw is None:break
            magic,version,seq,op,lba,n,nb,reserved=HEADER.unpack(raw)
            if magic!=MAGIC or version!=1 or seq!=sequence+1 or reserved or op not in (1,2,3,4):
                raise ValueError('bad transport header')
            if op<=2:
                if not 1<=n<=4 or nb!=2048*n:raise ValueError('unbounded transfer')
            elif n or nb or lba:raise ValueError('bad barrier/status')
            result=b''
            if op==1:result=db.read(lba,n)
            elif op==2:
                payload=exact(conn,nb)
                if payload is None:raise EOFError('missing write payload')
                db.write(lba,payload)
            elif op==3:db.sync()
            else:db.descriptor()
            sequence=seq;counts[str(op)]+=1
            event=dict(seq=seq,op=op,lba=lba,sectors=n,generation=db.generation)
            if len(first)<64:first.append(event)
            last=event
            sys.stdout.buffer.write(HEADER.pack(MAGIC,1,seq,0,len(result),db.generation,0,0)+result)
            sys.stdout.buffer.flush()
            acknowledged=seq
    except BaseException as ex:
        error=repr(ex)
    finally:
        if db is not None:
            try:end=db.state()
            except BaseException as ex:state_error=repr(ex)
            try:db.close()
            except BaseException as ex:close_error=repr(ex)
        if error is None and (state_error or close_error):error=state_error or close_error
        a.report.write_text(json.dumps(dict(schema='si2-model-disk-server/1',before=start,after=end,
            requests=sequence,acknowledgements_written=acknowledged,counts=dict(counts),
            first=first,last=last,error=error,state_error=state_error,close_error=close_error,
            acknowledgement_delivery_not_proven=True,failed_write_may_have_committed=error is not None,
            seconds=time.monotonic()-t,physical_execution=False,
            completion='transport_closed' if error is None else 'failed'),indent=2)+'\n')
    if error:raise SystemExit(error)
if __name__=='__main__':main()
