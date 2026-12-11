#!/usr/bin/env python3
"""Prove exact compressed reconstruction of earlier captures from known PN0106."""
import argparse,gzip,hashlib,json,struct,zlib
from pathlib import Path
from history import ROOT,pin,exclusive

def plain105(source):
 with gzip.open(source,'rb')as f:
  h=bytearray(f.read(1064));assert struct.unpack_from('<I',h,4)[0]==0x504e0106;struct.pack_into('<I',h,4,0x504e0105);yield bytes(h)
  yield f.read(4232);assert f.read(16)==struct.pack('<4I',0x31434e50,1,0,0)
  for b in iter(lambda:f.read(1<<20),b''):yield b

def encoded_identity(source,patches=(),output=None):
 h=hashlib.sha256();n=0;pos=0;z=zlib.compressobj(6,zlib.DEFLATED,31);f=Path(output).open('xb')if output else None
 try:
  for raw in plain105(source):
   b=bytearray(raw)
   for p in patches:
    off=p['offset'];old=bytes.fromhex(p['before_hex']);new=bytes.fromhex(p['after_hex'])
    if pos<=off<pos+len(b):assert off+len(old)<=pos+len(b)and b[off-pos:off-pos+len(old)]==old;b[off-pos:off-pos+len(old)]=new
   o=z.compress(b);h.update(o);n+=len(o)
   if f:f.write(o)
   pos+=len(b)
  o=z.flush();h.update(o);n+=len(o)
  if f:f.write(o)
 finally:
  if f:f.close()
 return {'bytes':n,'sha256':h.hexdigest()}

def main():
 a=argparse.ArgumentParser();a.add_argument('--restore',choices=['r1','r3']);a.add_argument('--output',type=Path);args=a.parse_args()
 source=ROOT/'runs/common-entry-r3/pre-entry-known-PN0106.snp'
 if args.restore:
  assert args.output;recipe=json.loads((ROOT/'SNAPSHOT-RECIPES.json').read_text());x=recipe['targets'][args.restore];assert pin(source)==recipe['source'];assert encoded_identity(source,x['plain_stream_patches'],args.output)=={k:x['expected'][k]for k in('bytes','sha256')};return
 r1=ROOT/'runs/common-entry-r1/pre-entry.snp';r3=ROOT/'runs/common-entry-r3/pre-entry.snp';patches=[];pos=0
 with gzip.open(r3,'rb')as f,gzip.open(r1,'rb')as g:
  while True:
   x=f.read(1<<20);y=g.read(1<<20);assert len(x)==len(y)
   if not x:break
   for i,(a,b)in enumerate(zip(x,y)):
    if a!=b:patches.append({'offset':pos+i,'before_hex':bytes([a]).hex(),'after_hex':bytes([b]).hex()})
   pos+=len(x)
 targets={}
 for label,p,delta in [('r1',r1,patches),('r3',r3,[])]:
  expected=pin(p);actual=encoded_identity(source,delta);assert all(actual[k]==expected[k]for k in('bytes','sha256')),(label,actual,expected)
  targets[label]={'expected':expected,'plain_stream_patches':delta,'verified_reconstructed_compressed_identity':actual,'byte_exact':True}
 exclusive(ROOT/'SNAPSHOT-RECIPES.json',{'schema':'si2-exact-snapshot-encoding-recipes/1','source':pin(source),'zlib_runtime':zlib.ZLIB_RUNTIME_VERSION,'encoder':'compressobj(level6,DEFLATED,wbits31), no intermediate flush; gzip header native mtime0/OS3','base_transform':'knownPN0106 version->PN0105, remove exact known-zero16B extension at5296; all other bytes retained','targets':targets,'tool':pin(Path(__file__))});print({k:v['byte_exact']for k,v in targets.items()})

if __name__=='__main__':main()
