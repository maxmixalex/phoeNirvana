#!/usr/bin/env python3
"""Retire own duplicate gzip files only after exact compressed reconstruction."""
import argparse,hashlib,json
from pathlib import Path
from history import ROOT,pin,exclusive

def main():
 p=argparse.ArgumentParser();p.add_argument('--restore',action='store_true');a=p.parse_args();receipt=ROOT/'INITIAL-PAGE-RECIPES.json'
 source=ROOT/'runs/common-entry-r3/initial.pages.gz'
 if a.restore:
  r=json.loads(receipt.read_text());assert pin(source)==r['source'];base=source.read_bytes()
  for row in r['retired']:
   dst=Path(row['expected']['path']);assert not dst.exists();out=bytearray(base);out[4:8]=bytes.fromhex(row['gzip_mtime_hex']);assert hashlib.sha256(out).hexdigest()==row['expected']['sha256']
   with dst.open('xb')as f:f.write(out)
  return
 base=source.read_bytes();rows=[]
 for dst in sorted((ROOT/'runs').glob('*/initial.pages.gz')):
  if dst==source:continue
  expected=pin(dst);actual=dst.read_bytes();out=bytearray(base);out[4:8]=actual[4:8]
  assert out==actual and hashlib.sha256(out).hexdigest()==expected['sha256']
  rows.append({'expected':expected,'gzip_mtime_hex':actual[4:8].hex(),'byte_exact_reconstruction_verified':True})
 exclusive(receipt,{'schema':'si2-exact-gzip-duplicate-recipes/1','source':pin(source),'retired':rows,'restore_command':['python3',str(Path(__file__)),'--restore'],'only_modified_encoding_field':'gzip MTIME bytes4..7; all compressed payload/trailer bytes identical','tool':pin(Path(__file__))})
 for row in rows:Path(row['expected']['path']).unlink()
 print({'retired_files':len(rows),'reclaimed_bytes':sum(x['expected']['bytes']for x in rows)})

if __name__=='__main__':main()
