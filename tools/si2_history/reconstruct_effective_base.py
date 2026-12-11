#!/usr/bin/env python3
"""Exact reconstruction of task-owned synthetic effective media, without CPU run."""
import argparse,gzip,hashlib,json,struct
from pathlib import Path
from history import ROOT,BASE,pin,exclusive

def main():
 p=argparse.ArgumentParser();p.add_argument('--restore',type=Path);a=p.parse_args()
 source=ROOT/'runs/common-entry-r3/pre-entry-known-PN0106.snp';flat=ROOT/'inputs/effective-common.raw';proof=ROOT/'EFFECTIVE-BASE-RECIPE.json'
 known=json.loads((ROOT/'KNOWN-ENTRY.json').read_text());assert pin(source)==known['converted_snapshot']
 base=pin(BASE);assert base['sha256']=='7e21d93b5306e212c015ca7a34ac2981c36673cfab1732d368d454cea5e20100'
 expected={'bytes':138412032,'sha256':'3ffade78d99d5f13ab1f3a02666fd65842f243b422a5245c5bc9c9dbd250c547'}
 out=a.restore.open('xb')if a.restore else None;compare=flat.open('rb')if not a.restore else None;h=hashlib.sha256();n=0;blocks=[]
 try:
  with gzip.open(source,'rb')as f,BASE.open('rb')as b:
   header=f.read(1064);state=f.read(4232);extension=f.read(16)
   assert struct.unpack_from('<II',header)==(0xcafebee0,0x504e0106)and extension==struct.pack('<4I',0x31434e50,1,0,0)
   assert(struct.unpack_from('<H',state,2)[0],state[4],struct.unpack_from('<I',state,8)[0])==(2112,6,65536)
   flags=state[49:2097];assert set(flags)<={0,1}and sum(flags)==621 and not any(flags[1024:])
   for block in range(1024):
    original=b.read(64*2112);assert len(original)==64*2112
    actual=f.read(len(original))if flags[block]else original;assert len(actual)==len(original)
    if flags[block]:blocks.append(block)
    if compare:assert actual==compare.read(len(actual)),block
    if out:out.write(actual)
    h.update(actual);n+=len(actual)
   assert not b.read(1)
   for unused in iter(lambda:f.read(1<<20),b''):pass # also validate the complete gzip stream
   if compare:assert not compare.read(1)
 finally:
  if compare:compare.close()
  if out:out.close()
 assert {'bytes':n,'sha256':h.hexdigest()}==expected and pin(source)==known['converted_snapshot']and pin(BASE)==base
 if a.restore:
  a.restore.chmod(0o444);assert all(pin(a.restore)[k]==expected[k]for k in expected);print(pin(a.restore));return
 assert all(pin(flat)[k]==expected[k]for k in expected)
 exclusive(proof,{'schema':'si2-exact-effective-base-reconstruction/1','target':pin(flat),'immutable_synthetic_base':base,'retained_known_snapshot':pin(source),'applied_overlay_blocks':blocks,'all_reconstructed_bytes_equal_existing_file':True,'original_inputs_unchanged':True,'restore_command':['python3',str(Path(__file__)),'--restore',str(flat)],'tool':pin(Path(__file__))})
 print({'verified_bytes':n,'sha256':h.hexdigest(),'overlay_blocks':len(blocks)})

if __name__=='__main__':main()
