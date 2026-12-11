#!/usr/bin/env python3
"""Materialize a declared static-code counterfactual; never edits frozen inputs."""
from pathlib import Path
import argparse,hashlib,json
from history import ROOT,pin,exclusive

def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('version');ap.add_argument('--capture',default='common-entry-r3');a=ap.parse_args()
 inputs=json.loads((ROOT/'INPUTS.json').read_text());v=inputs['versions'][a.version]
 def available(version):
  v=inputs['versions'][version];p=Path(v['raw']['path'])
  if not p.exists():p=Path(v['runtime_manifest']['path']).with_name('decoded-raw.bin')
  actual=pin(p);assert all(actual[k]==v['raw'][k]for k in('sha256','bytes'))
  return p
 rawpath=available(a.version);raw=rawpath.read_bytes()
 basepath=available('CM24');base=basepath.read_bytes()
 window=ROOT/'runs'/a.capture/'pre-entry-raw-window.bin';observed=window.read_bytes()[:len(base)]
 mismatch=[i for i,(x,y)in enumerate(zip(observed,base))if x!=y]
 assert all(0x1536ee0<=i<0x1536f00 for i in mismatch)
 # CM20's historical raw ends4096B earlier. The counterfactual zeros this
 # CM24-only extension instead of allowing later-version code to remain.
 desired=raw.ljust(len(base),b'\0');assert len(desired)==len(base)
 out=bytearray(observed);changes=[];start=None
 for i,(old,new)in enumerate(zip(base,desired)):
  if old!=new:
   assert observed[i]==old,('refuse overwriting dynamic byte',hex(0x10000000+i))
   out[i]=new
   if start is None:start=i
  elif start is not None:
   changes.append({'address':hex(0x10000000+start),'before_hex':base[start:i].hex(),'after_hex':desired[start:i].hex()});start=None
 if start is not None:changes.append({'address':hex(0x10000000+start),'before_hex':base[start:].hex(),'after_hex':desired[start:].hex()})
 outdir=ROOT/'variants';outdir.mkdir(exist_ok=True);target=outdir/(a.version+'.entry.bin')
 with target.open('xb')as f:f.write(out)
 target.chmod(0o444)
 record={'schema':'si2-runtime-static-counterfactual/1','version':a.version,'common_capture':a.capture,'frozen_raw':pin(rawpath),'common_raw':pin(basepath),'observed_window':pin(window),'load_input':pin(target),'raw_image_size':len(raw),'loaded_size':len(out),'shorter_image_suffix_zeroed_bytes':len(base)-len(raw),'dynamic_binding_preserved_hex':observed[0x1536ee0:0x1536f00].hex(),'changed_bytes':sum(len(bytes.fromhex(x['before_hex']))for x in changes),'patches':changes,'registers_changed':False,'storage_changed':False,'scope':'Explicit experimental static-runtime substitution. Not original paired-launcher historical replay or physical accident attribution.'}
 manifest=outdir/(a.version+'.intervention.json')
 if manifest.exists():assert json.loads(manifest.read_text())==record
 else:exclusive(manifest,record)
 print(json.dumps({k:record[k]for k in('version','changed_bytes','shorter_image_suffix_zeroed_bytes','load_input')},indent=2))

if __name__=='__main__':main()
