#!/usr/bin/env python3
"""Same-state counterfactual series, one host emulator at a time."""
from pathlib import Path
import argparse,subprocess,sys,json
import history

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('versions',nargs='*',default=['CM20','CM21-r1','CM21-final','CM22-r1','CM22-r2','CM23-r1','CM23-r2','CM24']);p.add_argument('--guest-us',type=int,default=150000000);p.add_argument('--attempt',type=int,default=1);p.add_argument('--series',choices=['synthetic','post-reinstall'],default='synthetic');a=p.parse_args();assert a.attempt>=1
 r=history.ROOT
 real=a.series=='post-reinstall';prefix='real-'if real else 'matrix-'
 snapshot=r/('inputs/post-reinstall-entry-PN0105-known0.snp'if real else 'runs/common-entry-r3/pre-entry.snp')
 base=r/('inputs/post-reinstall-private.raw'if real else 'inputs/effective-common.raw')
 for version in a.versions:
  subprocess.run([sys.executable,str(r/'prepare_variant.py'),version],check=True)
  raw=r/'variants'/(version+'.entry.bin')
  suffix=''if a.attempt==1 else '-attempt'+str(a.attempt)
  rec=history.run(prefix+version+suffix,snapshot=snapshot,raw=raw,guest_us=a.guest_us,binary=r/'model/headless-usb-pmu-pl022-v2/phoe-harness-residency-r3',endpoint=True,base=base,reclaim_identical=True,shared_readonly_base=True,storage_role='post-reinstall-counterfactual'if real else 'synthetic')
  intervention=json.loads((r/'variants'/(version+'.intervention.json')).read_text());assert history.pin(raw)==intervention['load_input']
  raw.unlink()
  history.exclusive(r/'variants'/(('real-'if real else '')+version+suffix+'.copy-retirement.json'),{'removed_only_reproducible_intervention_copy':intervention['load_input'],'original_inputs_retained':True,'recreate_command':[sys.executable,str(r/'prepare_variant.py'),version]})
  if not rec['complete']:raise SystemExit('Incomplete run retained; stop matrix before further experiments')

if __name__=='__main__':main()
