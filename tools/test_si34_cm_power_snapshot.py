#!/usr/bin/env python3
"""Require the new model to reject both older outer snapshot formats before restore."""
import argparse,json,subprocess
from pathlib import Path
from si34_usb_cable_profile import pin

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--binary',type=Path,required=True)
    p.add_argument('--snapshot',type=Path,action='append',required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);rows=[]
    for i,s in enumerate(a.snapshot):
        before=pin(s);summary=a.output/f'old-{i}.json'
        cmd=[str(a.binary),'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
            '--snapshot-in',str(s),'--observe-only','--summary',str(summary)]
        r=subprocess.run(cmd,text=True,capture_output=True,timeout=10)
        (a.output/f'old-{i}.log').write_text(r.stdout+r.stderr)
        assert r.returncode==2 and 'Failed to restore snapshot' in r.stdout+r.stderr
        assert not summary.exists()and pin(s)==before
        rows.append(dict(command=cmd,input=before,returncode=r.returncode,input_unchanged=True,summary_written=False))
    j=dict(schema='si34-cm-power-old-snapshot-rejection/1',passed=True,binary=pin(a.binary),runner=pin(__file__),cases=rows)
    (a.output/'RESULT.json').write_text(json.dumps(j,indent=2)+'\n');print(json.dumps(dict(passed=True,cases=len(rows))))
if __name__=='__main__':main()
