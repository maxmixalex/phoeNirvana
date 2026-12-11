#!/usr/bin/env python3
"""Metadata-only explicit diagnostic upload/UI plan; never copies NAND."""
import argparse,json
from pathlib import Path
import si34_diagnostic_ordinary_provenance_r2 as c


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--diagnostic-after-log-provenance-r2',action='store_true',required=True)
    for name in ('revision','parent','review','run-directory','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--phase',choices=('upload','ui'),required=True);p.add_argument('--production-boot',type=Path)
    a=p.parse_args();c.build_plan.safe_host();c.fresh(a.run_directory);c.fresh(a.output)
    value=c.prepare(a.revision,a.parent,a.review,a.run_directory,a.phase,a.production_boot)
    c.write_new(a.output,value)
    print(json.dumps(dict(plan=c.pin(a.output),guest_executed=False,NAND_copied=False,diagnostic_only=True)))


if __name__=='__main__':main()
