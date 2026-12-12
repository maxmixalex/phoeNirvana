#!/usr/bin/env python3
"""Bind the unchanged, fully checked r11f disk to an explicit recovery receipt."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'host'))
from phoeplatform.retained_storage import create
from phoeplatform.storage import pin

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('first-home-index','original-binding','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    record=create(args.first_home_index,args.original_binding)
    with args.output.open('x') as stream:stream.write(json.dumps(record,indent=2)+'\n')
    print(json.dumps(dict(manifest=pin(args.output),storage=record['storage'],seed_generation_reverified=False)))

if __name__=='__main__':main()
