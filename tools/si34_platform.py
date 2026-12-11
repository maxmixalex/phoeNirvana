#!/usr/bin/env python3
"""Describe four target families or verify exact inputs for an offline build."""
import argparse, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'host'))
from phoeplatform import PlatformError, catalog, diagnose, example_request, require_offline_build


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest='command', required=True)
    sub.add_parser('catalog')
    example = sub.add_parser('example-request')
    example.add_argument('--tuple-id', help='exact registered offline tuple; defaults to historical logical tuple')
    d = sub.add_parser('diagnose')
    d.add_argument('--request', type=Path, required=True)
    b = sub.add_parser('verify-offline-build')
    b.add_argument('--request', type=Path, required=True)
    for name in ('stock31-raw', 'cm24-raw', 'cm24-captured-raw'):
        b.add_argument('--'+name, type=Path, required=True)
    ap.add_argument('--output', type=Path)
    args = ap.parse_args()
    try:
        if args.command == 'catalog':
            report = catalog()
        elif args.command == 'example-request':
            report = example_request(args.tuple_id)
        elif args.command == 'diagnose':
            report = diagnose(json.loads(args.request.read_text()))
        else:
            report = require_offline_build(json.loads(args.request.read_text()), {
                'stock31_raw': args.stock31_raw, 'cm24_raw': args.cm24_raw,
                'cm24_captured_raw': args.cm24_captured_raw})
    except (PlatformError, OSError, ValueError) as error:
        print(json.dumps({'accepted':False,'code':getattr(error,'code','INVALID_INPUT'),'error':str(error),
            'physical_launch_allowed':False}),file=sys.stderr)
        return 2
    text = json.dumps(report, indent=2)+'\n'
    if args.output:
        with args.output.open('x') as f:
            f.write(text)
        print(args.output)
    else:
        print(text,end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
