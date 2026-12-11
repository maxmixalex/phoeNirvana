#!/usr/bin/env python3
"""Exercise unknown-identity exports, later exact comparisons and path bounds."""
import argparse
import copy
import json
from pathlib import Path
import tempfile
from ordinary_documents import prepare_exports,observe_exports
from si34_launcher_manifest import check,file_pin


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();cases=[]
    base=dict(remote='/entrypython.tns',file='download-entrypython.tns',max_bytes=4096)
    with tempfile.TemporaryDirectory(prefix='si34-document-contract-')as directory:
        out=Path(directory);inputs={};spec=prepare_exports([base],out,inputs)
        check(not inputs and spec[0]['expected_input'] is None,'new export invented expected identity')
        path=out/base['file'];path.write_bytes(b'*TIMLP0900'+bytes(100))
        actions=[dict(kind='get-file',remote=base['remote'],finished=True,progress=100)]
        observed=observe_exports(spec,out,actions,inputs)[0]
        check(observed['accepted'] is True and observed['exact'] is None and
            observed['expected'] is None and observed['expected_identity_previously_known'] is False,
            'unknown first export not honestly reported')
        cases.append('unknown-first-export-has-no-invented-expected-SHA')
        expected=file_pin(path);next_out=out/'later';next_out.mkdir()
        row=dict(base,expected=expected);later_inputs={};later=prepare_exports([row],next_out,later_inputs)
        target=next_out/base['file'];target.write_bytes(path.read_bytes())
        check(observe_exports(later,next_out,actions,later_inputs)[0]['exact'] is True,'exact later export')
        cases.append('later-export-exact-previous-bytes')
        target.write_bytes(b'*TIMLP0900'+bytes(99)+b'x')
        check(observe_exports(later,next_out,actions,later_inputs)[0]['accepted'] is False,'changed bytes accepted')
        cases.append('changed-later-bytes-refused')
        check(observe_exports(spec,out,[],inputs)[0]['accepted'] is False,'missing native action accepted')
        cases.append('missing-native-USB-action-refused')
        check(observe_exports(spec,out,actions+actions,inputs)[0]['accepted'] is False,'duplicate action accepted')
        cases.append('duplicate-native-USB-action-refused')
        def refuse(name,rows):
            empty=out/name;empty.mkdir()
            try:prepare_exports(rows,empty,{})
            except (ValueError,TypeError):cases.append(name)
            else:raise ValueError('bad export admitted: '+name)
        for name,fields in (
            ('relative-remote',dict(remote='entrypython.tns')),
            ('traversal-remote',dict(remote='/../entrypython.tns')),
            ('noncanonical-remote',dict(remote='/a//entrypython.tns')),
            ('double-slash-remote',dict(remote='//entrypython.tns')),
            ('nul-remote',dict(remote='/x\0.tns')),
            ('non-document-extension',dict(remote='/phoe-os.pnsc')),
            ('escaped-output',dict(file='../download-x.tns')),
            ('non-download-output',dict(file='source.tns')),
            ('zero-byte-bound',dict(max_bytes=0)),
            ('boolean-byte-bound',dict(max_bytes=True)),
            ('excessive-byte-bound',dict(max_bytes=4*1024*1024+1))):
            refuse(name,[dict(base,**fields)])
        refuse('duplicate-remote-and-output',[copy.deepcopy(base),copy.deepcopy(base)])
        refuse('too-many-exports',[copy.deepcopy(base)]*5)
    result=dict(schema='si34-ordinary-document-export-contract-tests/1',passed=True,cases=cases,
        helper=file_pin(Path(__file__).with_name('ordinary_documents.py')),tool=file_pin(Path(__file__)),
        native_USB_executed=False,new_guest_run=False,physical_hardware=False)
    with args.output.open('x')as stream:stream.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(result=file_pin(args.output),passed=True,cases=len(cases))))


if __name__=='__main__':main()
