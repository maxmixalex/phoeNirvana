#!/usr/bin/env python3
"""Check the audit consumer against actual encoder outputs and corrupt copies."""
import argparse
import copy
import json
from pathlib import Path
from live_model_profile import cp15_coverage
from si34_launcher_manifest import check, file_pin, read_json, pinned


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--encoder-tests',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();source=read_json(args.encoder_tests);cases=[];streams={}
    check(source['passed'] is True,'encoder test source failed')
    for row in source['cases']:
        records=[json.loads(line)for line in pinned(row['audit'],1024*1024).read_text().splitlines()]
        actual=cp15_coverage(records);expected=row['name'] in ('full','mixed')
        check(actual['passed'] is expected,'actual encoder output wrongly admitted: '+row['name'])
        cases.append(dict(name='actual-'+row['name'],source=row['audit'],expected=expected,actual=actual,passed=True))
        streams[row['name']]=records
    original=streams['full']
    def reject(name,edit):
        records=copy.deepcopy(original);edit(records);actual=cp15_coverage(records)
        check(actual['passed'] is False,'corrupt copy admitted: '+name)
        cases.append(dict(name=name,derived_from='actual-full',expected=False,actual=actual,passed=True))
    reject('duplicate-final-coverage',lambda r:r.append(copy.deepcopy(r[-1])))
    reject('nonfinal-coverage',lambda r:r.append(dict(kind='unexpected-tail')))
    reject('missing-coverage',lambda r:r.pop())
    reject('false-coverage',lambda r:r[-1].update(complete=False))
    reject('overflow-coverage',lambda r:r[-1].update(overflow=True))
    reject('pending-hooks',lambda r:r[-2].update(pending_hooks=1))
    reject('missing-run',lambda r:r.pop(1))
    reject('wrong-observed-count',lambda r:r[-2].update(observed_hooks=1))
    reject('boolean-count',lambda r:r[-2].update(run_records=True))
    reject('overlapping-ordinals',lambda r:r[2].update(first_hook_ordinal=1))
    reject('wrapping-run',lambda r:r[1].update(first_value=1024,last_value=0))
    reject('wrong-opcode',lambda r:r[1].update(insn=0xee070f9a))
    reject('unaligned-first-MVA',lambda r:r[1].update(first_value=1))
    reject('nonfirst-start',lambda r:r.insert(0,dict(kind='unexpected-prefix')))
    result=dict(schema='si34-live-model-audit-consumer-tests/1',passed=True,
        encoder_tests=file_pin(args.encoder_tests),consumer=file_pin(Path(__file__).with_name('live_model_profile.py')),
        tool=file_pin(Path(__file__)),cases=cases,guest_execution_performed=False,
        process_exit_is_separate_mandatory_runner_condition=True,physical_hardware=False)
    with args.output.open('x')as stream:stream.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(result=file_pin(args.output),cases=len(cases),passed=True)))


if __name__=='__main__':main()
