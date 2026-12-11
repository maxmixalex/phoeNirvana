#!/usr/bin/env python3
"""Compile and validate the candidate's actual lossless host audit encoder.

Includes a full 4,194,304-MVA stream, discontinuities, wrap, the existing
site-limit refusal and a real host output-descriptor failure. No guest runs.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def pin(path):
    return dict(path=str(path), bytes=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def decode_run(record):
    assert record['encoding'] == 'mva-u32-step1024-v1'
    assert record['observation'] == 'pre-effect-hook'
    assert record['insn'] == 0xee080f37 and record['stride'] == 1024
    assert 1 <= record['count'] <= 4194304 and record['first_value'] % 1024 == 0
    end = record['first_value'] + (record['count'] - 1) * 1024
    assert end == record['last_value'] and end < 2**32
    assert record['first_hook_ordinal'] >= 1
    for value in range(record['first_value'], end + 1, 1024):
        yield record['pc_raw'], record['insn'], value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    report = json.loads((args.build / 'build.json').read_text())
    assert report['host_CP15_audit_profile']['encoding'] == 'mva-u32-step1024-v1'
    audit = args.build / 'core-usb-pmu-pl022-v2/nand_audit.inc'
    assert pin(audit) == report['host_CP15_audit_profile']['after']
    source = ROOT / 'tests/model/cp15_audit_runs.cpp'
    exe = args.output / 'cp15-audit-runs'
    command = ['g++', '-std=c++11', '-O2', '-g', '-ffunction-sections', '-fdata-sections',
        '-DNO_TRANSLATION', '-DSUPPORT_LINUX', '-I' + str(args.build), str(source),
        '-Wl,--gc-sections', '-Wl,--wrap=fseek', '-Wl,--wrap=fwrite',
        '-Wl,--wrap=fflush', '-Wl,--wrap=fsync', '-Wl,--wrap=fprintf', '-o', str(exe)]
    build = subprocess.run(command, text=True, capture_output=True)
    (args.output / 'compile.log').write_text(build.stdout + build.stderr)
    assert build.returncode == 0, build.stderr
    cases = []
    for mode, expected_exit in [('full', 0), ('mixed', 0), ('overflow', 93),
                                ('io-failure', 91), ('tail-failure', 91)]:
        path = args.output / (mode + '.jsonl')
        env = {k:v for k,v in os.environ.items() if not k.startswith(('PN_', 'PNR_'))}
        run = subprocess.run([str(exe), str(path), mode], text=True, capture_output=True, env=env)
        assert run.returncode == expected_exit, (mode, run.returncode, run.stderr)
        records = [json.loads(x) for x in path.read_text().splitlines()]
        coverage = [x for x in records if x['kind'] == 'audit-coverage']
        runs = [x for x in records if x['kind'] == 'cp15-write-run']
        count = sum(x['count'] for x in runs)
        if mode in ('full', 'mixed'):
            assert len(coverage) == 1 and coverage[0]['complete'] is True
            assert records[-1] == coverage[0], 'coverage must be the final complete record'
            footer = [x for x in records if x['kind'] == 'cp15-run-coverage']
            assert len(footer) == 1 and footer[0]['pending_hooks'] == 0
            assert footer[0]['compressed_hooks'] == count and footer[0]['run_records'] == len(runs)
            mapped = sum(x['count'] for x in records if x['kind'] == 'cp15-write-site')
            assert footer[0]['observed_hooks'] == count + mapped
            for a,b in zip(runs, runs[1:]):
                assert a['first_hook_ordinal'] + a['count'] <= b['first_hook_ordinal']
        if mode == 'full':
            assert len(runs) == 2 and runs[0]['count'] == 4194304 and runs[1]['count'] == 2
            assert runs[1]['first_hook_ordinal'] == 4194305
            actual = hashlib.sha256()
            for row in runs:
                for pc,insn,value in decode_run(row):
                    assert (pc,insn) == (0xa40000a0,0xee080f37)
                    actual.update(struct.pack('<I',value))
            expected = hashlib.sha256()
            for value in range(0,2**32,1024): expected.update(struct.pack('<I',value))
            expected.update(struct.pack('<II',0,1024))
            assert actual.digest() == expected.digest()
        elif mode == 'mixed':
            expanded = [value for row in runs for value in decode_run(row)]
            expected = [(0xa40000a0,0xee080f37,v) for v in (0,1024,2048,0,0,4096,8192,9216)]
            expected += [(0xa40000a4,0xee080f37,v) for v in (10240,11264,12288)]
            assert expanded == expected
            sites = {(x['pc_raw'],x['insn'],x['value']):x['count'] for x in records if x['kind']=='cp15-write-site'}
            assert sites == {(0xa40000a4,0xee080f37,7):1,(0xa40000a4,0xee070f9a,3):2}
            assert any(x['kind']=='smc-write-site' and x['count']==1 for x in records)
        elif mode == 'overflow':
            assert len(coverage)==1 and coverage[0]['complete'] is False
            overflow = next(x for x in records if x['kind']=='audit-capacity-exceeded')
            assert overflow['effect_executed'] is False and overflow['map']=='cp15'
        else:
            assert not coverage, 'failed output must never receive complete coverage'
        cases.append(dict(name=mode, exit=run.returncode, audit=pin(path),
                          run_records=len(runs), expanded_compressed_hooks=count, passed=True))
    result = dict(schema='si34-cp15-audit-encoding-verification/1', passed=True,
        build=pin(args.build/'build.json'), command=command, source=pin(source),
        executable=pin(exe), tool=pin(Path(__file__)), cases=cases,
        guest_MCR_executed=False, NAND_operations_performed=False,
        host_observation_tests_only=True, whole_system_acceptance=False)
    p=args.output/'RESULT.json';p.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(result=pin(p), cases=cases)))


if __name__ == '__main__':
    main()
