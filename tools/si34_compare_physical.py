#!/usr/bin/env python3
"""Compare two recorded, accepted physical-resident model workloads.

This reads saved evidence. Instruction and host-time changes do not establish
device speed; the NAND controller model has no electrical timing validation.
"""
import argparse
import hashlib
import json
from pathlib import Path


def pin(path):
    path = Path(path).resolve()
    return dict(path=str(path), bytes=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def read_run(directory):
    result_path = directory / 'result.json'
    result = json.loads(result_path.read_text())
    invocation_path = directory / 'invocation.json'
    invocation = json.loads(invocation_path.read_text())
    if pin(invocation_path) != result['invocation']:
        raise ValueError('recorded invocation changed')
    if not (result['model_segment_accepted'] and result['inputs_unchanged'] and
            result['resident_checks']['passed'] and result['physical_media']['passed']):
        raise ValueError('unaccepted physical model segment')
    summary = result['summary']
    service = result['resident_checks']['service']
    media = result['physical_media']['summary']
    counters = dict(instructions=summary['instructions'],
                    mmio_accesses=summary['mmio_accesses'],
                    measured_host_wall_seconds=result['seconds'],
                    gateway_calls=result['resident_checks']['gateway']['calls'])
    counters.update({k: service[k] for k in ('reads', 'writes', 'syncs',
        'allocation_calls', 'allocation_failures', 'heap_live', 'heap_peak')})
    counters.update({k: media[k] for k in ('program_attempts', 'erase_attempts', 'dirty_blocks')})
    counters['nand_read_30_commands'] = media['commands']['30']
    counters['timing'] = {k: v for k, v in summary.items()
                         if 'time' in k or k.endswith('_ns')}
    return dict(result=pin(result_path), invocation=pin(invocation_path),
                input_roles=invocation['input_roles'], counters=counters,
                final_nand=result['paired_state']['nand'],
                full_system_acceptance=False)


def compare(before, after):
    common = ('binary', 'model_build', 'snapshot', 'nand', 'boot1', 'fixed_time')
    for role in common:
        if before['input_roles'][role] != after['input_roles'][role]:
            raise ValueError('different comparison input: ' + role)
    a, b = before['counters'], after['counters']
    workload = ('gateway_calls', 'reads', 'writes', 'syncs')
    if any(a[k] != b[k] for k in workload):
        raise ValueError('different completed gateway workload')
    changes = {}
    for key, value in a.items():
        if isinstance(value, (int, float)):
            changes[key] = dict(before=value, after=b[key], delta=b[key]-value,
                reduction_percent=(100*(value-b[key])/value if value else None))
    return dict(schema='si34-physical-recorded-comparison/1', before=before, after=after,
        common_input_roles=list(common), equal_completed_gateway_workload=True,
        measurements=changes, repeated_trials=False,
        equal_final_nand=before['final_nand']['sha256']==after['final_nand']['sha256'],
        real_hardware_speedup_proven=False, electrical_durability_proven=False,
        limits=['Fixed guest-time model segments, not time to the first responsive Home.',
                'Host concurrency was not controlled; host wall times are observations only.',
                'Equal mutation counts do not establish equal contents or equal write amplification.',
                'Protocol 1 acknowledged-descriptor corruption gap remains open.'],
        generator=pin(__file__))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('before', 'after', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    a = p.parse_args()
    if a.output.exists():
        raise FileExistsError(a.output)
    result = compare(read_run(a.before), read_run(a.after))
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result['measurements'], indent=2))


if __name__ == '__main__':
    main()
