#!/usr/bin/env python3
"""Read exact historical evidence into distinct application-ABI findings. No guest."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

EXPECTED = {
    'evidence/si34-memory-fontbanks/pages26-r2/PRESSURE.json': '13afa5442af78527f7850f73e19fd5becbc32ac05e54d6212da6433a83e1c3d1',
    'evidence/si34-memory-pressure/later-failed-endpoint.json': 'f6e556e8394aae685c290c81380c89ee5a2b9bb79090a0299b695dca950ee15a',
    'evidence/si34-memory-pressure/PREPATCH-CAUSAL.json': '8a5c6be04882dc83b24522addfad9a8ca276551054650ee54c115404d3ee7d3d',
    'evidence/si34-memory-pressure/usb-malloc-lifecycle.json': '79bc84ef962aa1fb4e316d5077304a77fc45165db7e46115f0e4dc23abd08a8a',
    'evidence/si34-memory-pressure/usb-free-audit.json': '81cc125ea3a0ca87344fcf28af48f9f3afa9e240795434c9bdb7898bd329573e',
    'evidence/si34-memory-pressure/POSTPATCH-REGRESSION.json': '8078bcb47603c315d2c912101585d984125b88b2ce8f0353c85801428c1eba69',
    'evidence/si34-app-compatibility/native-heap-r3/RESULT.json': '6104ff94bb6dc64dd9416bcb3506797d56c0b446661e070bb6f477fa25bb389f',
    'evidence/si34-app-compatibility/native-file-context-r1/RESULT.json': '1b232929403cac23f300c252e5fe9379a297bb79f7f3aa4ab707cab9f51492a8',
    'evidence/si34-app-compatibility/sdk-core-r1/BUILD.json': 'ff5badb59285446c27df92befb389c8c3d420cf811fd3051ab0ab21bf6f19a37',
    'evidence/si34-save-integrity/PREPATCH-SAVE-CAUSAL.json': '22b4dbffa49c668046b5894ff73e79654b588545a627a62f6e15c9fbbe865158',
}


def require(value, text):
    if not value:
        raise ValueError(text)


def audit(root):
    docs, pins = {}, []
    for rel, expected in EXPECTED.items():
        data = (root/rel).read_bytes(); actual = hashlib.sha256(data).hexdigest()
        require(actual == expected, 'historical evidence identity differs: '+rel)
        docs[rel] = json.loads(data)
        pins.append(dict(path=rel, bytes=len(data), sha256=actual))
    pressure = docs[next(iter(EXPECTED))]
    cases = []
    for c in pressure['cases']:
        stages = []
        for s in c['stages']:
            stages.append(dict(stage=s['stage'], pointer=s.get('pointer'),
                PSMEM={k:v for k,v in s['pools']['PSMEM'].items() if k != 'nodes'}))
        cases.append(dict(candidate=c['candidate'], stages=stages,
            all_held_data_intact=c['all_held_data_intact'], all_pools_restored=c['all_pools_restored'],
            large_512KiB_succeeded=c['large_512KiB_succeeded'], allocation_owners=c['allocation_owners']))
    require([c['large_512KiB_succeeded'] for c in cases] == [False,True], 'fragmentation cases differ')
    later = docs['evidence/si34-memory-pressure/later-failed-endpoint.json']
    causal = docs['evidence/si34-memory-pressure/PREPATCH-CAUSAL.json']
    nofit = docs['evidence/si34-memory-pressure/usb-malloc-lifecycle.json']
    frees = docs['evidence/si34-memory-pressure/usb-free-audit.json']
    post = docs['evidence/si34-memory-pressure/POSTPATCH-REGRESSION.json']
    heap = docs['evidence/si34-app-compatibility/native-heap-r3/RESULT.json']
    files = docs['evidence/si34-app-compatibility/native-file-context-r1/RESULT.json']
    sdk = docs['evidence/si34-app-compatibility/sdk-core-r1/BUILD.json']
    save = docs['evidence/si34-save-integrity/PREPATCH-SAVE-CAUSAL.json']
    require(later['original_run_accepted'] is False and later['failure_not_promoted_to_pass'], 'old fault acceptance differs')
    require(files['captured_current_task_pointers'] == [0,0] and not files['ordinary_file_context_ready'], 'idle context differs')
    require(not sdk['native_application_executed'] and not heap['native_application_UI_launch'], 'do not promote build/component')
    findings = dict(
        fragmentation_512KiB=dict(platform='CM-C CAS32 / original CM24 OS6.4 code',
            scope='isolated owner Home RAM, synthetic SVC caller/stack; not a scheduled app',
            raw=pressure['raw'], snapshot=pressure['snapshot'], candidate_module=pressure['build'],
            allocator=dict(malloc='0x10421120', free='0x104210e8', default_pool='0x11482568'),
            cases=cases, ordinary_application_verified=False, consumer_lifetime_qualified=False),
        actual_USB_fault=dict(platform='CM-C CAS32 / historical SI3 format2 logical runtime',
            original_run=later['run_result'], runtime=later['runtime'], original_accepted=False,
            fault_instruction_PC=later['cpu']['fault_instruction_PC'],
            fault_state=later['cpu']['summary']['fault_state'],
            guest_elapsed_ns=later['cpu']['summary']['guest_elapsed_ns'],
            nofit_sizes=dict(Counter(str(x['aligned_requested_bytes']) for x in nofit['nofit'])),
            nofit_pools=sorted(set(x['pool'] for x in nofit['nofit'])),
            cleanup_calls=frees['cleanup_calls'], causal=causal['observed'], limitations=causal['limitations'],
            thread_attribution='Real native OS scheduling and captured native TTBR; symbolic current task name not established.',
            after_cleanup_fix=dict(runtime=post['runtime'], findings=post['findings'],
                                   overall_full_functional_pass=post['overall_full_functional_pass'])),
        idle_file_context=dict(platform='same original CM24 owner Home RAM as heap component',
            current_task_pointers=files['captured_current_task_pointers'],
            cases=[{k:c[k] for k in ('name','entry','completed','final_pc','invalid_accesses')} for c in files['cases']],
            meaning='Direct idle component calls reach missing task-relative context; not evidence of ordinary SDK application failure.',
            no_task_manufactured=not files['original_task_state_manufactured'], ordinary_application_verified=False),
        native_heap_component=dict(inputs=heap['inputs'], default_pool=heap['native_default_pool'],
            cases=[dict(report=c['report'], completed=c['completed'], ABI_preserved=c['ABI_preserved'],
                        pools_restored=c['pools_restored']) for c in heap['cases']],
            scope=heap['scope'], ordinary_application_verified=False),
        save_error_is_separate=dict(original_segment_accepted=save['original_segment_accepted'],
            existing_file=save['existing_file'], overwritten_file=save['overwritten_file'],
            conclusions=save['conclusions'], current_candidate_qualification_inferred=False),
        modern_SDK=dict(target=sdk['target'], suite=sdk['suite'], build_completed=sdk['build_completed'],
            ordinary_application_executed=sdk['native_application_executed'],
            r914_loader_compatibility_inferred=False, CXX_runtime_verified=sdk['CXX_runtime_verified']))
    return dict(schema='si34-ordinary-application-evidence-separation/1', evidence=pins,
        findings=findings, new_guest_execution=False, existing_failure_receipts_modified=False,
        CX64_runtime_or_pool_qualification_inferred=False,
        note='Historical evidence extraction only. The ordinary regression plan and new PRG remain unexecuted.')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    result = audit(a.source)
    with a.output.open('x') as f:
        f.write(json.dumps(result, indent=2, ensure_ascii=False)+'\n')
    print(json.dumps(dict(output=str(a.output), evidence=len(result['evidence']))))


if __name__ == '__main__':
    main()
