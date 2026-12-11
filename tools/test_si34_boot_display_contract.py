#!/usr/bin/env python3
"""Verify real integrated display runtime and reject independent corruptions."""
import argparse
import copy
import json
from pathlib import Path
from si34_launcher_manifest import read_json, pinned, verify_runtime, file_pin
from build_si34_boot_display import START, END, FRAME, HOOKS


def verify(path):
    audit = read_json(path)
    runtime_path = pinned(audit['runtime'], 1 << 20); runtime = read_json(runtime_path)
    capsule_path = pinned(runtime['bound_capsule'], 1 << 20); capsule = read_json(capsule_path)
    image_path = pinned(runtime['model_image'], 24 << 20); image = image_path.read_bytes()
    bound = pinned(runtime['bound_capsule_image'], 2 << 20).read_bytes()
    storage = audit['storage_binding']
    def check(r, data): return verify_runtime(r, capsule, data, bound, storage=storage)
    assert check(runtime, image) == audit['integrity']
    rows = []
    def reject(name, mutate):
        candidate = copy.deepcopy(runtime); data = bytearray(image); mutate(candidate, data)
        try: check(candidate, bytes(data))
        except (ValueError, KeyError) as error: rows.append(dict(case=name, rejected=True, reason=str(error)))
        else: raise AssertionError('corruption accepted: '+name)
    def swap(r, _): r['native_modules'][-2:] = r['native_modules'][-2:][::-1]
    reject('module-order', swap)
    reject('duplicate-display', lambda r, _: r['native_modules'].append(copy.deepcopy(r['native_modules'][-1])))
    reject('missing-log', lambda r, _: r['native_modules'].pop(-2))
    reject('unapproved-ninth-ID', lambda r, _: r['native_modules'][-1].update(id='unknown-display'))
    reject('OOM-and-display', lambda r, _: r['native_modules'][6].update(id='native-OOM-pressure-diagnostic-cm24-v1'))
    reject('private-mapping-claim', lambda r, _: r['native_modules'][-1].update(private_mapping=True))
    reject('moved-frame-claim', lambda r, _: r['native_modules'][-1].update(temporary_frame=FRAME+4))
    reject('physical-qualification-claim', lambda r, _: r['native_modules'][-1].update(physical_execution_allowed=True))
    for name, address in [('module-byte', START+64), ('code-guard', END-1), ('initial-frame-byte', FRAME+512),
                          ('LCD-hook', HOOKS[0][0]), ('copy-hook', HOOKS[1][0]), ('IO-hook', HOOKS[2][0]),
                          ('original-LCD-body', 0x115343f4), ('native-VCOMP-setter', 0x10006dc4), ('native-backbuffer-init', 0x10006ad8),
                          ('native-copy-source', 0x10006bbc), ('native-backbuffer-literal', 0x10006d08),
                          ('native-copy-wrapper', 0x100402c8)]:
        def alter(_, data, address=address): data[address-0x10000000] ^= 1
        reject(name, alter)
    return dict(schema='si34-integrated-boot-display-contract/1', passed=True,
                audit=file_pin(path), runtime=file_pin(runtime_path), image=file_pin(image_path),
                positive_integrity=audit['integrity'], negative_cases=rows, tool=file_pin(__file__),
                mutations='independent host bytearray/metadata copies only; no input files changed',
                guest_executed=False, physical_execution_allowed=False)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--audit', type=Path, required=True); p.add_argument('--output', type=Path, required=True)
    a = p.parse_args(); report = verify(a.audit)
    with a.output.open('x') as f: json.dump(report, f, indent=2); f.write('\n')
    print(json.dumps(file_pin(a.output)))
