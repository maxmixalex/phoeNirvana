#!/usr/bin/env python3
"""Verify reset phases and compare all NAND pages without executing a guest.

Boot boundaries are actual watched PCs and instruction-boundary captures. A
clean emulator stop is not a semantic filesystem or physical recovery claim.
"""
import argparse, collections, hashlib, json
from pathlib import Path
from si34_reset_run import pin
from verify_si2_runtime_state import Snapshot

PAGE, PAGES, MAIN = 2112, 65536, 2048

def require(ok, message):
    if not ok:
        raise ValueError(message)

def compare_media(before, after):
    blocks = {}
    changed_pages = []
    with Path(before).open('rb') as left, Path(after).open('rb') as right:
        for block in range(PAGES // 64):
            a, b = left.read(PAGE * 64), right.read(PAGE * 64)
            require(len(a) == len(b) == PAGE * 64, 'truncated media')
            if a == b:
                continue
            main = oob = 0
            for p in range(64):
                x, y = a[p*PAGE:(p+1)*PAGE], b[p*PAGE:(p+1)*PAGE]
                if x == y:
                    continue
                changed_pages.append(block*64+p)
                main += sum(c != d for c, d in zip(x[:MAIN], y[:MAIN]))
                oob += sum(c != d for c, d in zip(x[MAIN:], y[MAIN:]))
            blocks[str(block)] = {'main_changed_bytes': main, 'OOB_changed_bytes': oob}
        require(not left.read(1) and not right.read(1), 'oversize media')
    return {'all_pages_compared': PAGES, 'changed_pages': changed_pages,
            'changed_page_count': len(changed_pages), 'changed_block_count': len(blocks),
            'main_changed_bytes': sum(x['main_changed_bytes'] for x in blocks.values()),
            'OOB_changed_bytes': sum(x['OOB_changed_bytes'] for x in blocks.values()),
            'blocks': blocks}

def ram_observation(path):
    s = Snapshot(path, {'nand': 4232, 'arm': 204, 'cpu_events': 4})
    h = hashlib.sha256()
    nonzero = 0
    for offset in range(0, 32 << 20, 65536):
        b = s.physical(0x10000000 + offset, 65536)
        h.update(b)
        nonzero += len(b) - b.count(0)
    s.finish()
    return {'SDRAM_bytes': 32 << 20, 'SDRAM_sha256': h.hexdigest(),
            'SDRAM_nonzero_bytes': nonzero, 'snapshot_layout': s.layout}

def analyze(segment, output):
    result_path = segment/'result.json'
    r = json.loads(result_path.read_text())
    require(r['inputs_unchanged'] and r['initial_media_matches_requested_input'], 'input or initial-media mismatch')
    phases = r['phases']
    require(phases, 'no captured phases')
    for p in phases:
        for key in ('metadata', 'snapshot', 'media'):
            require(pin(p[key]['path']) == p[key], 'changed phase artifact')
        require(json.loads(Path(p['metadata']['path']).read_text()) == p['observation'], 'phase metadata differs')
    rows = [json.loads(line) for line in (segment/'nand.jsonl').read_text().splitlines()]
    counts = collections.Counter()
    pending = None
    boundaries = []
    for row in rows:
        if row['kind'] == 'mutation-intent':
            require(pending is None, 'unpaired mutation intent')
            pending = row['operation']
        elif row['kind'] == 'mutation-committed':
            require(pending in ('program', 'erase'), 'commit without intent')
            counts[pending] += 1
            pending = None
        elif row['kind'] == 'snapshot-suspend':
            boundaries.append(dict(counts))
    require(pending is None, 'incomplete mutation record')
    require(len(boundaries) == len(phases), 'phase/audit boundary mismatch')
    phase_report = []
    for p, c in zip(phases, boundaries):
        j = p['observation']
        phase_report.append({'phase': j['phase'], 'instruction': j['instructions'],
            'pc': hex(j['pc']), 'guest_ns': j['guest_ns'], 'inside_device_handler': j['inside_device_handler'],
            'snapshot_resume_eligible': j['snapshot_resume_eligible'], 'committed_programs': c.get('program', 0),
            'committed_erases': c.get('erase', 0), 'media': p['media'], 'snapshot': p['snapshot'],
            'volatile_observation': j, 'memory': ram_observation(p['snapshot']['path'])})
    comparisons = []
    for a, b in zip(phase_report, phase_report[1:]):
        comparisons.append({'from': a['phase'], 'to': b['phase'],
            'programs_in_interval': b['committed_programs']-a['committed_programs'],
            'erases_in_interval': b['committed_erases']-a['committed_erases'],
            'SDRAM_equal': a['memory']['SDRAM_sha256'] == b['memory']['SDRAM_sha256'],
            'NAND': compare_media(a['media']['path'], b['media']['path'])})
    overall = compare_media(phase_report[0]['media']['path'], phase_report[-1]['media']['path'])
    summary = r['summary'] or {}
    doc = {'schema': 'si34-reset-phase-analysis/1', 'result': pin(result_path),
        'audit': pin(segment/'nand.jsonl'), 'phases': phase_report, 'comparisons': comparisons,
        'initial_to_last_media': overall, 'committed_mutations': dict(counts),
        'audit_complete_footer': any(x['kind']=='audit-coverage' and x['complete'] for x in rows),
        'pc_watches': summary.get('pc_watches', []), 'machine_resets': summary.get('machine_resets'),
        'named_action_completed': r['named_action_completed'], 'capture_complete': r['capture_complete'],
        'normal_guest_segment_clean': r['normal_guest_segment_clean'],
        'stock_file_semantic_inventory_performed': False, 'guest_orderly_close_proven': False,
        'physical_power_loss_equivalence': False, 'electrical_torn_page_modeled': False,
        'tool': pin(__file__)}
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x') as f:
        json.dump(doc, f, indent=2); f.write('\n')
    return doc

def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument('--segment', type=Path, required=True)
    a.add_argument('--output', type=Path, required=True)
    args = a.parse_args()
    r = analyze(args.segment.resolve(strict=True), args.output.resolve())
    print(json.dumps({'output': str(args.output), 'mutations': r['committed_mutations'],
        'changed_pages': r['initial_to_last_media']['changed_page_count'],
        'phases': [(p['phase'], p['pc'], p['committed_programs'], p['committed_erases']) for p in r['phases']]}))

if __name__ == '__main__':
    main()
