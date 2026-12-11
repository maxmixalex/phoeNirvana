#!/usr/bin/env python3
"""Check actual plans and all initial page tables for an eight-case matrix."""
from pathlib import Path
import argparse, collections, gzip, hashlib, json
from history import ROOT, pin, exclusive

VERSIONS = ['CM20', 'CM21-r1', 'CM21-final', 'CM22-r1', 'CM22-r2', 'CM23-r1', 'CM23-r2', 'CM24']


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--series', choices=['synthetic', 'post-reinstall'], required=True)
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args()
    real = a.series == 'post-reinstall'
    prefix = 'real-' if real else 'matrix-'
    proof_prefix = 'REAL-' if real else 'SYNTHETIC-'
    rows, reference, initial_table = [], None, None
    groups = collections.defaultdict(list)
    for v in VERSIONS:
        d = ROOT / 'runs' / (prefix + v)
        p = json.loads((d / 'plan.json').read_text())
        result = json.loads((d / 'result.json').read_text())
        assert result['complete'] and result['inputs_unchanged'] and not result['forced_stop']
        normalized = {'argv': [x.replace(str(d), '<RUN>') for x in p['argv']],
                      'environment': {k: x.replace(str(d), '<RUN>') for k, x in p['environment'].items()}}
        load_i = normalized['argv'].index('--load') + 2
        assert normalized['argv'][load_i] == str(ROOT / 'variants' / (v + '.entry.bin'))
        normalized['argv'][load_i] = '<STATIC-VERSION-CODE>'
        if reference is None:
            reference = normalized
        assert normalized == reference, v
        page_bytes = gzip.open(d / 'initial.pages.gz', 'rb').read()
        if initial_table is None:
            initial_table = page_bytes
        assert page_bytes == initial_table, v
        proof_path = ROOT / (proof_prefix + v + '-ENDPOINT-PROOF.json')
        proof = json.loads(proof_path.read_text())
        # The independent proof's exact inputs are retained, rather than accepting
        # a bare success label without its pinned complete run identity.
        assert proof['passed'] and proof['all_65536_initial_and_final_main_OOB_pages_verified']
        assert proof['run'] == pin(d / 'result.json')
        final = result['endpoints'][-1]['sha256_raw']
        groups[final].append(v)
        rows.append({'version': v, 'plan': pin(d / 'plan.json'), 'result': pin(d / 'result.json'),
                     'initial_page_table_sha256': hashlib.sha256(page_bytes).hexdigest(),
                     'final_raw_sha256': final, 'frame': pin(d / 'frame.ppm'),
                     'endpoint_proof': pin(proof_path)})
    exclusive(a.output, {'schema': 'si2-eight-case-controlled-execution-proof/2',
              'series': a.series, 'all_eight_fresh_complete': True,
              'normalized_plan_equal_excluding_only_output_paths_and_explicit_static_code_input': True,
              'normalization': reference, 'all_initial_65536_page_tables_equal': True,
              'runs': rows, 'final_NAND_groups': dict(groups),
              'all_final_frames_identical': len({r['frame']['sha256'] for r in rows}) == 1,
              'physical_incident_causality_claimed': False,
              'media_is_post_reinstall_not_preincident': real, 'script': pin(__file__)})
    print(json.dumps({'series': a.series, 'complete': len(rows), 'final_groups': dict(groups)}))


if __name__ == '__main__':
    main()
