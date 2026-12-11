#!/usr/bin/env python3
"""Stream both final effective NANDs from one base plus independent deltas."""
from pathlib import Path
import argparse, hashlib, json
from history import ROOT, pin, exclusive
from compare_pair_effects import blocks


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--left', required=True)
    ap.add_argument('--right', required=True)
    ap.add_argument('--base', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args()
    ds = [ROOT / 'runs' / n for n in (a.left, a.right)]
    rs = [json.loads((d / 'result.json').read_text()) for d in ds]
    base_pin = pin(a.base)
    assert base_pin['bytes'] == 138412032
    assert all(r['complete'] and r['endpoints'][0]['sha256_raw'] == base_pin['sha256'] for r in rs)
    overlays = [blocks(d / 'after.delta.gz') for d in ds]
    hashes, changed = [hashlib.sha256(), hashlib.sha256()], []
    size = 2112 * 64
    with a.base.open('rb') as f:
        for b in range(1024):
            original = f.read(size)
            assert len(original) == size
            pair = [o.get(b, original) for o in overlays]
            for h, chunk in zip(hashes, pair):
                h.update(chunk)
            if pair[0] == pair[1]:
                continue
            pages = []
            for j in range(64):
                l, r = [chunk[j * 2112:(j + 1) * 2112] for chunk in pair]
                if l == r:
                    continue
                offsets = [k for k, (x, y) in enumerate(zip(l, r)) if x != y]
                pages.append({'page': b * 64 + j, 'main_bytes': sum(k < 2048 for k in offsets),
                              'OOB_bytes': sum(k >= 2048 for k in offsets)})
            changed.append({'block': b, 'pages': pages})
        assert not f.read(1)
    finals = [h.hexdigest() for h in hashes]
    assert finals == [r['endpoints'][-1]['sha256_raw'] for r in rs]
    assert pin(a.base) == base_pin
    page_rows = [p for b in changed for p in b['pages']]
    report = {'schema': 'si2-complete-final-media-pair-difference/1',
              'runs': [pin(d / 'result.json') for d in ds], 'base': base_pin,
              'deltas': [pin(d / 'after.delta.gz') for d in ds],
              'all_1024_blocks_and_65536_pages_compared': True,
              'reconstructed_final_SHA256': finals, 'matches_both_observed_endpoints': True,
              'changed_blocks': changed, 'different_block_count': len(changed),
              'different_page_count': len(page_rows),
              'different_main_bytes': sum(p['main_bytes'] for p in page_rows),
              'different_OOB_bytes': sum(p['OOB_bytes'] for p in page_rows),
              'cause_of_difference_not_inferred': True, 'no_new_full_media_copies': True,
              'script': pin(__file__)}
    exclusive(a.output, report)
    print(json.dumps({k: report[k] for k in ('different_block_count', 'different_page_count',
                     'different_main_bytes', 'different_OOB_bytes', 'reconstructed_final_SHA256')}))


if __name__ == '__main__':
    main()
