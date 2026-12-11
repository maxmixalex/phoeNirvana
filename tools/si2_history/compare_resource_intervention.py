#!/usr/bin/env python3
"""Read-only CM20 resource intervention comparison with bounded causal claims."""
from pathlib import Path
import argparse, io, json, zipfile
from history import ROOT, pin, exclusive
from analyze_runs import analyze


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--resource', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args()
    assert pin(a.resource)['sha256'] == 'd8d75feb8accbed263af3450f423205c267b300aef67387e4b18fb26755f64b8'
    with zipfile.ZipFile(a.resource) as z:
        embedded = z.read('embedresources.zip')
    with zipfile.ZipFile(io.BytesIO(embedded)) as z:
        baseline, intervention = [analyze(ROOT / 'runs' / n, z) for n in ('real-CM20', 'resource-CM20')]
    for row in (baseline, intervention):
        s = row['resource_summary']
        s['package_member_not_read'] = s.pop('unexpected_failure')
        s['oracle_scope'] = 'Archive membership describes the supplied CM package, not an assertion that baseline media contains its backing file.'
    plan = json.loads((ROOT / 'runs/resource-CM20/plan.json').read_text())
    report = {'schema': 'si2-CM20-single-resource-intervention-comparison/2',
              'baseline': baseline, 'intervention': intervention, 'resource_oracle': pin(a.resource),
              'intervention_plan': pin(ROOT / 'runs/resource-CM20/plan.json'),
              'same_argv_except_output_paths': plan['same_argv_except_output_paths'],
              'same_environment_except_media_and_output_paths': plan['same_environment_except_media_and_output_paths'],
              'snapshot_CPU_RAM_controller_bytes_unchanged': plan['snapshot_CPU_RAM_controller_bytes_unchanged'],
              'normal_allocation_and_metadata_changes_are_part_of_the_media_intervention': True,
              'observed_LCD': {'baseline': 'Resource missing screen', 'intervention': 'Chinese Home with CAS header, application labels and seven icons',
                               'method': 'Visual inspection of each pinned frame.ppm; exact frame hashes are included above.'},
              'supported_inference': 'In this controlled post-reinstall media counterfactual, adding the CM20 backing resource package is sufficient to restore ZIP volumes, sampled resource reads, and the observed Home frame. Baseline CM20 already writes, erases, and enters its background worker despite resource mount failure.',
              'not_claimed': ['Original pre-incident NAND is reconstructed.', 'The physical incident cause is identified.',
                              'Filesystem initialization was incomplete in every real missing-resource incident.',
                              'All post-run logical document bytes remain unchanged.',
                              'The amount/order of subsequent maintenance is unchanged by adding a normally allocated resource file.',
                              'Zero hits at three selected format entry PCs excludes all format-like behavior.'],
              'script': pin(__file__)}
    exclusive(a.output, report)
    print(json.dumps({'output': str(a.output), 'baseline': baseline['resource_summary'],
                      'intervention': intervention['resource_summary']}))


if __name__ == '__main__':
    main()
