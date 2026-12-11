#!/usr/bin/env python3
"""Run distinct model reset actions from one captured stock endpoint.

The source must have completed cleanly and its final known-controller snapshot
must match its exported media. Each action starts independently from that same
pair; this is not a cumulative scenario. No guest application close is inferred.
"""
import argparse, json, subprocess, sys
from pathlib import Path
from si34_reset_run import pin
from si34_reset_analyze import analyze

ROOT = Path(__file__).resolve().parents[1]

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source-segment', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--evidence', type=Path, required=True)
    ap.add_argument('--execute', action='store_true')
    args = ap.parse_args()
    source = args.source_segment.resolve(strict=True)
    report = json.loads((source/'result.json').read_text())
    assert report['normal_guest_segment_clean'] and report['capture_complete']
    final = report['phases'][-1]
    assert final['observation']['phase'] == 'final' and final['observation']['snapshot_resume_eligible']
    assert pin(final['media']['path']) == final['media'] and pin(final['snapshot']['path']) == final['snapshot']
    source_plan = json.loads((source/'plan.json').read_text())
    roles = source_plan['input_roles']
    for r in roles.values():
        assert pin(r['path']) == r
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    evidence = args.evidence.resolve()
    evidence.mkdir(parents=True, exist_ok=False)
    actions = ['continue','cpu-only','controller-only','whole-model','process-cut','power-cycle-model']
    cases = []
    for action in actions:
        command = [sys.executable, str(ROOT/'tools/si34_reset_run.py'),
            '--binary', roles['binary']['path'], '--boot1', roles['boot1']['path'],
            '--nand', final['media']['path'], '--snapshot', final['snapshot']['path'],
            '--output', str(out/action), '--action', action, '--trigger', 'step', '--value', '0',
            '--guest-us', '60000000' if action == 'power-cycle-model' else '2000000',
            '--wall-seconds', '180', '--rss-mib', '1024', '--max-instructions', '4000000000',
            '--watch-pc', '0x11800000', '--watch-pc', '0x10000000']
        if 'fixed_time' in roles:
            command += ['--fixed-time', roles['fixed_time']['path']]
        if args.execute:
            command += ['--execute']
        cases.append({'action': action, 'command': command})
    plan = {'schema':'si34-idle-reset-matrix/1', 'source_result':pin(source/'result.json'),
        'source_phase':final, 'actions':cases, 'executed':args.execute,
        'independent_same_start_cases':True, 'cumulative_sequence':False,
        'idle_meaning':'stock 60-second endpoint; no new input; guest application close not asserted',
        'physical_power_loss_equivalence':False, 'tool':pin(__file__)}
    (evidence/'PLAN.json').write_text(json.dumps(plan,indent=2)+'\n')
    if not args.execute:
        print(evidence/'PLAN.json'); return
    results = []
    for case in cases:
        print('Starting '+case['action'],flush=True)
        run = subprocess.run(case['command'],check=True,capture_output=True,text=True)
        print(run.stdout,flush=True)
        experiment_path = out/case['action']/'RESULT.json'
        experiment = json.loads(experiment_path.read_text())
        analyses = []
        for i, segment in enumerate(experiment['segments']):
            segment_path = Path(segment['plan']['path']).parent
            analysis_path = evidence/(case['action']+'-segment-'+str(i)+'.json')
            analysis = analyze(segment_path,analysis_path)
            analyses.append({'analysis':pin(analysis_path), 'clean':analysis['normal_guest_segment_clean'],
                'complete':analysis['capture_complete'], 'commits':analysis['committed_mutations']})
        results.append({'action':case['action'], 'experiment':pin(experiment_path), 'analyses':analyses})
        (evidence/'RESULT.json').write_text(json.dumps({'schema':'si34-idle-reset-matrix-result/1',
            'plan':pin(evidence/'PLAN.json'), 'results':results,
            'all_scheduled_actions_finished':len(results)==len(cases)},indent=2)+'\n')
    print(evidence/'RESULT.json')

if __name__ == '__main__':
    main()
