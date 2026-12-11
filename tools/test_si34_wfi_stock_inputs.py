#!/usr/bin/env python3
"""Exercise actual runner refusals before creating media or starting the model."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from si34_lifecycle_stock import pin, save


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--workspace', required=True, type=Path)
    ap.add_argument('--output', required=True, type=Path)
    a = ap.parse_args(); base = a.workspace.resolve()/'work-power'
    a.output.mkdir(parents=True, exist_ok=False)
    cold = json.loads((base/'stock-cold-wfi-vbus-r1/RESULT.json').read_text())
    assert cold['clean']
    runner = Path(__file__).with_name('run_si34_wfi_stock.py')
    common = [sys.executable, str(runner), '--binary', cold['inputs']['binary']['path'],
              '--boot1', cold['inputs']['boot1']['path'], '--fixed-time', cold['inputs']['fixed_time']['path'],
              '--nand', cold['paired_state']['media']['path'], '--seconds', '4']
    parent = ['--parent', str(base/'stock-cold-wfi-vbus-r1/RESULT.json')]
    cases = [
        ('VBUS-without-parent', ['--vbus','1','0'], 'VBUS requires an unmodified clean continuation'),
        ('VBUS-with-reset', parent+['--vbus','1','0','--cpu-reset','idle'], 'VBUS requires an unmodified clean continuation'),
        ('unordered-VBUS', parent+['--vbus','2','0','--vbus','1','1'], 'invalid ordered VBUS input'),
        ('invalid-VBUS-level', parent+['--vbus','1','2'], 'invalid ordered VBUS input'),
        ('out-of-bounds-key', parent+['--key','5000000','0','9','1'], 'invalid ordinary keypad input'),
        ('unbounded-trace', parent+['--io-limit','1200001'], 'bounded MMIO trace required'),
        ('failed-Off-parent', ['--parent',str(base/'stock-wfi-vbus-off-r1/RESULT.json')], 'clean parent segment required'),
        ('different-model-parent', ['--parent',str(base/'stock-cold-corrected-r1/RESULT.json'),
           '--nand',str(base/'stock-cold-corrected-r1/media.raw')], 'resume model differs from actual parent'),
        ('different-paired-media', parent+['--nand',cold['inputs']['nand']['path']], 'exact emitted snapshot/media pair required'),
    ]
    protected = [pin(cold['paired_state']['media']['path']), pin(cold['paired_state']['snapshot']['path']),
                 pin(cold['inputs']['binary']['path'])]
    results = []
    for name, args, expected in cases:
        out = a.output/name
        argv = common+args+['--output',str(out)]
        result = subprocess.run(argv, text=True, capture_output=True, timeout=20)
        assert result.returncode != 0 and expected in result.stderr
        assert not out.exists(), (name, 'refused too late')
        results.append(dict(name=name, argv=argv, returncode=result.returncode,
                            required_error=expected, stderr=result.stderr,
                            output_directory_created=False, guest_executed=False))
    assert all(pin(x['path']) == x for x in protected)
    report = dict(schema='si34-stock-WFI-input-refusals/1', passed=True, cases=results,
                  test=pin(__file__), runner=pin(runner), protected_inputs=protected,
                  inputs_unchanged=True, guest_executed=False)
    save(a.output/'RESULT.json', report)
    print(json.dumps(dict(passed=True, cases=len(results), guest_executed=False)))
