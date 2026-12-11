#!/usr/bin/env python3
"""Decode the captured first-erase FP chain without assuming a worker caller."""
from pathlib import Path
import argparse, gzip, json, struct, sys
from history import ROOT, OLD, pin, exclusive
sys.path.insert(0, str(OLD / 'recovery/review-python-deps'))
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM


def decode(directory, raw):
    receipt = json.loads((directory / 'result.json').read_text())
    assert receipt['complete']
    captures = [x for x in (json.loads(s) for s in gzip.open(directory / 'nand.jsonl.gz', 'rt'))
                if x['kind'] == 'first-erase-context']
    assert len(captures) == 1
    c = captures[0]
    words = {x['va']: x for x in c['stack_words']}
    m = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    data = lambda va, n: raw[va - 0x10000000:va - 0x10000000 + n]
    fp, frames, terminal = c['regs'][11], [], None
    for i in range(64):
        if fp % 4 or fp - 4 not in words or fp not in words:
            terminal = {'reason': 'unaligned or uncaptured frame pointer', 'fp': hex(fp)}
            break
        a, b = words[fp - 4], words[fp]
        prev, lr = a['value'], b['value']
        code = data(lr - 4, 4)
        ins = list(m.disasm(code, lr - 4)) if len(code) == 4 else []
        assert len(ins) == 1, (hex(fp), hex(lr))
        call = ins[0]
        rec = {'index': i, 'fp': hex(fp), 'saved_fp': hex(prev), 'saved_lr': hex(lr),
               'saved_fp_PA': hex(a['pa']), 'saved_lr_PA': hex(b['pa']),
               'instruction_address': hex(lr - 4), 'instruction_bytes': code.hex(),
               'instruction': call.mnemonic + ' ' + call.op_str}
        if call.mnemonic == 'bl':
            rec['encoded_direct_target'] = hex(int(call.op_str[1:], 16))
        elif call.mnemonic == 'blx':
            rec['indirect_limit'] = 'Target register at this historical call was not captured.'
        else:
            rec['non_BL_boundary'] = True
        frames.append(rec)
        if prev == 0 or prev <= fp or prev % 4:
            terminal = {'reason': 'zero or non-increasing/unaligned saved FP; no further unwind claimed',
                        'saved_fp': hex(prev), 'last_saved_lr': hex(lr)}
            break
        fp = prev
    assert terminal is not None, 'Unwind exceeded explicit frame bound'
    live = 0
    for group in ('pc_words', 'lr_words'):
        for w in c[group]:
            assert struct.pack('<I', w['value']) == data(w['va'], 4)
            live += 1
    return {'run': directory.name, 'receipt': pin(directory / 'result.json'),
            'trace': pin(directory / 'nand.jsonl.gz'),
            'first_erase': {'actual_store': hex(c['pc_raw'] - 4), 'row': c['regs'][0],
                            'block': c['regs'][0] // 64, 'FP': hex(c['regs'][11]),
                            'SP': hex(c['regs'][13])},
            'frames': frames, 'terminal': terminal, 'live_code_words_verified': live,
            'direct_BL_count': sum('encoded_direct_target' in f for f in frames),
            'indirect_BLX_count': sum('indirect_limit' in f for f in frames)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--run', required=True)
    ap.add_argument('--baseline', default='real-CM20')
    ap.add_argument('--version', default='CM20')
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args()
    raw_path = ROOT / 'inputs' / (a.version + '.raw')
    expected = json.loads((ROOT / 'INPUTS.json').read_text())['versions'][a.version]['raw']
    assert pin(raw_path)['sha256'] == expected['sha256']
    raw = raw_path.read_bytes()
    baseline, actual = [decode(ROOT / 'runs' / name, raw) for name in (a.baseline, a.run)]
    common = 0
    for b, x in zip(baseline['frames'], actual['frames']):
        if b['instruction_bytes'] != x['instruction_bytes'] or b['instruction_address'] != x['instruction_address']:
            break
        common += 1
    report = {'schema': 'si2-unforced-first-erase-frame-audit/1', 'raw': pin(raw_path),
              'baseline': baseline, 'intervention': actual, 'identical_lower_call_sites': common,
              'legacy_fixed_worker_auditor_result': 'Rejected this intervention chain at its fixed expected caller assertion; this was an analysis expectation mismatch, not a model run failure.',
              'legacy_fixed_worker_auditor': pin(ROOT / 'audit_first_erase_chains.py'),
              'method': 'Live r11 followed by captured [FP-4]/[FP]; decode saved LR-4 in exact frozen raw. No scan for code-looking stack values; no asserted caller list.',
              'attribution': 'The captured lower erase path shares the stated prefix with the baseline FlashFX/VBF/NTM chain, then takes a different upper caller chain. The baseline background-worker attribution is not transferred to this run.',
              'limits': ['Indirect target registers were not captured at historical calls.',
                         'The last saved FP is an explicit unwind boundary, not proof of a complete task backtrace.',
                         'Only the first erase is captured; this does not classify every erase or exclude every format-like operation.',
                         'No original-incident causality or post-run logical-document preservation claim.'],
              'script': pin(__file__)}
    exclusive(a.output, report)
    print(json.dumps({'frames': len(actual['frames']), 'direct_BL': actual['direct_BL_count'],
                      'indirect_BLX': actual['indirect_BLX_count'], 'common_lower_sites': common,
                      'terminal': actual['terminal'], 'output': str(a.output)}))


if __name__ == '__main__':
    main()
