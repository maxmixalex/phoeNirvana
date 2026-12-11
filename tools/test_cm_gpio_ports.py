#!/usr/bin/env python3
"""Actual GPIO/APB C regression and two failing source controls; no guest/NAND."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess


def pin(p):
    p = Path(p).resolve(strict=True)
    b = p.read_bytes()
    return dict(path=str(p), bytes=len(b), sha256=hashlib.sha256(b).hexdigest())


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--frozen-core', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    a = ap.parse_args()
    a.output.mkdir(parents=True, exist_ok=False)
    repo = Path(__file__).resolve().parents[1]
    core = repo/'models/firebird/core-usb-pmu-pl022-v2'
    frozen = a.frozen_core.resolve(strict=True)
    prior = frozen/'misc.c'
    assert pin(prior)['sha256'] == '6999a6cc0832f6a91bc0f9acf2e99b074a5a1b39c8a194a66e46c4b2fb02f03e'
    old = prior.read_text()
    assert old.count('int port = addr >> 6 & 3;') == 1
    mask = a.output/'mask-only-misc.c'
    mask.write_text(old.replace('int port = addr >> 6 & 3;', 'int port = addr >> 6 & 7;'))
    records = []
    env = dict(os.environ, UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=0')
    def no_core(): resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    for label, source, headers, arg in (
        ('corrected', core/'misc.c', core, []),
        ('frozen-original', prior, frozen, ['rmw']),
        ('mask-only', mask, frozen, [])):
        binary = a.output/(label+'-test')
        cmd = ['cc','-std=gnu11','-O1','-g','-DNO_TRANSLATION','-ffunction-sections',
               '-fdata-sections','-fsanitize=undefined','-fno-sanitize-recover=undefined',
               '-I',str(headers),str(repo/'tests/cm_gpio_ports.c'),str(source),
               str(headers/'mem.c'),'-Wl,--gc-sections','-o',str(binary)]
        compiled = subprocess.run(cmd, capture_output=True, text=True, timeout=40)
        (a.output/(label+'-build.log')).write_text(compiled.stdout+compiled.stderr)
        assert compiled.returncode == 0, compiled.stderr
        run = subprocess.run([str(binary),*arg], capture_output=True, text=True,
                             timeout=10, env=env, preexec_fn=no_core)
        log = a.output/(label+'-run.log'); log.write_text(run.stdout+run.stderr)
        if label == 'corrected':
            assert run.returncode == 0
            assert json.loads(run.stdout)['cases'] == 52
        elif label == 'frozen-original':
            assert run.returncode != 0 and 'apb_read_byte(a) == 0x10' in run.stderr
        else:
            assert run.returncode != 0 and 'shift exponent 32 is too large for 32-bit type' in run.stderr
        records.append(dict(label=label, command=cmd, source=pin(source), mem=pin(headers/'mem.c'),
            binary=pin(binary), log=pin(log), exit=run.returncode,
            expected_failure=label!='corrected'))
    report = dict(schema='cm-gpio-ports-host-regression/1', passed=True, cases=52,
        meaningful_negative_controls=2, product=0x110, sources=[pin(__file__),pin(repo/'tests/cm_gpio_ports.c')],
        records=records, guest_executed=False, NAND_opened=False,
        full_model_built=False, physical_GPIO_verified=False,
        qualification='Actual production C component and APB dispatch only; no whole-system admission.')
    out=a.output/'RESULT.json';out.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(pin(out)))


if __name__ == '__main__': main()
