#!/usr/bin/env python3
"""Derive an independent, interpreter-only observation model from frozen ec552.

Only ARM/Thumb prefetch hooks, host frontend and profile identity change. No
guest execution, NAND creation or GPIO/peripheral changes are performed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
from si34_reset_integrated_baseline import source_record
from si34_reset_run import pin
from validate_si34_usb_cable_model import check,exact

BASE_SHA='ec55244f4a56abfab0b864c12d36474b5296e195e109a8780479fce9345d34e6'
CHANGED={'core-usb-pmu-pl022-v2/cpu.cpp','core-usb-pmu-pl022-v2/thumb_interpreter.cpp',
         'headless-usb-pmu-pl022-v2/main.cpp','model_profile.h'}
ADDED={'prefetch_guard.h','prefetch_frontend.inc'}
COMMAND=['make','-j1','TRANSLATION_ENABLED=FALSE','SUPPORT_LINUX=TRUE','LFLAGS=-pie']


def replace(text,old,new):
    check(text.count(old)==1,'source anchor missing/ambiguous: '+old[:70])
    return text.replace(old,new)


def transformed(relative,text):
    if relative=='core-usb-pmu-pl022-v2/cpu.cpp':
        text=replace(text,'#include "cpu.h"','#include "cpu.h"\n#include "../prefetch_guard.h"')
        text=replace(text,'        arm.reg[15] &= ~0x3; // Align PC',
            '        if (!pn_before_fetch(arm.reg[15], 4)) return;\n        arm.reg[15] &= ~0x3; // Align PC')
    elif relative=='core-usb-pmu-pl022-v2/thumb_interpreter.cpp':
        text=replace(text,'#include "cpu.h"','#include "cpu.h"\n#include "../prefetch_guard.h"')
        text=replace(text,'        uint16_t *insnp = (uint16_t*) read_instruction(arm.reg[15] & ~1);',
            '        if (!pn_before_fetch(arm.reg[15], 2)) return;\n        uint16_t *insnp = (uint16_t*) read_instruction(arm.reg[15] & ~1);')
    elif relative=='headless-usb-pmu-pl022-v2/main.cpp':
        text=replace(text,'static uint64_t pc_watch_limit = 1000;',
            'static uint64_t pc_watch_limit = 1000;\n#include "prefetch_frontend.inc"')
        text=replace(text,'        else if (arg == "--watch-pc-limit") pc_watch_limit = count_number(next());',
            '        else if (arg == "--fetch-allow") {\n'
            '            const char *lo = next(); const char *hi = next();\n'
            '            if (!pn_fetch_add(&pn_fetch_policy, lo, hi)) {\n'
            '                fprintf(stderr, "Invalid, overlapping, unsorted or excessive fetch allow range\\n"); return 2;\n'
            '            }\n'
            '        }\n'
            '        else if (arg == "--watch-pc-limit") pc_watch_limit = count_number(next());')
        text=replace(text,'    observed_model = model;',
            '    if (pn_fetch_policy.count && (!trace_path || !summary_path)) {\n'
            '        fprintf(stderr, "Prefetch observation requires trace and summary paths\\n"); return 2;\n'
            '    }\n    observed_model = model;')
        text=replace(text,'    stop_reason = "emulator-return";',
            '    pn_fetch_config(trace_file);\n    stop_reason = "emulator-return";')
        text=replace(text,'    fprintf(out, ",\\\"halted_exception\\\":%d,\\\"last_instruction_pc\\\":%u", halted_exception, current_pc);',
            '    pn_fetch_summary(out);\n    fprintf(out, ",\\\"halted_exception\\\":%d,\\\"last_instruction_pc\\\":%u", halted_exception, current_pc);')
        text=replace(text,'         "  --stop-pc N          stop before executing this PC\\n"',
            '         "  --fetch-allow LO HI  allow a complete fetch only in these half-open virtual ranges; repeatable\\n"\n'
            '         "  --stop-pc N          stop before executing this PC (after fetch)\\n"')
    elif relative=='model_profile.h':
        text=replace(text,'"si34-explicit-reset-v1"','"si34-cm-prefetch-observer-r1"')
    return text


def prepare(workspace,output):
    w=workspace.resolve();out=output.resolve();repo=Path(__file__).resolve().parents[1]
    source=source_record(w/'recovery/ordinary-base/cp15-model',w/'reset-checks/build-r1')
    check(source['to_model']['sha256']==BASE_SHA,'wrong base model')
    profile=repo/'models/profiles/si34-prefetch'
    check(not out.exists(),'new independent source directory required')
    out.mkdir(parents=True)
    rows=[]
    for row in source['sources']:
        rel=row['relative'];src=w/'reset-checks/build-r1'/rel;dst=out/rel
        dst.parent.mkdir(parents=True,exist_ok=True)
        original=src.read_bytes()
        data=transformed(rel,original.decode()).encode()if rel in CHANGED else original
        dst.write_bytes(data)
        check((data!=original)==(rel in CHANGED),'unexpected transformation: '+rel)
        rows.append(dict(relative=rel,source=pin(src),output=pin(dst),changed=rel in CHANGED))
    for name in sorted(ADDED):shutil.copyfile(profile/name,out/name)
    manifest=dict(schema='cm-prefetch-observer-source/1',parent=source,
        source_model=source['to_model'],model_semantics='Frozen ec552 hardware/CPU semantics plus an explicit host prefetch stopping observer.',
        GPIO_fix_included=False,device_model_files_changed=False,snapshot_layout_changed=False,
        default_guard_enabled=False,translation_supported=False,
        changes=rows,profile_inputs=[pin(profile/n)for n in sorted(ADDED)],
        added=[pin(out/n)for n in sorted(ADDED)],builder=pin(__file__),
        guest_executed=False,NAND_copied=False,compiled=False,whole_model_admission=False)
    (out/'SOURCE.json').write_text(json.dumps(manifest,indent=2)+'\n')
    return manifest


def verify(directory):
    out=directory.resolve();s=json.loads((out/'SOURCE.json').read_text())
    check(s['schema']=='cm-prefetch-observer-source/1' and s['source_model']['sha256']==BASE_SHA,'source identity')
    exact(s['builder'])
    parent=s['parent']
    fresh=Path(parent['fresh_build']['path']).parent
    check(source_record(Path(parent['accepted_source_root']),fresh)==parent,'parent source identity differs')
    expected_rows={r['relative']:r for r in parent['sources']}
    check(len(s['changes'])==len(expected_rows) and
        {r['relative']for r in s['changes']}==set(expected_rows),'source membership differs')
    for r in s['profile_inputs']+s['added']:exact(r)
    changed=set()
    for row in s['changes']:
        exact(row['source']);exact(row['output']);rel=row['relative']
        check(Path(row['source']['path'])==fresh/rel and Path(row['output']['path'])==out/rel,'source/output path differs')
        check(all(row['source'][k]==expected_rows[rel][k]for k in ('bytes','sha256')),'parent file pin differs')
        original=Path(row['source']['path']).read_bytes()
        data=transformed(rel,original.decode()).encode()if rel in CHANGED else original
        check((out/rel).read_bytes()==data,'model transform differs: '+rel)
        if data!=original:changed.add(rel)
    check(changed==CHANGED,'changed-file set differs')
    for old,new in zip(s['profile_inputs'],s['added']):
        check((old['bytes'],old['sha256'])==(new['bytes'],new['sha256']),'profile copy differs')
    expected={r['relative']for r in s['changes']}|ADDED
    actual={str(p.relative_to(out))for p in out.rglob('*')if p.is_file()and
        (p.suffix in ('.c','.cpp','.h','.inc','.S')or p.name=='Makefile')}
    check(actual<=expected,'unreviewed extra source')
    return s


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--workspace',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--build',action='store_true')
    a=ap.parse_args();s=prepare(a.workspace,a.output);verify(a.output)
    if a.build:
        run=subprocess.run(COMMAND,cwd=a.output/'headless-usb-pmu-pl022-v2',capture_output=True,text=True,timeout=180)
        (a.output/'BUILD.log').write_text(run.stdout+run.stderr)
        check(run.returncode==0,'native model build failed; preserved BUILD.log')
        verify(a.output)
        build=dict(schema='cm-prefetch-observer-build/1',source=pin(a.output/'SOURCE.json'),
            command=COMMAND,binary=pin(a.output/'headless-usb-pmu-pl022-v2/phoe-harness'),
            log=pin(a.output/'BUILD.log'),compiled=True,guest_executed=False,GPIO_fix_included=False,
            whole_model_admission=False)
        (a.output/'BUILD.json').write_text(json.dumps(build,indent=2)+'\n')
        print(json.dumps(build['binary']))
    else:print(json.dumps(pin(a.output/'SOURCE.json')))


if __name__=='__main__':main()
