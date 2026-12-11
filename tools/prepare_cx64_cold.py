#!/usr/bin/env python3
"""Prepare an explicit CX cold command, never execute/copy/materialize media.

--request-only records the exact missing-media dependency. Such a request cannot
be described as a validated media input or an accepted model endpoint.
"""
import argparse
import json
import os
import stat
from pathlib import Path
from verify_cx64_original_baseline import checked, pin, require, BOOT1_SHA, SOURCE_MANIFEST_SHA

ROOT=Path(__file__).resolve().parents[1]
MEDIA_SHA='9cc1e1064f022a3f81694d17a7485b551a5304b3ae01a7ea09d8a604ac3f94e2'
CLOCK_SHA='4dd13a0e6ef5fe0be45dfcd8a980b4eea3e85c1766109c753cd88018692b2428'


def validate_build(build_path,components_path):
    build_path=Path(build_path).resolve();build=json.loads(build_path.read_text())
    require(build['schema']=='cx64-derived-model-source/1' and build['snapshot_version']=='0x504e0206' and
        build['old_PN0005_admitted'] is False and build['CM_identity_admitted'] is False and
        build['model_run_qualified'] is False and build['guest_executed'] is False,'wrong CX model provenance')
    require(build['original_manifest']['sha256']==SOURCE_MANIFEST_SHA,'wrong historical source manifest')
    for group in ('original_sources','common_donors','profile_sources','derived_sources'):
        for item in build[group]:checked(item['path'],item)
    require(any(x==pin(ROOT/'tools/build_cx64_model.py') for x in build['profile_sources']),
            'build is not from this frozen builder')
    model=checked(build['binary']['path'],build['binary'])
    result=json.loads(Path(components_path).read_text())
    require(result['schema']=='cx64-model-host-components/1' and result['build']==pin(build_path) and
        result['all_pass'] is True and result['full_guest_booted'] is False and
        result['NAND_file_created'] is False and len(result['cases'])==8 and
        len(result['model_CLI_negative_cases'])>=6,'host component evidence differs')
    require(result['tester']==pin(ROOT/'tools/test_cx64_model_components.py') and
        result['component_source']==pin(ROOT/'tests/model/cx64_controller.cpp'),'stale component sources')
    checked(result['component_binary']['path'],result['component_binary'])
    for case in result['cases']:
        require(case['pass_'] is True,'failed host component')
        if case['audit']:checked(case['audit']['path'],case['audit'])
    return build,model


def cold_command(model,boot1,media,out):
    return [str(model),'--model','cx','--cx-mode','cold','--boot1',str(boot1),
        '--flash',str(media),'--entry','0','--stop-on-bad','--stop-on-fault',
        '--max-instructions','12000000000','--max-guest-us','60000000',
        '--max-wall-seconds','330','--trace-limit','0','--io-trace-limit','10000',
        '--no-instruction-tail','--trace',str(out/'trace.jsonl'),'--summary',str(out/'summary.json'),
        '--frame',str(out/'final.ppm'),'--snapshot-out',str(out/'final.snp')]


def prepare(build_path,components_path,boot1,media,clock,output,request_only=False):
    build,model=validate_build(build_path,components_path)
    boot1=checked(boot1,dict(bytes=524288,sha256=BOOT1_SHA))
    clock=checked(clock,dict(bytes=15016,sha256=CLOCK_SHA))
    media=Path(media).resolve();out=Path(output).resolve()
    require(not out.exists() and out.parent.is_dir(),'new command directory required')
    media_pin=dict(path=str(media),bytes=138412032,sha256=MEDIA_SHA)
    if not request_only:
        checked(media,media_pin)
        require(stat.S_IMODE(media.stat().st_mode)&0o222==0,'source media must be read-only')
    argv=cold_command(model['path'],boot1['path'],media,out)
    env=dict(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(out/'nand.jsonl'),
             PN_NAND_AUDIT_MAX_SITES='65536',PN_NAND_DELTA=str(out/'media.delta'),LD_PRELOAD=clock['path'])
    report=dict(schema='cx64-public-sdk-cold-plan/1',phase='cold',
        status='REQUEST_WAITING_EXACT_MEDIA' if request_only else 'INPUTS_VERIFIED_NOT_EXECUTED',
        inputs=dict(model_build=pin(build_path),components=pin(components_path),model=model,
                    boot1=boot1,media=media_pin,fixed_time=clock),
        media_bytes_verified=not request_only,argv=argv,environment=env,
        preparer=pin(__file__),space_gates_MiB=[1400,1200,1050],
        available_bytes_at_prepare=os.statvfs(out.parent).f_bavail*os.statvfs(out.parent).f_frsize,
        execution_space_gate_checked=False,guest_executed=False,media_created_or_copied=False,
        plan_is_not_RESULT=True,paired_state=None,ordinary_parent_admitted=False,
        acceptance_required=[
            'Recheck all input/source pins and the unchanged 1400/1200/1050 MiB gates before execution.',
            'Require complete CX audit/CP15 coverage and matched intents/commits plus exact source-preserving delta reconstruction.',
            'Require new PN0206 actual complete snapshot, known controller state, clean original stock code/VFS/UI.',
            'Machine reset (exit 96), unknown controller (95), unsupported/fault or budget failure cannot create an accepted pair.',
            'After cold evidence, separately bind normal probe PUT/GET and UI to this new CX endpoint; no CM RESULT/schema borrowing.',
            'If the existing r914 environment is not available after cold boot, stop; no new installation.'],
        fixed_clock_scope='Existing exact x86_64 host time() interposer only; monotonic wall budget is unaffected.',
        SI34_platform_admitted=False,hardware_admitted=False)
    out.mkdir()
    (out/'PLAN.json').write_text(json.dumps(report,indent=2)+'\n')
    return pin(out/'PLAN.json')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('build','components','boot1','media','clock','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--request-only',action='store_true');a=p.parse_args()
    print(json.dumps(prepare(a.build,a.components,a.boot1,a.media,a.clock,a.output,a.request_only)))


if __name__=='__main__':main()
