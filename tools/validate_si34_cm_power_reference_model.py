#!/usr/bin/env python3
"""Reconstruct every source file of the separate unqualified diagnostic model."""
import argparse
import json
from pathlib import Path
import tempfile
from si34_cm_power_reference_profile import prepare
from si34_usb_cable_profile import pin
from validate_si34_usb_cable_model import BASE_BINARY,CHANGED,ADDED,check,exact


def validate(build_path,tests_path):
    build_path=build_path.resolve(strict=True);tests_path=tests_path.resolve(strict=True)
    build=json.loads(build_path.read_text());tests=json.loads(tests_path.read_text());root=build_path.parent
    check(build['schema']=='si34-cm-power-reference-model-source/1' and build['compiled']is True,'not diagnostic full build')
    check(build['command']==['make','-j1','TRANSLATION_ENABLED=FALSE','SUPPORT_LINUX=TRUE','LFLAGS=-pie'],'build command differs')
    expected={k:v for k,v in build.items()if k not in ('command','binary')};expected['compiled']=False
    check(json.loads((root/'SOURCE.json').read_text())==expected,'source/build mismatch')
    for row in build['profile_inputs']+build['changed_from_VBUS']+[build['base_VBUS_source'],build['binary']]:exact(row)
    check(Path(build['binary']['path'])==root/'headless-usb-pmu-pl022-v2/phoe-harness','binary outside build')
    source=Path(build['source_root']);base=pin(source/'headless-usb-pmu-pl022-v2/phoe-harness')
    check(base['sha256']==BASE_BINARY,'base ordinary model differs')
    added=ADDED|{'gated_otg.inc','gated_otg_frontend.inc'};comparisons=[]
    with tempfile.TemporaryDirectory(prefix='si34-power-source-audit-')as temp:
        out=Path(temp)/'source';r=prepare(source,out)
        check([(x['bytes'],x['sha256'])for x in r['profile_inputs']]==
              [(x['bytes'],x['sha256'])for x in build['profile_inputs']],'diagnostic transform differs')
        paths=set()
        for p in sorted(out.rglob('*')):
            if not p.is_file()or p.name in ('SOURCE.json','VBUS-SOURCE.json'):continue
            rel=str(p.relative_to(out));paths.add(rel);actual=pin(root/rel);reference=pin(p)
            check((actual['bytes'],actual['sha256'])==(reference['bytes'],reference['sha256']),'source reproduction differs: '+rel)
            old=pin(source/rel)if(source/rel).is_file()else None
            changed=old is None or old['sha256']!=actual['sha256']
            check(changed==(rel in CHANGED|added),'unexpected source modification: '+rel)
            comparisons.append(dict(relative=rel,actual=actual,prior=old,changed=changed))
        all_sources={str(p.relative_to(root))for p in root.rglob('*')if p.is_file()and
            (p.suffix in ('.c','.cpp','.h','.inc','.S')or p.name=='Makefile')}
        check(all_sources<=paths,'unreviewed extra source')
    check({x['relative']for x in comparisons if x['changed']}==CHANGED|added,'missing expected transform')
    check(tests['schema']=='si34-gated-OTG-diagnostic-host-tests/1' and tests['passed'] and
        tests['actual_model']==build['binary'] and tests['cases']==202 and
        tests['baseline']['cases']==87 and tests['diagnostic']['cases']==187 and len(tests['CLI'])==15 and
        not tests['guest_executed'] and not tests['NAND_opened'],'required host controls absent')
    check(tests['source_manifest']==pin(root/'SOURCE.json'),'tests bind different sources')
    for row in tests['sources']+[tests['binary'],tests['source_manifest']]:exact(row)
    for command in tests['commands']:exact(command['log']);check(command['exit']==0,'host test failure')
    check(all(x['exit']==2 and not x['guest_executed']for x in tests['CLI']),'CLI controls differ')
    return dict(schema='si34-cm-power-reference-model-transition/1',build=pin(build_path),tests=pin(tests_path),
        from_model=base,to_model=build['binary'],validator=pin(__file__),source_comparison=comparisons,
        exact_reproduction_of_all_reviewed_sources=True,default_gate_fault_preserved=True,
        changed_model_semantics_require_explicit_diagnostic_option=True,
        NAND_CPU_CP15_implementation_changed=False,snapshot_layout_changed=False,guest_executed=False,
        baseline_equivalence_passed=False,ordinary_acceptance_inherited=False,
        clock_domain_modeled=False,physical_accessibility_verified=False,whole_system_power_qualified=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('build','tests','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=validate(a.build,a.tests)
    with a.output.open('x')as f:f.write(json.dumps(r,indent=2)+'\n')
    print(json.dumps(dict(transition=pin(a.output),to_model=r['to_model'])))


if __name__=='__main__':main()
