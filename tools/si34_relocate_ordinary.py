#!/usr/bin/env python3
"""Relocate saved ordinary-entry metadata while preserving input identities.

Original records remain immutable. New records change locators and the hashes
of records whose locators changed; no acceptance or scope flag is promoted.
The existing live_model_profile admission is rerun on the relocated evidence.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tools/si34_launcher_handoff')]
from si34_launcher_manifest import file_pin, check
from live_model_profile import model_profile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('ordinary', 'old-source', 'media', 'output'):
        parser.add_argument('--'+name, required=True, type=Path)
    parser.add_argument('--parent-subdir',default='ordinary/open-r4-audit-r3',type=Path)
    parser.add_argument('--extra-search-root',type=Path,action='append',default=[])
    args = parser.parse_args()
    ordinary, old = args.ordinary.resolve(strict=True), args.old_source.resolve(strict=True)
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    sources = []
    relocations = []
    def read(path):
        sources.append(file_pin(path)); return json.loads(path.read_text())
    def save(name, data):
        path=out/name;path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('x') as stream:json.dump(data,stream,indent=2);stream.write('\n')
        return file_pin(path)
    inventory = {}
    for root in (ordinary, old, ROOT,*(p.resolve(strict=True) for p in args.extra_search_root)):
        for path in root.rglob('*'):
            if not path.is_file() or '.git' in path.parts or path.stat().st_size>32*1024*1024:continue
            inventory.setdefault(path.stat().st_size, []).append(path)
    hashed = {}
    def locate(spec):
        key=(spec['bytes'],spec['sha256'])
        if key not in hashed:
            for path in inventory.get(spec['bytes'],[]):
                actual=file_pin(path)
                hashed[(actual['bytes'],actual['sha256'])]=actual
        check(key in hashed,'missing exact input '+spec['path'])
        actual=hashed[key]
        relocations.append(dict(before=spec,after=actual,content_identical=True))
        return dict(spec,path=actual['path'])
    def link_tree(source,destination):
        destination.mkdir(parents=True,exist_ok=False)
        for path in source.rglob('*'):
            if path.is_file() and path.name!='build.json':
                target=destination/path.relative_to(source);target.parent.mkdir(parents=True,exist_ok=True)
                target.symlink_to(path.resolve())
    newdir=out/'model-new';link_tree(ordinary/'cp15-model',newdir)
    olddir=old/'stock-model'
    build=read(ordinary/'cp15-model/build.json')
    build['binary']=locate(build['binary'])
    for role in ('after','helper','tool'):
        build['host_CP15_audit_profile'][role]=locate(build['host_CP15_audit_profile'][role])
    buildpin=save('model-new/build.json',build)
    tests=read(ordinary/'cp15-tests/RESULT.json');tests['build']=buildpin
    for role in ('source','executable','tool'):tests[role]=locate(tests[role])
    for row in tests['cases']:row['audit']=locate(row['audit'])
    testpin=save('cp15-tests.json',tests)
    compare=read(ordinary/'cp15-model/ROOT-SOURCE-COMPARISON-FINAL.json')
    compare['old_build']=str(olddir);compare['new_build']=str(newdir)
    comparepin=save('comparison.json',compare)
    profile=model_profile(buildpin,testpin,comparepin,build['binary'])
    save('PROFILE.json',profile)
    launcher=read(ordinary/'launcher-build/r4/BUILD.json')
    launcher['paired_payload']=locate(launcher['paired_payload'])
    for row in launcher['artifacts']:
        if row['path'].endswith('/launcher-live-vfs-experimental.tns'):
            row.update(locate(row))
    launcherpin=save('launcher-BUILD.json',launcher)
    parentdir=(ordinary/args.parent_subdir).resolve(strict=True)
    check(parentdir.is_relative_to(ordinary),'parent metadata is outside the restored ordinary archive')
    invocation=read(parentdir/'EXECUTION.json')
    for role in ('model','boot1','fixed_time'):invocation['inputs'][role]=locate(invocation['inputs'][role])
    invocationpin=save('parent-EXECUTION.json',invocation)
    parent=read(parentdir/'RESULT.json')
    parent['invocation']=invocationpin
    parent['paired_state']['snapshot']=locate(parent['paired_state']['snapshot'])
    medium=file_pin(args.media.resolve(strict=True));previous=parent['paired_state']['NAND']
    check(all(medium[k]==previous[k]for k in ('bytes','sha256')),'paired NAND identity differs')
    relocations.append(dict(before=previous,after=medium,content_identical=True))
    parent['paired_state']['NAND']=medium
    parentpin=save('parent-RESULT.json',parent)
    check(all(file_pin(row['path'])==row for row in sources),'original metadata changed')
    pack=dict(schema='si34-ordinary-metadata-relocation/1',source_metadata=sources,
        input_relocations=relocations,parent=parentpin,launcher_build=launcherpin,
        audit_model_build=buildpin,audit_model_tests=testpin,audit_model_comparison=comparepin,
        model_profile_revalidated=True,scope_or_acceptance_flags_changed=False,
        new_guest_execution=False,original_metadata_unchanged=True,tool=file_pin(Path(__file__)))
    print(json.dumps(save('PACK.json',pack)))


if __name__=='__main__':main()
