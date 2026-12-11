#!/usr/bin/env python3
"""Read-only exact content and CM24 control-flow report for an experimental profile."""
import argparse
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'tools'))
from lean import resource_profiles as p
from lean import sample_optional as s


def pin(path):
    path=Path(path).absolute()
    return dict(path=str(path), **p.identity(p.regular_bytes(path)))


def inspect(manifest_path):
    manifest=pin(manifest_path);profile=p.verify(manifest_path)
    p.require(profile['schema']==s.SCHEMA, 'experimental sample manifest required')
    source=profile['source_file'];code=profile['copy_code_source']
    original=p.validated_members(p.source_payload(p.regular_bytes(source['path'])))
    code_bytes=p.regular_bytes(code['path'])
    selected=dict((i.filename,b)for i,b in p.read_members(
        p.regular_bytes(Path(manifest_path).parent/'phoe-os.tcc2')))
    before=dict((i.filename,b)for i,b in p.read_members(original['samples.zip']))
    after=dict((i.filename,b)for i,b in p.read_members(selected['samples.zip']))
    edges=p.sample_dependencies(original)
    removed={e['resource'][1]for e in edges}
    p.require(set(before)-set(after)==removed, 'closed sample delta differs')
    p.require(after['copysamples']==b'\n', 'exact LF sentinel required')
    p.require(all(before[n]==b for n,b in after.items() if n!='copysamples'),
              'other sample content changed')
    for name in ('resources.zip','embedresources.zip'):
        p.require(original[name]==selected[name], 'non-sample runtime archive changed')
    libs=[dict(member=i.filename, **p.identity(b))for i,b in p.read_members(selected['resources.zip'])
          if b.startswith(b'*TIMLP')]
    p.require(len(libs)==8,'eight original library/widget documents required')
    direct_calls=[]
    for offset in range(0,len(code_bytes)-3,4):
        word=struct.unpack_from('<I',code_bytes,offset)[0]
        if word>>24!=0xeb:continue
        immediate=word&0xffffff
        if immediate&0x800000:immediate-=1<<24
        if 0x10000000+offset+8+4*immediate==0x1002dccc:
            direct_calls.append(0x10000000+offset)
    p.require(direct_calls==[0x1002e394,0x10a3f018], 'direct ARM call candidates differ')
    report=dict(schema='si34-experimental-sample-profile-inspection/1',
        tool=pin(__file__),profile=manifest,contract_sha256=profile['contract_sha256'],
        original_resource=source,original_code=code,
        sample_policy=s.POLICY,copy_code_contract=s.code_contract(code_bytes),
        original_samples=profile['sample_optional']['original_archive'],
        selected_samples=profile['sample_optional']['selected_archive'],
        removed_members=profile['sample_optional']['excluded_documents'],
        retained_sample_directories=profile['sample_optional']['retained_directories'],
        retained_library_widget_TNS=libs,
        complete_non_sample_archive_comparisons=[dict(member=n, **p.identity(selected[n]))
                                               for n in ('resources.zip','embedresources.zip')],
        direct_ARM_BL_candidates=direct_calls, indirect_call_reachability_complete=False,
        measurements=profile['measurements'],
        semantics=[
            'Zero bytes are rejected as a design: original malloc(size<=0) returns NULL before fopen/fgets.',
            'One LF has zero complete two-line records. Original first fgets returns the LF line; trim stores NUL within its 256-byte buffer.',
            'The second fgets reaches EOF and the original BEQ goes to fclose, temporary-list unlink, and normal return before locale-match or document-copy.',
            'This path still performs Documents directory setup and copies /tmp/copysamples using wb; it is not a read-only startup.',
            'Readable initialized marker suppresses the first-start caller on subsequent boots; it is not a user-document same-name guard.',
            'The language-settings caller also invokes this loop; the zero-record path is independent of the selected locale.',
            'Native ZIPFS one-byte extraction/EOF, first-start/restart/language UI, and complete application regressions remain unexecuted.',
            'No user path is imported by host export; original sample documents stay in the immutable source for a new no-replace host package.'],
        scope=dict(host_content_verified=True, static_code_only=True, ARM_executed=False,
            guest_executed=False, experimental_container_created=False, original_NAND_opened=False,
            whole_system_UI_qualified=False, default_profile_changed=False,
            old_Standard_resources_changed=False, actual_NAND_savings_measured=False,
            safe_live_sample_installer_implemented=False))
    p.require(pin(manifest_path)==manifest and pin(source['path'])==source and pin(code['path'])==code,
              'inspection input changed')
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=inspect(args.profile)
    with args.output.open('xb')as stream:stream.write(p.canonical(result))
    print(json.dumps(pin(args.output)))


if __name__=='__main__':main()
