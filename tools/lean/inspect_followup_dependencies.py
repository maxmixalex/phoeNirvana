#!/usr/bin/env python3
"""Read-only content/reference audit; never selects or writes a resource profile."""
import argparse
import collections
import json
from pathlib import Path
import re
import struct

from resource_profiles import (
    identity, inventory_zip, read_members, regular_bytes, require,
    sample_dependencies, source_payload, validated_members, verify,
)

BASE = 0x10000000
TOKENS = (b'embedresources.zip', b'A:/phoe-embed.zip', b'copysamples',
          b'/tmp/copysamples', b'H:/', b'E:/samples.zip', b'E:/resources.zip')


def pin(path):
    path = Path(path).resolve(strict=True)
    return dict(path=str(path), **identity(regular_bytes(path)))


def bound(record):
    path = Path(record['path'])
    require(pin(path) == record, 'changed exact input: ' + str(path))
    return regular_bytes(path)


def literal_load_candidates(raw, literal):
    """Syntactic ARM LDR-literal words only, not a reachability proof."""
    rows = []
    for address in range(max(BASE, literal-4096), min(BASE+len(raw)-3, literal+4096), 4):
        word = struct.unpack_from('<I', raw, address-BASE)[0]
        if word >> 28 == 15 or word & 0x0f7f0000 != 0x051f0000:
            continue
        offset = word & 0xfff
        target = address+8+(offset if word & (1 << 23) else -offset)
        if target == literal:
            rows.append(dict(address=hex(address), opcode=f'{word:08x}',
                             destination_register=(word >> 12) & 15))
    return rows


def references(raw):
    rows = []
    for token in TOKENS:
        occurrences = []
        for match in re.finditer(re.escape(token), raw):
            address = BASE+match.start()
            refs = [BASE+x.start() for x in re.finditer(re.escape(struct.pack('<I', address)), raw)
                    if x.start() % 4 == 0]
            occurrences.append(dict(address=hex(address),
                aligned_literal_words=[dict(address=hex(ref),
                    syntactic_ARM_literal_loads=literal_load_candidates(raw, ref)) for ref in refs]))
        rows.append(dict(token=token.decode('ascii'), occurrences=occurrences))
    return rows


def inspect(source, profiles, candidate):
    before = [pin(source), *(pin(p) for p in profiles), pin(candidate)]
    records = [verify(p, source) for p in profiles]
    require({r['profile'] for r in records} == {'Full', 'Standard', 'Compact'},
            'all three current profiles required')
    c = json.loads(regular_bytes(candidate))
    require(c['schema'] == 'phoe-si34-offline-candidate-build/1' and
            c['build_complete'] and c['diagnostic_only'] is False, 'production candidate required')
    raw_runtime = bound(c['runtime_image'])
    runtime = json.loads(bound(c['runtime']))
    build = json.loads(bound(c['launcher_build']))
    require(build['runtime'] == c['runtime'], 'candidate and Launcher runtime differ')
    before += [c['runtime_image'], c['runtime'], c['launcher_build']]
    original = regular_bytes(source)
    raw = source_payload(original)
    members = validated_members(raw)
    inv = inventory_zip(raw)
    standard_path = profiles[next(i for i, r in enumerate(records) if r['profile'] == 'Standard')]
    e_path = Path(standard_path).parent/'phoe-os.tcc2'
    i_path = Path(standard_path).parent/'phoe-embed.zip'
    e_bytes, i_bytes = regular_bytes(e_path), regular_bytes(i_path)
    before += [pin(e_path), pin(i_path)]
    e_rows = list(read_members(e_bytes))
    embedded = next(body for item, body in e_rows if item.filename == 'embedresources.zip')
    require(embedded == i_bytes == members['embedresources.zip'], 'duplicate identity differs')
    nested = list(read_members(embedded))
    samples = list(read_members(members['samples.zip']))
    edges = sample_dependencies(members)
    sample_docs = {item.filename: body for item, body in samples if body.startswith(b'*TIMLP')}
    require(set(sample_docs) == {x['resource'][1] for x in edges},
            'sample copy manifest is not complete for these exact TI document members')
    footprints = []
    for item, body in e_rows:
        name = item.filename.encode('ascii')
        require(item.compress_type == 0 and not item.extra and not item.comment,
                'expected deterministic stored outer ZIP')
        overhead = 30+46+2*len(name)
        footprints.append(dict(member=item.filename, content=identity(body),
            local_and_central_record_overhead_bytes=overhead,
            current_E_record_bytes=len(body)+overhead, optional=False,
            hypothetical_repack_delta_only=True, measured_removed_bytes=0))
    require(sum(x['current_E_record_bytes'] for x in footprints)+22 == len(e_bytes),
            'outer ZIP accounting does not cover actual bytes')
    by_location = {tuple(row['location']): row for row in inv['members']}
    duplicates = []
    for group in inv['duplicate_content']:
        rows = [by_location[tuple(location)] for location in group['locations']]
        duplicates.append(dict(sha256=group['sha256'], locations=group['locations'],
            decoded_bytes_each=rows[0]['bytes'], compressed_bytes_by_member=[x['compressed_bytes'] for x in rows],
            decoded_repeated_bytes=rows[0]['bytes']*(len(rows)-1), optional=False,
            reason='Equal content does not establish interchangeable consumer paths.'))
    for old in before:
        require(pin(old['path']) == old, 'read-only audit input changed')
    for path in profiles:
        verify(path, source)
    return dict(schema='phoe-resource-followup-dependency-audit/1', tool=pin(__file__),
        inputs=before, candidate_source_commit=c['source_commit'],
        profile_contracts={r['profile']:r['contract_sha256'] for r in records},
        source_payload=identity(raw), source_manifest_content_hashes_checked=True,
        cryptographic_signature_verification_claimed=False,
        outer_E=identity(e_bytes), direct_I=identity(i_bytes),
        exact_duplicate_embed=dict(content=identity(embedded), whole_ZIP_byte_equal=True,
            nested_member_count=len(nested), nested_decoded_bytes=sum(len(b) for _, b in nested),
            nested_content_kinds=dict(collections.Counter(row['content_kind'] for row in inv['members']
                if len(row['location']) == 2 and row['location'][0] == 'embedresources.zip')),
            consumers=['E:/embedresources.zip', 'A:/phoe-embed.zip through direct I mount'],
            independent_consumer_closure_proven=False, optional=False),
        E_member_record_accounting=footprints,
        samples=dict(archive=identity(members['samples.zip']), member_count=len(samples),
            non_directory_count=sum(not item.is_dir() for item, _ in samples),
            copy_manifest=identity(next(body for item, body in samples if item.filename == 'copysamples')),
            TI_document_count=len(sample_docs), unique_TI_document_hashes=len({identity(b)['sha256'] for b in sample_docs.values()}),
            TI_document_decoded_bytes=sum(len(b) for b in sample_docs.values()),
            copy_edges=[dict(edge, optional=False) for edge in edges],
            copy_edges_cover_exact_TI_members=True, fresh_install_only_semantics_proven=False,
            optional=False, user_document_deletion_allowed=False),
        duplicate_nested_content=duplicates,
        current_candidate_runtime_references=references(raw_runtime),
        reference_scope='Exact byte/string and aligned pointer occurrences, plus syntactic ARM literal-load candidates. No control-flow reachability or dynamic path coverage.',
        profile_bytes_and_contracts_unchanged=True, guest_executed=False, new_media_created=False,
        package_written=False, dependency_closure_complete=False, removal_admitted=False,
        measured_removed_resource_file_bytes=0, filesystem_allocation_savings=None,
        physical_NAND_savings=None,
        next_evidence_required=[
            'Separate exact source and fresh-volume profile contract if a future candidate removes the E embedded copy; preserve direct I and every retained nested member byte.',
            'Trace all runtime consumers of embedded resources including image-loader paths; static absence of a string or immediate LDR is insufficient.',
            'For optional samples, establish copy trigger, destination resolution, existing-file handling, failure cleanup and fresh-install boundary through original code and observed execution.',
            'Test a future candidate in an independent fresh container with native complete inventory, E/H/J/I reads, first-run and original document/UI workloads; never prune user documents.',
        ])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--resources', type=Path, required=True)
    p.add_argument('--profile', type=Path, required=True, action='append')
    p.add_argument('--candidate', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    result = inspect(a.resources, a.profile, a.candidate)
    with a.output.open('x') as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write('\n')
    print(json.dumps(dict(report=pin(a.output), removal_admitted=False,
                          profiles_unchanged=True, guest_executed=False)))


if __name__ == '__main__':
    main()
