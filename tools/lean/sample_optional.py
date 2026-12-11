"""Experimental empty-record copy list; no guest execution or document import.

A zero-byte list is deliberately forbidden: CM24's copy helper calls malloc(0),
which returns NULL before the list reader is reached. One LF contains no complete
source/destination record and takes the original second-fgets EOF cleanup path.
"""
import io
import zipfile

POLICY = 'experimental-empty-copy-list'
SCHEMA = 'phoe-resource-profile/3-experimental-samples'
CODE_BYTES = 22249472
CODE_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
COPY_LIST = b'\n'


def code_contract(raw):
    from lean.resource_profiles import require, identity
    require(identity(raw) == dict(bytes=CODE_BYTES, sha256=CODE_SHA),
            'exact CM24 copy-code image required')
    ranges = {
        'copy_helper': (0x1002dadc, 0x1002dccc),
        'copy_list_loop': (0x1002dccc, 0x1002dea0),
        'trim_line': (0x1002dab8, 0x1002dadc),
        'locale_match': (0x1002da74, 0x1002dab8),
        'malloc_nonpositive': (0x10421120, 0x1042114c),
        'fgets': (0x10424208, 0x10424358),
        'first_start_marker': (0x1002e1bc, 0x1002e22c),
        'first_start_copy_and_marker': (0x1002e350, 0x1002e43c),
        'language_settings_copy_caller': (0x10a3eff0, 0x10a3f030),
    }
    return dict(schema='si34-sample-copy-static-contract/1', original_code=identity(raw),
        ranges=[dict(name=name, start=lo, end=hi,
                     **identity(raw[lo-0x10000000:hi-0x10000000]))
                for name, (lo, hi) in ranges.items()],
        zero_byte_list_allowed=False,
        zero_byte_failure_path=[0x1002db50, 0x1002db58, 0x10421124,
                               0x10421130, 0x1002db60, 0x1002dbd8],
        LF_list_path=[0x1002dd58, 0x1002dd88, 0x1002ddb8, 0x1002ddcc,
                      0x1002ddfc, 0x1002de04, 0x1002de68, 0x1002de6c,
                      0x1002de74, 0x1002dd64],
        first_start_copy_call=0x1002e394, language_settings_copy_call=0x10a3f018,
        locale_test_not_reached_for_LF=True, document_copy_call_not_reached_for_LF=True,
        still_performs_directory_setup_and_temporary_manifest_copy=True,
        temporary_manifest='/tmp/copysamples', temporary_open_mode='wb',
        original_document_open_mode='wb', existing_document_protection_proven=False,
        first_start_marker_is_not_a_same_name_guard=True,
        static_control_flow_only=True, actual_ZIPFS_EOF_verified=False,
        actual_startup_or_language_change_verified=False)


def transform(members):
    from lean.resource_profiles import (require, read_members, sample_dependencies,
                                       identity, RUNTIME_MEMBERS)
    for name, (size, sha) in RUNTIME_MEMBERS.items():
        require(identity(members[name]) == dict(bytes=size, sha256=sha),
                'original runtime archive differs: ' + name)
    rows = list(read_members(members['samples.zip']))
    edges = sample_dependencies(members)
    wanted = {edge['resource'][1]: edge for edge in edges}
    require(len(wanted) == len(edges) == 16, 'sample dependency identity is ambiguous')
    require({i.filename for i, body in rows if body.startswith(b'*TIMLP')} == set(wanted),
            'unaccounted sample document')
    kept = []
    for info, body in rows:
        if info.filename in wanted:
            require(identity(body) == {k: wanted[info.filename][k] for k in ('bytes', 'sha256')},
                    'sample edge content differs')
        elif info.filename == 'copysamples':
            kept.append((info.filename, COPY_LIST, False))
        else:
            require(info.is_dir() and body == b'', 'unclassified sample dependency retained')
            kept.append((info.filename, body, True))
    require(len(kept) == 17, 'sample directory closure differs')
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_STORED) as archive:
        for name, body, directory in kept:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = ((0o40555 if directory else 0o100444) << 16) | (16 if directory else 0)
            archive.writestr(info, body, compress_type=zipfile.ZIP_STORED)
    result = stream.getvalue()
    changed = dict(members, **{'samples.zip': result})
    metadata = dict(policy=POLICY, base_profile='Standard', release_default=False,
        original_archive=identity(members['samples.zip']), selected_archive=identity(result),
        original_copy_list=identity(dict((i.filename, b) for i, b in rows)['copysamples']),
        selected_copy_list=dict(member='copysamples', encoding='single-LF',
                                complete_source_destination_records=0, **identity(COPY_LIST)),
        retained_directories=[name for name, _, directory in kept if directory],
        excluded_documents=[dict(member=e['resource'][1], **{k:e[k] for k in ('bytes','sha256')})
                            for e in edges],
        optional_original_content_source='immutable source PNRS; export-samples exports original exact bytes',
        resources_and_embedded_archives_unchanged=True,
        all_non_sample_locales_and_fonts_unchanged=True,
        resources_archive_MyLib_MyWidgets_PyLib_8_TNS_retained=True,
        existing_user_documents_enumerated=False, existing_user_documents_modified=False,
        selective_inner_import_implemented=False, whole_system_qualification=False)
    return changed, metadata
