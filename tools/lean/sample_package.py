"""Export exact retained TI examples to a new host package, never a filesystem import."""
from contextlib import ExitStack
import json
import os
from pathlib import PurePosixPath
import re

from lean import resource_profiles as profiles
from si34_manage import (Source, Stage, absolute, require, write_all, CAPTURE_CONTRACT)


def export_samples(manifest_path, destination, *, locales=(), _hook=lambda event: None):
    """Revalidate the complete profile and atomically publish a no-replace host export.

    The original copy-manifest target is metadata, not an output path. Stable,
    locale-qualified source member names keep en and en_GB examples distinct.
    No user directory is enumerated and no container or guest is opened.
    """
    path = absolute(manifest_path)
    with ExitStack() as stack:
        captured = []

        def capture(name, maximum):
            source = stack.enter_context(Source(name))
            pin = source.pin()
            require(pin['bytes'] <= maximum, 'sample input exceeds bound')
            captured.append((source, pin))
            return source, pin

        manifest, manifest_pin = capture(path, 2 << 20)
        recorded = json.loads(os.pread(manifest.fd, manifest_pin['bytes'], 0))
        profile = profiles.verify(path)
        require(recorded == profile, 'profile changed before verification')
        inventory, inventory_pin = capture(path.parent / 'INVENTORY.json', 8 << 20)
        require(inventory_pin['sha256'] == profile['inventory_sha256'], 'inventory changed')
        profile_pins = []
        for row in profile['files']:
            _, pin = capture(path.parent / row['path'], 64 << 20)
            require({k: pin[k] for k in ('bytes', 'sha256')} ==
                    {k: row[k] for k in ('bytes', 'sha256')}, 'profile payload changed')
            profile_pins.append(pin)
        original, original_pin = capture(profile['source_file']['path'], 64 << 20)
        require(original_pin == profile['source_file'], 'original source identity changed')
        copy_code_pin = None
        if profile.get('copy_code_source'):
            _, copy_code_pin = capture(profile['copy_code_source']['path'], 24 << 20)
            require(copy_code_pin == profile['copy_code_source'], 'copy-code source identity changed')
        body = os.pread(original.fd, original_pin['bytes'], 0)
        raw = profiles.source_payload(body)
        members = profiles.validated_members(raw)
        sample_zip = members['samples.zip']
        samples = {item.filename: body for item, body in profiles.read_members(sample_zip)}
        edges = profiles.sample_dependencies(members)
        if profile['samples_retained']:
            require(edges == profile['sample_dependency_edges'], 'retained sample contract differs')
        else:
            from lean.sample_optional import POLICY, SCHEMA
            require(profile['schema'] == SCHEMA and profile['sample_policy'] == POLICY and
                    profile['sample_dependency_edges'] ==
                    [dict(e, decision='optional-original-source-only') for e in edges],
                    'optional original sample contract differs')
        documents = {name for name, body in samples.items() if body.startswith(b'*TIMLP')}
        require(documents == {edge['resource'][1] for edge in edges}, 'unaccounted TI sample member')
        available = sorted({PurePosixPath(edge['resource'][1]).parts[1] for edge in edges})
        wanted = list(locales)
        require(all(isinstance(x, str) and x in available for x in wanted) and
                len(set(wanted)) == len(wanted), 'unknown or duplicate sample locale')
        wanted = sorted(wanted) if wanted else available
        selected = []
        payloads = {'COPYSAMPLES.txt': samples['copysamples']}
        for edge in edges:
            member = PurePosixPath(edge['resource'][1])
            require(len(member.parts) == 3 and member.parts[0] == 'locales' and
                    re.fullmatch(r'[A-Za-z_]+', member.parts[1]) and
                    re.fullmatch(r'sample[0-9]{6}\.tns', member.name), 'unsupported source sample path')
            locale = member.parts[1]
            if locale not in wanted:
                continue
            name = locale + '__' + member.name
            require(name not in payloads, 'sample export name collision')
            payloads[name] = samples[str(member)]
            require(profiles.identity(payloads[name]) ==
                    {k: edge[k] for k in ('bytes', 'sha256')}, 'sample content identity differs')
            selected.append(dict(source_member=str(member), locale=locale, export_name=name,
                                 suggested_document_name=edge['target_name'],
                                 **profiles.identity(payloads[name])))

        def validate():
            for source, pin in captured:
                source.verify(pin)

        validate()
        _hook('validated')
        result = dict(schema='si34-retained-sample-export/1', operation='host-only-export',
            profile=manifest_pin, profile_contract_sha256=profile['contract_sha256'],
            profile_inventory=inventory_pin, profile_payloads=profile_pins,
            original_source=original_pin, original_payload=profiles.identity(raw),
            samples_archive=profiles.identity(sample_zip),
            original_copy_manifest=dict(export_name='COPYSAMPLES.txt',
                execution_enabled=False, **profiles.identity(samples['copysamples'])),
            available_locales=available, selected_locales=wanted, documents=selected,
            document_bytes=sum(row['bytes'] for row in selected),
            filename_policy='locale-qualified original member basename; suggested title is metadata only',
            samples_removed_from_source=False, source_profile_modified=False,
            user_documents_enumerated=False, existing_files_replaced=False,
            container_opened=False, inner_filesystem_import_implemented=False,
            optional_resource_removal_qualified=False, device_operation_performed=False,
            system_or_UI_qualification=False, capture_contract=CAPTURE_CONTRACT,
            publication='new directory only; atomic rename without replacement; host fsync')
        if not profile['samples_retained']:
            result.update(schema='si34-original-sample-export/1',
                selected_profile_contains_samples=False,
                content_read_from='immutable original source, not the transformed archive',
                sample_policy=profile['sample_policy'], copy_code_source=copy_code_pin)
        with Stage(destination) as stage:
            for name, data in payloads.items():
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                             os.O_CLOEXEC, 0o600, dir_fd=stage.fd)
                try:
                    write_all(fd, data)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                stage.register(name, profiles.identity(data))
            stage.write_json('MANIFEST.json', result)
            _hook('before_publish')
            validate()
            stage.publish(_hook, validate)
            return dict(package=str(stage.destination), manifest=result,
                        manifest_pin=dict(path=str(stage.destination / 'MANIFEST.json'),
                                          **stage.expected['MANIFEST.json']['digest']),
                        parent_directory_fsynced=True)
