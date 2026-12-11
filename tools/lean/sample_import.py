"""Install an exported optional sample pack into a normal host Documents folder.

Each complete file is published with link(2), which cannot replace an existing
name. Retrying after interruption only adds still-missing files. This operates
on ordinary files; it does not write an embedded Reliance volume.
"""
from contextlib import ExitStack
import fcntl
import json
import os
from pathlib import PurePosixPath
import re
import stat
import unicodedata
import uuid

from si34_manage import (Directory, Source, Stage, absolute, require, copy_fd,
                        digest_fd)


def document_name(value):
    require(isinstance(value, str) and value not in ('', '.', '..') and
            PurePosixPath(value).name == value and '\\' not in value and
            ':' not in value and value.endswith('.tns') and
            not any(ord(c) < 32 or ord(c) == 127 for c in value) and
            len(value.encode('utf-8')) <= 240, 'unsafe sample document name')
    return value


def key(value):
    return unicodedata.normalize('NFC', value).casefold()


def import_samples(package_path, destination, *, locale='en', _hook=lambda event: None):
    root, dest = absolute(package_path), absolute(destination)
    require(not dest.is_relative_to(root) and not root.is_relative_to(dest),
            'sample pack and Documents directory must be separate')
    with ExitStack() as stack:
        folder = stack.enter_context(Directory(root))
        documents = stack.enter_context(Directory(dest))
        fcntl.flock(documents.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        manifest = stack.enter_context(Source(root/'MANIFEST.json'))
        manifest_pin = manifest.pin()
        require(manifest_pin['bytes'] <= 2 << 20, 'sample manifest exceeds bound')
        record = json.loads(os.pread(manifest.fd, manifest_pin['bytes'], 0))
        require(record.get('schema') in ('si34-retained-sample-export/1', 'si34-original-sample-export/1')
                and record.get('operation') == 'host-only-export', 'exported sample pack required')
        rows = record['documents']
        require(isinstance(rows, list) and 1 <= len(rows) <= 16, 'bounded sample document list required')
        require(locale in record['selected_locales'], 'requested locale is not in this sample pack')
        names = {'MANIFEST.json', 'COPYSAMPLES.txt'}
        inputs = [(manifest, manifest_pin)]
        captured = []
        for row in rows:
            name = row['export_name']
            require(isinstance(name, str) and re.fullmatch(r'[A-Za-z_]+__sample[0-9]{6}\.tns', name)
                    and name not in names and name == row['locale']+'__'+PurePosixPath(row['source_member']).name,
                    'sample export identity differs')
            require(row['source_member'] == 'locales/'+row['locale']+'/'+name.split('__', 1)[1],
                    'sample member path differs')
            names.add(name)
            target = document_name(row['suggested_document_name'])
            source = stack.enter_context(Source(root/name)); pin = source.pin()
            require(type(row['bytes']) is int and 0 < row['bytes'] <= 2 << 20 and
                    {k:pin[k] for k in ('bytes','sha256')} == {k:row[k] for k in ('bytes','sha256')}
                    and os.pread(source.fd, 6, 0) == b'*TIMLP', 'sample payload differs')
            inputs.append((source, pin))
            if row['locale'] == locale:
                captured.append((row, target, source, pin))
        require(captured and len({key(target) for _,target,_,_ in captured}) == len(captured),
                'ambiguous sample titles within locale')
        copy_list = stack.enter_context(Source(root/'COPYSAMPLES.txt')); copy_pin = copy_list.pin()
        require({k:copy_pin[k] for k in ('bytes','sha256')} ==
                {k:record['original_copy_manifest'][k] for k in ('bytes','sha256')},
                'sample copy-list payload differs')
        inputs.append((copy_list, copy_pin))

        def validate():
            folder.validate(); documents.validate()
            require(set(os.listdir(folder.fd)) == names, 'sample package file set changed')
            for source, pin in inputs: source.verify(pin)

        validate(); _hook('validated')
        outcomes = []
        # Flat private staging permits an atomic no-replace link for every
        # selected document, including across different source filesystems.
        with Stage(dest.parent/('.phoe-import-'+uuid.uuid4().hex)) as stage:
            for row,target,source,pin in captured:
                fd, copied = copy_fd(source.fd, stage.fd, row['export_name']); os.close(fd)
                require(copied == {k:pin[k] for k in ('bytes','sha256')}, 'staged sample differs')
                stage.register(row['export_name'], copied)
            validate(); stage.validate_files()
            for row,target,source,pin in captured:
                _hook('before_file'); validate(); stage.validate_files()
                existing = [n for n in os.listdir(documents.fd) if key(n) == key(target)]
                if existing:
                    outcomes.append(dict(name=target, status='skipped-existing', existing_names=sorted(existing)))
                    continue
                try:
                    os.link(row['export_name'], target, src_dir_fd=stage.fd,
                            dst_dir_fd=documents.fd, follow_symlinks=False)
                except FileExistsError:
                    outcomes.append(dict(name=target, status='skipped-existing', existing_names=[target]))
                    continue
                stage.register(row['export_name'], {k:pin[k] for k in ('bytes','sha256')})
                os.fsync(documents.fd)
                fd = os.open(target, os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC, dir_fd=documents.fd)
                try:
                    require(stat.S_ISREG(os.fstat(fd).st_mode) and digest_fd(fd) ==
                            {k:pin[k] for k in ('bytes','sha256')}, 'published sample changed')
                finally: os.close(fd)
                outcomes.append(dict(name=target, status='imported', bytes=pin['bytes'], sha256=pin['sha256']))
                _hook('after_file')
            validate(); os.fsync(documents.fd)
        return dict(schema='si34-optional-sample-import/1', completed=True, package=manifest_pin,
                    destination=str(dest), locale=locale, files=outcomes,
                    imported=sum(r['status']=='imported' for r in outcomes),
                    skipped_existing=sum(r['status']=='skipped-existing' for r in outcomes),
                    existing_files_replaced=False, retry_policy='skip existing names; add missing complete files',
                    inner_filesystem_import_implemented=False, device_operation_performed=False)
