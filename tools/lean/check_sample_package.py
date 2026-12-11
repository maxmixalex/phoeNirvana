"""Read-only validation of an exported sample package against an external receipt."""
from contextlib import ExitStack
import hashlib
import json
import math
import os
from pathlib import PurePosixPath
import re

from si34_manage import Source, Directory, absolute, canonical, require, CAPTURE_CONTRACT
from lean.resource_profiles import PNRS_SHA, RAW_SHA, RAW_BYTES, RUNTIME_MEMBERS

COPY_ID = dict(bytes=657, sha256='5417254705a5185d45e3cbe13ffd03f19f9f55e2c8c4b903f42a005ce7bfdaa0')
FALSE_FIELDS = ('samples_removed_from_source', 'source_profile_modified',
    'user_documents_enumerated', 'existing_files_replaced', 'container_opened',
    'inner_filesystem_import_implemented', 'optional_resource_removal_qualified',
    'device_operation_performed', 'system_or_UI_qualification')
DOCUMENT_FIELDS = {'source_member', 'locale', 'export_name', 'suggested_document_name', 'bytes', 'sha256'}
MANIFEST_FIELDS = {'schema', 'operation', 'profile', 'profile_contract_sha256',
    'profile_inventory', 'profile_payloads', 'original_source', 'original_payload',
    'samples_archive', 'original_copy_manifest', 'available_locales', 'selected_locales',
    'documents', 'document_bytes', 'filename_policy', 'capture_contract', 'publication', *FALSE_FIELDS}
OPTIONAL_FIELDS = {'selected_profile_contains_samples', 'content_read_from', 'sample_policy', 'copy_code_source'}


def json_object(data):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, 'duplicate JSON key')
            result[key] = value
        return result
    def reject_constant(text):
        raise ValueError('non-finite JSON number: ' + text)
    def finite_number(text):
        value = float(text)
        require(math.isfinite(value), 'non-finite JSON number')
        return value
    value = json.loads(data, object_pairs_hook=pairs, parse_constant=reject_constant,
                       parse_float=finite_number)
    require(type(value) is dict, 'JSON object required')
    return value


def digest_shape(value):
    require(type(value) is dict and set(value) == {'bytes', 'sha256'} and
            type(value['bytes']) is int and 0 <= value['bytes'] <= 64 << 20 and
            type(value['sha256']) is str and re.fullmatch('[0-9a-f]{64}', value['sha256']),
            'invalid content identity')


def provenance_pin(value):
    require(type(value) is dict and set(value) == {'path', 'bytes', 'sha256'}, 'invalid provenance pin')
    require(type(value['path']) is str and value['path'].startswith('/') and
            '\x00' not in value['path'] and '..' not in PurePosixPath(value['path']).parts,
            'invalid provenance path')
    digest_shape({key: value[key] for key in ('bytes', 'sha256')})


def check_samples(package, *, expected_manifest_sha256=None, receipt=None,
                  _hook=lambda event: None):
    """Check package bytes only; source firmware and guest files are never opened.

    The caller must obtain the receipt/hash from a trusted separate record.
    Neither a self-generated hash nor an unsigned receipt authenticates TI origin.
    Receipts emitted before manifest_pin was added remain usable: their complete
    manifest is serialized with the original exporter's exact canonical encoder.
    """
    root = absolute(package)
    require((receipt is None) != (expected_manifest_sha256 is None),
            'choose exactly one external receipt or expected manifest SHA256')
    with ExitStack() as stack:
        folder = stack.enter_context(Directory(root))
        captured = []

        def capture(path, limit):
            source = stack.enter_context(Source(path))
            require(source.initial[3] <= limit, 'sample package input exceeds bound')
            value = source.pin()
            require(value['bytes'] <= limit, 'sample package input exceeds bound')
            captured.append((source, value))
            return source, value

        receipt_pin = None
        if receipt is not None:
            receipt_path = absolute(receipt)
            require(not receipt_path.is_relative_to(root), 'receipt must be outside sample package')
            source, receipt_pin = capture(receipt_path, 2 << 20)
            rec = json_object(os.pread(source.fd, receipt_pin['bytes'], 0))
            require(set(rec) in ({'package', 'manifest', 'parent_directory_fsynced'},
                                {'package', 'manifest', 'parent_directory_fsynced', 'manifest_pin'}) and
                    rec['parent_directory_fsynced'] is True and type(rec['manifest']) is dict,
                    'unsupported or incomplete export receipt')
            require(type(rec['package']) is str and rec['package'].startswith('/') and
                    '\x00' not in rec['package'] and '..' not in PurePosixPath(rec['package']).parts,
                    'invalid receipt package path')
            encoded = canonical(rec['manifest'])
            wanted = dict(bytes=len(encoded), sha256=hashlib.sha256(encoded).hexdigest())
            if 'manifest_pin' in rec:
                provenance_pin(rec['manifest_pin'])
                require(rec['manifest_pin'] == dict(path=str(PurePosixPath(rec['package']) / 'MANIFEST.json'),
                                                   **wanted), 'receipt manifest pin differs')
            expected_manifest_sha256 = wanted['sha256']
        require(type(expected_manifest_sha256) is str and
                re.fullmatch('[0-9a-f]{64}', expected_manifest_sha256), 'expected manifest SHA256 required')
        source, manifest_pin = capture(root / 'MANIFEST.json', 2 << 20)
        require(manifest_pin['sha256'] == expected_manifest_sha256, 'external manifest identity differs')
        body = os.pread(source.fd, manifest_pin['bytes'], 0)
        m = json_object(body)
        require(body == canonical(m), 'noncanonical export manifest')
        optional = m.get('schema') == 'si34-original-sample-export/1'
        require(m.get('schema') in ('si34-retained-sample-export/1', 'si34-original-sample-export/1') and
                set(m) == MANIFEST_FIELDS | (OPTIONAL_FIELDS if optional else set()) and
                m['operation'] == 'host-only-export', 'unsupported sample package schema')
        require(all(m[k] is False for k in FALSE_FIELDS), 'sample package cannot grant import or qualification')
        if optional:
            require(m['selected_profile_contains_samples'] is False and
                    m['content_read_from'] == 'immutable original source, not the transformed archive' and
                    m['sample_policy'] == 'experimental-empty-copy-list', 'optional source boundary differs')
            provenance_pin(m['copy_code_source'])
        for name in ('profile', 'profile_inventory', 'original_source'):
            provenance_pin(m[name])
        require(type(m['profile_payloads']) is list and 0 < len(m['profile_payloads']) <= 16,
                'invalid profile payload provenance')
        for value in m['profile_payloads']:
            provenance_pin(value)
        require(len({v['path'] for v in m['profile_payloads']}) == len(m['profile_payloads']),
                'duplicate profile payload provenance')
        require(type(m['profile_contract_sha256']) is str and
                re.fullmatch('[0-9a-f]{64}', m['profile_contract_sha256']), 'invalid profile contract identity')
        original = {k:m['original_source'][k] for k in ('bytes','sha256')}
        require(original in (dict(bytes=RAW_BYTES, sha256=RAW_SHA),
                             dict(bytes=RAW_BYTES+1024, sha256=PNRS_SHA)), 'recorded original source differs')
        require(m['original_payload'] == dict(bytes=RAW_BYTES, sha256=RAW_SHA) and
                m['samples_archive'] == dict(zip(('bytes','sha256'), RUNTIME_MEMBERS['samples.zip'])),
                'recorded original resource identity differs')
        require(m['original_copy_manifest'] == dict(export_name='COPYSAMPLES.txt', execution_enabled=False, **COPY_ID)
                and m['original_copy_manifest']['execution_enabled'] is False, 'copy manifest contract differs')
        require(m['filename_policy'] == 'locale-qualified original member basename; suggested title is metadata only'
                and m['capture_contract'] == CAPTURE_CONTRACT and
                m['publication'] == 'new directory only; atomic rename without replacement; host fsync',
                'export behavior contract differs')
        copy_source, copy_pin = capture(root/'COPYSAMPLES.txt', COPY_ID['bytes'])
        require({k:copy_pin[k] for k in COPY_ID} == COPY_ID, 'copy manifest bytes differ')
        lines = os.pread(copy_source.fd, copy_pin['bytes'], 0).decode('utf-8').splitlines()
        require(len(lines) == 32, 'copy manifest record count differs')
        edges = []
        for member, title in zip(lines[::2], lines[1::2]):
            match = re.fullmatch(r'([A-Za-z_]+)/(?P<file>sample[0-9]{6}\.tns)', member)
            require(match is not None and '/' not in title and '\\' not in title and title.endswith('.tns'),
                    'invalid original sample mapping')
            edges.append(dict(source_member='locales/'+member, locale=match[1],
                              export_name=match[1]+'__'+match['file'], suggested_document_name=title))
        require(len({e['source_member'] for e in edges}) == len(edges), 'duplicate original sample member')
        available = sorted({e['locale'] for e in edges})
        require(m['available_locales'] == available and type(m['selected_locales']) is list and
                m['selected_locales'] and all(type(x) is str and x in available for x in m['selected_locales']) and
                sorted(set(m['selected_locales'])) == m['selected_locales'], 'invalid sample locale selection')
        expected = [e for e in edges if e['locale'] in m['selected_locales']]
        require(type(m['documents']) is list and len(m['documents']) == len(expected), 'sample document set differs')
        expected_names = {'MANIFEST.json', 'COPYSAMPLES.txt', *(e['export_name'] for e in expected)}
        require(set(os.listdir(folder.fd)) == expected_names, 'sample package member set differs')
        documents = []
        for recorded, edge in zip(m['documents'], expected):
            require(type(recorded) is dict and set(recorded) == DOCUMENT_FIELDS and
                    all(recorded[k] == value for k,value in edge.items()), 'sample member or locale mapping differs')
            identity = {k:recorded[k] for k in ('bytes','sha256')}
            digest_shape(identity)
            require(identity['bytes'] >= 6, 'sample document too short')
            doc, doc_pin = capture(root/edge['export_name'], 32 << 20)
            require({k:doc_pin[k] for k in identity} == identity and os.pread(doc.fd,6,0) == b'*TIMLP',
                    'sample document bytes differ')
            documents.append(dict(**edge, **doc_pin))
        require(type(m['document_bytes']) is int and
                m['document_bytes'] == sum(row['bytes'] for row in documents), 'sample byte total differs')
        _hook('validated')
        for source, value in captured:
            source.verify(value)
        folder.validate()
        require(set(os.listdir(folder.fd)) == expected_names, 'sample package members changed')
        return dict(schema='si34-sample-package-inspection/1', package=str(root),
            manifest=manifest_pin, external_receipt=receipt_pin,
            external_expected_manifest_sha256=expected_manifest_sha256,
            trust_boundary='caller-trusted external receipt/hash; no signature or TI origin authentication',
            selected_locales=m['selected_locales'], documents=documents,
            document_bytes=m['document_bytes'], copy_manifest=copy_pin,
            source_profile_revalidated=False, original_firmware_opened=False,
            package_opened_readonly=True, existing_files_replaced=False,
            container_opened=False, inner_filesystem_import_implemented=False,
            optional_resource_removal_qualified=False, device_operation_performed=False,
            system_or_UI_qualification=False, capture_contract=CAPTURE_CONTRACT)
