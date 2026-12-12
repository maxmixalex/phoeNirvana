#!/usr/bin/env python3
"""Derive a private initial capsule with one reviewed CM31 ECC loop change.

The original capsule verifier is deliberately unchanged. It first validates
every source page against the initial resident ELF and patched stock image.
Only then may this separate path replace 160 bytes of one RX page. No stock
input, physical NAND, page selection, permission or reservation is changed.
"""
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess

from publish_si3_resident_physical import PinnedResolver, checked_basis
from build_si3_resident import pin, RAW_SHA

ROOT = Path(__file__).resolve().parents[1]
BASE, PAGE, ADDRESS, SIZE = 0x10000000, 0x1036f000, 0x1036f8e8, 160
FIELD = 'cm31_ecc_loop_transform'
KIND = 'transformed-original-code-ecc-loop'
SCHEMA = 'phoe-si34-cm31-ecc-register-loop/1'
SOURCE_SHA = 'e1c5884537451afa83fb8a88706c5ec47081c068175ed54473155a51b53a0658'
PATCH_SHA = '67f4eead419d46b140cfa485a13f287384540805e218f21c3bbde40a6a058acc'
PAGE_BEFORE_SHA = '33f6dbc8f766f0d0409920e4eb664a6b46a1819ca336cb474fc599c018984566'
COMPONENT_SHA = '0e6decdfeb0e4a90fc562871ea51f259fe3443d85619fac9a170d1fc805d657b'
COMPONENT_TOOL_SHA = 'bd8a11d86fef05c95bceab670c576fddfbc2ea40f03dd680c5355866b953ced1'
GUARDS = (
    ('leaf', 0x1036f8ac, 348, 'f679ee4faa1cac16ef06c3f792a740eb1cd6f1d7abc487b8665466f97766d63c'),
    ('loop', ADDRESS, SIZE, 'd1b407ea126f6582ba6e7a4871ad674bcb2d65756f2526d4f0fad34b0b13066c'),
    ('interleave_helper', 0x1036fa08, 416, 'ac24a0bb4e933bd1d987e2606e3a094f05b4386cf430e613e416986229a3a1b1'),
    ('parity_table', 0x108aacc0, 256, 'ace9c41e634974ff3a5e8d1e78a05697d63e4ec61815944aacd37c2d39efba41'),
    ('block_caller', 0x1038da8c, 100, '91c47f6016ddb3c456f4d6d01955aedbb39b83964e3f07004ba6de0a53463bc4'),
)


def check(condition, message):
    if not condition:
        raise ValueError('CM31 ECC transform: ' + message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            check(key not in result, 'duplicate JSON field')
            result[key] = value
        return result
    path = Path(path)
    check(0 < path.stat().st_size <= 1024 * 1024, 'JSON size')
    return json.loads(path.read_text(), object_pairs_hook=unique)


def checked_pin(record):
    check(isinstance(record, dict) and set(record) == {'path', 'bytes', 'sha256'}, 'file pin')
    return PinnedResolver().resolve(record)


def image_path(path, capsule):
    image = capsule['image']
    check(set(image) == {'file', 'bytes', 'sha256'} and
          Path(image['file']).name == image['file'], 'image must be a pinned sibling')
    path = Path(path).parent / image['file']
    return checked_pin(dict(path=str(path), bytes=image['bytes'], sha256=image['sha256']))


def capsule_read(capsule, blob, address, size):
    page = next((row for row in capsule['pages'] if row['va'] == address & ~4095), None)
    check(page is not None and (address & 4095) + size <= 4096, 'guard page coverage')
    at = page['offset'] + (address & 4095)
    return blob[at:at + size]


def checked_original(path):
    path = Path(path).resolve(strict=True)
    capsule = read_json(path)
    check(FIELD not in capsule and 'gateway_binding' not in capsule and
          not any(row.get('kind', '').startswith('transformed-') for row in capsule['pages']),
          'source must be an untransformed, unbound initial capsule')
    build = read_json(checked_pin(capsule['build_receipt']))
    _, _, proof = checked_basis(path, build, PinnedResolver())
    blob_path = image_path(path, capsule)
    blob = blob_path.read_bytes()
    raw = checked_pin(build['source']).read_bytes()
    check(sha(raw) == RAW_SHA, 'original stock input')
    page = next(row for row in capsule['pages'] if row['va'] == PAGE)
    check(page['permissions'] == 'rx' and page['kind'] == 'original-code' and
          page['sha256'] == PAGE_BEFORE_SHA, 'exact original RX page')
    guards = []
    for name, address, size, digest in GUARDS:
        before = raw[address - BASE:address - BASE + size]
        check(sha(before) == digest and capsule_read(capsule, blob, address, size) == before,
              'original ' + name + ' differs')
        guards.append(dict(name=name, address=address, bytes=size, sha256=digest))
    return capsule, blob, proof, guards


def checked_component(path):
    path = Path(path).resolve(strict=True)
    check(pin(path)['sha256'] == COMPONENT_SHA, 'unreviewed component evidence')
    report = read_json(path)
    check(report['schema'] == 'si34-original-table-ECC-loop-ARM-equivalence/1' and
          report['passed'] is True and report['case_count'] == 2513 and
          report['replacement_binary']['sha256'] == PATCH_SHA and
          report['original_input']['sha256'] == RAW_SHA and
          report['tool']['sha256'] == COMPONENT_TOOL_SHA and
          report['only_replaced_extent'] == [ADDRESS, ADDRESS + SIZE], 'component pairing')
    # Preserve the reproducible private study, not just its success boolean.
    for name in ('tool', 'original_input', 'private_preserved_original_code',
                 'private_preserved_original_table', 'replacement_source',
                 'replacement_ELF', 'replacement_binary'):
        checked_pin(report[name])
    return pin(path)


def checked_patch(source, binary, elf):
    from elftools.elf.elffile import ELFFile
    source, binary, elf = (checked_pin(record) for record in (source, binary, elf))
    check(source.name == 'loop.S' and binary == source.with_suffix('.bin') and
          elf == source.with_suffix('.elf'), 'compiled artifacts must match their command paths')
    patch = binary.read_bytes()
    check(sha(source.read_bytes()) == SOURCE_SHA and len(patch) == SIZE and
          sha(patch) == PATCH_SHA, 'reviewed own source/compiled patch differs')
    image = ELFFile(io.BytesIO(elf.read_bytes()))
    check(image.elfclass == 32 and image.little_endian and
          image['e_machine'] == 'EM_ARM' and image['e_entry'] == ADDRESS, 'patch ELF architecture/entry')
    allocated = [section for section in image.iter_sections()
                 if section['sh_size'] and section['sh_flags'] & 2]
    check(len(allocated) == 1 and allocated[0].name == '.text' and
          allocated[0]['sh_addr'] == ADDRESS and allocated[0]['sh_flags'] == 6 and
          allocated[0].data() == patch, 'patch must contain only the exact RX extent')
    check(not any(section['sh_size'] and section['sh_type'] in ('SHT_REL', 'SHT_RELA')
                  for section in image.iter_sections()), 'patch contains relocations')
    symbols = image.get_section_by_name('.symtab').get_symbol_by_name('pn_ecc_register_loop')
    check(len(symbols) == 1 and symbols[0]['st_value'] == ADDRESS and
          symbols[0]['st_size'] == 104 and symbols[0]['st_info']['type'] == 'STT_FUNC',
          'patch ARM entry/size')
    return patch


def derive(source, source_blob, record, patch, file_name):
    expected = copy.deepcopy(source)
    blob = bytearray(source_blob)
    page = next(row for row in expected['pages'] if row['va'] == PAGE)
    at = page['offset'] + ADDRESS - PAGE
    check(sha(blob[at:at + SIZE]) == GUARDS[1][3], 'loop beforeimage')
    blob[at:at + SIZE] = patch
    page['kind'] = KIND
    page['sha256'] = sha(blob[page['offset']:page['offset'] + 4096])
    expected['image'] = dict(file=file_name, bytes=len(blob), sha256=sha(blob))
    expected[FIELD] = record
    return expected, bytes(blob)


def verify_derived(capsule, blob):
    record = capsule[FIELD]
    keys = {'schema', 'source_capsule', 'source_image', 'original_verification', 'guards',
            'source', 'binary', 'elf', 'component_evidence', 'compiled_tools', 'commands',
            'extent', 'page', 'physical_execution_allowed', 'whole_system_qualified'}
    check(isinstance(record, dict) and set(record) == keys and record['schema'] == SCHEMA,
          'transform schema/fields')
    source_path = checked_pin(record['source_capsule'])
    source, original, proof, guards = checked_original(source_path)
    check(record['source_image'] == pin(image_path(source_path, source)) and
          record['original_verification'] == proof and record['guards'] == guards,
          'original full-verifier provenance differs')
    patch = checked_patch(record['source'], record['binary'], record['elf'])
    check(checked_component(checked_pin(record['component_evidence'])) == record['component_evidence'],
          'component evidence identity')
    check(set(record['compiled_tools']) == {'assembler', 'linker', 'objcopy'}, 'compiler tool set')
    for tool in record['compiled_tools'].values():
        checked_pin(tool)
    expected_commands = commands(record['compiled_tools'], Path(record['source']['path']).parent)
    check(record['commands'] == expected_commands, 'compile command provenance')
    check(record['extent'] == dict(address=ADDRESS, bytes=SIZE,
                                  before_sha256=GUARDS[1][3], after_sha256=PATCH_SHA) and
          record['page'] == dict(va=PAGE, bytes=4096, permissions='rx',
                                before_sha256=PAGE_BEFORE_SHA, kind=KIND) and
          record['physical_execution_allowed'] is False and record['whole_system_qualified'] is False,
          'transform scope differs')
    check(capsule['image']['file'] == 'pages.bin', 'derived image file name')
    expected, expected_blob = derive(source, original, record, patch, 'pages.bin')
    check(capsule == expected and blob == expected_blob,
          'derived capsule has an additional metadata, page, permission or byte change')
    return record


def verify_capsule(capsule, blob, *, bound=False, runtime=None):
    """Validate only this explicit extension; legacy capsules keep old gates."""
    marked = [row for row in capsule['pages'] if row.get('kind', '').startswith('transformed-')]
    if FIELD not in capsule:
        check(not marked, 'transformed page lacks explicit provenance')
        if any(row['va'] == PAGE for row in capsule['pages']):
            check(sha(capsule_read(capsule, blob, ADDRESS, SIZE)) == GUARDS[1][3],
                  'changed ECC loop lacks explicit provenance')
        return None
    check(len(marked) == 1 and marked[0]['va'] == PAGE and marked[0]['kind'] == KIND,
          'only one explicitly marked ECC page is allowed')
    if not bound:
        return verify_derived(capsule, blob)
    check(runtime is not None, 'gateway validation requires runtime symbols')
    binding = capsule.get('gateway_binding')
    check(isinstance(binding, dict) and set(binding) ==
          {'source_capsule', 'source_image', 'gateway_elf', 'request', 'payload', 'patches'},
          'gateway binding fields')
    source_path = checked_pin(binding['source_capsule'])
    source = read_json(source_path)
    check(FIELD in source and 'gateway_binding' not in source, 'gateway must bind the unbound derived capsule')
    source_image = image_path(source_path, source)
    initial = source_image.read_bytes()
    record = verify_derived(source, initial)
    check(binding['source_image'] == pin(source_image), 'gateway source image')
    checked_pin(binding['gateway_elf'])
    check(binding['source_capsule'] == runtime['capsule'] and
          binding['source_image'] == runtime['capsule_image'] and
          binding['gateway_elf'] == runtime['elf'], 'runtime/source/gateway pins differ')
    request, payload = (runtime['symbols'][key] for key in ('pnsg_request', 'pnsg_payload'))
    check(binding['request'] == request and binding['payload'] == payload, 'gateway addresses differ')
    expected = copy.deepcopy(source)
    expected_blob = bytearray(initial)
    patches = []
    for name, offset, value in (('request_ptr', 48, request), ('payload_ptr', 52, payload)):
        address = source['configuration'] + offset
        row = next(row for row in source['pages'] if row['va'] == address & ~4095)
        check(row['permissions'] in ('r', 'rx') and (address & 4095) <= 4092 and row['va'] != PAGE,
              'gateway patch must remain inside its original read-only configuration page')
        at = row['offset'] + (address & 4095)
        before = bytes(expected_blob[at:at + 4])
        after = struct.pack('<I', value)
        expected_blob[at:at + 4] = after
        patches.append(dict(field=name, address=address, before=before.hex(), after=after.hex()))
    check(binding['patches'] == patches, 'gateway has extra or different configuration writes')
    check(runtime['configuration_patches'] == patches, 'runtime configuration write list differs')
    for row in expected['pages']:
        row['source_sha256'] = row['sha256']
        row['sha256'] = sha(expected_blob[row['offset']:row['offset'] + 4096])
    expected['image'] = dict(file='resident-bound-pages.bin', bytes=len(expected_blob), sha256=sha(expected_blob))
    expected['gateway_binding'] = binding
    check(capsule == expected and blob == expected_blob,
          'bound derived capsule differs outside the two original gateway fields')
    check(len(runtime['physical_pages']) == len(expected['pages']) and all(
          all(row[key] == page[key] for key in
              ('va', 'bytes', 'permissions', 'kind', 'sha256', 'source_sha256'))
          for row, page in zip(runtime['physical_pages'], expected['pages'])),
          'runtime page labels or source identities differ from the derived capsule')
    return record


def commands(tools, output):
    return [
        [tools['assembler']['path'], '-mcpu=arm926ej-s', str(output / 'loop.S'), '-o', str(output / 'loop.o')],
        [tools['linker']['path'], '--build-id=none', '-Ttext=0x1036f8e8', '--entry=pn_ecc_register_loop',
         str(output / 'loop.o'), '-o', str(output / 'loop.elf')],
        [tools['objcopy']['path'], '-O', 'binary', '-j', '.text', str(output / 'loop.elf'), str(output / 'loop.bin')],
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-capsule', required=True, type=Path)
    parser.add_argument('--component-evidence', required=True, type=Path)
    parser.add_argument('--compiler-prefix', required=True)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    original, blob, proof, guards = checked_original(args.source_capsule)
    component = checked_component(args.component_evidence)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    (output / 'loop.S').write_bytes((ROOT / 'src/resident/cm31_ecc_register_loop.S').read_bytes())
    tools = {name: pin(Path(args.compiler_prefix + suffix))
             for name, suffix in (('assembler', 'as'), ('linker', 'ld'), ('objcopy', 'objcopy'))}
    compile_commands = commands(tools, output)
    with (output / 'build.log').open('w') as log:
        for command in compile_commands:
            subprocess.run(command, check=True, text=True, stdout=log, stderr=subprocess.STDOUT)
    patch = checked_patch(*(pin(output / name) for name in ('loop.S', 'loop.bin', 'loop.elf')))
    record = dict(schema=SCHEMA, source_capsule=pin(args.source_capsule),
        source_image=pin(image_path(args.source_capsule.resolve(), original)),
        original_verification=proof, guards=guards, source=pin(output / 'loop.S'),
        binary=pin(output / 'loop.bin'), elf=pin(output / 'loop.elf'),
        component_evidence=component, compiled_tools=tools, commands=compile_commands,
        extent=dict(address=ADDRESS, bytes=SIZE, before_sha256=GUARDS[1][3], after_sha256=PATCH_SHA),
        page=dict(va=PAGE, bytes=4096, permissions='rx', before_sha256=PAGE_BEFORE_SHA, kind=KIND),
        physical_execution_allowed=False, whole_system_qualified=False)
    derived, result = derive(original, blob, record, patch, 'pages.bin')
    verify_derived(derived, result)
    (output / 'pages.bin').write_bytes(result)
    destination = output / 'capsule.json'
    destination.write_text(json.dumps(derived, indent=2) + '\n')
    print(json.dumps(dict(capsule=pin(destination), only_extent=[ADDRESS, ADDRESS + SIZE],
                         page_count=len(derived['pages']), physical_execution_allowed=False)))


if __name__ == '__main__':
    main()
