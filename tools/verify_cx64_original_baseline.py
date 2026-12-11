#!/usr/bin/env python3
"""Observe the exact saved CX3.1/64MiB PN0005 endpoint without guest execution.

This does not convert a snapshot, prepare a run, or register an SI34 platform.
The archived source and binary, snapshot, factory media and Boot1 are mandatory.
"""
import argparse
import gzip
import hashlib
import json
import struct
import subprocess
from pathlib import Path

BASE_MANIFEST_SHA = '58fc371f2a04e6a8e4ce918194236fb1a3a04cfa0c54ccb56a8e36c46a7c7975'
SOURCE_MANIFEST_SHA = '3f03ba468e507038862a0c9765ce5ef8000d6ef5954eb98c0d1ab132c7fd48f2'
BOOT1_SHA = '0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80'
MODEL_SHA = '54e0bedbd33b3dc260665d741c42a04ec6f102bd2f0c3b8591bf90d4896f07a2'
SOURCE_PREFIX = 'overlay/cx19-work/model-preparation/strict31-source/'
MODEL_REL = SOURCE_PREFIX + 'headless-usb-pmu-pl022-v2/phoe-harness'
CORE_REL = SOURCE_PREFIX + 'core-usb-pmu-pl022-v2/'
CORE_NAMES = ('emu.h', 'emu.cpp', 'flash.h', 'flash.cpp', 'cpu.h', 'cpu.cpp', 'mem.h', 'mem.c')
BOOT1_PATH = '/path/to/private-workspace/cx19-work/model-preparation/inputs/boot1.img'
FLASH_PATH = '/path/to/private-workspace/cx19-work/target-fresh-r1/cx31/factory-preinstall.bin'


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(path):
    path = Path(path).resolve(strict=True)
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(65536), b''):
            h.update(block)
    return {'path': str(path), 'bytes': path.stat().st_size, 'sha256': h.hexdigest()}


def checked(path, expected):
    actual = pin(path)
    require(all(actual[key] == value for key, value in expected.items()
                if key in ('bytes', 'sha256')), 'exact input differs: ' + str(path))
    return actual


def read_exact(stream, size):
    require(0 <= size <= 135168, 'unbounded retained snapshot read')
    data = stream.read(size)
    require(len(data) == size, 'truncated snapshot')
    return data


def header(stream):
    data = read_exact(stream, 1032)
    require(struct.unpack_from('<II', data) == (0xcafebee0, 0x504e0005),
            'only exact historical untagged PN0005 is supported')
    boot1 = data[8:520].split(b'\0', 1)[0].decode('ascii')
    flash = data[520:1032].split(b'\0', 1)[0].decode('ascii')
    require((boot1, flash) == (BOOT1_PATH, FLASH_PATH), 'original snapshot paths differ')
    return {'version': '0x504e0005', 'original_Boot1_path': boot1,
            'original_factory_NAND_path': flash, 'identity_tag_present': False}


def nand_layout(data):
    require(len(data) == 4232, 'NAND state structure size differs')
    require(struct.unpack_from('<BBHB3xI', data) == (0xec, 0xa1, 2112, 6, 65536),
            'NAND geometry differs')
    dirty = data[49:2097]
    require(all(x in (0, 1) for x in dirty) and not any(dirty[1024:]),
            'invalid modified-block map')
    return dirty


def observe(baseline_dir, source_dir, boot1):
    baseline_dir, source_dir = Path(baseline_dir), Path(source_dir)
    inputs = [checked(baseline_dir/'CHECKPOINT-MANIFEST.json', {'sha256': BASE_MANIFEST_SHA}),
              checked(source_dir/'CHECKPOINT-MANIFEST.json', {'sha256': SOURCE_MANIFEST_SHA}),
              checked(boot1, {'bytes': 524288, 'sha256': BOOT1_SHA})]
    manifest = json.loads(Path(inputs[0]['path']).read_text())
    source = json.loads(Path(inputs[1]['path']).read_text())
    require(manifest['endpoint']['model'] == 'cx' and manifest['endpoint']['ram_mib'] == 64,
            'endpoint identity differs')
    base_files = {x['path']: x for x in manifest['files']}
    source_files = {x['path']: x for x in source['files']}
    base_names = ('target/cx31/10-original-about.snp', 'target/cx31/factory-preinstall.bin',
                  'target/cx31/10-original-about.json', 'target/cx31/10-original-about.root-after.json',
                  'overlay/cx19-work/model-preparation/plans/cx31-10-original-about.json')
    for name in base_names:
        inputs.append(checked(baseline_dir/name, base_files[name]))
    for name in (MODEL_REL, *(CORE_REL+n for n in CORE_NAMES)):
        inputs.append(checked(source_dir/name, source_files[name]))
    model = source_dir/MODEL_REL
    require(pin(model)['sha256'] == MODEL_SHA, 'wrong historical execution model')
    summary = json.loads((baseline_dir/base_names[2]).read_text())
    after = json.loads((baseline_dir/base_names[3]).read_text())
    plan = json.loads((baseline_dir/base_names[4]).read_text())
    require(plan['argv'][0].endswith('/strict31-source/headless-usb-pmu-pl022-v2/phoe-harness'),
            'endpoint used a different model')
    require(after['returncode'] == 0 and after['inputs_unchanged'] and
            after['target_CPU_executed'] and not after['physical_verified'], 'historical run differs')
    require(summary['model'] == 'cx' and summary['product'] == 0x100 and
            summary['ram_mib'] == 64, 'historical summary identity differs')
    symbols = {}
    # nm reads an ELF. The historical model executable is never invoked.
    for row in subprocess.check_output(['nm', '-S', str(model)], text=True).splitlines():
        parts = row.split()
        if len(parts) == 4 and parts[-1] in ('nand', 'arm', 'cpu_events'):
            symbols[parts[-1]] = int(parts[1], 16)
    require(symbols == {'nand': 4232, 'arm': 204, 'cpu_events': 4}, 'model ELF sizes differ')
    with gzip.open(baseline_dir/base_names[0], 'rb') as stream, (baseline_dir/base_names[1]).open('rb') as factory:
        layout = header(stream)
        dirty = nand_layout(read_exact(stream, symbols['nand']))
        effective = hashlib.sha256()
        changed = []
        for block in range(1024):
            original = factory.read(0x21000)
            require(len(original) == 0x21000, 'truncated factory NAND')
            data = read_exact(stream, 0x21000) if dirty[block] else original
            effective.update(data)
            if dirty[block]:
                changed.append({'block': block, 'sha256': hashlib.sha256(data).hexdigest(),
                                'different_from_base': data != original})
        require(not factory.read(1), 'oversize factory NAND')
        cpu_offset = stream.tell()
        cpu = read_exact(stream, 204)
        cpu_events = struct.unpack('<I', read_exact(stream, 4))[0]
        ram_bytes = struct.unpack('<I', read_exact(stream, 4))[0]
        require(ram_bytes == 64 << 20, 'snapshot RAM is not 64 MiB')
        pc = struct.unpack_from('<I', cpu, 60)[0]
        require(pc == summary['pc'], 'snapshot PC differs from historical summary')
        memory = stream.tell()

        def physical(address, size):
            require(0x10000000 <= address < address+size <= 0x14000000 and size <= 65536,
                    'observation outside bounded CX64 RAM')
            stream.seek(memory+0x80000+address-0x10000000)
            return read_exact(stream, size)

        require(struct.unpack('<I', physical(0x10000020, 4))[0] == 0x102f0a10,
                'not the historical original CX3.1 signature')
        observations = []
        for role, address, size in (('signature', 0x10000000, 64),
                                   ('historical_manufacturer_reader', 0x10071658, 128),
                                   ('historical_ADC_active_word', 0x10ab85e8, 4)):
            data = physical(address, size)
            observations.append({'role': role, 'physical_address': hex(address), 'bytes': size,
                                 'sha256': hashlib.sha256(data).hexdigest(), 'hex': data.hex()})
        while stream.read(65536):
            require(stream.tell() <= 256 << 20, 'unbounded decompressed snapshot')
        require(stream.tell() >= memory+(65 << 20), 'truncated serialized memory')
        layout.update(decompressed_bytes=stream.tell(), cpu_offset=cpu_offset,
                      memory_blob_offset=memory, ram_bytes=ram_bytes, snapshot_pc=hex(pc),
                      cpu_events=cpu_events, PC_matches_historical_summary=True)
    for item in inputs:
        checked(item['path'], item)
    return {'schema': 'cx64-original31-baseline-observation/1', 'status': 'HOST_VERIFIED',
            'input_files': inputs, 'inputs_unchanged': True, 'actual_ELF_sizes': symbols,
            'snapshot': layout, 'modified_NAND_blocks': changed,
            'effective_endpoint_NAND_sha256': effective.hexdigest(),
            'factory_NAND_is_endpoint_disk': False, 'full_NAND_output_created': False,
            'firmware_observations': observations,
            'original31_RAM_signature': '0x102f0a10',
            'historical_summary': {k: summary[k] for k in ('model', 'product', 'ram_mib',
                'stop_reason', 'unsupported_accesses', 'halted_exception', 'machine_resets',
                'exception_counts', 'scheduler_phase')},
            'NAND_address_remainder_serialized': False, 'controller_state_inferred': False,
            'snapshot_modified': False, 'guest_instructions_executed': 0,
            'ABI_function_semantics_qualified': False, 'SI34_build_allowed': False,
            'SI34_model_execution_allowed': False, 'physical_execution_allowed': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-dir', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, required=True)
    parser.add_argument('--boot1', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(not args.output.exists(), 'output already exists')
    report = observe(args.baseline_dir, args.source_dir, args.boot1)
    report['observer'] = pin(Path(__file__))
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(json.dumps(pin(args.output)))


if __name__ == '__main__':
    main()
