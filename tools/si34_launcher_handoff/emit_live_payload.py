#!/usr/bin/env python3
"""Emit a separately bound PNCZ from an audited offline physical runtime.

The frozen refusing-r2 emitter is unchanged. This tool creates host artifacts
only; a new payload has no inherited ordinary-launch or application acceptance.
The only normalized image bytes are the legacy 32-byte per-attempt binding.
"""
import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import struct
import sys
import time
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import (ROOT, check, read_json, pinned, file_pin,
    normalized_chunks, normalized_identity, compressed_module, verify_payload,
    verify_runtime, verify_source_admission, INPUT_BASE, INPUT_END)
from phoeplatform.storage import LEGACY_TUPLE,STANDARD_TUPLE,CM_POWER_TUPLES,CM_NEST_TUPLES,runtime_binding


def inspect_source(audit_path):
    audit_pin = file_pin(audit_path)
    code_pins = [file_pin(p) for p in (Path(__file__),
        ROOT / 'tools/si34_launcher_manifest.py', ROOT / 'tools/build_si3_runtime.py',
        ROOT / 'host/phoeplatform/__init__.py', ROOT / 'host/phoeplatform/storage.py',
        ROOT / 'legacy/CM24/source/boot/tools/compressed_payload.py')]
    audit = read_json(audit_path)
    check(audit['schema'] == 'si34-launcher-offline-manifest/2' and
          audit['offline_audit_completed'] is True and
          audit['offline_candidate_build_allowed'] is True and
          audit['model_execution_authorized'] is False and
          audit['physical_launch_allowed'] is False and
          audit['launcher_package_ready'] is False,
          'requires the explicit offline physical candidate audit')
    platform = verify_source_admission(audit)
    check(platform['qualified_tuple_id'] in (LEGACY_TUPLE,STANDARD_TUPLE,*CM_POWER_TUPLES,*CM_NEST_TUPLES) and
          platform['storage_backend'] == 'original-physical' and
          platform['model_execution_authorized'] is False,
          'unsupported source tuple or execution scope')
    admitted_pins = [audit_pin, audit['source_request'], platform['catalog'],
        *platform['input_files'].values(), *platform['evidence_files']]
    runtime_path = pinned(audit['runtime'], 1024 * 1024)
    runtime = read_json(runtime_path)
    check(runtime['stock_raw'] == platform['input_files']['cm24_raw'] and
          runtime['captured_raw'] == platform['input_files']['cm24_captured_raw'],
          'runtime source bytes differ from verified source tuple')
    layout = platform['layout']
    check(runtime['reserved_start'] == layout['resident_start'] and
          runtime['reserved_end'] == layout['resident_end'] and
          runtime['resident_reservation_kib'] * 1024 == layout['resident_reservation_bytes'],
          'runtime reservation differs from exact offline tuple')
    source = pinned(audit['initial_image'], 24 * 1024 * 1024)
    check(file_pin(source) == runtime['model_image'], 'audit and runtime images differ')
    capsule_path = pinned(runtime['bound_capsule'], 1024 * 1024)
    check(file_pin(capsule_path) == audit['bound_capsule'], 'capsule binding differs')
    capsule = read_json(capsule_path)
    check(capsule['source_sha256'] == platform['input_files']['stock31_raw']['sha256'],
          'resident original OS identity differs')
    blob = pinned(runtime['bound_capsule_image'], 2 * 1024 * 1024)
    elf = pinned(capsule['initial_elf'], 1024 * 1024)
    integrity = verify_runtime(runtime, capsule, source.read_bytes(), blob.read_bytes(),
                               storage=runtime_binding(platform,runtime))
    check(integrity == audit['integrity'], 'actual initial bytes or private tables changed')
    expected = normalized_identity(source, True)
    check(all(expected[k] == audit['proposed_zero_binding_image'][k]
              for k in ('bytes', 'sha256', 'crc32', 'modification')),
          'normalized stream differs from audit')
    check(expected['compression_count_only']['fits'], 'compressed runtime exceeds SRAM input layout')
    check(file_pin(source) == audit['initial_image'] and
          file_pin(runtime_path) == audit['runtime'] and
          file_pin(capsule_path) == audit['bound_capsule'] and
          file_pin(blob) == runtime['bound_capsule_image'] and
          file_pin(elf) == capsule['initial_elf'], 'input changed during byte audit or compression measurement')
    before = [*admitted_pins, *code_pins, audit['runtime'], audit['initial_image'],
        audit['bound_capsule'], runtime['bound_capsule_image'], capsule['initial_elf']]
    check(all(file_pin(Path(row['path'])) == row for row in before),
          'source admission, evidence or validator changed during initial inspection')
    return source, expected, integrity, before


def emit(source, expected, output):
    count = expected['compression_count_only']
    header = bytes.fromhex(count['paired_header_hex'])
    check(len(header) == 128 and count['complete_PNCZ_bytes'] < INPUT_END - INPUT_BASE,
          'header or compressed input bounds')
    encoder = lzma.LZMACompressor(format=lzma.FORMAT_ALONE, filters=[compressed_module().FILTER])
    prefix = bytearray()
    raw_hash, packed_hash = hashlib.sha256(), hashlib.sha256()
    raw_bytes = packed_bytes = raw_crc = packed_crc = 0
    with output.open('xb') as out:
        check(out.write(header) == len(header), 'short header write')

        def write_packed(data):
            nonlocal packed_bytes, packed_crc
            if len(prefix) < 13:
                n = min(13 - len(prefix), len(data))
                prefix.extend(data[:n]); data = data[n:]
                if len(prefix) < 13:
                    return
                data = bytes(prefix[:5]) + struct.pack('<Q', expected['bytes']) + data
            packed_bytes += len(data)
            check(packed_bytes + 128 < INPUT_END - INPUT_BASE, 'compressed stream exceeds input range')
            check(out.write(data) == len(data), 'short compressed write')
            packed_hash.update(data); packed_crc = zlib.crc32(data, packed_crc)

        for block in normalized_chunks(source):
            raw_bytes += len(block); raw_hash.update(block); raw_crc = zlib.crc32(block, raw_crc)
            write_packed(encoder.compress(block))
        write_packed(encoder.flush())
        out.flush(); os.fsync(out.fileno())
    check((raw_bytes, raw_hash.hexdigest(), raw_crc) ==
          (expected['bytes'], expected['sha256'], expected['crc32']), 'normalized source changed')
    check((packed_bytes, packed_hash.hexdigest(), packed_crc) ==
          (count['stream_bytes'], count['packed_sha256'], count['packed_crc32']),
          'stream differs from independently measured header')
    return verify_payload(output, expected)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--audit', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--receipt', type=Path, required=True)
    a = p.parse_args()
    a.output = a.output.absolute(); a.receipt = a.receipt.absolute()
    check(a.output != a.receipt and not a.output.exists() and not a.receipt.exists(),
          'output or receipt already exists/conflicts')
    started = time.monotonic()
    source, expected, integrity, before = inspect_source(a.audit.absolute())
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.receipt.parent.mkdir(parents=True, exist_ok=True)
    temporary = a.output.with_name(a.output.name + '.partial')
    check(not temporary.exists(), 'previous incomplete artifact exists')
    verification = emit(source, expected, temporary)
    check(all(file_pin(Path(row['path'])) == row for row in before), 'input or source code changed')
    os.link(temporary, a.output)  # Exclusive publication; never replace an existing payload.
    temporary.unlink()
    directory = os.open(a.output.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    verification['payload'] = file_pin(a.output)
    receipt = dict(schema='si34-live-offline-physical-PNCZ/1', audit=file_pin(a.audit.absolute()),
        source=file_pin(source), input_and_source_pins=before, source_unchanged=True,
        payload=file_pin(a.output), normalized_image=expected, verified_initial_runtime=integrity,
        independent_host_decoder=verification, seconds=time.monotonic() - started,
        intermediate_raw_file_created=False, original_model_image_changed=False,
        ordinary_PRG_execution=False, SRAM_ARM_decode_executed=False,
        existing_launcher_or_application_acceptance_inherited=False,
        stock_filesystem_handoff_qualified=False, complete_system_acceptance=False,
        physical_launch_allowed=False, frozen_refusing_r2_emitter_changed=False)
    with a.receipt.open('x') as stream:
        stream.write(json.dumps(receipt, indent=2) + '\n')
        stream.flush(); os.fsync(stream.fileno())
    print(json.dumps(dict(payload=receipt['payload'], receipt=file_pin(a.receipt),
        source_sha256=receipt['source']['sha256'], normalized_sha256=expected['sha256'],
        seconds=receipt['seconds'], physical_launch_allowed=False)))


if __name__ == '__main__':
    main()
