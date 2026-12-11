#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read Nest receipts from the separately admitted PN0506 ADC endpoint.

No model execution, state translation, native call or freshness authorization.
The existing PN0306 entry point is never used to admit an ADC snapshot.
"""
import argparse
import hashlib
import json
from pathlib import Path

ADC_READER_SHA = '3b852afd3d639a0e8bfc20168bf9ec042fcee0ab50b244de124907461bab9623'
DECODER_SHA = 'e32970ced5de4ce0274142d77aab2616fbb1fe9a0ea5b534ba23a4eef3c5094b'
RAM_BYTES = 32 << 20


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(path):
    path = Path(path)
    with path.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    return dict(path=str(path.resolve()), bytes=path.stat().st_size, sha256=digest)


def checked(row):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}, 'exact input pin required')
    require(pin(row['path']) == row, 'changed input: ' + row['path'])
    return Path(row['path'])


def validate_provenance(ram, provenance, reader):
    require(reader['sha256'] == ADC_READER_SHA and provenance['reader'] == reader,
            'frozen actual ADC reader required')
    require(provenance['schema'] == 'si34-pn0506-endpoint-read/1' and
            provenance['source_schema_verified'] == 'si34-cm-adc-segment/1',
            'PN0506 ADC provenance required; PN0306 is not convertible')
    for field in ('source_result_not_transformed', 'input_files_unchanged',
                  'every_cumulative_dirty_block_compared_to_snapshot_and_NAND',
                  'full_CPU_NZCV_CP15_verified', 'complete_original_device_tail',
                  'gzip_trailer_verified'):
        require(provenance[field] is True, 'incomplete ADC verification: ' + field)
    for field in ('guest_execution', 'guest_memory_modified', 'physical_execution',
                  'execution_resume_permitted', 'whole_system_qualified'):
        require(provenance[field] is False, 'unexpected ADC observer authority: ' + field)
    require(len(ram) == RAM_BYTES and provenance['RAM_bytes'] == RAM_BYTES and
            provenance['SRAM_bytes'] == 0x20000 and
            hashlib.sha256(ram).hexdigest() == provenance['state']['RAM_SHA256'],
            'actual bounded ADC RAM differs')


def paired_parent_identity(child, parent):
    require(parent['schema'] == 'si34-cm-adc-segment/1' and parent['clean'] is True,
            'actual clean ADC parent required')
    require(child['inputs']['snapshot'] == parent['paired_state']['snapshot'] and
            child['inputs']['nand'] == parent['paired_state']['media'],
            'ADC parent snapshot/media pairing differs')
    for role in ('binary', 'boot1', 'fixed_time', 'model_build'):
        require(child['inputs'][role] == parent['inputs'][role], 'ADC parent identity differs: ' + role)


def observe(run_path, runtime_path):
    here = Path(__file__).resolve().parent
    reader = pin(here/'read_si34_cm_adc_endpoint.py')
    decoder = pin(here/'observe_si34_nest_endpoint_v3.py')
    require(reader['sha256'] == ADC_READER_SHA and decoder['sha256'] == DECODER_SHA,
            'reviewed reader/receipt decoder source changed')
    from read_si34_cm_adc_endpoint import read_endpoint, gate
    from observe_si34_nest_endpoint_v3 import inspect_memory
    initial = [pin(run_path), pin(runtime_path), reader, decoder]
    ram, unused_sram, provenance = read_endpoint(run_path)
    validate_provenance(ram, provenance, reader)
    run = json.loads(checked(provenance['result']).read_text())
    plan = json.loads(checked(run['plan']).read_text())
    require(run['plan'] == provenance['original_plan'], 'actual ADC plan differs')
    parent_evidence = None
    if not plan['cold_boot1']:
        parent_pin = run['inputs']['parent']
        parent = json.loads(checked(parent_pin).read_text())
        paired_parent_identity(run, parent)
        parent_plan = json.loads(checked(parent['plan']).read_text())
        gate(parent, parent_plan)
        checked(parent['paired_state']['snapshot'])
        parent_evidence = dict(result=parent_pin, plan=parent['plan'],
            snapshot=parent['paired_state']['snapshot'], paired_identity_verified=True,
            original_runner_admission_metadata_revalidated=True,
            snapshot_bytes_revalidated=True, ancestor_media_bytes_revalidated=False)
    result = inspect_memory(ram, runtime_path)
    require(initial == [pin(run_path), pin(runtime_path), pin(reader['path']), pin(decoder['path'])],
            'observer input changed')
    result.update(schema='si34-nest-ADC-endpoint-observation/1', endpoint=provenance['result'],
        strict_ADC_provenance=provenance, parent_evidence=parent_evidence,
        receipt_decoder=decoder, tool=pin(__file__),
        guest_execution=False, guest_memory_modified=False, physical_execution=False,
        snapshot_translation=False, whole_system_qualified=False,
        current_power_authorization=False,
        note='Last-call receipts only. Fresh low-power refusal requires a new actual native poll and the ordinary UI/lease outcome; VBUS is not an override.')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('run', 'runtime', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    result = observe(args.run, args.runtime)
    with args.output.open('x') as f:
        json.dump(result, f, indent=2)
        f.write('\n')
    print(json.dumps(dict(output=pin(args.output), power=result['power'],
                          last_transfer=result['last_transfer'])))


if __name__ == '__main__':
    main()
