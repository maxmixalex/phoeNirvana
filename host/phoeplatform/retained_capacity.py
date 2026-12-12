"""Reuse four immutable native-created disks without rerunning their creation.

The archived source97 family binds exact original ARM create/reopen/seed
receipts and disk bytes. This restoration route verifies those retained
receipts, the complete current container and its logical sectors. It does not
reverify the historical source-generation closure or grant ordinary launch or
hardware qualification. The existing seed-generation validators are unchanged.
"""
import hashlib
import json
from pathlib import Path
import sys

from .storage import ROOT, FIXED_SECTORS, checked, pin, require

SCHEMA = 'si34-offline-retained-capacity-binding/1'
FAMILY_SHA = 'de200e1ec57da0f28aec1afaa9a1413dce94a31128ca470be837c8e07ee1cf57'


def read(record):
    return json.loads(checked(record).read_text())


def verify_retained_capacity(record):
    require(set(record) == {'schema', 'storage', 'inputs', 'basis',
            'model_execution_authorized', 'physical_launch_allowed',
            'seed_generation_reverified'} and record['schema'] == SCHEMA and
            record['model_execution_authorized'] is False and
            record['physical_launch_allowed'] is False and
            record['seed_generation_reverified'] is False,
            'unsupported retained capacity binding')
    basis = record['basis']
    require(set(basis) == {'native_family', 'original_binding'} and
            basis['native_family']['sha256'] == FAMILY_SHA,
            'exact immutable four-capacity native family required')
    family = read(basis['native_family'])
    require(family['schema'] == 'si34-v5-four-capacity-native-family/1' and
            family['passed'] is True and
            [m['storage']['sectors'] for m in family['members']] == list(FIXED_SECTORS) and
            len({m['storage']['uuid'] for m in family['members']}) == 4,
            'retained native family differs')
    matches = [m for m in family['members']
               if m['seeded_binding'] == basis['original_binding']]
    require(len(matches) == 1, 'binding is not one exact retained family member')
    member = matches[0]
    original = read(basis['original_binding'])
    require(original['schema'] == 'si34-offline-seeded-storage-binding/1' and
            original['storage'] == member['storage'] == record['storage'] and
            original['inputs'] == record['inputs'] and
            original['model_execution_authorized'] is False and
            original['physical_launch_allowed'] is False,
            'retained capacity identity differs')
    inputs = record['inputs']
    require(set(inputs) == {'container', 'resource_profile', 'logical_volume',
                           'seed_application'} and
            inputs['container'] == member['container'] and
            inputs['logical_volume'] == member['logical_volume'] and
            inputs['seed_application'] == member['seed_application'] and
            inputs['resource_profile'] == family['resource_profile'],
            'retained input pairing differs')
    paths = {name: checked(value) for name, value in inputs.items()}
    native = read(member['native_proof'])
    application = read(inputs['seed_application'])
    resource = read(inputs['resource_profile'])
    storage = record['storage']
    require(native['passed'] is True and native['complete_file_readback'] is True and
            native['readonly_reopen_volume_unchanged'] is True and
            native['original_inputs_unchanged'] is True and
            native['physical_execution'] is False and
            application['passed'] is True and application['physical_execution'] is False and
            application['original_inputs_unchanged'] is True and
            application['logical_volume'] == inputs['logical_volume'] and
            application['resource_profile'] == inputs['resource_profile'] and
            resource['contract_sha256'] == family['resource_contract_sha256'] ==
                storage['resource_contract_sha256'],
            'retained native resource receipts differ')
    require([p['phase'] for p in member['phases']] ==
            ['native-create', 'native-readonly', 'seed-import', 'seed-readonly'],
            'four retained native phases required')
    for phase in member['phases']:
        result = read(phase['result'])
        require(result['pass'] is True and result['raw_unchanged'] is True and
                result['model_only'] is True and result['no_physical_base'] is True and
                result['fresh_ARM_instance'] is True and result['transport_failures'] == 0 and
                phase['all7_fullbytes_pass'] is True and
                result['generation_before'] == phase['generation_before'] and
                result['generation_after'] == phase['generation_after'],
                'retained native phase incomplete')
        if phase['readonly']:
            require(result['generation_before'] == result['generation_after'] and
                    result['media_before'] == result['media_after'] and
                    phase['media_unchanged'] is True,
                    'retained readonly phase modified its volume')
        if phase['phase'].startswith('seed-'):
            require(result['normal_close_complete'] is True,
                    'retained seed did not close its native handles')
    sys.path.insert(0, str(ROOT / 'tools'))
    from si34_manage import inspect
    from phoedisk import VirtualDisk
    inspection = inspect(paths['container'], storage['uuid'])['verification']
    strict = inspection['native_strict']
    require(inspection['strict_recovery_performed_on_private_copy'] is True and
            inspection['replay_changes_captured_bytes'] is False and
            strict['result'] == 0 and strict['format'] == 3 and
            strict['uuid'] == storage['uuid'] and strict['sectors'] == storage['sectors'] and
            strict['file_bytes'] == storage['file_bytes'] and
            inputs['container']['sha256'] == storage['initial_container_sha256'],
            'retained capacity container is not an exact clean initial disk')
    digest = hashlib.sha256()
    with VirtualDisk(paths['logical_volume'], readonly=True, sectors=storage['sectors']) as disk:
        state = disk.state()
        require(state == application['final_state'], 'retained final logical state differs')
        with paths['container'].open('rb') as stream:
            header = stream.read(2048)
            stream.seek(22528)
            for lba in range(0, storage['sectors'], 4):
                block = disk.read(lba, min(4, storage['sectors'] - lba))
                digest.update(block)
                require(stream.read(len(block)) == block, 'retained logical sectors differ')
            require(not stream.read(1), 'trailing retained container bytes')
        require(disk.state() == state, 'retained logical volume changed')
    require(digest.hexdigest() == storage['logical_sha256'] and
            inspection['logical_data'] == dict(bytes=storage['sectors'] * 2048,
                                               sha256=storage['logical_sha256']),
            'retained logical digest differs')
    for value in [*inputs.values(), *basis.values()]:
        checked(value)
    return dict(storage=storage, header_sha256=hashlib.sha256(header).hexdigest(),
                logical_state=state, retained_native_family=basis,
                seed_generation_reverified=False,
                candidate_execution_qualification_inherited=False)


def create(native_family, original_binding):
    original = read(pin(original_binding))
    record = dict(schema=SCHEMA, storage=original['storage'], inputs=original['inputs'],
                  basis=dict(native_family=pin(native_family),
                             original_binding=pin(original_binding)),
                  model_execution_authorized=False, physical_launch_allowed=False,
                  seed_generation_reverified=False)
    verify_retained_capacity(record)
    return record
