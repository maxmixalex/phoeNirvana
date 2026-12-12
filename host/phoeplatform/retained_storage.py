"""Reuse the exact r11f initial disk without claiming a new seed generation.

This is a narrowly pinned restoration path for the unchanged 16 MiB resource
disk. New disks and earlier seed/binding schemas retain their full admission
checks. The old successful ordinary boot is evidence only for these old bytes;
every rebuilt candidate still needs its own ordinary execution qualification.
"""
import hashlib
import json
from pathlib import Path
import sys
from .storage import ROOT, PYTHON_SAMPLES_OFF8192, checked, pin, require

SCHEMA='si34-offline-retained-storage-binding/1'
F_HOME_INDEX_SHA256='fbc280ee6f4eada9486acdf583f4b1b1b0bccb3a2610ffeee02c00aecc5b2934'

def read(record):
    return json.loads(checked(record).read_text())

def verify_retained(record):
    require(set(record)=={'schema','storage','inputs','basis','model_execution_authorized',
                         'physical_launch_allowed','seed_generation_reverified'} and
            record['schema']==SCHEMA and record['model_execution_authorized'] is False and
            record['physical_launch_allowed'] is False and record['seed_generation_reverified'] is False,
            'unsupported retained storage binding')
    require(record['storage']==PYTHON_SAMPLES_OFF8192,'retained binding only supports the exact r11f 16 MiB disk')
    basis=record['basis']
    require(set(basis)=={'first_home_index','original_binding'} and
            basis['first_home_index']['sha256']==F_HOME_INDEX_SHA256,
            'retained binding needs the immutable r11f first-Home index')
    index=read(basis['first_home_index'])
    require(index['schema']=='phoe-si34-r11f-first-home-increment/1' and
            index['physical_execution'] is False and index['SI5']=='NO-GO',
            'retained baseline scope differs')
    candidate=read(index['candidate']);artifacts=candidate['artifacts']
    endpoint=read(index['accepted_endpoint']);profile=read(index['actual_runtime_profile'])
    require(endpoint['clean'] is True and endpoint['inputs_unchanged'] is True and
            endpoint['returncode']==0 and profile['runtime']==artifacts['runtime'],
            'retained baseline was not an unchanged ordinary endpoint')
    require(basis['original_binding']==artifacts['binding'],'retained disk is not the candidate disk')
    original=read(basis['original_binding'])
    require(original['schema']=='si34-offline-seeded-storage-binding/1' and
            original['inputs']==record['inputs'] and original['storage']==record['storage'] and
            original['model_execution_authorized'] is False and original['physical_launch_allowed'] is False,
            'retained original binding changed')
    runtime=read(artifacts['runtime']);resident=read(artifacts['resident']);capsule=read(artifacts['capsule'])
    require(candidate['storage_identity']==runtime['storage_identity']==resident['storage_identity']==
            capsule['storage_identity']==record['storage'] and
            runtime['storage_binding']==resident['storage_binding']==capsule['storage_binding']==basis['original_binding'],
            'baseline resident/runtime/capsule storage pairing differs')
    require(runtime['model_image']==artifacts['runtime_image'] and
            runtime['capsule']==artifacts['capsule'] and capsule['build_receipt']==artifacts['resident'],
            'retained baseline initial image pairing differs')
    checked(artifacts['runtime_image'])
    sys.path.insert(0,str(ROOT/'tools'))
    from publish_si3_resident_physical import checked_basis,PinnedResolver
    checked_basis(checked(artifacts['capsule']),resident,PinnedResolver())
    require(set(record['inputs'])=={'container','resource_profile','logical_volume','seed_application'},
            'retained input set differs')
    paths={name:checked(value) for name,value in record['inputs'].items()}
    storage=record['storage'];resource=read(record['inputs']['resource_profile'])
    application=read(record['inputs']['seed_application'])
    require(record['inputs']['container']==artifacts['initial_container'] and
            record['inputs']['container']['sha256']==storage['initial_container_sha256'] and
            record['inputs']['container']['bytes']==storage['file_bytes'] and
            resource['profile']==storage['profile'] and resource['contract_sha256']==storage['resource_contract_sha256'] and
            application['logical_volume']==record['inputs']['logical_volume'] and
            application['resource_profile']==record['inputs']['resource_profile'] and application['passed'] is True,
            'retained resource or logical identity differs')
    from si34_manage import inspect
    from phoedisk import VirtualDisk
    inspection=inspect(paths['container'],storage['uuid'])['verification'];native=inspection['native_strict']
    require(inspection['strict_recovery_performed_on_private_copy'] is True and
            inspection['replay_changes_captured_bytes'] is False and native['result']==0 and
            native['format']==3 and native['uuid']==storage['uuid'] and native['sectors']==storage['sectors'] and
            native['file_bytes']==storage['file_bytes'],
            'retained container has invalid descriptors, identity, geometry, or pending journal effects')
    digest=hashlib.sha256()
    with VirtualDisk(paths['logical_volume'],readonly=True,sectors=storage['sectors']) as disk:
        state=disk.state();require(state==application['final_state'],'retained logical state differs')
        with paths['container'].open('rb') as stream:
            header=stream.read(2048);stream.seek(22528)
            for lba in range(0,storage['sectors'],4):
                block=disk.read(lba,min(4,storage['sectors']-lba));digest.update(block)
                require(stream.read(len(block))==block,'retained logical sectors differ from the container')
            require(not stream.read(1),'retained container has trailing bytes')
        require(disk.state()==state,'retained logical volume changed during validation')
    require(digest.hexdigest()==storage['logical_sha256'] and
            inspection['logical_data']==dict(bytes=storage['sectors']*2048,sha256=storage['logical_sha256']),
            'retained logical digest differs')
    for value in record['inputs'].values():checked(value)
    for value in basis.values():checked(value)
    return dict(storage=storage,header_sha256=hashlib.sha256(header).hexdigest(),logical_state=state,
                retained_baseline=basis,seed_generation_reverified=False,
                candidate_execution_qualification_inherited=False)

def create(first_home_index,original_binding):
    original=read(pin(original_binding))
    record=dict(schema=SCHEMA,storage=original['storage'],inputs=original['inputs'],
                basis=dict(first_home_index=pin(first_home_index),original_binding=pin(original_binding)),
                model_execution_authorized=False,physical_launch_allowed=False,seed_generation_reverified=False)
    verify_retained(record)
    return record
