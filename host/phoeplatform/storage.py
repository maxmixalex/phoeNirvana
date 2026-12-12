"""Explicit verified offline Standard fixtures; never a runtime permit."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
LEGACY_TUPLE = 'cm-cas-observed-si34-physical-1792-r1'
STANDARD_TUPLE = 'cm-cas-si34-standard8192-offline-r1'
CM_POWER_TUPLE = 'cm-cas-si34-standard8192-power1800-offline-r1'
CM_POWER_STACK_TUPLE = 'cm-cas-si34-standard8192-power1800-stack-offline-r2'
CM_POWER_IRQ_TUPLE = 'cm-cas-si34-standard8192-power1800-stack-irq-offline-r3'
CM_POWER_WAKE_TUPLE = 'cm-cas-si34-standard8192-power1800-stack-irq-wake-offline-r4'
CM_POWER_EVIDENCE = {
    CM_POWER_TUPLE: '20261209/modern-adapter-r2',
    CM_POWER_STACK_TUPLE: '20261209/modern-adapter-r3',
    CM_POWER_IRQ_TUPLE: '20261210/modern-adapter-r4',
    CM_POWER_WAKE_TUPLE: '20261210/source97-r5',
}
CM_POWER_TUPLES = tuple(CM_POWER_EVIDENCE)
CM_NEST_TUPLE = 'cm-cas-si34-standard8192-power1852-nest-offline-r1'
CM_NEST_PROTOCOL3_TUPLE = 'cm-cas-si34-standard8192-power1852-nest-protocol3-offline-r1'
CM_BROWSER_TUPLE = 'cm-cas-si34-standard8192-power1868-browser-offline-r1'
CM_NEST_TUPLES = (CM_NEST_TUPLE, CM_NEST_PROTOCOL3_TUPLE, CM_BROWSER_TUPLE)
FIXED_SECTORS = (8192, 16384, 24576, 32768)
STANDARD8192 = dict(format=3, transaction_protocol=1, sector_bytes=2048,
    sectors=8192, file_bytes=16799744, outer_sectors=59008,
    uuid='20261209000000000000000000002000', profile='Standard',
    resource_contract_sha256='3c650f3c8f75700a9e955ce4403e3874ff07dbc9f75c427baf488db08cb3888a',
    initial_container_sha256='dffa6cfa49cc313f147fcacb0ee9112585805ae5d07266503df66de8c52d5c7e',
    logical_sha256='c65650f642d5231314a9a8f8882d64fbdacac3b35bf10d14a3b28b4645a9add2')
PYTHON_SAMPLES_OFF8192 = dict(format=3, transaction_protocol=1, sector_bytes=2048,
    sectors=8192, file_bytes=16799744, outer_sectors=59008,
    uuid='20261210000000000000000000000110', profile='Standard',
    resource_contract_sha256='06b63602cdd5071b87714bae4f810b95270a0168ef4c841367c42168c378fefe',
    initial_container_sha256='0001bf3f8f96736cc527f32157f92d5a03164704bb0d7176a6fcf8e4269164b0',
    logical_sha256='ea0231c26a303db034df7dfb0ace2aff86a5de6ddaa9f2eb537c155da73e69ea')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(path):
    path = Path(path).absolute()
    require(path.is_file() and not any(p.is_symlink() for p in (path,*path.parents)), 'regular unmapped storage input required')
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1<<20), b''): h.update(block)
    return dict(path=str(path),bytes=path.stat().st_size,sha256=h.hexdigest())


def checked(record):
    require(isinstance(record,dict) and set(record)=={'path','bytes','sha256'} and
            pin(record['path'])==record, 'storage input changed')
    return Path(record['path'])


def verified_source_copy(record, local_path):
    """Keep a historical source pin while admitting an identical local copy.

    Both files remain independently checked. The old receipt is never rewritten
    to imply that a new path produced its original ARM evidence.
    """
    original = checked(record)
    local = pin(local_path)
    require(original.name == Path(local['path']).name and
            all(record[key] == local[key] for key in ('bytes', 'sha256')),
            'historical source and local copy differ')
    return dict(original=record, local=local)


def source_from_proof(rows, relative_path):
    """Select one exact source role, rejecting duplicate or ambiguous rows."""
    relative = Path(relative_path)
    require(not relative.is_absolute() and '..' not in relative.parts and
            isinstance(rows, list), 'exact relative proof source role required')
    matches = [row for row in rows if isinstance(row, dict) and
               isinstance(row.get('path'), str) and
               Path(row['path']).parts[-len(relative.parts):] == relative.parts]
    require(len(matches) == 1, 'unique historical proof source required')
    verified_source_copy(matches[0], ROOT / relative)
    return matches[0]


def proven_source_module(record, local_path):
    """Run the unchanged pinned verifier in its original receipt context.

    Seed and oracle proofs include the producer's own source paths. Calling
    their checked original implementation preserves those checks without
    changing ROOT, rewriting old proofs, or treating path aliases as evidence.
    """
    verified_source_copy(record, local_path)
    spec = importlib.util.spec_from_file_location(
        '_phoe_proven_source_' + record['sha256'], record['path'])
    require(spec is not None and spec.loader is not None,
            'historical verifier loader unavailable')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    verified_source_copy(record, local_path)
    return module


def verify_binding(path, *, source_relocation=None):
    """Bind original-ARM proof, readonly logical bytes and native C initial file.

    The complete initial PNSC hash is the exact native-created fixture, not a
    replacement Python transaction/header engine. Later guest writes may change
    a copy; immutable build input and UUID/geometry remain separate concepts.
    """
    manifest = pin(path)
    record = json.loads(Path(path).read_text())
    if record.get('schema') == 'si34-offline-retained-capacity-binding/1':
        require(source_relocation is None,'retained capacity uses its immutable native family')
        from .retained_capacity import verify_retained_capacity
        verified=verify_retained_capacity(record)
        require(pin(path)==manifest,'retained capacity manifest changed')
        return dict(manifest=manifest,inputs=record['inputs'],**verified)
    if record.get('schema') == 'si34-offline-retained-storage-binding/1':
        require(source_relocation is None,'retained binding uses its explicit immutable baseline inputs')
        from .retained_storage import verify_retained
        verified=verify_retained(record)
        require(pin(path)==manifest,'retained storage manifest changed')
        return dict(manifest=manifest,inputs=record['inputs'],**verified)
    if source_relocation is not None:
        sys.path.insert(0,str(ROOT/'tools'))
        from si34_capacity_binding_relocation import CapacitySourceRelocation
        from si34_source_evidence_mapping import SourceEvidenceMapping
        require(type(source_relocation) in (CapacitySourceRelocation,SourceEvidenceMapping) and
                source_relocation.repo == ROOT, 'explicit source mapping for this tree required')
        require((type(source_relocation) is CapacitySourceRelocation and
                 record.get('schema') == 'si34-offline-storage-binding/2') or
                (type(source_relocation) is SourceEvidenceMapping and record.get('schema') in (
                    'si34-offline-storage-binding/1','si34-offline-storage-binding/2',
                    'si34-offline-seeded-storage-binding/1')),
                'source relocation is only defined for capacity binding /2 or explicit source mapping')
        source_relocation.finish()
    if record.get('schema') == 'si34-offline-seeded-storage-binding/1':
        require(set(record)=={'schema','storage','inputs','model_execution_authorized','physical_launch_allowed'} and
                record['model_execution_authorized'] is False and record['physical_launch_allowed'] is False,
                'unsupported offline seeded binding')
        verified = (_seeded_inputs(record['inputs'], source_relocation=source_relocation)
                    if source_relocation is not None else _seeded_inputs(record['inputs']))
        require(json.dumps(record['storage'],sort_keys=True)==json.dumps(verified['storage'],sort_keys=True),
                'seeded binding identity differs from verified inputs')
        require(pin(path)==manifest,'storage manifest changed')
        return dict(manifest=manifest,inputs=record['inputs'],**verified)
    if record.get('schema') == 'si34-offline-storage-binding/2':
        require(set(record)=={'schema','storage','inputs','model_execution_authorized','physical_launch_allowed'} and
                record['model_execution_authorized'] is False and record['physical_launch_allowed'] is False,
                'unsupported offline capacity binding')
        verified = _capacity_inputs(record['inputs'], source_relocation=source_relocation)
        require(json.dumps(record['storage'],sort_keys=True)==json.dumps(verified['storage'],sort_keys=True),
                'capacity binding identity differs from verified inputs')
        require(pin(path)==manifest,'storage manifest changed')
        return dict(manifest=manifest,inputs=record['inputs'],**verified)
    require(set(record)=={'schema','storage','inputs','model_execution_authorized','physical_launch_allowed'} and
            record['schema']=='si34-offline-storage-binding/1' and
            json.dumps(record['storage'],sort_keys=True)==json.dumps(STANDARD8192,sort_keys=True) and
            record['model_execution_authorized'] is False and record['physical_launch_allowed'] is False,
            'unsupported offline storage binding')
    inputs = record['inputs']
    require(set(inputs)=={'container','resource_profile','logical_volume','logical_proof'}, 'storage input set')
    paths = {k:checked(v) for k,v in inputs.items()}
    container = inputs['container']
    require(container['bytes']==STANDARD8192['file_bytes'] and
            container['sha256']==STANDARD8192['initial_container_sha256'], 'not the exact native Standard8192 fixture')
    sys.path.insert(0,str(ROOT/'tools'))
    from lean.resource_profiles import verify
    from phoedisk import VirtualDisk
    profile = verify(paths['resource_profile'])
    require(profile['profile']=='Standard' and profile['contract_sha256']==STANDARD8192['resource_contract_sha256'],
            'resource profile contract differs')
    proof = json.loads(paths['logical_proof'].read_text())
    require(proof['schema']=='si2-strict-resource-rebuild/1' and proof['passed'] is True and
            proof['physical_execution'] is False and proof['resource_profile']==profile and
            proof['volume']==str(paths['logical_volume']), 'original ARM import proof differs')
    h = hashlib.sha256()
    with VirtualDisk(paths['logical_volume'],readonly=True,sectors=8192) as disk:
        state = disk.state()
        for phase in ('create','reopen'):
            result=proof['phases'][phase]
            require(result['passed'] is True and result['returncode']==0 and result['strict_state']==state,
                    'original ARM phase/state differs')
            checked(result['result'])
        with paths['container'].open('rb') as f:
            header=f.read(2048)
            require(header[32:48].hex()==STANDARD8192['uuid'] and
                    struct.unpack_from('<I',header,20)[0]==8192, 'initial native header identity differs')
            f.seek(22528)
            for lba in range(0,8192,4):
                block=disk.read(lba,min(4,8192-lba));h.update(block)
                require(f.read(len(block))==block,'logical volume differs from native container')
            require(not f.read(1),'trailing container bytes')
        require(disk.state()==state,'logical state changed')
    require(h.hexdigest()==STANDARD8192['logical_sha256'],'logical stream identity')
    for v in inputs.values(): checked(v)
    require(pin(path)==manifest,'storage manifest changed')
    if source_relocation is not None: source_relocation.finish()
    return dict(manifest=manifest,storage=record['storage'],inputs=inputs,
                header_sha256=hashlib.sha256(header).hexdigest(),logical_state=state)


def _capacity_inputs(inputs, *, source_relocation=None):
    """Verify a separately formatted Standard volume; never pad an old image."""
    if source_relocation is not None:
        from si34_capacity_binding_relocation import CapacitySourceRelocation
        from si34_source_evidence_mapping import SourceEvidenceMapping
        require(type(source_relocation) in (CapacitySourceRelocation,SourceEvidenceMapping) and source_relocation.repo == ROOT,
                'explicit capacity source relocation for this tree required')
        source_relocation.finish()
    require(set(inputs)=={'container','resource_profile','logical_volume','logical_proof'},'capacity input set')
    paths={k:checked(v) for k,v in inputs.items()}
    sys.path.insert(0,str(ROOT/'tools'))
    from lean.resource_profiles import verify, import_specs
    from phoedisk import VirtualDisk
    from si34_manage import inspect
    from rebuild_si2_resource_volume import ARCHIVE_SHA, RAW_SHA, J4_SHA, PNRS_SHA
    profile_header=json.loads(paths['resource_profile'].read_text())
    SAMPLES_OFF_SCHEMA = 'phoe-resource-profile/5-python-libraries-samples-off'
    if profile_header.get('schema') in ('phoe-resource-profile/4-python-libraries', SAMPLES_OFF_SCHEMA):
        require(source_relocation is None, 'Python library profile does not admit historical source relocation')
        if profile_header['schema'] == SAMPLES_OFF_SCHEMA:
            from lean.python_samples_off_profiles import verify, import_specs
        else:
            from lean.python_library_profiles import verify, import_specs
    if source_relocation is not None: source_relocation.imported_sources()
    profile=verify(paths['resource_profile'])
    require(profile['profile']=='Standard','capacity binding requires a Standard profile')
    proof=json.loads(paths['logical_proof'].read_text())
    from lean.python_library_profiles import PYTHON_SCHEMA
    library_profile = profile['schema'] in (PYTHON_SCHEMA, SAMPLES_OFF_SCHEMA)
    proof_schema = ('si2-strict-resource-rebuild/3-python-libraries-samples-off' if profile['schema'] == SAMPLES_OFF_SCHEMA else
                    'si2-strict-resource-rebuild/2-python-libraries' if library_profile else 'si2-strict-resource-rebuild/1')
    require(proof['schema']==proof_schema and proof['passed'] is True and
            proof['physical_execution'] is False and proof['resource_profile']==profile and
            proof['volume']==str(paths['logical_volume']) and
            proof['final_volume']==inputs['logical_volume'] and
            proof['readonly_reopen_volume_unchanged'] is True and
            proof['fresh_ARM_instance'] is True and proof['complete_file_readback'] is True and
            proof['original_inputs_unchanged'] is True and
            proof['historical_reference_results_reused'] is False,
            'fresh original ARM formatting/import/reopen proof required')
    originals=proof['original_inputs'];derived=proof['derived_files']
    builder_role=('tools/rebuild_si34_python_library_volume.py' if library_profile else
                  'tools/rebuild_si2_resource_volume.py')
    builder=source_from_proof(originals,builder_role) if source_relocation is None else pin(ROOT/builder_role)
    if source_relocation is not None:
        source_relocation.bind(proof, inputs['logical_proof'], ROOT)
        builder=source_relocation.original_builder
    require(isinstance(originals,list) and isinstance(derived,list) and
            {ARCHIVE_SHA,RAW_SHA,J4_SHA,PNRS_SHA} <= {p['sha256'] for p in originals} and
            builder in originals and
            {'strict-resource-harness.py','si2_strict_backend.py','reference-to-strict.diff'} <=
            {Path(p['path']).name for p in derived} and
            len({p['path'] for p in originals+derived})==
            len({json.dumps(p,sort_keys=True) for p in originals+derived}),
            'complete pinned native resource builder closure required')
    def check_source(row):
        if source_relocation is not None and type(source_relocation) is SourceEvidenceMapping:
            mapped=source_relocation.capacity_path(row)
            return mapped if mapped is not None else checked(row)
        if source_relocation is not None and row == builder:
            return source_relocation.builder_path()
        return checked(row)
    if source_relocation is not None and type(source_relocation) is SourceEvidenceMapping:
        for row in originals: check_source(row)
        for row in derived: checked(row)
    else:
        for row in originals+derived: check_source(row)
    if library_profile:
        require(source_from_proof(originals,'tools/lean/python_library_profiles.py') in originals and
                source_from_proof(originals,'tools/lean/python_library_import.py') in originals and
                source_from_proof(originals,'tools/si34_inner_capacity.py') in originals and
                proof['python_libraries']==profile['python_libraries'] and
                proof['native_directories_and_all_five_documents_verified'] is True and
                proof['ordinary_import_qualified'] is False,
                'complete new library importer closure required')
        if profile['schema'] == SAMPLES_OFF_SCHEMA:
            require(source_from_proof(originals,'tools/lean/python_samples_off_profiles.py') in originals,
                    'combined profile helper closure required')
            oracle = proof['runtime_oracle_proof']
            oracle_source=source_from_proof(oracle['sources'],'tools/lean/runtime_oracles.py')
            oracle_module=proven_source_module(oracle_source,ROOT/'tools/lean/runtime_oracles.py')
            oracle_module.check_proof(oracle)
            require(oracle['experimental_empty_copy_list'] is True and
                    oracle['profile_contract'] == profile['base_resource_contract_sha256'] and
                    profile['base_profile'] in oracle['protected_inputs'], 'combined base oracle closure differs')
    expected=[dict(path=str(x['target']),bytes=x['bytes'],sha256=x['sha256'])
              for x in import_specs(paths['resource_profile'])]
    require(proof['files']==expected,'formatted resource file identities differ')
    inspected=inspect(paths['container'])['verification'];native=inspected['native_strict']
    require(not inspected['replay_changes_captured_bytes'] and native['sectors'] in FIXED_SECTORS,
            'clean native fixed-capacity container required')
    sectors=native['sectors'];h=hashlib.sha256()
    with VirtualDisk(paths['logical_volume'],readonly=True,sectors=sectors) as disk:
        state=disk.state()
        require(state==proof['final_state'],'formatted logical state differs')
        for phase in ('create','reopen'):
            row=proof['phases'][phase];result=json.loads(checked(row['result']).read_text())
            require(row['passed'] is True and type(row['returncode']) is int and row['returncode']==0 and row['strict_state']==state and
                    result['pass'] is True and
                    [{k:f[k] for k in ('path','bytes','sha256')} for f in result['files']]==expected and
                    all(f['all_bytes_equal'] is True for f in result['files']),
                    'original ARM phase/readback differs')
            if library_profile:
                from lean.python_library_import import validate_phase
                validate_phase(result, profile, phase, sectors)
                require(proof['native_capacity'][phase]==result['library_capacity'] and
                        proof['installed_file_payload_bytes']==sum(x['bytes'] for x in expected),
                        'library native capacity/accounting differs')
                if profile['schema'] == SAMPLES_OFF_SCHEMA:
                    require(result['runtime_oracle_proof'] == proof['runtime_oracle_proof'] and
                            result['runtime_oracle_inputs_unchanged'] is True,
                            'combined phase original oracle closure differs')
        with paths['container'].open('rb') as file:
            header=file.read(2048);file.seek(22528)
            for lba in range(0,sectors,4):
                block=disk.read(lba,min(4,sectors-lba));h.update(block)
                require(file.read(len(block))==block,'container does not contain formatted logical volume')
            require(not file.read(1),'trailing container bytes')
        require(disk.state()==state,'logical state changed during binding')
    storage=dict(format=3,transaction_protocol=1,sector_bytes=2048,sectors=sectors,
        file_bytes=native['file_bytes'],outer_sectors=59008,uuid=native['uuid'],profile='Standard',
        resource_contract_sha256=profile['contract_sha256'],
        initial_container_sha256=inputs['container']['sha256'],logical_sha256=h.hexdigest())
    require(inspected['logical_data']==dict(bytes=sectors*2048,sha256=storage['logical_sha256']),
            'native recovered logical digest differs')
    if source_relocation is not None and type(source_relocation) is SourceEvidenceMapping:
        for row in list(inputs.values())+derived: checked(row)
        for row in originals: check_source(row)
    else:
        for row in list(inputs.values())+originals+derived: check_source(row)
    if source_relocation is not None: source_relocation.finish()
    return dict(storage=storage,header_sha256=hashlib.sha256(header).hexdigest(),logical_state=state)


def create_capacity_binding(container,resource_profile,logical_volume,logical_proof):
    inputs={k:pin(v) for k,v in dict(container=container,resource_profile=resource_profile,
                                   logical_volume=logical_volume,logical_proof=logical_proof).items()}
    verified=_capacity_inputs(inputs)
    return dict(schema='si34-offline-storage-binding/2',storage=verified['storage'],inputs=inputs,
                model_execution_authorized=False,physical_launch_allowed=False)


def _seeded_inputs(inputs, *, source_relocation=None):
    """An explicit seed proof extends a fresh binding without weakening v1/v2."""
    require(set(inputs)=={'container','resource_profile','logical_volume','seed_application'},
            'seeded storage input set')
    paths={key:checked(value) for key,value in inputs.items()}
    if source_relocation is not None:
        profile_header=json.loads(paths['resource_profile'].read_text())
        require(profile_header.get('schema') not in ('phoe-resource-profile/4-python-libraries',
                    'phoe-resource-profile/5-python-libraries-samples-off'),
                'Python library profile does not admit historical source relocation')
    sys.path.insert(0,str(ROOT/'tools'))
    from phoedisk import VirtualDisk
    from si34_manage import inspect
    if source_relocation is None:
        application_header=json.loads(paths['seed_application'].read_text())
        seed_proof=json.loads(checked(application_header['seed_proof']).read_text())
        seed_manager=seed_proof['inputs']['manager']
        verify_application=proven_source_module(seed_manager,ROOT/'tools/si34_log_seed.py').verify_application
    else:
        from si34_log_seed import verify_application
    application,source=(verify_application(paths['seed_application'], source_relocation=source_relocation)
                        if source_relocation is not None else verify_application(paths['seed_application']))
    require(application['logical_volume']==inputs['logical_volume'] and
            application['resource_profile']==inputs['resource_profile'],
            'seed application logical/profile identity differs')
    native_check=inspect(paths['container'])['verification']
    native=native_check['native_strict'];sectors=source['storage']['sectors']
    require(not native_check['replay_changes_captured_bytes'] and native['sectors']==sectors and
            native['uuid']==source['storage']['uuid'] and
            native['file_bytes']==source['storage']['file_bytes'],
            'clean seeded native container geometry/identity differs')
    digest=hashlib.sha256()
    with VirtualDisk(paths['logical_volume'],readonly=True,sectors=sectors) as disk:
        state=disk.state()
        require(state==application['final_state'], 'seeded logical state differs from native proof')
        with paths['container'].open('rb') as file:
            header=file.read(2048);file.seek(22528)
            for lba in range(0,sectors,4):
                block=disk.read(lba,min(4,sectors-lba));digest.update(block)
                require(file.read(len(block))==block,'seeded container differs from native logical volume')
            require(not file.read(1),'trailing seeded container bytes')
        require(disk.state()==state,'seeded logical state changed during binding')
    storage=dict(source['storage'],initial_container_sha256=inputs['container']['sha256'],
                 logical_sha256=digest.hexdigest())
    require(native_check['logical_data']==dict(bytes=sectors*2048,sha256=storage['logical_sha256']),
            'native seeded logical digest differs')
    for value in inputs.values(): checked(value)
    if source_relocation is not None: source_relocation.finish()
    return dict(storage=storage,header_sha256=hashlib.sha256(header).hexdigest(),logical_state=state)


def create_seeded_binding(container,resource_profile,logical_volume,seed_application):
    inputs={key:pin(value) for key,value in dict(container=container,resource_profile=resource_profile,
            logical_volume=logical_volume,seed_application=seed_application).items()}
    verified=_seeded_inputs(inputs)
    return dict(schema='si34-offline-seeded-storage-binding/1',storage=verified['storage'],inputs=inputs,
                model_execution_authorized=False,physical_launch_allowed=False)


def runtime_binding(platform, runtime):
    """Only the explicit new tuple can consume the explicit new binding."""
    if platform['qualified_tuple_id']==LEGACY_TUPLE:
        require('storage_binding' not in runtime,'legacy tuple cannot silently acquire new storage')
        return None
    expected_storage=(PYTHON_SAMPLES_OFF8192 if platform['qualified_tuple_id'] in (CM_POWER_WAKE_TUPLE,*CM_NEST_TUPLES)
                      else STANDARD8192)
    require(platform['qualified_tuple_id'] in (STANDARD_TUPLE,*CM_POWER_TUPLES,*CM_NEST_TUPLES) and
            platform['requested']['storage']==expected_storage,'unsupported storage tuple')
    if platform['qualified_tuple_id'] in (*CM_POWER_TUPLES,*CM_NEST_TUPLES):
        # A structurally valid earlier adapter cannot borrow a later adapter's
        # component evidence. The catalog has already checked these exact bytes.
        generation = ('20261212/product1868' if platform['qualified_tuple_id']==CM_BROWSER_TUPLE else
                      CM_POWER_EVIDENCE[CM_POWER_WAKE_TUPLE if platform['qualified_tuple_id'] in CM_NEST_TUPLES
                                       else platform['qualified_tuple_id']])
        evidence_path=ROOT/f'evidence/si34-cm-power-functional/{generation}/MODULE.json'
        evidence=[p for p in platform.get('evidence_files',[]) if Path(p['path'])==evidence_path]
        modules=[m for m in runtime.get('native_modules',[]) if m.get('id')=='native-cm-power-adapter-v1']
        require(len(evidence)==1 and len(modules)==1,
                'CM power requires its unique catalog module evidence and runtime module')
        actual=pin(checked(modules[0]['manifest']))
        require(all(actual[k]==evidence[0][k] for k in ('bytes','sha256')),
                'CM power runtime differs from the catalog component evidence')
    if platform['qualified_tuple_id'] in CM_NEST_TUPLES:
        browser=platform['qualified_tuple_id']==CM_BROWSER_TUPLE
        require(runtime.get('resident_reservation_kib')==(1868 if browser else 1852) and
                runtime.get('nest_gateway') is True and 'nest_authority' in runtime and
                sum(m.get('id')=='native-nest-cm24-v1' for m in runtime.get('native_modules',[]))==1,
                'Nest tuple requires the complete explicit source-retaining runtime variant')
        require(sum(m.get('id')=='native-bounded-browser-cm24-v1' for m in runtime.get('native_modules',[]))==int(browser),
                'browser module requires its separate 1868 KiB catalog layout')
        compact=platform['qualified_tuple_id'] in (CM_NEST_PROTOCOL3_TUPLE,CM_BROWSER_TUPLE)
        heap_bytes=(764 if compact else 768)*1024
        require(runtime.get('heap',{}).get('bytes')==heap_bytes and
                platform['layout']['resident_heap_capacity_bytes']==heap_bytes,
                'Nest tuple and actual resident heap profile differ')
        if compact:
            from si34_resident_state import check_compact_runtime_allocation
            check_compact_runtime_allocation(runtime)
            nest=next(m for m in runtime['native_modules'] if m.get('id')=='native-nest-cm24-v1')
            module=json.loads(checked(nest['manifest']).read_text())
            require(module.get('required_resident_nest_commit_protocol')==3,
                    'protocol3 tuple requires its exact Nest consumer')
    binding=verify_binding(checked(runtime['storage_binding']))
    require(binding['storage']==platform['requested']['storage'],'runtime storage/request differs')
    return binding


def config_identity(binding):
    s=binding['storage']
    return bytes.fromhex(s['uuid'])+struct.pack('<II',s['transaction_protocol'],s['sectors'])
