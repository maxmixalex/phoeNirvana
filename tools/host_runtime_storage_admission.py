"""Explicit resolver port of the frozen Standard tuple and storage predicates.

No execution permission is returned. In particular logical-sector equivalence
does not substitute for the pinned physical SQLite file.
"""
import copy
import hashlib
import importlib.util
from importlib.machinery import SourceFileLoader
import json
from pathlib import Path
import struct

from host_evidence_resolver import require, exact, identity

STANDARD_TUPLE='cm-cas-si34-standard8192-offline-r1'
LEGACY_TUPLE='cm-cas-observed-si34-physical-1792-r1'
STANDARD8192=dict(format=3,transaction_protocol=1,sector_bytes=2048,sectors=8192,
 file_bytes=16799744,outer_sectors=59008,uuid='20261209000000000000000000002000',
 profile='Standard',resource_contract_sha256='3c650f3c8f75700a9e955ce4403e3874ff07dbc9f75c427baf488db08cb3888a',
 initial_container_sha256='dffa6cfa49cc313f147fcacb0ee9112585805ae5d07266503df66de8c52d5c7e',
 logical_sha256='c65650f642d5231314a9a8f8882d64fbdacac3b35bf10d14a3b28b4645a9add2')
STORAGE_SOURCE_SHA='3d23a7af4e9d7be7d57a44c60d5505214d455c132067ec9e7d06ee4131111f84'

def source_pin(resolver,path):
    pin=resolver.original_for_path(str(path));resolver.verify(pin);return pin

def pinned_module(resolver,pin,name):
    """Load an unchanged, explicitly verified pure helper; no module replacement."""
    actual=resolver.verify(pin)['actual']
    loader=SourceFileLoader(name,actual['path'])
    spec=importlib.util.spec_from_loader(name,loader)
    require(spec is not None,'explicit pure-source loader unavailable')
    module=importlib.util.module_from_spec(spec)
    # Compile the verified bytes directly; a neighbouring .pyc is not evidence.
    code=compile(resolver.read_bytes(pin),actual['path'],'exec',dont_inherit=True)
    exec(code,module.__dict__)
    resolver.verify(pin)
    return module

def differences(actual,expected,prefix='request'):
    if isinstance(expected,dict):
        if not isinstance(actual,dict):return [prefix+': expected object']
        rows=[]
        for key in expected:
            if key not in actual:rows.append(prefix+'.'+key+': missing')
            else:rows+=differences(actual[key],expected[key],prefix+'.'+key)
        rows += [prefix+'.'+str(k)+': unknown field' for k in actual.keys()-expected.keys()]
        return rows
    return [prefix+': unsupported value'] if type(actual) is not type(expected) or actual!=expected else []

def source_admission(resolver,audit,auditor):
    """Recompute the original exact catalog/request/raw-byte platform result."""
    root=Path(auditor['path']).parents[1]
    request=resolver.read_json(audit['source_request'])
    declared=audit['source_platform_tuple']
    cp=declared['catalog']
    require(cp['path']==str(root/'host/phoeplatform/catalog.json'),'catalog must belong to exact frozen auditor tree')
    data=resolver.read_json(cp)
    require(data.get('schema')=='phoe-platform-catalog/1','platform catalog schema')
    tuples=[data['qualified_offline_tuple'],*data.get('additional_offline_tuples',[])]
    require(len({x['id'] for x in tuples})==len(tuples) and
        len({json.dumps(x['request'],sort_keys=True) for x in tuples})==len(tuples),'ambiguous catalog tuples')
    known=[x for x in tuples if not differences(request,x['request'])]
    require(len(known)==1,'unsupported source request')
    item=known[0];require(item['id']==STANDARD_TUPLE,'only original Standard8192 revision is supported')
    descriptor=next((x for x in data['targets'] if x['id']==request.get('platform')),None)
    ev=[]
    for row in item['evidence']:
        pin=source_pin(resolver,root/row['path'])
        require(all(pin[k]==row[k] for k in ('bytes','sha256')),'catalog evidence differs')
        ev.append(pin)
    specs=declared['inputs']
    require(set(specs)==set(item['input_files'])=={'stock31_raw','cm24_raw','cm24_captured_raw'},'raw role set')
    for role,pin in specs.items():
        resolver.verify(pin,limit=32<<20)
        require(all(pin[k]==item['input_files'][role][k] for k in ('bytes','sha256')),'raw identity differs: '+role)
    platform=dict(schema='phoe-platform-diagnostic/1',mode='offline_model_build',
        requested=copy.deepcopy(request),known_target=descriptor is not None,
        target_descriptor=copy.deepcopy(descriptor),configuration_recognized=True,
        diagnostics=[],qualified_tuple_id=item['id'],
        historically_observed_capabilities=copy.deepcopy(item['capabilities']),
        offline_model_build_allowed=True,model_execution_authorized=False,
        physical_launch_allowed=False,diagnostic_is_launch_permission=False,
        actual_input_bytes_verified=True,catalog=cp,input_files=specs,
        layout=copy.deepcopy(item['layout']),evidence_files=ev,evidence_bytes_verified=True,
        storage_backend=item.get('storage_backend','logical-sector'))
    require(declared['id']==platform['qualified_tuple_id'] and declared['inputs']==specs and
        declared['declared_layout']==platform['layout'],'source platform declaration differs')
    storage_source=source_pin(resolver,root/'host/phoeplatform/storage.py')
    require(storage_source['sha256']==STORAGE_SOURCE_SHA and audit.get('storage_binding_code')==storage_source,
        'storage admission source differs')
    # The original module implementations are evidence too, not inferred from passed.
    source_pin(resolver,root/'host/phoeplatform/__init__.py')
    return platform

def resource_profile(resolver,manifest,source_root):
    record=resolver.read_json(manifest,limit=2<<20)
    require(record.get('schema')=='phoe-resource-profile/2' and record.get('profile')=='Standard',
            'only retained-samples Standard resource profile')
    helper=source_pin(resolver,Path(source_root)/'tools/lean/resource_profiles.py')
    require((helper['bytes'],helper['sha256'])==(15502,'53e0dc8235026a905b422a5bf75cb53027d82437c11816db9b571a14cb6e65fd'),'unsupported original resource profile helper')
    module=pinned_module(resolver,helper,'si34_host_verified.lean.resource_profiles')
    source=resolver.read_bytes(record['source_file'],limit=64<<20)
    if len(source)==module.RAW_BYTES and module.digest(source)==module.RAW_SHA:
        raw=source
    else:
        require(module.digest(source)==module.PNRS_SHA,'exact original resource source')
        rp=source_pin(resolver,Path(source_root)/'legacy/CM24/source/boot/tools/resource_payload.py')
        require((rp['bytes'],rp['sha256'])==(3969,'3ce78d5bc4c9f7c5dc4a075a11ed6ceb44c021be778285b649db09d9fd75d8a8'),'unsupported original PNRS helper')
        envelope=pinned_module(resolver,rp,'si34_host_verified.resource_payload')
        raw=envelope.unpack_resource(source)
    # These original helpers consume bytes only in the explicit retain policy.
    contract=module.profile_contract(raw,record['profile'])
    expected=dict(contract,source_file=record['source_file'],
        contract_sha256=module.digest(module.canonical(contract)),
        inventory_sha256=module.digest(module.canonical(module.inventory_zip(raw))))
    require(exact(record,expected),'resource profile differs from complete source-derived contract')
    ip=resolver.sibling(manifest,'INVENTORY.json')
    require(hashlib.sha256(resolver.read_bytes(ip,limit=8<<20)).hexdigest()==record['inventory_sha256'],
            'resource inventory changed')
    files,_=module.profile_data(raw,record['profile'])
    for name,body in files.items():
        require(resolver.read_bytes(resolver.sibling(manifest,name),limit=32<<20)==body,
                'resource profile file differs: '+name)
    resolver.verify(helper)
    return record

def verify_binding(resolver,manifest,source_root=None):
    record=resolver.read_json(manifest)
    require(set(record)=={'schema','storage','inputs','model_execution_authorized','physical_launch_allowed'} and
        record['schema']=='si34-offline-storage-binding/1' and exact(record['storage'],STANDARD8192) and
        record['model_execution_authorized'] is False and record['physical_launch_allowed'] is False,
        'unsupported offline storage binding')
    inputs=record['inputs'];require(set(inputs)=={'container','resource_profile','logical_volume','logical_proof'},
        'storage input role set')
    # Verify all original file identities first. Missing SQLite is a hard failure.
    actual={k:resolver.verify(v,limit=64<<20)['actual'] for k,v in inputs.items()}
    require(inputs['container']['bytes']==STANDARD8192['file_bytes'] and
        inputs['container']['sha256']==STANDARD8192['initial_container_sha256'],'exact native initial PNSC required')
    require(source_root is not None,'explicit frozen storage source root required')
    profile=resource_profile(resolver,inputs['resource_profile'],source_root)
    require(profile['profile']=='Standard' and profile['contract_sha256']==STANDARD8192['resource_contract_sha256'],
            'resource contract differs')
    proof=resolver.read_json(inputs['logical_proof'],limit=4<<20)
    require(proof['schema']=='si2-strict-resource-rebuild/1' and proof['passed'] is True and
        proof['physical_execution'] is False and exact(proof['resource_profile'],profile) and
        proof['volume']==inputs['logical_volume']['path'],'original ARM logical proof identity differs')
    disk_init=source_pin(resolver,Path(source_root)/'host/phoedisk/__init__.py')
    disk_source=source_pin(resolver,Path(source_root)/'host/phoedisk/store.py')
    require((disk_init['bytes'],disk_init['sha256'])==(190,'0dfb8ed4ef256388a56e6f3cc326dd50194a7cbe7e75f5c8747ce1c78906dcd2') and
        (disk_source['bytes'],disk_source['sha256'])==(21695,'c1192d8b98b377b6a1c09167814a39864c90931fcb06b23bc36dc41e90f7715f'),'unsupported original logical store')
    disk_module=pinned_module(resolver,disk_source,'si34_host_verified.phoedisk_store')
    h=hashlib.sha256()
    with disk_module.VirtualDisk(actual['logical_volume']['path'],readonly=True,sectors=8192) as disk:
        state=disk.state()
        for phase in ('create','reopen'):
            row=proof['phases'][phase]
            require(row['passed'] is True and type(row['returncode']) is int and row['returncode']==0 and
                exact(row['strict_state'],state),'original ARM phase/state differs')
            resolver.verify(row['result'],limit=4<<20)
        with open(actual['container']['path'],'rb') as stream:
            header=stream.read(2048)
            require(header[32:48].hex()==STANDARD8192['uuid'] and struct.unpack_from('<I',header,20)[0]==8192,
                    'native container header identity differs')
            stream.seek(22528)
            for lba in range(0,8192,4):
                block=disk.read(lba,min(4,8192-lba));h.update(block)
                require(stream.read(len(block))==block,'SQLite logical bytes differ from native PNSC')
            require(not stream.read(1),'trailing PNSC bytes')
        require(exact(disk.state(),state),'readonly logical state changed')
    require(h.hexdigest()==STANDARD8192['logical_sha256'],'logical stream hash differs')
    for pin in [manifest,*inputs.values(),disk_init,disk_source]:resolver.verify(pin,limit=64<<20)
    return dict(manifest=manifest,storage=record['storage'],inputs=inputs,
        header_sha256=hashlib.sha256(header).hexdigest(),logical_state=state)

def runtime_binding(resolver,platform,runtime,source_root):
    require(platform['qualified_tuple_id']==STANDARD_TUPLE and exact(platform['requested']['storage'],STANDARD8192),
            'unsupported storage tuple')
    binding=verify_binding(resolver,runtime['storage_binding'],source_root)
    require(exact(binding['storage'],platform['requested']['storage']),'runtime storage/request mismatch')
    return binding
