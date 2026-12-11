#!/usr/bin/env python3
"""Recompute the original production7→8 revision with explicit recovered roles.

This component does not requalify installation, ordinary parents or a model.
Its caller must independently recompute completion and the current parent.
"""
import hashlib
import json
from pathlib import Path
import zlib
from host_evidence_resolver import require,exact,identity
from host_runtime_evidence import RuntimeEvidence,host_pin
from host_runtime_storage_admission import source_admission,runtime_binding,verify_binding,STANDARD_TUPLE

LIMIT=1<<20
OLD_AUDITOR_SHA='96549ae5347f71e6e8f79a9b5949178502864a1b455c54d427b25920ce8679bf'
NEW_AUDITOR_SHA='a69c05c52da362e7f318442c931518ee1847e50c0fa6c5c4407a438bcf1d4fb5'
REVISION_TOOL_SHA='349c4c69e9fc2397e87b2b00d57df97a4467be6744b2c66781c561daeb793dad'
LOG_VERIFIER_SHA='daab922d4bfe375979b0f7dfc10e6c09f097e38d5b3339dfcdabc8f1a47976c6'
BASE,BINDING,BINDING_BYTES=0x10000000,0x11536ee0,32

def auditor_for(resolver,build,which):
    rows=[x for x in build['sources'].values() if x['path'].endswith('/tools/si34_launcher_manifest.py')]
    require(len(rows)==1,'exactly one frozen auditor role')
    auditor=rows[0];resolver.verify(auditor)
    require(auditor['sha256']=={'old':OLD_AUDITOR_SHA,'new':NEW_AUDITOR_SHA}[which],
            'unsupported frozen production auditor')
    return auditor

def expected_identity(image):
    data=bytearray(image);at=BINDING-BASE
    require(at>=0 and at+BINDING_BYTES<=len(data),'binding bounds')
    data[at:at+BINDING_BYTES]=bytes(BINDING_BYTES)
    return dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),crc32=zlib.crc32(data),
        modification=dict(address=BINDING,bytes=BINDING_BYTES,replacement='all zero'),
        image_written=False,payload_written=False)

def verify_payload(evidence,pin,expected):
    from host_runtime_payload import inspect_payload,unpack_payload
    evidence.verify(pin,(0x12000000-0x11900000)-1)
    blob=evidence.read_bytes(pin['path']);info=inspect_payload(blob)
    require(info['model_mask']==2 and info['raw_bytes']==expected['bytes'] and
        info['raw_sha256']==expected['sha256'] and info['raw_crc32']==expected['crc32'],
        'PNCZ does not identify exact zero-binding image')
    raw=unpack_payload(blob)
    require(not any(raw[BINDING-BASE:BINDING-BASE+BINDING_BYTES]),'PNCZ has old attempt binding')
    return dict(payload=pin,header=info,full_bounded_decode_verified=True,
        launcher_executability_verified=False,physical_launch_allowed=False)

def predicate_sources(resolver,root,runtime):
    """Verify exact original implementations represented by the static ports."""
    derivation=json.loads((Path(__file__).with_name('host_runtime_modules')/'DERIVATION.json').read_text())
    observed=[]
    runtime_sources={Path(x['path']).name:x for x in runtime['sources']}
    for name,row in derivation.items():
        spec=resolver.original_for_path(str(root/'tools'/(name+'.py')))
        resolver.verify(spec)
        require(spec['bytes']==row['bytes'] and spec['sha256']==row['sha256'],
                'unsupported original predicate source: '+name)
        if name+'.py' in runtime_sources:
            require(exact(spec,runtime_sources[name+'.py']),'runtime predicate source role mismatch')
        observed.append(spec)
    return observed

def build_audit(evidence,build_pin):
    from host_runtime_core import verify_runtime
    from host_runtime_sram import inspect_sram,read_layout
    from host_runtime_revision_predicates import artifact
    resolver=evidence.resolver;b=resolver.read_json(build_pin)
    require(b['schema']=='si34-ordinary-launcher-live-VFS-build/2' and all(b[k] is False for k in
        ('physical_launch_allowed','stock_handoff_qualified','installer_created',
         'resource_preparation_linked','model_execution_authorized_by_manifest')),'revision BUILD scope')
    auditor=auditor_for(resolver,b,'new');root=Path(auditor['path']).parents[1]
    log=resolver.original_for_path(str(root/'tools/build_si34_log_progress.py'));resolver.verify(log)
    require(log['sha256']==LOG_VERIFIER_SHA,'original log verifier differs')
    for pin in [*b['sources'].values(),b['audit'],b['runtime'],b['paired_payload'],*b['artifacts']]:
        resolver.verify(pin,limit=32*LIMIT)
    a=resolver.read_json(b['audit']);r=resolver.read_json(b['runtime'])
    platform=source_admission(resolver,a,auditor)
    require(platform['qualified_tuple_id']==STANDARD_TUPLE,'revision tuple')
    require(exact(a['byte_audit_code'],auditor) and exact(a['runtime'],b['runtime']) and
        exact(a['initial_image'],r['model_image']),'revision audit lineage')
    require(exact(r['stock_raw'],platform['input_files']['cm24_raw']) and
        exact(r['captured_raw'],platform['input_files']['cm24_captured_raw']),'revision raw identities')
    binding=runtime_binding(resolver,platform,r,root)
    image=resolver.read_bytes(r['model_image'],limit=24*LIMIT)
    c=resolver.read_json(r['bound_capsule']);blob=resolver.read_bytes(r['bound_capsule_image'],limit=2*LIMIT)
    require(c['source_sha256']==platform['input_files']['stock31_raw']['sha256'],'resident original source')
    for pin in r['sources']:resolver.verify(pin,limit=32*LIMIT)
    predicate_sources(resolver,root,r)
    integrity=verify_runtime(evidence,r,c,image,blob,storage=binding,
        storage_validator=lambda rr,pp:verify_binding(rr,pp,root))
    require(exact(integrity,a['integrity']) and exact(binding,a['storage_binding']),
        'old audit claimed integrity differs from actual full bytes')
    expected=expected_identity(image)
    require(all(exact(expected[k],b['expected_payload'][k]) and exact(expected[k],a['proposed_zero_binding_image'][k])
        for k in expected),'expected payload metadata')
    payload=verify_payload(evidence,b['paired_payload'],expected)
    require(exact(payload,b['payload_verification']),'actual payload verification differs')
    inspector=resolver.original_for_path(str(root/'legacy/CM24/source/boot/tools/build_compressed_launcher.py'))
    decoder=resolver.original_for_path(str(root/'legacy/CM24/source/boot/tools/compressed_payload.py'))
    require(inspector['sha256']=='2c77da2db009cf2ac5ad18fe2668275a20bb61cdfed2ccb85c4b5e82d6af15d2' and
        decoder['sha256']=='eba7192c67b2ffac4d31099a45edfe26ecf75ec9e34e89d7dab9615ec3747a37',
        'legacy payload/SRAM predicate source differs')
    resolver.verify(inspector);resolver.verify(decoder)
    ep=artifact(evidence,b,'compressed-sram.elf');bp=artifact(evidence,b,'compressed-sram.bin')
    evidence.verify(ep,131072);evidence.verify(bp,131072)
    header=resolver.original_for_path(str(root/'legacy/CM24/source/boot/include/pn_sram_layout.h'))
    resolver.verify(header)
    sram=inspect_sram(evidence,Path(ep['path']),evidence.read_bytes(bp['path']),
        read_layout(evidence,header['path']))
    require(exact(sram,b['sram']),'actual SRAM layout/ELF differs')
    for pin in [build_pin,*b['sources'].values(),b['audit'],b['runtime'],b['paired_payload'],*b['artifacts']]:
        resolver.verify(pin,limit=32*LIMIT)
    return dict(tuple=a['source_platform_tuple'],request=a['source_request'],binding=binding['manifest'],
        storage=binding,integrity=integrity,runtime=b['runtime'],expected=expected,payload=payload,sram=sram,
        auditor=auditor,log_module_verifier=log)

def old_candidate_contract(evidence,build,completion):
    resolver=evidence.resolver;auditor=auditor_for(resolver,build,'old')
    for pin in [auditor,*build['sources'].values(),build['audit'],build['runtime'],build['paired_payload']]:
        resolver.verify(pin,limit=32*LIMIT)
    promoter=resolver.read_json(completion['inputs']['promoter']);expected=promoter['inputs']['binding']
    audit=resolver.read_json(build['audit']);runtime=resolver.read_json(build['runtime'])
    platform=source_admission(resolver,audit,auditor)
    binding=runtime_binding(resolver,platform,runtime,Path(auditor['path']).parents[1])
    require(platform['qualified_tuple_id']==STANDARD_TUPLE and exact(binding['manifest'],expected) and
        exact(audit['runtime'],build['runtime']),'old candidate tuple/storage changed')
    return dict(tuple=audit['source_platform_tuple'],request=audit['source_request'],
        binding=binding['manifest'],runtime=build['runtime'],auditor=auditor)

def implementation_sources():
    root=Path(__file__).parent
    names=['host_runtime_revision_admission.py','host_runtime_evidence.py','host_runtime_core.py',
           'host_runtime_payload.py','host_runtime_sram.py','host_runtime_revision_predicates.py',
           'host_runtime_storage_admission.py','host_evidence_resolver.py']
    paths=[root/x for x in names]+sorted((root/'host_runtime_modules').glob('*.py'))+[
        root/'host_runtime_modules/DERIVATION.json']
    result=[]
    for path in paths:
        data=path.read_bytes()
        result.append(host_pin(dict(path=str(path),bytes=len(data),sha256=hashlib.sha256(data).hexdigest())))
    return result

def verify_revision(resolver,revision_pin,dependencies):
    """A standalone runtime predicate observation, never complete installation."""
    implementation=implementation_sources()
    spec=identity(revision_pin);record=resolver.read_json(spec)
    require(record.get('schema')=='si34-installed-runtime-revision/1' and
        record['tool']['sha256']==REVISION_TOOL_SHA,'original revision reader/schema')
    resolver.verify(record['tool'])
    completion_pin=record['completion'];completion=resolver.read_json(completion_pin)
    oldbp=completion['inputs']['launcher'];newbp=record['new_build']
    oldb=resolver.read_json(oldbp);newb=resolver.read_json(newbp)
    require(oldbp!=newbp and oldb['paired_payload']['sha256']!=newb['paired_payload']['sha256'],
            'new BUILD/payload required')
    evidence=RuntimeEvidence(resolver,dependencies)
    with dependencies.parsers():
        from host_runtime_revision_predicates import content_identity,runtime_delta,launcher_sources,launcher_binding
        oldcontract=old_candidate_contract(evidence,oldb,completion)
        newcontract=build_audit(evidence,newbp)
        oldaudit=resolver.read_json(oldb['audit'])
        require(exact(content_identity(evidence,oldcontract['tuple']),content_identity(evidence,newcontract['tuple'])) and
            newcontract['tuple']['declared_layout']['ram_bytes']==32*LIMIT,'source tuple/layout changed')
        require(exact(oldcontract['binding'],newcontract['binding']) and
            exact(oldaudit['storage_binding'],newcontract['storage']),'container/resources/full initial file changed')
        require(exact(oldb['original_function_identity'],newb['original_function_identity']) and
            exact(oldb['ordinary_proof'],newb['ordinary_proof']),'Launcher native/proof contract changed')
        sources=launcher_sources(evidence,oldb,newb)
        old=resolver.read_json(oldb['runtime']);new=resolver.read_json(newb['runtime'])
        oi=resolver.read_bytes(old['model_image'],limit=24*LIMIT);ni=resolver.read_bytes(new['model_image'],limit=24*LIMIT)
        delta=runtime_delta(evidence,old,new,oi,ni,record['log_module']['path'])
        launcher=launcher_binding(evidence,newb,newcontract)
    expected=dict(schema='si34-installed-runtime-revision/1',tool=record['tool'],
        completion=completion_pin,completion_validator=completion['tool'],old_build=oldbp,new_build=newbp,
        log_module=evidence.pin(record['log_module']['path']),old_runtime=oldb['runtime'],new_runtime=newb['runtime'],
        old_image=old['model_image'],new_image=new['model_image'],old_candidate_contract=oldcontract,
        new_candidate_contract=newcontract,image_delta=delta,launcher_binding=launcher,launcher_sources=sources,
        ordinary_parent_result=completion['ordinary_parent_result'],ordinary_parent=completion['ordinary_parent'],
        old_completion_rewritten=False,new_payload_uploaded=False,new_Launcher_uploaded=False,
        container_installation_requested=False,guest_executed=False,Standard_Home_qualified=False,
        physical_execution_allowed=False)
    require(exact(expected,record),'complete old revision record differs from actual recomputation')
    for pin in (spec,completion_pin,oldbp,newbp):resolver.verify(pin)
    read_set=resolver.finish();host=dependencies.finish()
    require(exact(implementation_sources(),implementation),'runtime verifier implementation changed')
    return dict(schema='si34-host-runtime-revision-observation/1',original_revision=spec,
        original_record_fully_recomputed=True,revision_predicates=expected,read_set=read_set,
        host_dependencies=host,implementation_sources=implementation,completion_full_revalidation_required=True,
        complete_installation_admission=False,ordinary_parent_admitted=False,
        model_execution_authorized=False,guest_executed=False,physical_execution_allowed=False,
        historical_limits=['original runtime_delta permits certain changed provenance fields; this port does not retroactively strengthen their meaning',
            'original old candidate gate validates source tuple/storage; complete installation/ordinary proof is an independent gate'])
