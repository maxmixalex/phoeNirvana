"""Explicit same-container log-progress revision; host validation only.

The old installation completion remains an immutable fact about its old BUILD.
This separately binds a new audited BUILD and an exact two-region image delta.
"""
import argparse, hashlib, json, struct, subprocess, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import check, read_json, pinned, file_pin, ROOT
from build_si34_log_progress import load_module, apply_module, ID, BASE, START, END, SITE

LIMIT=1024*1024
SCHEMA='si34-installed-runtime-revision/1'
OLD_IDS=['native-return-cm24-v1','native-outer-return-cm24-v1','native-python-arena-cm24-v2',
         'native-font-pages-cm24-v1','native-inner-return-cm24-v1',
         'native-save-publication-cm24-v1','native-boot-recovery-cm24-v1']

def same_content(a,b):return all(a[k]==b[k] for k in ('bytes','sha256'))

def content_identity(value):
    if isinstance(value,dict):
        if set(value)=={'path','bytes','sha256'}:return {k:value[k] for k in ('bytes','sha256')}
        return {k:content_identity(v) for k,v in value.items()}
    if isinstance(value,list):return [content_identity(v) for v in value]
    return value

def artifact(build,name):
    rows=[x for x in build['artifacts'] if Path(x['path']).name==name]
    check(len(rows)==1,'unique revision artifact required: '+name)
    return rows[0]

def build_audit(build_path):
    """Use this BUILD's frozen source tree, not the completion's old BUILD."""
    bp=file_pin(build_path);b=read_json(build_path)
    check(b['schema']=='si34-ordinary-launcher-live-VFS-build/2' and
          all(b[k] is False for k in ('physical_launch_allowed','stock_handoff_qualified','installer_created',
              'resource_preparation_linked','model_execution_authorized_by_manifest')),'revision BUILD scope')
    specs=list(b['sources'].values())
    auditors=[x for x in specs if x['path'].endswith('/tools/si34_launcher_manifest.py')]
    check(len(auditors)==1,'one frozen new BUILD auditor required');auditor=auditors[0]
    check(same_content(auditor,file_pin(ROOT/'tools/si34_launcher_manifest.py')),
          'new BUILD auditor is not the supported log-progress verifier')
    module_verifier=Path(auditor['path']).with_name('build_si34_log_progress.py')
    check(same_content(file_pin(module_verifier),file_pin(ROOT/'tools/build_si34_log_progress.py')),
          'new BUILD log module verifier differs')
    for spec in [*specs,b['audit'],b['runtime'],b['paired_payload'],*b['artifacts']]:pinned(spec,32*LIMIT)
    code='''import importlib.util,json,sys
from pathlib import Path
p=Path(sys.argv[1]);sys.path.insert(0,str(p.parent));sys.path.insert(1,str(p.parent/'si34_launcher_handoff'))
from si34_launcher_manifest import *
from phoeplatform.storage import runtime_binding,STANDARD_TUPLE
b=read_json(Path(sys.argv[2]));a=read_json(pinned(b['audit'],JSON_LIMIT));r=read_json(pinned(b['runtime'],JSON_LIMIT))
platform=verify_source_admission(a);check(platform['qualified_tuple_id']==STANDARD_TUPLE,'revision tuple')
check(a['byte_audit_code']==file_pin(p) and a['runtime']==b['runtime'] and a['initial_image']==r['model_image'],'revision audit lineage')
check(r['stock_raw']==platform['input_files']['cm24_raw'] and r['captured_raw']==platform['input_files']['cm24_captured_raw'],'revision raw identities')
binding=runtime_binding(platform,r);image=pinned(r['model_image'],24*1024*1024)
c=read_json(pinned(r['bound_capsule'],JSON_LIMIT));blob=pinned(r['bound_capsule_image'],2*1024*1024)
check(c['source_sha256']==platform['input_files']['stock31_raw']['sha256'],'resident original source')
for spec in r['sources']:pinned(spec,32*1024*1024)
integrity=verify_runtime(r,c,image.read_bytes(),blob.read_bytes(),storage=binding)
check(integrity==a['integrity'] and binding==a['storage_binding'],'audit claimed integrity differs')
expected=normalized_identity(image,False)
check(all(expected[k]==b['expected_payload'][k]==a['proposed_zero_binding_image'][k] for k in expected),'expected payload metadata differs')
payload=verify_payload(pinned(b['paired_payload'],INPUT_END-INPUT_BASE-1),expected)
check(payload==b['payload_verification'],'BUILD payload verification differs')
legacy=ROOT/'legacy/CM24/source/boot/tools/build_compressed_launcher.py'
spec=importlib.util.spec_from_file_location('revision_original_sram_inspector',legacy)
old=importlib.util.module_from_spec(spec);spec.loader.exec_module(old)
artifacts={Path(x['path']).name:x for x in b['artifacts']}
sram=old.inspect_sram(pinned(artifacts['compressed-sram.elf'],131072),pinned(artifacts['compressed-sram.bin'],131072).read_bytes(),old.read_layout())
check(sram==b['sram'],'BUILD SRAM metadata differs from actual ELF/layout')
print(json.dumps(dict(tuple=a['source_platform_tuple'],request=a['source_request'],binding=binding['manifest'],
 storage=binding,integrity=integrity,runtime=b['runtime'],expected=expected,payload=payload,sram=sram)))
'''
    proc=subprocess.run([sys.executable,'-c',code,auditor['path'],str(build_path)],capture_output=True,text=True,timeout=120)
    check(proc.returncode==0,'new BUILD frozen audit rejected: '+proc.stderr[-1500:])
    result=json.loads(proc.stdout);result['auditor']=auditor;result['log_module_verifier']=file_pin(module_verifier)
    for spec in [*specs,b['audit'],b['runtime'],b['paired_payload'],*b['artifacts']]:pinned(spec,32*LIMIT)
    check(file_pin(build_path)==bp,'BUILD changed while auditing')
    return result

def runtime_delta(old,new,old_image,new_image,module_path):
    """All bytes, modules, geometry and runtime semantics, not filename policy."""
    m,page,_=load_module(module_path)
    check([x['id'] for x in old['native_modules']]==OLD_IDS and
          len(new['native_modules'])==8 and new['native_modules'][:7]==old['native_modules'],
          'the seven original module manifests/pages/metadata must be unchanged')
    check(new['native_modules'][-1]['id']==ID and new['native_modules'][-1]['manifest']==file_pin(module_path),
          'only the explicit log-progress module may be added')
    changed={'command','sources','capsule','bound_capsule','elf','capsule_image','bound_capsule_image',
             'model_image','native_modules','used_resident_bytes','tail_canary'}
    check(set(old)==set(new),'runtime field set changed')
    check({k:v for k,v in old.items() if k not in changed}==
          {k:v for k,v in new.items() if k not in changed},'runtime geometry/identity/layout/metadata changed')
    for key in ('elf','capsule_image','bound_capsule_image'):
        pinned(old[key],32*LIMIT);pinned(new[key],32*LIMIT)
        check(same_content(old[key],new[key]),'resident/gateway content changed: '+key)
    check(old['sectors']==8192 and old['sector_bytes']==2048 and old['container_format']==3 and
          old['reserved_end']==0x116fc000 and old['cpu_instances']==1 and
          old['storage_identity']['profile']=='Standard' and old['storage_identity']['format']==3,
          'revision only supports the existing Standard8192 CM layout')
    check(len(old_image)==len(new_image)==0x16fc000,'complete runtime image length differs')
    check(old['used_resident_bytes']+old['reserved_start']==START and
          old['tail_canary']==dict(address=START,bytes=old['reserved_end']-START,value=0xa7),
          'old image does not have the original A7 module reservation')
    check(old_image[START-BASE:END-BASE]==b'\xa7'*4096,'old module page is not original A7 canary')
    expected=bytearray(old_image);raw=Path(pinned(m['original'],24*LIMIT)).read_bytes()
    row=apply_module(expected,raw,module_path,START,old['reserved_end'])
    check(new['native_modules'][-1]==row,'new module row differs from independently verified module')
    check(new['used_resident_bytes']==END-old['reserved_start'] and
          new['tail_canary']==dict(address=END,bytes=old['reserved_end']-END,value=0xa7),
          'new module extent/canary metadata differs')
    check(bytes(expected)==new_image,'runtime contains changes outside exact hook and module page')
    return dict(image_bytes=len(old_image),allowed_regions=[dict(address=SITE,bytes=4),dict(address=START,bytes=4096)],
        old_page_A7_verified=True,new_page_exact=True,all_other_bytes_equal=True,
        seven_native_modules_equal=True,new_module=ID,changed_bytes=sum(a!=b for a,b in zip(old_image,new_image)))

def elf_binary(path,binary):
    from elftools.elf.elffile import ELFFile
    with Path(path).open('rb')as f:
        elf=ELFFile(f);check(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','Launcher ELF architecture')
        sections=[s for s in elf.iter_sections() if s['sh_flags']&2 and s['sh_type']!='SHT_NOBITS' and s['sh_size']]
        sections.sort(key=lambda s:s['sh_addr']);check(bool(sections),'ELF has no allocated file bytes')
        start=sections[0]['sh_addr'];end=max(s['sh_addr']+s['sh_size'] for s in sections)
        check(end-start==len(binary)<=128*1024,'ELF binary extent differs')
        output=bytearray(end-start);previous=start
        for s in sections:
            lo=s['sh_addr'];hi=lo+s['sh_size'];check(lo>=previous,'overlapping ELF sections')
            output[lo-start:hi-start]=s.data();previous=hi
        check(bytes(output)==binary,'actual ELF code/data differs from uploaded binary')
        return dict(base=start,bytes=len(binary),allocated_sections=len(sections),all_file_bytes_equal=True)

def launcher_sources(old,new):
    def relative(build):
        auditor=next(x for x in build['sources'].values() if x['path'].endswith('/tools/si34_launcher_manifest.py'))
        root=Path(auditor['path']).parents[1];result={}
        for row in build['sources'].values():
            pinned(row,32*LIMIT);name=str(Path(row['path']).relative_to(root))
            check(name not in result,'duplicate build source');result[name]=content_identity(row)
        return result
    a,b=relative(old),relative(new);check(set(a)==set(b),'Launcher source set differs')
    differences=[k for k in a if a[k]!=b[k]]
    check(differences==['tools/si34_launcher_manifest.py'],'Launcher execution sources changed beyond the explicit auditor')
    check(same_content(old['compiler'],new['compiler']) and old['compiler_version']==new['compiler_version'],'compiler identity changed')
    # These four values describe the amount used by the new compiled constants;
    # all fixed addresses, stack/status/work reservations must remain identical.
    used={'copy_bytes','bss_start','bss_end','static_bytes'}
    check(set(old['sram'])==set(new['sram']) and
          {k:v for k,v in old['sram'].items()if k not in used}=={k:v for k,v in new['sram'].items()if k not in used},
          'fixed Launcher SRAM layout changed')
    return dict(all_execution_source_content_equal=True,only_source_difference=differences,
                fixed_SRAM_layout_equal=True,old_SRAM_usage={k:old['sram'][k]for k in sorted(used)},
                new_SRAM_usage={k:new['sram'][k]for k in sorted(used)})

def launcher_binding(build,contract):
    """Verify actual PRG/ELF data embeds the newly decoded PNCZ identity."""
    from elftools.elf.elffile import ELFFile
    payload=Path(pinned(build['paired_payload'],8*LIMIT)).read_bytes()
    header=payload[:128];storage=contract['storage']['storage']
    identity=bytes.fromhex(storage['uuid'])+struct.pack('<4I',storage['sectors'],storage['file_bytes'],1,0)
    check(build['identity_hex']==identity.hex(),'Launcher storage identity differs')
    tag=struct.unpack('<2I',hashlib.sha256(json.dumps(dict(sources=build['sources'],header=header.hex(),identity=identity.hex()),sort_keys=True).encode()).digest()[:8])
    check(build['stage_build_tag_words']==list(tag),'Launcher build tag differs')
    binary=Path(pinned(artifact(build,'launcher.bin'),128*1024)).read_bytes()
    tns=Path(pinned(artifact(build,'launcher-live-vfs-experimental.tns'),128*1024)).read_bytes()
    sram=Path(pinned(artifact(build,'compressed-sram.bin'),128*1024)).read_bytes()
    check(tns==b'PRG\0'+binary and sram in binary,'PRG/binary/SRAM chain differs')
    binary_proofs={name:elf_binary(pinned(artifact(build,name),128*1024),blob)
                   for name,blob in [('launcher.elf',binary),('compressed-sram.elf',sram)]}
    observed={}
    for name in ('launcher.elf','compressed-sram.elf'):
        with Path(pinned(artifact(build,name),128*1024)).open('rb')as f:
            elf=ELFFile(f);symbols=elf.get_section_by_name('.symtab')
            for symbol,expected in [('pn_expected_header',header),('pn_resource_sha',identity)]:
                hits=symbols.get_symbol_by_name(symbol)or[]
                for sym in hits:
                    section=elf.get_section(sym['st_shndx']);off=sym['st_value']-section['sh_addr'];data=section.data()[off:off+sym['st_size']]
                    check(data==expected,'Launcher ELF embeds another payload/container')
                observed[name+':'+symbol]=len(hits)
    check(sum(v for k,v in observed.items()if k.endswith(':pn_expected_header'))>0 and
          sum(v for k,v in observed.items()if k.endswith(':pn_resource_sha'))>0 and header in binary and identity in binary,
          'new payload/container identity absent from actual Launcher')
    return dict(actual_PRG_and_SRAM_verified=True,ELF_binary_equality=binary_proofs,
                embedded_identity_symbols=observed,stage_build_tag_words=list(tag))

def create(completion_path,build_path,module_path):
    from installed_launcher import completion,candidate_contract
    cp=file_pin(completion_path);record=completion(completion_path)
    oldbp=record['inputs']['launcher'];oldb=read_json(pinned(oldbp,LIMIT));newbp=file_pin(build_path);newb=read_json(build_path)
    check(oldbp!=newbp and oldb['paired_payload']['sha256']!=newb['paired_payload']['sha256'],'revision requires a new BUILD and payload')
    oldcontract=candidate_contract(oldb,record);newcontract=build_audit(build_path)
    oldaudit=read_json(pinned(oldb['audit'],LIMIT));olda=oldcontract['tuple'];newa=newcontract['tuple']
    check(content_identity(olda)==content_identity(newa) and newa['declared_layout']['ram_bytes']==32*LIMIT,
          'revision source platform/layout changed')
    check(oldcontract['binding']==newcontract['binding'] and oldaudit['storage_binding']==newcontract['storage'],
          'revision container UUID/resources/initial full file identity changed')
    check(oldb['original_function_identity']==newb['original_function_identity'] and
          oldb['ordinary_proof']==newb['ordinary_proof'],'Launcher native/layout/proof contract changed')
    sources=launcher_sources(oldb,newb)
    old=read_json(pinned(oldb['runtime'],LIMIT));new=read_json(pinned(newb['runtime'],LIMIT))
    oi=Path(pinned(old['model_image'],24*LIMIT)).read_bytes();ni=Path(pinned(new['model_image'],24*LIMIT)).read_bytes()
    delta=runtime_delta(old,new,oi,ni,module_path);launcher=launcher_binding(newb,newcontract)
    check(file_pin(completion_path)==cp and file_pin(build_path)==newbp,'revision inputs changed')
    return dict(schema=SCHEMA,tool=file_pin(Path(__file__)),completion=cp,completion_validator=record['tool'],
        old_build=oldbp,new_build=newbp,log_module=file_pin(module_path),old_runtime=oldb['runtime'],new_runtime=newb['runtime'],
        old_image=old['model_image'],new_image=new['model_image'],old_candidate_contract=oldcontract,
        new_candidate_contract=newcontract,image_delta=delta,launcher_binding=launcher,launcher_sources=sources,
        ordinary_parent_result=record['ordinary_parent_result'],ordinary_parent=record['ordinary_parent'],
        old_completion_rewritten=False,new_payload_uploaded=False,new_Launcher_uploaded=False,
        container_installation_requested=False,guest_executed=False,Standard_Home_qualified=False,physical_execution_allowed=False)

def verify(path,completion_path,build_path):
    spec=file_pin(path);record=read_json(path)
    check(record.get('schema')==SCHEMA and record.get('tool')==file_pin(Path(__file__)),'revision reader/schema differs')
    check(record['completion']==file_pin(completion_path) and record['new_build']==file_pin(build_path),'mixed revision completion/BUILD')
    actual=create(completion_path,build_path,pinned(record['log_module'],LIMIT))
    check(actual==record and file_pin(path)==spec,'revision metadata no longer matches actual evidence')
    return record

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('completion','build','log-module','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();record=create(a.completion,a.build,a.log_module)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x')as f:json.dump(record,f,indent=2);f.write('\n')
    print(json.dumps(dict(revision=file_pin(a.output),guest_executed=False,new_payload_uploaded=False)))
if __name__=='__main__':main()
