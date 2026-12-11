"""Explicit original/experimental ZIP byte oracles for separate ARM probes.

No volume is created and no ARM is executed. The original PNRS remains the
immutable source for every archive except the explicitly selected r1 H ZIP.
"""
from pathlib import Path
import io
import zipfile

from lean import resource_profiles as profiles

EXPERIMENTAL_CONTRACT='139bae23f948074a0fc9965a9e5e3fb7a7228612c66ab987a2d74987124c5d28'
SAMPLE_ZIP_SHA='3515862b566ac40c14331e7b452d2a9971aed2ad0e33ee6cf805b566ebad8a3e'
NAMES=('embedresources.zip','resources.zip','samples.zip')
ROOT=Path(__file__).resolve().parents[2]

def pin(path):
    path=Path(path).absolute()
    return dict(path=str(path),**profiles.identity(profiles.regular_bytes(path)))

def source_paths():
    return [ROOT/name for name in ('tools/lean/runtime_oracles.py','tools/lean/resource_profiles.py',
        'tools/lean/sample_optional.py','legacy/CM24/source/boot/tools/resource_payload.py')]

def check_proof(proof):
    profiles.require(proof['schema']=='si34-runtime-ZIP-oracles/1','explicit oracle proof required')
    experimental=proof['experimental_empty_copy_list']
    profiles.require(type(experimental)is bool,'explicit oracle selection required')
    inputs=proof['protected_inputs']
    profiles.require(isinstance(inputs,list)and inputs and inputs[0]==proof['original_PNRS'],
                     'original PNRS input role required')
    expected=[pin(proof['original_PNRS']['path'])]
    profiles.require(expected[0]['sha256']==profiles.PNRS_SHA,'exact original PNRS role required')
    if proof['profile_contract'] is not None:
        profiles.require(len(inputs)>=2,'profile input role required')
        manifest=Path(inputs[1]['path']);record=profiles.verify(manifest,source=expected[0]['path'])
        profiles.require(record['contract_sha256']==proof['profile_contract'],'profile contract role differs')
        profiles.require((experimental and record['schema']=='phoe-resource-profile/3-experimental-samples'and
                          record['contract_sha256']==EXPERIMENTAL_CONTRACT)or
                         (not experimental and record['schema']==profiles.SCHEMA and record['samples_retained']),
                         'oracle selection/profile roles differ')
        expected += [pin(manifest),pin(manifest.parent/'INVENTORY.json')]
        expected += [pin(manifest.parent/row['path'])for row in record['files']]
        if record['schema']!='phoe-resource-profile/2':expected.append(pin(record['copy_code_source']['path']))
    else:profiles.require(not experimental,'experimental oracle lacks profile')
    profiles.require(inputs==expected,'complete exact oracle input roles required')
    original={name:dict(bytes=size,sha256=sha)for name,(size,sha)in profiles.RUNTIME_MEMBERS.items()}
    selected=dict(original)
    if experimental:selected['samples.zip']=dict(bytes=1707,sha256=SAMPLE_ZIP_SHA)
    profiles.require(proof['original_archives']==original and proof['runtime_archives']==selected and
        proof['changed_oracle_members']==(['samples.zip']if experimental else[])and
        proof['J_embed_and_direct_I_original']is True and
        all(proof[k]is False for k in ('original_copy_parser_executed','first_start_qualified','GUI_qualified')),
        'exact oracle identities/scope differ')
    rows=proof['protected_inputs']+proof['sources']
    profiles.require(len({x['path']for x in rows})==len(rows),'unique oracle input/source paths required')
    profiles.require(all(pin(x['path'])==x for x in rows),'oracle input/source changed')
    profiles.require(proof['sources']==[pin(p)for p in source_paths()],'complete oracle source closure required')

def load(resources,manifest=None,*,experimental_empty_copy_list=False):
    source=Path(resources).absolute();original=profiles.regular_bytes(source)
    profiles.require(profiles.digest(original)==profiles.PNRS_SHA,'exact original PNRS source required')
    members={item.filename:body for item,body in profiles.read_members(profiles.source_payload(original))}
    original_oracles={name:members[name]for name in NAMES}
    oracles=dict(original_oracles);record=None;inputs=[pin(source)]
    profiles.require(type(experimental_empty_copy_list)is bool,'explicit boolean experimental selection required')
    if manifest is None:
        profiles.require(not experimental_empty_copy_list,'experimental sample oracle requires exact profile')
    else:
        manifest=Path(manifest).absolute();inputs.append(pin(manifest))
        record=profiles.verify(manifest,source=source)
        inventory=pin(manifest.parent/'INVENTORY.json')
        profiles.require(inventory['sha256']==record['inventory_sha256'],'inventory changed after verification')
        inputs.append(inventory)
        for row in record['files']:
            value=pin(manifest.parent/row['path'])
            profiles.require(all(value[key]==row[key]for key in ('bytes','sha256')),'profile payload changed after verification')
            inputs.append(value)
        actual={item.filename:body for item,body in profiles.read_members(profiles.regular_bytes(manifest.parent/'phoe-os.tcc2'))}
        runtime={name:actual[name]for name in NAMES}
        profiles.require(profiles.regular_bytes(manifest.parent/'phoe-embed.zip')==original_oracles['embedresources.zip'],
                         'direct I must remain exact original embed bytes')
        if experimental_empty_copy_list:
            profiles.require(record['schema']=='phoe-resource-profile/3-experimental-samples'and
                record['profile']=='Standard'and record['sample_policy']=='experimental-empty-copy-list'and
                record['contract_sha256']==EXPERIMENTAL_CONTRACT,'exact experimental r1 sample profile required')
            code=pin(record['copy_code_source']['path'])
            profiles.require(code==record['copy_code_source'],'copy code changed after verification')
            inputs.append(code)
            profiles.require(all(runtime[name]==original_oracles[name]for name in ('embedresources.zip','resources.zip')),
                             'J/embed language/font/library source bytes changed')
            profiles.require(profiles.digest(runtime['samples.zip'])==SAMPLE_ZIP_SHA,'exact derived H archive required')
            with zipfile.ZipFile(io.BytesIO(runtime['samples.zip']))as archive:
                profiles.require(archive.read('copysamples')==b'\n','exact nonempty LF copy list required')
            oracles['samples.zip']=runtime['samples.zip']
        else:
            profiles.require(record['schema']==profiles.SCHEMA and record['samples_retained']and
                             runtime==original_oracles,'all three original nested archives must remain exact')
        profiles.require(pin(manifest)==inputs[1],'profile changed during oracle construction')
    proof=dict(schema='si34-runtime-ZIP-oracles/1',experimental_empty_copy_list=experimental_empty_copy_list,
        original_PNRS=inputs[0],profile_contract=None if record is None else record['contract_sha256'],
        original_archives={name:profiles.identity(body)for name,body in original_oracles.items()},
        runtime_archives={name:profiles.identity(body)for name,body in oracles.items()},
        changed_oracle_members=['samples.zip']if experimental_empty_copy_list else[],
        J_embed_and_direct_I_original=True,protected_inputs=inputs,sources=[pin(p)for p in source_paths()],
        original_copy_parser_executed=False,first_start_qualified=False,GUI_qualified=False)
    check_proof(proof)
    profiles.require(profiles.regular_bytes(source)==original,'PNRS changed during oracle construction')
    return record,oracles,proof

ORACLE_ANCHOR="""with zipfile.ZipFile(cli.resources)as package:
 ORACLES={name:package.read(name)for name in ('embedresources.zip','resources.zip','samples.zip')}"""
RESULT_ANCHOR=" (O/'RESULT.json').write_text(json.dumps(result,indent=2)+'\\n')"

def derive_experimental_harness(source,manifest,tools_root):
    """Apply two exact anchors to a separately generated, pinned harness only."""
    profiles.require(source.count(ORACLE_ANCHOR)==source.count(RESULT_ANCHOR)==1,
                     'exact unique frozen oracle/result anchors required')
    tools_root=Path(tools_root).absolute();manifest=Path(manifest).absolute()
    profiles.require(tools_root==ROOT/'tools','controlled oracle helper source path required')
    setup='\n'.join([
        '# Explicit exact r1 sample oracle; original J/embed/direct I remain immutable.',
        'sys.path.insert(0,'+repr(str(tools_root))+')',
        'from lean.runtime_oracles import load as load_runtime_oracles, check_proof as check_runtime_oracles',
        'EXPERIMENTAL_PROFILE,ORACLES,ORACLE_PROOF=load_runtime_oracles(cli.resources,Path('+repr(str(manifest))+'),experimental_empty_copy_list=True)'])
    final='\n'.join([
        " result['runtime_oracle_proof']=ORACLE_PROOF",
        ' try:',
        "  check_runtime_oracles(ORACLE_PROOF);result['runtime_oracle_inputs_unchanged']=True",
        ' except (ValueError,OSError)as error:',
        "  result['runtime_oracle_inputs_unchanged']=False;result['runtime_oracle_error']=repr(error)",
        " result['pass']=bool(result['pass']and result['runtime_oracle_inputs_unchanged'])",
        RESULT_ANCHOR])
    return source.replace(ORACLE_ANCHOR,setup).replace(RESULT_ANCHOR,final)
