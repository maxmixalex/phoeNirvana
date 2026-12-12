#!/usr/bin/env python3
"""Pin four fresh Standard capacities to one common compressed OS/runtime.

The ordinary Launcher retains exact per-install UUID/length validation. Only
named configuration data in the verified decompressed RAM image are bound by
the SRAM adapter, before any new-OS instruction. This never edits a container,
existing firmware, journal, page-table permission, or historical evidence.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'host'))
from phoeplatform.storage import FIXED_SECTORS,verify_binding,checked,pin,require
from si34_cm24_outer_return import load_outer
from si34_launcher_manifest import normalized_identity
BASE=0x10000000
MAGIC=0x31424350
# Exact resource contracts already checked by the upstream profile/binding
# validators. The experimental profile changes only the provenance-verified
# sample list/documents (single-LF empty list); it is not a general Standard
# compatibility rule or whole-system execution qualification.
RETAINED_STANDARD_CONTRACT='3c650f3c8f75700a9e955ce4403e3874ff07dbc9f75c427baf488db08cb3888a'
EXPERIMENTAL_LF_STANDARD_CONTRACT='139bae23f948074a0fc9965a9e5e3fb7a7228612c66ab987a2d74987124c5d28'


def runtime_layout(path, *, source_relocation=None):
    runtime_pin=pin(path);r=json.loads(Path(path).read_text())
    require(r['physical_backend'] is True and r['container_format']==3 and r['sectors']==8192 and
            r['outer_sectors']==59008 and r['physical_execution_allowed'] is False,
            'exact offline16MiB runtime template required')
    image_path=checked(r['model_image']);image=image_path.read_bytes()
    require(len(image)==r['reserved_end']-BASE,'runtime image span differs')
    binding=(verify_binding(checked(r['storage_binding']),source_relocation=source_relocation)
             if source_relocation is not None else verify_binding(checked(r['storage_binding'])))
    require(binding['storage']==r['storage_identity'],'template storage differs')
    outer=[x for x in r['native_modules'] if x['id']=='native-outer-return-cm24-v1']
    require(len(outer)==1,'one paired outer-return module required')
    m,data,s=load_outer(checked(outer[0]['manifest']))
    require(m.get('capacity_parameter')==dict(symbol='pnret_cm24_outer_sectors',
        address=s.get('pnret_cm24_outer_sectors'),bytes=4,template_sectors=8192),
        'outer module must export the verified sector datum')
    start=outer[0]['physical_start']-BASE
    require(image[start:start+len(data)]==data,'outer bytes differ from exact module')
    va=r['service_symbols']['pnr_configuration']+24
    pages={p['va']:p for p in r['physical_pages']}
    page=pages[va&~4095]
    require(page['mapped'] is True and 'w' not in page['permissions'] and (va&4095)+24<=4096,
            'resident identity must be one read-only private page')
    identity_offset=page['pa']-BASE+(va&4095)
    offsets=[r['symbols']['pnsi_sectors']-BASE,r['symbols']['pnsg_config']+20-BASE,
             s['pnret_cm24_outer_sectors']-BASE]
    require(all(struct.unpack_from('<I',image,p)[0]==8192 for p in offsets),'template sector data differ')
    identity=image[identity_offset:identity_offset+24]
    require(identity==bytes.fromhex(binding['storage']['uuid'])+struct.pack('<II',1,8192),
            'resident identity does not match template storage')
    nest=r.get('nest_gateway') is True
    browser_rows=[row for row in r.get('native_modules',[]) if row.get('id')=='native-bounded-browser-cm24-v1']
    browser=bool(browser_rows)
    require(len(browser_rows)<=1 and browser==(r['resident_reservation_kib']==1868),
            'browser capacity binding needs its exact1868 module/layout')
    if browser:
        from build_si34_browser import verify_module as verify_browser
        require(nest and len(r['native_modules'])==12 and r['native_modules'][10]['id']=='native-nest-cm24-v1' and
                r['native_modules'][11]==browser_rows[0] and r['reserved_end']==0x1170f000,
                'browser must follow the unchanged Nest module and capsule banks')
        require(verify_browser(browser_rows[0],image,0x1170b000,0x1170f000)==r['reserved_end'],
                'browser capacity extension bytes differ')
    if nest:
        from si34_nest_layout import verify_mapping,PRIMARY_START,RESERVATION_KIB,OVERFLOW_END
        require(r['resident_reservation_kib']==(1868 if browser else RESERVATION_KIB) and
                r['reserved_end']==(0x1170f000 if browser else OVERFLOW_END),
                'Nest capacity binding needs the exact owned reservation')
        verify_mapping(r['physical_pages'],r['capsule_page_banks'],PRIMARY_START,OVERFLOW_END)
    from si34_capacity_spans import check_capacity_spans
    check_capacity_spans(offsets,identity_offset,len(image),nest,browser)
    # This contract binds configuration to the decompressed image. The
    # Launcher builder separately verifies the complete paired PNCZ stream,
    # including a bounded decode and its hash. Re-encoding here would add no
    # configuration assurance, and host timing is not a stable identity.
    normalized=normalized_identity(image_path,False)
    return dict(runtime=runtime_pin,image=r['model_image'],template_storage=binding['storage'],
        normalized_common_payload=normalized,
        layout=dict(magic=MAGIC,version=1,image_bytes=len(image),sector_offsets=offsets,
                    resident_identity_offset=identity_offset,template_identity_hex=identity.hex()))


def create(runtime,bindings, *, source_relocation=None):
    if source_relocation is None:
        base=runtime_layout(runtime);rows=[verify_binding(p) for p in bindings]
    else:
        base=runtime_layout(runtime,source_relocation=source_relocation)
        rows=[verify_binding(p,source_relocation=source_relocation) for p in bindings]
        source_relocation.finish()
    rows.sort(key=lambda x:x['storage']['sectors'])
    require([x['storage']['sectors'] for x in rows]==list(FIXED_SECTORS),'all four distinct fixed capacities required')
    require(len({x['storage']['uuid'] for x in rows})==4,'container identities must be distinct')
    require(len({x['storage']['resource_contract_sha256'] for x in rows})==1,
            'all capacities must use the same Standard resource contract')
    template_contract=base['template_storage']['resource_contract_sha256']
    member_contract=rows[0]['storage']['resource_contract_sha256']
    require(template_contract==member_contract or
            (template_contract,member_contract)==
            (RETAINED_STANDARD_CONTRACT,EXPERIMENTAL_LF_STANDARD_CONTRACT),
            'capacity-family resource contract relation is not admitted')
    return dict(schema='si34-common-runtime-capacity-family/1',**base,
        capacities=[dict(binding=x['manifest'],storage=x['storage']) for x in rows],
        whole_system_accepted=False,hardware_admitted=False,
        mutation_scope='three sector-count data words and one24-byte resident identity after verified decode')


def verify(path, *, source_relocation=None):
    before=pin(path);m=json.loads(Path(path).read_text())
    args=(checked(m['runtime']),[checked(x['binding']) for x in m['capacities']])
    actual=(create(*args,source_relocation=source_relocation) if source_relocation is not None else create(*args))
    require(m==actual,
            'capacity-family inputs or layout differ')
    require(pin(path)==before,'capacity family changed during validation')
    if source_relocation is not None: source_relocation.finish()
    return m


def header(layout):
    i=','.join('0x%02x'%b for b in bytes.fromhex(layout['template_identity_hex']))
    offsets=','.join(hex(x)+'u' for x in layout['sector_offsets'])
    return ('#ifndef PN_EXPECTED_CAPACITY_H\n#define PN_EXPECTED_CAPACITY_H\n'
            '#include "pn_capacity_bind.h"\n'
            'static const struct pncb_layout pncb_expected_layout={' +
            ','.join(hex(layout[k])+'u' for k in ('magic','version','image_bytes'))+
            ',{'+offsets+'},'+hex(layout['resident_identity_offset'])+'u,{'+i+'}};\n#endif\n')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--runtime',type=Path,required=True)
    p.add_argument('--binding',type=Path,action='append',required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--source-mapping',type=Path)
    p.add_argument('--source-observation',type=Path)
    a=p.parse_args()
    require(bool(a.source_mapping)==bool(a.source_observation),'source mapping and separate observation must be paired')
    mapping=None
    if a.source_mapping:
        from si34_source_evidence_mapping import SourceEvidenceMapping
        require(not a.source_observation.exists() and a.source_observation.absolute()!=a.output.absolute(),
                'new separate source observation required')
        mapping=SourceEvidenceMapping(pin(a.source_mapping))
    m=create(a.runtime,a.binding,source_relocation=mapping) if mapping is not None else create(a.runtime,a.binding)
    # Refuse replacement of an earlier manifest. It remains an immutable input.
    with a.output.open('x') as f:f.write(json.dumps(m,indent=2)+'\n')
    if mapping is not None:
        with a.source_observation.open('x') as f:f.write(json.dumps(mapping.finish(),indent=2)+'\n')
    print(json.dumps(dict(manifest=pin(a.output),common_payload=m['normalized_common_payload'],
                         capacities=[r['storage']['sectors'] for r in m['capacities']])))


if __name__=='__main__':main()
