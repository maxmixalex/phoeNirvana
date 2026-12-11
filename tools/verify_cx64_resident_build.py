#!/usr/bin/env python3
"""Verify the full selected CX resident binary and its exact original replacements."""
import argparse
import io
import json
from pathlib import Path
import struct

from stock31_abi import extract
from stock31_physical_abi import recover
from stock31_resident_abi import recover_resident, generate
from verify_cx64_original_baseline import pin, require


def verify(path,cm_elf):
    from elftools.elf.elffile import ELFFile
    path=Path(path).resolve();b=json.loads(path.read_text())
    require(b['schema']=='phoe-si3-resident-build/2' and b['platform']=='cx' and b['physical_backend'] and b['container_format']==3,'not an independently selected CX resident')
    require(not b['resident_execution_qualified'] and not b['OS64_runtime_qualified'] and not b['physical_execution_allowed'],'scope expanded')
    for row in b['source_files']+[b['source'],b['elf'],b['profile_image'],b['generated_platform_header']]:
        require(pin(row['path'])==row,'build input/output changed')
    abi=b['platform_abi'];cm=abi['reference_cm'];require(pin(cm['path'])==cm,'independent CM reference changed')
    require(recover_resident(cm['path'],b['source']['path'])==abi,'original complete ABI cannot be rederived')
    require(Path(b['generated_platform_header']['path']).read_text()==generate(abi),'generated CX selection differs')
    raw=Path(b['source']['path']).read_bytes();expected=bytearray(raw);seen=[]
    for row in b['patches']:
        address=row['address'];off=address-0x10000000;role=row['target'];entry=b['symbols'][role]
        require(address in abi['replacements'][role]['cx_entries'] and address not in seen,'unexpected or duplicate original patch')
        before=raw[off:off+8];after=struct.pack('<2I',0xe51ff004,entry)
        require(row['before']==before.hex() and row['after']==after.hex() and row['target_address']==entry,'replacement bytes differ')
        expected[off:off+8]=after;seen.append(address)
    require(set(seen)==set(a for r in abi['replacements'].values()for a in r['cx_entries']),'missing selected replacement')
    require(expected==Path(b['profile_image']['path']).read_bytes(),'profile changed beyond recorded replacements')
    elf=ELFFile(io.BytesIO(Path(b['elf']['path']).read_bytes()))
    allocated=b''.join(s.data()for s in elf.iter_sections()if s['sh_flags']&2 and s['sh_type']!='SHT_NOBITS')
    cm_physical=recover(cm['path'],b['source']['path'])['cm-cas'];cm_rel=extract(cm['path'],'cm-cas')
    foreign={r['address']for r in cm_physical['entries'].values()if r['kind']!='MMIO'}
    foreign.update(r['address']for r in cm_rel['functions'].values());foreign.update((0x1036d870,0x10394e78))
    matches=[x for x in sorted(foreign)if struct.pack('<I',x)in allocated]
    require(not matches,'old CM service address remains in selected CX allocated sections')
    for row in abi['initialization'].values():require(struct.pack('<I',row['address'])in allocated,'CX initializer missing from actual ELF')
    reference=Path(__file__).resolve().parents[1]/'evidence/cx64-physical-platform-r1/default-CM-resident31.elf'
    require(Path(cm_elf).read_bytes()==reference.read_bytes(),'default CM entire resident ELF changed')
    return dict(schema='cx64-complete-resident-build-observation/1',passed=True,observer=pin(__file__),build=pin(path),
        CX_ELF=b['elf'],profile=b['profile_image'],original_replacements=b['patches'],
        exact_profile_diff_only_16_recorded_entries=len(seen)==16,CM_service_literal_scan_matches=matches,
        generated_CX_initializers=abi['initialization'],independent_original_ABI_rederived=True,
        default_CM_ELF=pin(cm_elf),previous_CM_ELF=pin(reference),default_CM_complete_ELF_byte_identical=True,
        compiler_validation_only=True,resident_initialization_executed=False,complete_runtime_dependency_closure=False,
        original_Launcher_handoff_qualified=False,OS64_runtime_qualified=False,physical_execution=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('build','cm-elf','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=verify(a.build,a.cm_elf);a.output.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(dict(passed=r['passed'],CX_ELF=r['CX_ELF'])))


if __name__=='__main__':main()
