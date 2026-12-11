#!/usr/bin/env python3
"""Observe stopped original CX physical-storage objects without any guest call."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from stock31_physical_abi import recover
from verify_cx64_original_baseline import pin, require
from verify_cx64_ordinary_sdk import read_memory


def observe(memory,descriptor,raw):
    require(descriptor['target']=='cx' and hashlib.sha256(raw).hexdigest()==descriptor['raw']['sha256'],'wrong CX original physical ABI')
    entries=descriptor['entries'];address=lambda key:entries[key]['address']
    def w(at):return struct.unpack('<I',memory.virtual(at,4))[0]
    def words(at,size):return list(struct.unpack('<%dI'%(size//4),memory.virtual(at,size)))
    def object_at(at,size):
        require(at%4==0 and 0x10000000<=at<=0x14000000-size,'original object outside CX RAM')
        return dict(address=at,bytes=size,hex=memory.virtual(at,size).hex())
    code=[]
    for name,row in entries.items():
        if row['kind']=='function':
            data=memory.virtual(row['address'],row['bytes'])
            require(hashlib.sha256(data).hexdigest()==row['sha256'],'live original function changed: '+name)
            code.append(dict(name=name,address=row['address'],bytes=row['bytes'],sha256=row['sha256']))
        if 'literal_load' in row:
            l=row['literal_load'];require(w(l['instruction'])==l['instruction_word'] and w(l['literal'])==l['value'],'live original literal changed')
    fim=w(address('FIM_SLOT'));fml=w(address('FML_SLOT'));vbf=address('VBF_SLOT')
    require(fim and fml and w(vbf) and w(address('FML_CURRENT_SLOT'))==fml and
            (w(address('FML_COUNT_SLOT'))&65535)==1,'original FIM/FML/VBF absent')
    require(w(fim+8)==address('FIM_CALLBACK') and w(address('FIM_CALLBACK'))==struct.unpack_from('<I',raw,address('FIM_CALLBACK')-0x10000000)[0],'FIM callback differs')
    device_handle=w(fim);device=w(device_handle);disk_handle=w(fml);disk=w(disk_handle)
    require(w(disk+8)==fml and w(disk+12)==vbf and w(disk+16)==device,'original disk device chain differs')
    driver=w(address('FX_DRIVER_SLOT'));require(w(driver+8)==disk,'original FX driver disk chain differs')
    options=words(device+0x10,16)
    require(options==[address('CONTROLLER'),0x400000,0,0xffffffff],'actual original CX device options differ')
    disk_options=words(disk+0x78,12)+[struct.unpack('<H',memory.virtual(disk+0x84,2))[0]]
    require(disk_options==[1000,3000,1000,32],'actual original disk options differ')
    ntm=words(address('NTM_INTERFACE'),12)
    require(ntm==[address('CONTROLLER'),address('APERTURE'),1],'actual original NTM interface differs')
    mappings={name:dict(virtual=address(name),physical=memory.translate(address(name)))for name in ('CONTROLLER','APERTURE')}
    require(all(x['virtual']==x['physical']for x in mappings.values()),'native device mapping differs')
    fx=words(address('FX_DESCRIPTOR'),44)
    require(fx[:5]==[address('FX_OP'+str(i))for i in range(5)] and fx[6]==1 and fx[9:]==[0x307866,0x7866],'actual FX operations differ')
    registry=words(address('FX_REGISTRY'),36)
    require(registry[0]==1 and registry[5]==address('FX_DESCRIPTOR') and registry[7]==0x307866,'actual FX registry differs')
    objects={name:object_at(at,size)for name,at,size in (
        ('FIM',fim,0x48),('FML',fml,0x28),('VBF_slot',vbf,40),('VBF',w(vbf),0xa4c),
        ('device',device,0x90),('disk',disk,0x98),('driver',driver,16),
        ('FX_registry',address('FX_REGISTRY'),36),('FX_mount',address('FX_MOUNT'),40))}
    return dict(schema='cx64-original-physical-object-observation/1',original_code_matches=code,
        device_options=options,disk_options=disk_options,NTM_interface=ntm,device_mappings=mappings,
        objects=objects,FIM_callback=address('FIM_CALLBACK'),native_page_bytes=w(disk+0x20),
        native_disk_geometry=words(disk+0x34,20),actual_original_object_links_validated=True,
        guest_calls_executed=False,new_device_created=False,resident_integration_qualified=False,
        OS64_runtime_qualified=False,physical_execution=False,
        limitation='Live stock object shapes/configuration only. Handles and locks must never seed a fresh resident; CX create/release and full lifecycle remain unqualified.')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cm','cx','result','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=json.loads(a.result.read_text());require(r['accepted'],'ordinary parent not accepted')
    descriptor=recover(a.cm,a.cx)['cx'];memory=read_memory(a.result.parent,r)
    out=observe(memory,descriptor,a.cx.read_bytes());out.update(parent=pin(a.result),snapshot=pin(a.result.parent/'final.snp'),descriptor=descriptor,observer=pin(__file__))
    a.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({k:out[k]for k in ('device_options','disk_options','native_page_bytes','native_disk_geometry')}))


if __name__=='__main__':main()
