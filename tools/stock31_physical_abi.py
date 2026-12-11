#!/usr/bin/env python3
"""Recover exact original physical-service bindings; never execute a guest."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from stock31_abi import PROFILES
from verify_cx64_original_baseline import pin, require

FUNCTIONS = {
    'SET_OPTION': (0x1036f694, 0x10385bac),
    'FX_OP0': (0x10370274, 0x1038678c),
    'FX_OP1': (0x1037031c, 0x10386834),
    'FX_OP2': (0x103703f8, 0x10386910),
    'FX_OP3': (0x103704f4, 0x10386a0c),
    'FX_OP4': (0x103706d4, 0x10386bec),
    'DEVICE_INIT': (0x10370de4, 0x103872fc),
    'CAPACITY': (0x103731a4, 0x103896bc),
    'DISK_INFO': (0x103731fc, 0x10389714),
    'VBF_CREATE': (0x10373f8c, 0x1038a4a4),
    'VBF_DESTROY': (0x103743e8, 0x1038a900),
    'FIM_CREATE': (0x1037ab2c, 0x10391044),
    'FIM_DESTROY': (0x1037b094, 0x103915ac),
    'FML_CREATE': (0x1037c2c0, 0x103927d8),
    'FML_DESTROY': (0x1037c6d4, 0x10392bec),
    'GEOMETRY': (0x1037e1fc, 0x10394714),
    'NAND_SAMPLE': (0x10388ec4, 0x1039f3dc),
    'REL_FLUSH': (0x10396060, 0x103ac578),
    'REL_READY': (0x1039a38c, 0x103b08a4),
    'REL_RESOLVE': (0x1039a3c8, 0x103b08e0),
    'REL_RELEASE': (0x103b29c8, 0x103c8ee0),
}
GLOBALS = {
    'VBF_SLOT': (0x10b22ca8, 0x10ad1ca4, 0x10374004, 0x1038a51c),
    'VBF_AUX_SLOT': (0x10b22ccc, 0x10ad1cc8, 0x10374674, 0x1038ab8c),
    'FIM_SLOT': (0x10b22cec, 0x10ad1ce8, 0x1037ab78, 0x10391090),
    'FML_SLOT': (0x10b22cf0, 0x10ad1cec, 0x1037c304, 0x1039281c),
    'FML_AUX_SLOT': (0x10b22d10, 0x10ad1d0c, 0x1037c388, 0x103928a0),
    'FML_COUNT_SLOT': (0x10b22d14, 0x10ad1d10, 0x1037c5cc, 0x10392ae4),
    'FML_CURRENT_SLOT': (0x10b22d18, 0x10ad1d14, 0x1037c4f0, 0x10392a08),
    'NTM_INTERFACE': (0x10b22d38, 0x10ad1d34, 0x10388b20, 0x1039f038),
    'FX_MOUNT': (0x10bbe804, 0x10b6d2b4, 0x1036c61c, 0x10382b34),
    'FX_DESCRIPTOR': (0x10bbeb9c, 0x10b6d64c, 0x1036e438, 0x10384950),
    'FX_REGISTRY': (0x10bbed54, 0x10b6d804, 0x1036e248, 0x10384760),
    'FX_DRIVER_SLOT': (0x10bbeebc, 0x10b6d96c, 0x10370384, 0x1038689c),
}


def normalize(data):
    # Keep an exact byte-for-byte transform while avoiding millions of Python
    # integers and the argument tuple created by unpack/pack on whole images.
    # Independent ABI matching remains over the complete normalized image.
    size=len(data)//4*4;out=bytearray(size)
    for index,(word,) in enumerate(struct.iter_unpack('<I',memoryview(data)[:size])):
        if word&0x0e000000==0x0a000000:word&=0xff000000
        elif word&0x0f7f0000==0x051f0000:word&=0xfffff000
        elif 0x10000000<=word<0x14000000:word=0x10000000
        struct.pack_into('<I',out,index*4,word)
    return bytes(out)


def recover(cm_path,cx_path):
    paths=(Path(cm_path),Path(cx_path));images=[p.read_bytes()for p in paths]
    for raw,target in zip(images,('cm-cas','cx')):
        require(len(raw)==PROFILES[target]['raw_bytes'] and hashlib.sha256(raw).hexdigest()==PROFILES[target]['raw_sha256'],'wrong exact original '+target)
    normalized=[normalize(raw)for raw in images]
    result={}
    for index,target in enumerate(('cm-cas','cx')):
        raw=images[index];rows={}
        def word(address):
            require(address%4==0 and 0x10000000<=address<=0x10000000+len(raw)-4,'literal outside original image')
            return struct.unpack_from('<I',raw,address-0x10000000)[0]
        def load(pc):
            ins=word(pc);require(ins&0x0fff0000==0x059f0000,'not original positive ARM literal load')
            at=pc+8+(ins&4095)
            return dict(instruction=pc,instruction_word=ins,literal=at,value=word(at))
        for name,addresses in FUNCTIONS.items():
            address=addresses[index];off=address-0x10000000
            shape=normalized[index][off:off+96]
            require(shape==normalized[0][addresses[0]-0x10000000:addresses[0]-0x10000000+96],name+' structure differs')
            require(normalized[index].find(shape)==off and normalized[index].find(shape,off+1)<0,name+' normalized entry is ambiguous')
            rows[name]=dict(address=address,kind='function',bytes=96,sha256=hashlib.sha256(raw[off:off+96]).hexdigest(),normalized_unique_in_exact_image=True)
        for name,values in GLOBALS.items():
            evidence=load(values[2+index]);require(evidence['value']==values[index],name+' independently decoded global differs')
            rows[name]=dict(address=evidence['value'],kind='global',literal_load=evidence)
        # FIM device-zero table -> NTM candidate-list -> first callback table.
        pc=(0x1037ab5c,0x10391074)[index];origin=load(pc)
        first=word(origin['value']);callback=word(first)
        require(callback==(0x10aaec34,0x10a59754)[index],'FIM callback chain differs')
        rows['FIM_CALLBACK']=dict(address=callback,kind='callback-table',literal_load=origin,
            table=origin['value'],list=first,table_bytes=48,table_sha256=hashlib.sha256(raw[callback-0x10000000:callback-0x10000000+48]).hexdigest())
        rows['CONTROLLER']=dict(address=0x8fff1000,kind='MMIO',requires_actual_mapped_device_observation=True)
        rows['APERTURE']=dict(address=0x81000000,kind='MMIO',requires_actual_mapped_device_observation=True)
        result[target]=dict(schema='stock31-physical-ABI-descriptor/1',target=target,raw=pin(paths[index]),
            signature=PROFILES[target]['signature'],product=PROFILES[target]['product'],RAM_bytes=PROFILES[target]['ram_bytes'],
            entries=rows,derivation='21 independently unique normalized original entry windows; each global is decoded from its own original ARM PC-relative load; FIM callback follows two original data tables.',
            resident_execution_qualified=False,OS64_runtime_qualified=False,physical_execution=False)
    return result


def generate(descriptor):
    require(descriptor['target']=='cx','generated override is exact original CX only')
    return '\n'.join(['#define PNR_STOCK31_SELECTION '+hex(descriptor['signature'])+'u',
        *['#define PNR31_'+name+' '+hex(row['address'])+'u'for name,row in descriptor['entries'].items()],''])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cm','cx','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=recover(a.cm,a.cx);a.output.mkdir(parents=True,exist_ok=False)
    for target,row in r.items():(a.output/(target+'.json')).write_text(json.dumps(row,indent=2)+'\n')
    (a.output/'cx-physical-selected.h').write_text(generate(r['cx']))
    print(json.dumps(dict(functions=len(FUNCTIONS),globals=len(GLOBALS),callback_tables=1,output=str(a.output))))


if __name__=='__main__':main()
