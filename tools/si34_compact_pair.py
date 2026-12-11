#!/usr/bin/env python3
"""Read-only CM32 ordinary snapshot/cumulative-delta closure on one cold base.

This never creates NAND, rewrites a snapshot, executes CPU code or changes an
older report. Its independent schema is consumable by compact-only observers.
"""
import gzip
import hashlib
import json
from pathlib import Path
import struct
from si34_lifecycle_stock import pin
from si34_compact_ordinary_media import blocks,BLOCK,TOTAL,require
MODEL_SHA='7c5bf98787eb91aba39dc672d95f33d0537c48d0309fea2e172e726002733867'
BOOT_SHA='0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80'
TIME_SHA='4dd13a0e6ef5fe0be45dfcd8a980b4eea3e85c1766109c753cd88018692b2428'
COLD_SHA='fe0f44607d2a12f3d2d10205487fbd29c878e59625b4ecab417003ba2f4dbfd9'
IDENTITY=(0x44494e50,1,32,2,0x10000101,2,0x8c001cc4,0)
# Exact 7c5 model's CPU, memory and device serialization. MEM_MAXSIZE includes
# unused backing beyond CM's active32MiB; every original byte remains intact.
CPU_DEVICES_BYTES=68169834
SCHEMA='si34-compact-ordinary-lifecycle-segment/1'
ORDINARY_RUNNER_SHA='50bfc5215db4ea67a0f11b47544b37e5c2e665b3ddf46da370d4e62b5a2a146d'
COMPACT_RUNNER_SHA='9886668b67375f39f4e44260bd8571f350a9a793366da08cf7a088fcc80cb6cf'

def checked(row):
    require(pin(row['path'])==row,'changed compact input: '+row['path']);return Path(row['path'])

def identity(summary):
    require((summary['model'],summary['product'],summary['ram_mib'])==('cm-cas',272,32),'independent observed CM-C CAS32 identity required')
    profile=summary['cm_identity_profile']
    require((profile['name'],profile['asic_900a0000'],profile['user_hi_900a002c'],profile['user_lo_900a0028'])==('observed-cm-cas-20261205',0x10000101,0x8c001cc4,2),'CM ASIC profile differs')

def overlay_identity(base,delta,target=None):
    """Hash whole logical NAND and, when present, compare every materialized byte."""
    before=[pin(base),pin(delta)];require(before[0]['bytes']==TOTAL and before[0]['sha256']==COLD_SHA,'fixed cold base differs')
    require(not Path(base).stat().st_mode&0o222,'cold base must remain read-only')
    actual=Path(target).open('rb')if target is not None else None
    iterator=iter(blocks(Path(delta)));current=next(iterator,None);digest=hashlib.sha256();dirty=[]
    try:
        with Path(base).open('rb')as source:
            for index in range(1024):
                data=source.read(BLOCK);require(len(data)==BLOCK,'truncated cold image')
                if current is not None and current[0]==index:
                    data=current[1];dirty.append(dict(index=index,sha256=hashlib.sha256(data).hexdigest()));current=next(iterator,None)
                if actual is not None:require(actual.read(BLOCK)==data,'logical NAND differs at block '+str(index))
                digest.update(data)
            require(current is None and not source.read(1)and(actual is None or not actual.read(1)),'NAND bounds')
    finally:
        if actual is not None:actual.close()
    require(before==[pin(base),pin(delta)],'base/delta changed during observation')
    return dict(bytes=TOTAL,sha256=digest.hexdigest(),dirty_blocks=dirty,every_materialized_byte_compared=target is not None)

def snapshot_delta(snapshot,summary,delta,boot1,flash):
    """Compare cumulative dirty blocks byte for byte, then full CPU/device tail."""
    identity(summary);before=[pin(snapshot),pin(delta)];iterator=iter(blocks(Path(delta)));next_delta=next(iterator,None)
    def exact(stream,n):
        require(0<=n<=BLOCK,'bounded snapshot field');data=stream.read(n);require(len(data)==n,'truncated CM snapshot');return data
    with gzip.open(snapshot,'rb')as stream:
        header=exact(stream,1064)
        require(struct.unpack_from('<II',header)==(0xcafebee0,0x504e0106)and struct.unpack_from('<8I',header,1032)==IDENTITY,'explicit PN0106 CM tag required')
        for raw,expected in [(header[8:520],boot1),(header[520:1032],flash)]:
            require(b'\0'in raw and Path(raw.split(b'\0')[0].decode()).resolve()==Path(expected).resolve(),'snapshot path closure differs')
        nand=exact(stream,4232);require(struct.unpack_from('<BBHB3xI',nand)==(0xec,0xa1,2112,6,65536),'CM NAND geometry differs')
        row,column=struct.unpack_from('<2I',nand,2100);buffer_position,state=struct.unpack_from('<2i',nand,4224)
        require(row<65536 and column<=2112 and 0<=buffer_position<=2112 and (state!=0x80 or column+buffer_position<=2112),'NAND controller field bounds')
        flags=nand[49:2097];require(set(flags)<={0,1}and not any(flags[1024:]),'dirty block map')
        extension=struct.unpack('<4I',exact(stream,16));require(extension[:2]==(0x31434e50,1)and extension[2]<=3 and extension[3]==0,'CM NAND controller extension')
        count=0
        for index,flag in enumerate(flags[:1024]):
            if not flag:continue
            data=exact(stream,BLOCK);require(next_delta is not None and next_delta[0]==index and next_delta[1]==data,'snapshot/delta dirty bytes differ');count+=1;next_delta=next(iterator,None)
        require(next_delta is None,'delta block absent from snapshot')
        cpu_start=stream.tell();cpu=exact(stream,208)
        require(list(struct.unpack_from('<16I',cpu))==summary['registers']and struct.unpack_from('<2I',cpu,72)==(summary['control'],summary['ttbr']),'CPU/CP15 snapshot summary mismatch')
        require(struct.unpack('<I',exact(stream,4))[0]==32<<20,'active RAM size differs')
        while True:
            chunk=stream.read(65536)
            if not chunk:break
            require(stream.tell()<=cpu_start+CPU_DEVICES_BYTES,'excess serialized machine state')
        require(stream.tell()==cpu_start+CPU_DEVICES_BYTES,'incomplete serialized machine state')
        length=stream.tell()
    require(before==[pin(snapshot),pin(delta)],'snapshot/delta changed during observation')
    return dict(snapshot=before[0],delta=before[1],dirty_blocks=count,every_dirty_byte_compared=True,CPU_summary_equal=True,complete_original_device_tail=True,decompressed_bytes=length,gzip_trailer_verified=True,snapshot_rewritten=False)

def verify_pair(result_path,base):
    """Admit accepted latest ordinary parents without trusting deleted raw caches."""
    result_path=Path(result_path);before=pin(result_path);r=json.loads(result_path.read_text())
    require(r['schema']in('si34-ordinary-lifecycle-segment/1',SCHEMA)and r['accepted']and r['clean']and r['returncode']==0 and r['NAND_audit_complete']and r['paired_state'],'accepted ordinary closure required')
    require(all(r[k]for k in ('input_bytes_unchanged','media_unchanged_during_guest','ordered','usb_complete'))and r['mutation_intents']==r['commits'],'ordinary input/audit/USB closure required')
    identity(r['summary']);roles={k:r['inputs'][k]for k in ('binary','boot1','fixed_time')}
    require([roles[k]['sha256']for k in roles]==[MODEL_SHA,BOOT_SHA,TIME_SHA],'exact model/Boot1/time closure')
    for row in roles.values():checked(row)
    plan=json.loads(checked(r['plan']).read_text())
    require(plan['inputs']==r['inputs']and plan['physical_execution']is False and plan['snapshot_modified']is False and plan['RAM_or_register_injection']is False,'original plan/input closure differs')
    checked(plan['executed_source'])
    require(plan['runner']['sha256']==plan['executed_source']['sha256'],'executed runner source differs')
    require(plan['environment']['PN_NAND_READONLY']=='1'and plan['environment']['PN_HISTORY_SPARSE_FLAGS']=='1','ordinary read-only environment required')
    if r['schema']!=SCHEMA:
        require(plan['schema']=='si34-ordinary-lifecycle-plan/1'and plan['runner']['sha256']==ORDINARY_RUNNER_SHA,'independently reviewed ordinary runner required')
    else:
        require(plan['schema']=='si34-compact-ordinary-lifecycle-plan/1'and plan['cumulative_snapshot_overlay']and not plan['raw_NAND_created'],'compact plan closure required')
        require(plan['runner']['sha256']==COMPACT_RUNNER_SHA,'independently reviewed compact runner required')
        for row in plan['helper_sources']:checked(row)
    pair=r['paired_state'];snapshot=checked(pair['snapshot']);base_pin=pin(base)
    require(base_pin['sha256']==COLD_SHA and base_pin['bytes']==TOTAL,'canonical cold base required')
    if r['schema']==SCHEMA:
        require(pair['media_base']==base_pin,'compact base changed');delta=checked(pair['media_delta']);expected=pair['reconstructed_media'];target=None;flash=base_pin['path']
    else:
        delta=result_path.parent/'final.delta';expected=pair['media'];target=Path(expected['path'])if Path(expected['path']).exists()else None;flash=expected['path']
        if target is not None:checked(expected)
    logical=overlay_identity(base,delta,target)
    require(all(logical[k]==expected[k]for k in ('bytes','sha256')),'logical parent media differs')
    state=snapshot_delta(snapshot,r['summary'],delta,roles['boot1']['path'],flash)
    require(pin(result_path)==before,'parent result changed')
    return dict(schema='si34-compact-ordinary-pair-verification/1',result=before,base=base_pin,snapshot=pair['snapshot'],delta=pin(delta),logical_media={k:logical[k]for k in ('bytes','sha256')},overlay=logical,snapshot_verification=state,roles=roles,read_only=True,model_executed=False,raw_NAND_created=False)


def read_compact_ram(result_path,base):
    """Observer interface: native32MiB bytes + exact pair proof, no fake schema."""
    from si34_launcher_handoff.read_stock_vfs import read_ram
    proof=verify_pair(result_path,base);result=json.loads(Path(result_path).read_text())
    data,layout=read_ram(proof['snapshot']['path'],result['summary'])
    require(pin(result_path)==proof['result']and pin(proof['snapshot']['path'])==proof['snapshot'],'inputs changed during RAM read')
    return data,dict(pair=proof,serialized_layout=layout,guest_execution=False,raw_NAND_created=False)
