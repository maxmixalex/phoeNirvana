#!/usr/bin/env python3
"""Checkpoint one completed clean PN0306 segment without copying its NAND.

The immutable source NAND plus the actual exported delta reconstruct the exact
paired media. Generated RAM dumps are reproducible from their exact sample SNP.
This only reads completed output; it does not run or migrate a guest.
"""
import argparse
import gzip
import hashlib
import io
import json
import struct
from pathlib import Path
import tarfile
from pack_si34_cm_power_evidence import ram_offset
from si34_usb_cable_profile import pin


def prove_cumulative_media(base, delta, media):
    """Compare every byte without creating or changing any NAND image."""
    base,delta,media=map(Path,(base,delta,media));before=[pin(p) for p in (base,delta,media)]
    assert before[0]['bytes']==before[2]['bytes']==138412032
    block_bytes=2112*64;offsets={}
    with delta.open('rb') as d:
        assert d.read(8)==b'PNDELTA1'
        page,pages,log,count=struct.unpack('<4I',d.read(16))
        assert (page,pages,log)==(2112,65536,6) and count<=1024
        assert before[1]['bytes']==24+count*(4+block_bytes)
        last=-1
        for _ in range(count):
            index=struct.unpack('<I',d.read(4))[0];assert last<index<1024;last=index
            offsets[index]=d.tell();d.seek(block_bytes,1)
        with base.open('rb') as b,media.open('rb') as m:
            for index in range(1024):
                expected=b.read(block_bytes)
                if index in offsets:d.seek(offsets[index]);expected=d.read(block_bytes)
                assert len(expected)==block_bytes and m.read(block_bytes)==expected
            assert not b.read(1) and not m.read(1)
    assert before==[pin(p) for p in (base,delta,media)]
    return dict(base=before[0],delta=before[1],media=before[2],blocks_compared=1024,
        every_byte_compared=True,files_written=False)


def checkpoint(result, output, cumulative_base=None):
    result,output=Path(result).resolve(),Path(output).resolve()
    r=json.loads(result.read_text());folder=result.parent
    assert r['schema']=='si34-wfi-stock-segment/1' and r['clean']
    assert r['inputs_unchanged'] and r['media_unchanged_during_guest']
    assert r['NAND_audit_complete'] and r['mutation_intents']==r['commits']
    assert all(pin(x['path'])==x for x in r['paired_state'].values())
    proof=None
    if cumulative_base is None:assert pin(r['inputs']['nand']['path'])==r['inputs']['nand']
    else:proof=prove_cumulative_media(cumulative_base,folder/'final.delta',r['paired_state']['media']['path'])
    ram_offset(Path(r['paired_state']['snapshot']['path']))
    members={};derived=[]
    for f in sorted(folder.rglob('*')):
        if not f.is_file():continue
        assert not f.is_symlink()
        name=f.relative_to(folder).as_posix()
        if name=='media.raw':continue
        if f.name.endswith('.ram.bin'):
            snp=f.with_name(f.name[:-8]+'.snp');offset=ram_offset(snp)
            expected=pin(f);h=hashlib.sha256();n=0
            with gzip.open(snp,'rb') as source:
                source.seek(offset)
                for _ in range(512):
                    b=source.read(65536);assert len(b)==65536;h.update(b);n+=len(b)
            assert n==expected['bytes']==32<<20 and h.hexdigest()==expected['sha256']
            derived.append(dict(path=name,source_snapshot=snp.relative_to(folder).as_posix(),
                offset=offset,original=expected))
            continue
        members[name]=pin(f)
    assert 'RESULT.json' in members and 'final.snp' in members and 'final.delta' in members
    manifest=dict(schema='si34-PN0306-clean-segment-checkpoint/2' if proof else 'si34-PN0306-clean-segment-checkpoint/1',members=members,
        paired_media=r['paired_state']['media'],source_media=r['inputs']['nand'],
        delta=members['final.delta'],derived_RAM=derived,
        parent_result=r['inputs'].get('parent'),model=r['inputs']['binary'],
        cumulative_base_reconstruction=proof,original_source_pin_verified_now=proof is None,
        original_source_pin_is_historical_when_flat_base_proven=proof is not None,
        checkpoint_tool=pin(__file__),source_NAND_and_model_are_separate_dependencies=True,
        guest_executed=False,snapshot_or_media_modified=False,physical_execution=False)
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('xb') as target,tarfile.open(fileobj=target,mode='w') as archive:
        for name,row in members.items():archive.add(row['path'],arcname=name,recursive=False)
        b=(json.dumps(manifest,indent=2)+'\n').encode()
        info=tarfile.TarInfo('CHECKPOINT.json');info.size=len(b);info.mode=0o644
        archive.addfile(info,io.BytesIO(b))
    with tarfile.open(output) as archive:
        assert {x.name for x in archive.getmembers()}==set(members)|{'CHECKPOINT.json'}
        for name,row in members.items():
            h=hashlib.sha256();n=0
            with archive.extractfile(name) as source:
                for b in iter(lambda:source.read(65536),b''):h.update(b);n+=len(b)
            assert (n,h.hexdigest())==(row['bytes'],row['sha256'])
    assert all(pin(x['path'])==x for x in members.values())
    receipt=dict(schema='si34-PN0306-checkpoint-verified/1',archive=pin(output),
        members_verified=len(members),source_media=r['inputs']['nand'],
        paired_media=r['paired_state']['media'],source_result=pin(result),
        cumulative_base_reconstruction=proof,
        independent_model_and_source_media_still_required=proof is None,
        independent_model_and_cumulative_base_required=proof is not None)
    with output.with_suffix('.json').open('x') as target:json.dump(receipt,target,indent=2);target.write('\n')
    return receipt


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--result',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--cumulative-base',type=Path)
    a=p.parse_args();print(json.dumps(checkpoint(a.result,a.output,a.cumulative_base)))


if __name__=='__main__':main()
