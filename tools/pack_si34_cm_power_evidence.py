#!/usr/bin/env python3
"""Pack exact completed power evidence once, then verify lossless reconstruction.

No guest executes. One original NAND plus each real exported delta reconstructs
all endpoint media. Sample RAM is reconstructed from its exact PN0306 snapshot.
Original paths/hashes are preserved as provenance, never rewritten inside JSON.
"""
import argparse,gzip,hashlib,io,json,os,shutil,struct,tarfile
from pathlib import Path
from si34_usb_cable_profile import pin
from si34_lifecycle_stock import apply_delta
ROOT=Path(__file__).resolve().parents[1]

def equal(path,row):
    p=pin(path);assert (p['bytes'],p['sha256'])==(row['bytes'],row['sha256']);return p

def ram_offset(snapshot):
    with gzip.open(snapshot,'rb')as f:
        assert struct.unpack('<II',f.read(8))==(0xcafebee0,0x504e0306)
        f.seek(1064);n=f.read(4232);assert len(n)==4232
        assert struct.unpack_from('<BBHB3xI',n)==(0xec,0xa1,2112,6,65536)
        d=n[49:49+2048];assert all(v in(0,1)for v in d)and not any(d[1024:])
        ext=struct.unpack('<4I',f.read(16));assert ext[:2]==(0x31434e50,1)and ext[2]<=5 and not ext[3]
        offset=1064+4232+16+sum(d)*135168+204+4
        f.seek(offset);assert struct.unpack('<I',f.read(4))[0]==32<<20
        return offset+4+0x80000

def pack(a):
    assert not a.output.exists();members={};derived=[];segments=[]
    def add(path,arc):
        path=Path(path);assert path.is_file()and not path.is_symlink()and arc not in members
        members[arc]=dict(**pin(path),mode=path.stat().st_mode&0o777)
    first=json.loads((a.segment[0]/'RESULT.json').read_text())
    for name in ('nand','boot1','fixed_time'):add(first['inputs'][name]['path'],'inputs/'+name)
    for folder in a.segment:
        r=json.loads((folder/'RESULT.json').read_text());assert r['clean']and r['inputs_unchanged']and r['NAND_audit_complete']
        assert r['mutation_intents']==r['commits'];equal(folder/'media.raw',r['paired_state']['media'])
        base='segments/'+folder.name;segments.append(dict(name=folder.name,input_media=r['inputs']['nand'],
            output_media=r['paired_state']['media'],base=base))
        for f in sorted(folder.rglob('*')):
            if not f.is_file():continue
            arc=base+'/'+str(f.relative_to(folder))
            if f==folder/'media.raw':continue
            if f.name.endswith('.ram.bin'):
                snp=f.with_name(f.name[:-8]+'.snp');off=ram_offset(snp);row=pin(f)
                with gzip.open(snp,'rb')as src:
                    src.seek(off);h=hashlib.sha256();n=0
                    for _ in range(512):b=src.read(65536);assert len(b)==65536;h.update(b);n+=len(b)
                assert n==row['bytes']and h.hexdigest()==row['sha256']
                derived.append(dict(archive_path=arc,snapshot=base+'/'+str(snp.relative_to(folder)),offset=off,original=row))
            else:add(f,arc)
    for f in sorted(a.build.rglob('*')):
        if f.is_file()and f.suffix not in ('.o','.d','.pyc'):add(f,'model/'+str(f.relative_to(a.build)))
    for f in sorted((ROOT/'tools').glob('*.py')):
        # The preserved tool folder makes all local imports directly available.
        add(f,'tools/'+f.name)
    for f in sorted((ROOT/'models/profiles/si34-cm-power-functional').glob('*')):add(f,'profile/'+f.name)
    for f in sorted((ROOT/'evidence/si34-cm-power-functional/20261209').rglob('*')):
        if f.is_file():add(f,'review/'+str(f.relative_to(ROOT/'evidence/si34-cm-power-functional/20261209')))
    add(ROOT/'docs/SI34-CM-FUNCTIONAL-POWER.zh-CN.md','review/README.zh-CN.md')
    manifest=dict(schema='si34-cm-power-lossless-bundle/1',members=members,segments=segments,
        reconstructed_RAM=derived,base_NAND='inputs/nand',guest_executed=False,original_files_modified=False)
    with tarfile.open(a.output,'w:gz',compresslevel=6)as t:
        for arc,row in members.items():t.add(row['path'],arcname=arc,recursive=False)
        data=(json.dumps(manifest,indent=2)+'\n').encode();info=tarfile.TarInfo('MANIFEST.json');info.size=len(data);info.mode=0o644;t.addfile(info,io.BytesIO(data))
    for row in members.values():equal(row['path'],row)
    receipt=dict(archive=pin(a.output),members=len(members),endpoint_count=len(segments),reconstructed_RAM_count=len(derived),source_inputs_unchanged=True)
    a.output.with_suffix('.json').write_text(json.dumps(receipt,indent=2)+'\n');print(json.dumps(receipt))

def restore(a):
    assert not a.output.exists();a.output.mkdir(parents=True);total=0
    with tarfile.open(a.archive,'r:gz')as t:
        manifest=json.load(t.extractfile('MANIFEST.json'));assert manifest['schema']=='si34-cm-power-lossless-bundle/1'
        expected=set(manifest['members'])|{'MANIFEST.json'}
        for m in t.getmembers():
            assert m.name in expected and m.isfile()and not Path(m.name).is_absolute()and '..'not in Path(m.name).parts
            total+=m.size;assert m.size<=180<<20 and total<2<<30
            dest=a.output/m.name;dest.parent.mkdir(parents=True,exist_ok=True)
            with t.extractfile(m)as src,dest.open('xb')as dst:shutil.copyfileobj(src,dst,1<<20)
            dest.chmod(m.mode&0o777)
        assert {m.name for m in t.getmembers()}==expected
    for arc,row in manifest['members'].items():equal(a.output/arc,row)
    base=a.output/manifest['base_NAND'];available={pin(base)['sha256']:base};media=[]
    for s in manifest['segments']:
        src=available[s['input_media']['sha256']];equal(src,s['input_media'])
        dest=a.output/s['base']/'media.raw';shutil.copyfile(src,dest);dest.chmod(0o644)
        apply_delta(dest,a.output/s['base']/'final.delta');equal(dest,s['output_media']);dest.chmod(0o444)
        available[s['output_media']['sha256']]=dest;media.append(pin(dest))
    for row in manifest['reconstructed_RAM']:
        snp=a.output/row['snapshot'];assert ram_offset(snp)==row['offset'];dest=a.output/row['archive_path']
        with gzip.open(snp,'rb')as src,dest.open('xb')as dst:
            src.seek(row['offset'])
            for _ in range(512):b=src.read(65536);assert len(b)==65536;dst.write(b)
        equal(dest,row['original'])
    receipt=dict(schema='si34-cm-power-lossless-restore/1',passed=True,archive=pin(a.archive),members_verified=len(manifest['members']),
        media=media,RAM_dumps_verified=len(manifest['reconstructed_RAM']),guest_executed=False,original_files_modified=False)
    (a.output/'RESTORE-VERIFIED.json').write_text(json.dumps(receipt,indent=2)+'\n');print(json.dumps(dict(passed=True,media=len(media),RAM=receipt['RAM_dumps_verified'])))
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    q=sub.add_parser('pack');q.add_argument('--build',type=Path,required=True);q.add_argument('--segment',type=Path,action='append',required=True);q.add_argument('--output',type=Path,required=True)
    q=sub.add_parser('restore');q.add_argument('--archive',type=Path,required=True);q.add_argument('--output',type=Path,required=True)
    a=p.parse_args();pack(a)if a.action=='pack'else restore(a)
if __name__=='__main__':main()
