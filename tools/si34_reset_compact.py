#!/usr/bin/env python3
"""Losslessly pack/reset evidence using external baseline + verified block deltas.

Packing never deletes or replaces source evidence. Each reconstructed raw block
is compared directly with the source, and every other file round-trips through
its gzip object. The restore command refuses a pre-existing destination.
"""
import argparse, gzip, hashlib, json, os, shutil, struct
from pathlib import Path, PurePosixPath

PAGE, PAGES, LOG, BLOCK = 2112, 65536, 6, 2112*64
TOTAL = PAGE*PAGES

def require(ok, message):
    if not ok: raise ValueError(message)

def digest(path):
    h=hashlib.sha256();n=0
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(1<<20),b''):h.update(b);n+=len(b)
    return {'bytes':n,'sha256':h.hexdigest()}

def delta_blocks(path):
    with gzip.open(path,'rb') as f:
        require(f.read(8)==b'PNDELTA1','delta signature')
        header=f.read(16);require(len(header)==16,'delta header')
        page,pages,log,count=struct.unpack('<4I',header)
        require((page,pages,log)==(PAGE,PAGES,LOG) and count<=PAGES//64,'delta geometry')
        previous=-1
        for _ in range(count):
            raw=f.read(4);require(len(raw)==4,'delta block number')
            index=struct.unpack('<I',raw)[0]
            require(previous<index<PAGES//64,'delta order/range');previous=index
            b=f.read(BLOCK);require(len(b)==BLOCK,'truncated delta block')
            yield index,b
        require(not f.read(1),'delta trailing bytes')

def reconstructed(base,delta):
    it=iter(delta_blocks(delta));item=next(it,None)
    with base.open('rb') as f:
        for index in range(PAGES//64):
            b=f.read(BLOCK);require(len(b)==BLOCK,'base truncated')
            if item is not None and item[0]==index:
                b=item[1];item=next(it,None)
            yield b
        require(not f.read(1) and item is None,'base/delta bounds')

def publish(temp,objects):
    p=digest(temp);target=objects/(p['sha256']+'.gz')
    if target.exists():
        require(digest(target)==p,'existing object differs');temp.unlink()
    else:temp.rename(target)
    return dict(p,file='objects/'+target.name)

def pack(source,base,out):
    source=source.resolve(strict=True);base=base.resolve(strict=True);out=out.resolve()
    require(source.is_dir() and not out.exists(),'source/destination')
    require(not base.stat().st_mode&0o222,'baseline must be read-only')
    baseline=digest(base);require(baseline['bytes']==TOTAL,'baseline geometry')
    files=sorted(p for p in source.rglob('*') if p.is_file())
    require(files and not any(p.is_symlink() for p in source.rglob('*')),'symlinks or empty source')
    out.mkdir(parents=True);objects=out/'objects';objects.mkdir()
    cache={};entries=[];raw_count=0;verified_bytes=0
    for number,path in enumerate(files):
        before=digest(path);raw=path.name.endswith('.nand.raw')
        require(not raw or before['bytes']==TOTAL,'phase NAND size')
        key=(raw,before['sha256']);obj=cache.get(key)
        if obj is None:
            temp=objects/('.partial-'+str(number))
            with temp.open('xb') as stream,gzip.GzipFile(filename='',mode='wb',fileobj=stream,compresslevel=6,mtime=0) as z:
                if raw:
                    changed=[]
                    with path.open('rb') as a,base.open('rb') as b:
                        for i in range(PAGES//64):
                            if a.read(BLOCK)!=b.read(BLOCK):changed.append(i)
                    z.write(b'PNDELTA1'+struct.pack('<4I',PAGE,PAGES,LOG,len(changed)))
                    with path.open('rb') as f:
                        for i in changed:
                            f.seek(i*BLOCK);b=f.read(BLOCK);require(len(b)==BLOCK,'source changed size')
                            z.write(struct.pack('<I',i));z.write(b)
                else:
                    with path.open('rb') as f:shutil.copyfileobj(f,z,1<<20)
            obj=publish(temp,objects);cache[key]=obj
        encoded=out/obj['file'];h=hashlib.sha256();count=0
        decoded=reconstructed(base,encoded) if raw else None
        with path.open('rb') as original:
            if raw:
                for b in decoded:
                    require(original.read(len(b))==b,'raw reconstruction differs');h.update(b);count+=len(b)
            else:
                with gzip.open(encoded,'rb') as z:
                    for b in iter(lambda:z.read(1<<20),b''):
                        require(original.read(len(b))==b,'gzip reconstruction differs');h.update(b);count+=len(b)
            require(not original.read(1),'source changed size')
        require({'bytes':count,'sha256':h.hexdigest()}==before,'reconstructed hash differs')
        require(digest(path)==before,'source changed while packing')
        entries.append({'path':str(path.relative_to(source)),'mode':path.stat().st_mode&0o777,
            'original':before,'codec':'PNDELTA1+gzip-relative-baseline' if raw else 'gzip', 'object':obj})
        raw_count+=int(raw);verified_bytes+=count
    require(digest(base)==baseline,'baseline changed')
    tree={'schema':'si34-reset-lossless-tree/1','source_root':str(source),
        'external_baseline':dict(baseline,path=str(base),mode=oct(base.stat().st_mode&0o777)),
        'entries':entries,'source_files_deleted':False,'all_source_bytes_compared_to_reconstruction':True}
    (out/'TREE.json').write_text(json.dumps(tree,indent=2)+'\n')
    report={'schema':'si34-reset-lossless-verification/1','tree':digest(out/'TREE.json'),
        'file_count':len(entries),'raw_phase_count':raw_count,'verified_reconstructed_bytes':verified_bytes,
        'unique_objects':len(list(objects.iterdir())),'object_bytes':sum(p.stat().st_size for p in objects.iterdir()),
        'external_baseline':tree['external_baseline'],'source_files_deleted':False,
        'all_source_bytes_compared_to_reconstruction':True,'tool':digest(Path(__file__)),
        'persistent_checkpoint_complete':False}
    (out/'VERIFIED.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))

def restore(bundle,base,destination):
    bundle=bundle.resolve(strict=True);base=base.resolve(strict=True);destination=destination.resolve()
    tree=json.loads((bundle/'TREE.json').read_text());require(tree['schema']=='si34-reset-lossless-tree/1','tree schema')
    require(digest(base)=={k:tree['external_baseline'][k] for k in ('bytes','sha256')},'wrong external baseline')
    require(not destination.exists(),'destination must not exist');destination.mkdir(parents=True)
    paths=set();verified=set()
    for entry in tree['entries']:
        relative=PurePosixPath(entry['path'])
        require(not relative.is_absolute() and '..' not in relative.parts and str(relative) not in paths,'unsafe/duplicate path')
        paths.add(str(relative));target=destination/relative;target.parent.mkdir(parents=True,exist_ok=True)
        obj=entry['object'];expected_file='objects/'+obj['sha256']+'.gz'
        require(obj['file']==expected_file,'invalid object path');encoded=bundle/expected_file
        if expected_file not in verified:
            require(digest(encoded)=={k:obj[k] for k in ('bytes','sha256')},'object hash differs');verified.add(expected_file)
        with target.open('xb') as f:
            if entry['codec']=='PNDELTA1+gzip-relative-baseline':
                for b in reconstructed(base,encoded):f.write(b)
            else:
                require(entry['codec']=='gzip','unknown codec')
                with gzip.open(encoded,'rb') as z:shutil.copyfileobj(z,f,1<<20)
        require(digest(target)==entry['original'],'restored file differs');os.chmod(target,entry['mode'])
    receipt={'schema':'si34-reset-lossless-restored/1','tree':digest(bundle/'TREE.json'),'files':len(paths),
        'original_root':tree['source_root'],'restored_root':str(destination),
        'embedded_absolute_paths_unchanged':True,'all_restored_hashes_match':True}
    (destination/'RESTORE-RECEIPT.json').write_text(json.dumps(receipt,indent=2)+'\n');print(json.dumps(receipt))

def main():
    ap=argparse.ArgumentParser(description=__doc__);sub=ap.add_subparsers(dest='command',required=True)
    a=sub.add_parser('pack');a.add_argument('--source',type=Path,required=True)
    b=sub.add_parser('restore');b.add_argument('--bundle',type=Path,required=True)
    for p in (a,b):p.add_argument('--base',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    args=ap.parse_args()
    if args.command=='pack':pack(args.source,args.base,args.output)
    else:restore(args.bundle,args.base,args.output)

if __name__=='__main__':main()
