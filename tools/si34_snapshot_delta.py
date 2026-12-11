#!/usr/bin/env python3
"""Preserve exact native gzip snapshots as verified deltas of inflated bytes.

No model state is interpreted or changed. Every pack reconstructs the original
compressed file byte-for-byte before publication. A base snapshot is an explicit
content-addressed dependency; a changed gzip implementation must reproduce the
pinned target or restoration fails without publishing a replacement.
"""
import argparse
import filecmp
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zlib

from si34_file_delta import pack as pack_delta,restore as restore_delta,pin,require,sync_directory

LIMIT=256*1024*1024


def inflate(source,target):
    count=0
    with gzip.open(source,'rb') as src,target.open('xb') as dst:
        while True:
            chunk=src.read(65536)
            if not chunk:break
            count+=len(chunk);require(count<=LIMIT,'snapshot exceeds explicit size bound');dst.write(chunk)
    return pin(target)


def deflate(source,target):
    c=zlib.compressobj(6,zlib.DEFLATED,31)
    with source.open('rb') as src,target.open('xb') as dst:
        while True:
            chunk=src.read(65536)
            if not chunk:break
            dst.write(c.compress(chunk))
        dst.write(c.flush());dst.flush();os.fsync(dst.fileno())


def zstd_delta(base,source,target,decode=False):
    executable=shutil.which('zstd');require(executable is not None,'zstd CLI is required for this snapshot package')
    command=[executable,'-q','--patch-from='+str(base),'-M1024MB']
    command+=['-d'] if decode else ['-3','--long=28','-T1']
    command+=[str(source),'-o',str(target)]
    result=subprocess.run(command,capture_output=True,text=True)
    require(result.returncode==0,'zstd failed: '+result.stderr.strip())
    return dict(executable=dict(path=executable,**pin(executable)),
        version=subprocess.run([executable,'--version'],capture_output=True,text=True,check=True).stdout.strip())


def pack(base,target,output,codec='zstd',streaming_memfd=False):
    if streaming_memfd:
        require(codec=='zstd','streaming-memfd currently supports only zstd')
        from si34_snapshot_stream import pack as pack_stream
        return pack_stream(base,target,output)
    base,target=Path(base).resolve(strict=True),Path(target).resolve(strict=True)
    before,final=pin(base),pin(target);output=Path(output).absolute();output.mkdir(parents=True,exist_ok=False)
    with tempfile.TemporaryDirectory(prefix='snapshot-pack-',dir=output) as name:
        temp=Path(name);old,new=temp/'base.raw',temp/'target.raw'
        old_pin,new_pin=inflate(base,old),inflate(target,new)
        again=temp/'exact.snp';deflate(new,again)
        require(pin(again)==final and filecmp.cmp(again,target,shallow=False),
                'gzip bytes cannot be reproduced exactly; retain the original snapshot instead')
        restored=temp/'restored.raw'
        if codec=='zstd':
            delta=output/'snapshot.raw.zst';report=zstd_delta(old,new,delta)
            zstd_delta(old,delta,restored,decode=True)
            require(pin(restored)==new_pin and filecmp.cmp(restored,new,shallow=False),'zstd restored bytes differ')
        else:
            delta=output/'snapshot.raw.pnfd.gz';report=pack_delta(old,new,delta)
            restore_delta(old,delta,restored)
        recompressed=temp/'restored.snp';deflate(restored,recompressed)
        require(pin(recompressed)==final and filecmp.cmp(recompressed,target,shallow=False),'independent snapshot restore differs')
    require(pin(base)==before and pin(target)==final,'snapshot input changed')
    record=dict(schema='si34-exact-gzip-snapshot-delta/1',base=dict(path=str(base),**before),
        target=dict(path=str(target),mode=target.stat().st_mode&511,**final),
        inflated_base=old_pin,inflated_target=new_pin,delta=dict(name=delta.name,**pin(delta)),
        delta_codec=codec,
        codec=dict(wrapper='gzip',zlib_level=6,zlib_wbits=31,compile_version=zlib.ZLIB_VERSION,
            runtime_version=zlib.ZLIB_RUNTIME_VERSION),delta_verification=report,
        independent_raw_and_compressed_restoration=True,compared_all_target_bytes=True,
        guest_state_interpreted=False,guest_executed=False,source_inputs_unchanged=True)
    manifest=output/'SNAPSHOT.json';manifest.write_text(json.dumps(record,indent=2)+'\n')
    return record


def restore(base,package,output):
    base=Path(base).resolve(strict=True);package=Path(package).resolve(strict=True);output=Path(output).absolute()
    require(not output.exists() and not output.is_symlink(),'snapshot output must be new')
    r=json.loads((package/'SNAPSHOT.json').read_text());require(r['schema']=='si34-exact-gzip-snapshot-delta/1','snapshot delta schema')
    require(pin(base)=={k:r['base'][k]for k in ('bytes','sha256')},'snapshot base identity differs')
    delta=package/r['delta']['name'];require(delta.parent==package and
        pin(delta)=={k:r['delta'][k]for k in ('bytes','sha256')},'snapshot delta identity differs')
    output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='snapshot-restore-',dir=output.parent) as name:
        temp=Path(name);old,new=temp/'base.raw',temp/'target.raw'
        require(inflate(base,old)==r['inflated_base'],'inflated base differs')
        if r.get('delta_codec','pnfd')=='zstd':zstd_delta(old,delta,new,decode=True)
        else:
            require(r.get('delta_codec','pnfd')=='pnfd','unknown snapshot delta codec')
            restore_delta(old,delta,new)
        require(pin(new)==r['inflated_target'],'inflated target differs')
        again=temp/'target.snp';deflate(new,again)
        require(pin(again)=={k:r['target'][k]for k in ('bytes','sha256')},
                'gzip runtime did not reproduce exact target; output not published')
        os.chmod(again,r['target']['mode']);os.link(again,output);sync_directory(output.parent)
    return dict(schema='si34-exact-snapshot-restoration/1',output=str(output),**pin(output),
        exact_compressed_bytes_restored=True,guest_executed=False,base_unchanged=True)


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    create=sub.add_parser('pack');create.add_argument('--target',type=Path,required=True)
    create.add_argument('--codec',choices=('zstd','pnfd'),default='zstd')
    create.add_argument('--streaming-memfd',action='store_true',
        help='opt-in Linux sealed-memfd base and streamed target; preserve the existing package schema')
    extract=sub.add_parser('restore');extract.add_argument('--package',type=Path,required=True)
    for c in (create,extract):
        c.add_argument('--base',type=Path,required=True);c.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if a.command=='pack':
        r=pack(a.base,a.target,a.output,a.codec,a.streaming_memfd)
        print(json.dumps({k:r[k]for k in ('base','target','delta','independent_raw_and_compressed_restoration')}))
    else:print(json.dumps(restore(a.base,a.package,a.output)))


if __name__=='__main__':main()
