#!/usr/bin/env python3
"""Real payload baseline/chunked C equivalence, including malformed streams."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import zlib
from verify_si2_runtime_state import pin
ROOT=Path(__file__).resolve().parents[1]


def verify(payload,output):
    output.mkdir(parents=True,exist_ok=False)
    source=ROOT/'legacy/CM24/source/boot/compressed'
    headers=['-I'+str(source),'-I'+str(source/'vendor/7zip'),
             '-I'+str(ROOT/'legacy/CM24/source/boot/include'),'-I'+str(ROOT/'src/boot_display')]
    flags=['cc','-std=c11','-O2','-DZ7_SFX','-Wall','-Wextra','-Werror',
           '-ffunction-sections','-fdata-sections','-Wl,--gc-sections',
           '-fsanitize=undefined','-fno-sanitize-recover=all',*headers]
    objects=[];commands=[]
    def run(command):
        commands.append(list(map(str,command)))
        r=subprocess.run(command,capture_output=True,text=True)
        with (output/'commands.jsonl').open('a')as f:f.write(json.dumps(dict(argv=list(map(str,command)),returncode=r.returncode,stdout=r.stdout,stderr=r.stderr))+'\n')
        r.check_returncode()
        return r.stdout
    for name,file,extra in [
        ('baseline',source/'pn_compressed.c',['-Dpncp_decode=baseline_pncp_decode','-Dpncp_crc32=baseline_pncp_crc32']),
        ('baseline-crc',source/'crc32.c',['-Dpncp_crc32=baseline_pncp_crc32']),
        ('animated',source/'pn_compressed.c',['-DPN_DECODE_ANIMATION']),
        ('animated-crc',source/'crc32.c',['-DPN_DECODE_ANIMATION']),
        ('lzma',source/'vendor/7zip/LzmaDec.c',[]),('sha',source/'vendor/7zip/Sha256.c',[]),
        ('fixture',ROOT/'tests/model/decoder_progress_fixture.c',[])]:
        obj=output/(name+'.o');run([*flags,*extra,'-c',str(file),'-o',str(obj)]);objects.append(str(obj))
    binary=output/'decoder-equivalence';run([*flags,*objects,'-o',str(binary)])
    original=payload.read_bytes()
    assert original[:4]==b'PNCZ'
    def rebuild(data,packed=False):
        if packed:
            struct.pack_into('<I',data,12,len(data)-128)
            struct.pack_into('<I',data,36,zlib.crc32(data[128:]))
            data[72:104]=hashlib.sha256(data[128:]).digest()
        data[104:108]=bytes(4);struct.pack_into('<I',data,104,zlib.crc32(data[:128]));return data
    cases=[('exact-payload',original,0)]
    b=bytearray(original);b[0]^=1;cases.append(('bad-header',b,2))
    b=bytearray(original);b[2000]^=1;cases.append(('bad-packed-checksum',b,5))
    b=bytearray(original);b[40]^=1;cases.append(('wrong-output-SHA',rebuild(b),7))
    b=bytearray(original[:-1]);cases.append(('truncated-envelope',b,3))
    b=bytearray(original[:-1]);cases.append(('truncated-LZMA-rehashed',rebuild(b,True),6))
    b=bytearray(original)+b'\0';cases.append(('extra-LZMA-byte-rehashed',rebuild(b,True),6))
    b=bytearray(original);b[128]=0;cases.append(('bad-properties-rehashed',rebuild(b,True),4))
    results=[]
    for label,data,expected in cases:
        path=output/(label+'.pncz');path.write_bytes(data)
        r=json.loads(run([str(binary),str(path),str(expected)]));r.update(label=label,payload=pin(path))
        results.append(r)
    report=dict(schema='si34-chunked-decoder-progress-equivalence/1',passed=True,input=pin(payload),
                sources=[pin(source/n)for n in ('pn_compressed.c','crc32.c','vendor/7zip/LzmaDec.c','vendor/7zip/Sha256.c')],
                fixture=pin(ROOT/'tests/model/decoder_progress_fixture.c'),tool=pin(__file__),binary=pin(binary),
                commands=commands,cases=results,original_C_and_LZMA_executed=True,
                progress_callbacks_are_declared_stubs=True,ARM_or_display_executed=False)
    (output/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n');return pin(output/'RESULT.json')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--payload',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args();print(json.dumps(verify(a.payload,a.output)))
