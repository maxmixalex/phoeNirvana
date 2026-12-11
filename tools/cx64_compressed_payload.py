#!/usr/bin/env python3
"""Explicit CX64 PNCZ layout: output<40MiB, 16MiB dedicated input, model1 only."""
import argparse
import hashlib
import lzma
from pathlib import Path
import struct
import zlib
from verify_cx64_original_baseline import require
HEADER=struct.Struct('<4sHH8I32s32s6I')
BASE=0x10000000;OUTPUT_END=0x12800000;INPUT_BASE=0x13000000;INPUT_END=0x14000000;RAM=0x4000000
DICT=0x800000
FILTER={'id':lzma.FILTER_LZMA1,'dict_size':DICT,'lc':3,'lp':0,'pb':2,'mode':lzma.MODE_NORMAL,'nice_len':273,'mf':lzma.MF_BT4}


def pack(raw):
    require(0<len(raw)<OUTPUT_END-BASE,'CX64 output extent')
    packed=lzma.compress(raw,format=lzma.FORMAT_ALONE,filters=[FILTER]);packed=packed[:5]+struct.pack('<Q',len(raw))+packed[13:]
    require(len(packed)+128<INPUT_END-INPUT_BASE,'CX64 compressed input extent')
    head=HEADER.pack(b'PNCZ',1,128,0,len(packed),len(raw),BASE,0,DICT,zlib.crc32(raw),zlib.crc32(packed),
        hashlib.sha256(raw).digest(),hashlib.sha256(packed).digest(),0,1,INPUT_END,BASE,RAM,0)
    head=head[:104]+struct.pack('<I',zlib.crc32(head))+head[108:]
    return head+packed


def inspect(blob):
    require(146<=len(blob)<INPUT_END-INPUT_BASE,'CX64 PNCZ size')
    magic,version,n,flags,packed,raw,load,entry,dictionary,raw_crc,packed_crc,raw_sha,packed_sha,crc,model,stack,entry_va,ram,reserved=HEADER.unpack_from(blob)
    require((magic,version,n,flags,reserved)==(b'PNCZ',1,128,0,0),'unsupported CX64 PNCZ header')
    require(zlib.crc32(blob[:104]+bytes(4)+blob[108:128])==crc,'CX64 header CRC')
    require(model==1 and stack==INPUT_END and ram==RAM and entry_va==load==BASE and entry==0,'CX64-only model/RAM contract')
    require(0<raw<OUTPUT_END-BASE and dictionary==DICT and packed==len(blob)-128,'CX64 decoded/input bounds')
    data=blob[128:];require(data[:5]==b'\x5d\x00\x00\x80\x00'and struct.unpack_from('<Q',data,5)[0]==raw,'CX64 LZMA properties/size')
    require(zlib.crc32(data)==packed_crc and hashlib.sha256(data).digest()==packed_sha,'CX64 packed integrity')
    return dict(schema='cx64-PNCZ-explicit-layout/1',model=1,RAM_bytes=RAM,raw_bytes=raw,packed_bytes=packed,container_bytes=len(blob),
        input_start=INPUT_BASE,input_end=INPUT_END,output_start=BASE,output_end=BASE+raw,output_limit=OUTPUT_END,
        entry=BASE,stack=INPUT_END,raw_sha256=raw_sha.hex(),raw_crc32=raw_crc,packed_sha256=packed_sha.hex(),
        container_sha256=hashlib.sha256(blob).hexdigest(),old_CM_decoder_compatible=False,guest_executed=False)


def unpack(blob):
    info=inspect(blob);decoder=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=32<<20)
    raw=decoder.decompress(blob[128:],max_length=info['raw_bytes']+1)
    require(decoder.eof and not decoder.unused_data and len(raw)==info['raw_bytes'],'CX64 exact LZMA EOF/extent')
    require(zlib.crc32(raw)==info['raw_crc32']and hashlib.sha256(raw).hexdigest()==info['raw_sha256'],'CX64 decoded integrity')
    return raw


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--raw',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();raw=a.raw.read_bytes();blob=pack(raw);require(unpack(blob)==raw,'CX64 roundtrip differs')
    with a.output.open('xb')as f:f.write(blob)
    import json
    a.output.with_suffix(a.output.suffix+'.json').write_text(json.dumps(inspect(blob),indent=2)+'\n');print(json.dumps(inspect(blob)))
if __name__=='__main__':main()
