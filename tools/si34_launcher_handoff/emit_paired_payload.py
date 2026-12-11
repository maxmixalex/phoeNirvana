#!/usr/bin/env python3
"""Stream the exact blocked ordinary-PRG candidate's paired PNCZ artifact.

No intermediate raw image is written. The existing model image is immutable;
only its32B attempt binding is replaced in the stream. This grants no handoff.
"""
import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import struct
import sys
import time
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import (read_json,pinned,check,file_pin,normalized_chunks,
    compressed_module,verify_payload,verify_source_admission)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--receipt',type=Path,required=True)
    args=parser.parse_args();build=read_json(args.build)
    check(build['schema']=='si34-ordinary-launcher-preflight-build/1' and
          build['successful_transition_possible'] is False and build['stock_handoff_qualified'] is False and
          build['physical_launch_allowed'] is False,'only the paired refusing candidate is admitted')
    audit=read_json(pinned(build['audit'],1024*1024));verify_source_admission(audit)
    expected=build['expected_payload'];check(expected['sha256']==
          '51742145477a57f059cd6a37b251c037a771cbae913c7ba34ac3036603373219','unreviewed output identity')
    source=pinned(audit['initial_image'],24*1024*1024)
    build_pin=file_pin(args.build);source_pin=file_pin(source)
    check(all(file_pin(p)==record for p,record in build['sources'].items()),'paired source changed')
    for spec in build['artifacts']:pinned(spec,1024*1024)
    count=expected['compression_count_only'];header=bytes.fromhex(count['paired_header_hex'])
    check(len(header)==128 and count['complete_PNCZ_bytes']<0x700000,'header/input bounds')
    args.output.parent.mkdir(parents=True,exist_ok=True)
    check(not args.output.exists() and not args.receipt.exists(),'output already exists')
    temporary=args.output.with_name(args.output.name+'.partial')
    check(not temporary.exists(),'prior incomplete output exists')
    module=compressed_module();encoder=lzma.LZMACompressor(format=lzma.FORMAT_ALONE,filters=[module.FILTER])
    prefix=bytearray();raw_hash=hashlib.sha256();raw_crc=0;raw_bytes=0
    packed_hash=hashlib.sha256();packed_crc=0;packed_bytes=0;started=time.monotonic()
    with temporary.open('xb')as out:
        out.write(header)
        def emit(data):
            nonlocal packed_crc,packed_bytes
            if len(prefix)<13:
                n=min(13-len(prefix),len(data));prefix.extend(data[:n]);data=data[n:]
                if len(prefix)<13:return
                data=bytes(prefix[:5])+struct.pack('<Q',source_pin['bytes'])+data
            packed_bytes+=len(data);check(packed_bytes+128<0x700000,'compressed capacity')
            out.write(data);packed_hash.update(data);packed_crc=zlib.crc32(data,packed_crc)
        for block in normalized_chunks(source):
            raw_bytes+=len(block);raw_hash.update(block);raw_crc=zlib.crc32(block,raw_crc)
            emit(encoder.compress(block))
        emit(encoder.flush());out.flush();os.fsync(out.fileno())
    check((raw_bytes,raw_hash.hexdigest(),raw_crc)==(expected['bytes'],expected['sha256'],expected['crc32']),
          'zero-binding source stream differs')
    check((packed_bytes,packed_hash.hexdigest(),packed_crc)==
          (count['stream_bytes'],count['packed_sha256'],count['packed_crc32']),
          'compressed stream differs from compiled paired header')
    verification=verify_payload(temporary,expected)
    check(file_pin(source)==source_pin and file_pin(args.build)==build_pin,'input changed during encode')
    # Never overwrite an existing path. The temporary is linked only after the
    # independent bounded decoder validates the exact raw identity and header.
    os.link(temporary,args.output);temporary.unlink()
    verification['payload']=file_pin(args.output)
    receipt=dict(schema='si34-blocked-ordinary-PRG-paired-PNCZ/1',build=build_pin,audit=build['audit'],
        source=source_pin,source_unchanged=True,payload=file_pin(args.output),
        zero_binding_raw_identity=dict(bytes=raw_bytes,sha256=raw_hash.hexdigest(),crc32=raw_crc),
        packed_stream=dict(bytes=packed_bytes,sha256=packed_hash.hexdigest(),crc32=packed_crc),
        paired_header_hex=header.hex(),independent_host_decoder=verification,
        seconds=time.monotonic()-started,intermediate_raw_file_created=False,
        existing_model_image_changed=False,ordinary_PRG_execution=False,SRAM_ARM_decode_executed=False,
        stock_filesystem_handoff_qualified=False,successful_transition_possible=False,
        physical_launch_allowed=False,tool=file_pin(Path(__file__)))
    with args.receipt.open('x')as out:out.write(json.dumps(receipt,indent=2)+'\n')
    print(json.dumps(dict(payload=receipt['payload'],receipt=file_pin(args.receipt),
        seconds=receipt['seconds'],successful_transition_possible=False)))


if __name__=='__main__':main()
