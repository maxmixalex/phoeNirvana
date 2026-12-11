#!/usr/bin/env python3
"""Narrow metadata/byte tampering checks against an existing offline runtime."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import tempfile

from si34_launcher_manifest import (verify_runtime, unique_object, regular, verify_payload,
    verify_source_admission, read_json, file_pin)
from phoeplatform import example_request, require_offline_build, PlatformError


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--runtime', type=Path, required=True)
    ap.add_argument('--audit', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    runtime = json.loads(args.runtime.read_text())
    capsule = json.loads(Path(runtime['bound_capsule']['path']).read_text())
    image = Path(runtime['model_image']['path']).read_bytes()
    blob = Path(runtime['bound_capsule_image']['path']).read_bytes()
    cases = []
    verify_runtime(runtime, capsule, image, blob)
    cases.append(dict(name='actual cold runtime/table/configuration bytes', passed=True))

    def rejected(name, fn):
        try:
            fn()
        except (ValueError, KeyError, TypeError, PlatformError):
            cases.append(dict(name=name, passed=True))
        else:
            raise AssertionError(name + ' was accepted')

    def mutation(name, edit):
        r, c, b, z = copy.deepcopy(runtime), copy.deepcopy(capsule), bytearray(image), bytearray(blob)
        edit(r, c, b, z)
        rejected(name, lambda: verify_runtime(r, c, b, z))

    audit=read_json(args.audit)
    verify_source_admission(audit)
    cases.append(dict(name='builder re-reads exact source admission', passed=True))
    forged=copy.deepcopy(audit)
    forged['source_platform_tuple']['id']='unrecognized-physical-launcher'
    rejected('audit tuple label cannot substitute actual admission',lambda:verify_source_admission(forged))

    mutation('physical execution flag never accepted', lambda r,c,b,z:r.update(physical_execution_allowed=True))
    mutation('unmeasured reservation refused', lambda r,c,b,z:r.update(resident_reservation_kib=1536))
    mutation('allocator reserve literal cannot be omitted',
             lambda r,c,b,z:struct.pack_into('<I', b, 0x42ae90, 0x11538000))
    mutation('gateway initialized state cannot be captured into new launch',
             lambda r,c,b,z:struct.pack_into('<I', b, r['symbols']['pnsg_ready']-0x10000000, 1))
    mutation('actual resident byte corruption refused',
             lambda r,c,b,z:b.__setitem__(r['physical_pages'][0]['pa']-0x10000000, b[r['physical_pages'][0]['pa']-0x10000000]^1))
    mutation('shared identity address cannot be changed',
             lambda r,c,b,z:r['shared_pages'][0].update(pa=0x1153c000))

    def alter_table_with_matching_digest(r,c,b,z):
        offset = r['private_ttbr']-0x10000000
        b[offset] ^= 1
        r['table_sha256'] = hashlib.sha256(b[offset:offset+r['table_bytes']]).hexdigest()
    mutation('rehashing a wrong MMU descriptor does not admit it', alter_table_with_matching_digest)

    def alter_config_with_matching_page_hash(r,c,b,z):
        address = c['configuration']+52
        index = next(i for i,p in enumerate(r['physical_pages']) if p['va']==address&~4095)
        row, source = r['physical_pages'][index], c['pages'][index]
        struct.pack_into('<I',b,row['pa']-0x10000000+(address&4095),0x11538000)
        struct.pack_into('<I',z,source['offset']+(address&4095),0x11538000)
        value=hashlib.sha256(b[row['pa']-0x10000000:row['pa']-0x10000000+4096]).hexdigest()
        row['sha256']=source['sha256']=value
    mutation('rehashing a wrong service payload pointer does not admit it', alter_config_with_matching_page_hash)
    rejected('duplicate JSON keys', lambda:unique_object([('platform','cm-cas'),('platform','cx')]))
    for field,value in [('platform','cx'),('platform','unknown')]:
        request=example_request();request[field]=value
        rejected('source contract rejects '+value,lambda q=request:require_offline_build(q,{}))
    request=example_request();request['identity']['ram_bytes']=64*1024*1024
    rejected('source contract rejects substituted RAM capacity',lambda:require_offline_build(request,{}))
    with tempfile.TemporaryDirectory() as temporary:
        directory=Path(temporary)
        request=example_request();request['platform']='unknown'
        request_path=directory/'forged-request.json';request_path.write_text(json.dumps(request))
        forged=copy.deepcopy(audit);forged['source_request']=file_pin(request_path)
        rejected('rehashing an unknown platform request does not admit it',lambda:verify_source_admission(forged))
        rejected('regular-file input requirement',lambda:regular(directory,1024))
        path=directory/'truncated.pncz';path.write_bytes(b'PNCZ')
        rejected('truncated payload before decompression',lambda:verify_payload(path,{'bytes':1,'sha256':'0'*64,'crc32':0}))
    result=dict(schema='si34-launcher-manifest-negative-tests/1',passed=True,cases=cases,
        firmware_or_payload_created=False,guest_execution=False,
        runtime_metadata_sha256=hashlib.sha256(args.runtime.read_bytes()).hexdigest())
    with args.output.open('x') as stream:stream.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=len(cases))))


if __name__=='__main__':
    main()
