#!/usr/bin/env python3
"""Validate a completed native capture; prepare its private strict REL reader.

No ARM model runs here. Strict format3 replay, if needed, changes only a new
captured copy. The original capture and paired Home NAND/SNP are retained.
"""
import argparse
import json
import os
from pathlib import Path
import sys

from prepare_si34_inner_inventory import checked,pin,require
from si34_inner_frozen_parent import validate_parent
from si34_inner_capacity import contract as capacity_contract
from si34_inner_admission import source_pins,python_contract
from si34_inner_audit import fixed_environment
from si34_inner_inventory_capture import decode
from si34_manage import Source,Stage,native_tool,copy_fd,recover_private,recovered_details,write_all

ROOT=Path(__file__).resolve().parents[1]
UUID='20261209000000000000000000002000'

def prepare(capture_result,destination,raw,adapter,profile,*,frozen_capture_parent=False,observe_native_capacity=False):
    require(frozen_capture_parent,'explicit frozen-capture parent is required')
    require(observe_native_capacity,'explicit native capacity observation is required')
    require(__import__('shutil').disk_usage(Path(destination).absolute().parent).free>=1400*1024**2,
            'prepare resource window')
    capture_pin=pin(capture_result)
    request,execution,receipt,parent=validate_parent(capture_result)
    capture=checked(receipt['captured_container'])
    raw_pin=pin(raw);adapter_pin=pin(adapter)
    require(raw_pin['sha256']=='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc' and
            adapter_pin['sha256']=='87092f8485d8fcf2cae9120c96ebd5ced4726d2351d06346b77cfc047c543ee5',
            'original ARM REL inputs differ')
    from lean.resource_profiles import verify
    resource=verify(profile);require(resource['samples_retained'] and resource['profile']=='Standard',
        'retained Standard resources required')
    require(resource['contract_sha256']=='3c650f3c8f75700a9e955ce4403e3874ff07dbc9f75c427baf488db08cb3888a',
            'resource contract differs')
    dest=Path(destination).absolute()
    worker=ROOT/'tools/si34_inner_rel_worker.py'
    with Source(capture)as source,native_tool()as(executable,native),Stage(dest)as stage:
        source_before=source.pin();fd,_=copy_fd(source.fd,stage.fd,'recovered.pnsc');os.close(fd)
        state=recover_private(executable,stage.fd,'recovered.pnsc',UUID)
        require(state['sectors']==8192,'recovered geometry differs')
        details=recovered_details(stage.fd,'recovered.pnsc',state)
        fd=os.open('recovered.pnsc',os.O_RDONLY|os.O_NOFOLLOW,dir_fd=stage.fd)
        logical=os.open('logical.bin',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600,dir_fd=stage.fd)
        try:
            offset=22528
            while offset<16799744:
                data=os.pread(fd,min(1<<20,16799744-offset),offset)
                require(data,'short recovered logical data');write_all(logical,data);offset+=len(data)
            os.fsync(logical)
        finally:os.close(fd);os.close(logical)
        source.verify(source_before)
        for name,key in [('recovered.pnsc','container'),('logical.bin','logical_data')]:stage.register(name,details[key])
        sources=source_pins()
        plan=dict(schema='si34-inner-REL-inventory-request/4-capacity',capture_result=capture_pin,capture_parent=parent,
            original_native_capture=source_before,source_pair=request['inputs'],
            capacity_contract=capacity_contract(Path(raw).read_bytes()),
            captured_and_recovered_sha_equal=source_before['sha256']==details['container']['sha256'],
            strict_native_recovery=details,strict_engine=native,raw=raw_pin,adapter=adapter_pin,
            resource_profile=pin(profile),samples_retained=True,
            sample_edges=resource['sample_dependency_edges'],
            sources=sources,python=python_contract(),environment=fixed_environment(),logical=dict(path=str(dest/'logical.bin'),**details['logical_data']),
            worker_argv=[sys.executable,str(worker),'--raw',str(Path(raw).resolve()),'--elf',str(Path(adapter).resolve()),
                '--logical-volume',str(dest/'logical.bin'),'--output',str(dest/'native'),'--request',str(dest/'REQUEST.json')],
            guest_executed=False,execution_admitted=False,
            budget=dict(total_wall_seconds=330,per_call_wall_seconds=20,per_call_instructions=300000000,
                maximum_entries=512,maximum_file_bytes=16<<20,maximum_RSS_MiB=768,host_timeout_seconds=345,maximum_output_MiB=64,
                minimum_free_MiB_prepare=1400,minimum_free_MiB_execute=1200,minimum_free_MiB_running=1050),
            assertions=dict(source_snapshot_resumed=False,GUI_state_qualified=False,
                interruption_recovery_qualified=False,hardware_qualified=False,files_imported=False),
            required_result=['original directory lower end status18; every open cursor closed',
                'every file full byte SHA256 and independent EOF read and close',
                'original format-denial words retained, no format call or logical write/discard',
                'source logical image/SNP/NAND unchanged',
                'initialized file existence and bytes, documents subtree, exact locale sample content matches'])
        plan['executor_argv']=[sys.executable,str(ROOT/'tools/run_si34_inner_rel.py'),'--request',str(dest/'REQUEST.json'),'--execute-readonly-component']
        stage.write_json('REQUEST.json',plan)
        stage.publish(lambda event:None,lambda:source.verify(source_before))
    return pin(dest/'REQUEST.json')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('capture-result','destination','raw','adapter','profile'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--frozen-capture-parent',action='store_true',required=True)
    p.add_argument('--observe-native-capacity',action='store_true',required=True)
    a=p.parse_args();print(json.dumps(prepare(a.capture_result,a.destination,a.raw,a.adapter,a.profile,
                                            frozen_capture_parent=a.frozen_capture_parent,
                                            observe_native_capacity=a.observe_native_capacity)))
