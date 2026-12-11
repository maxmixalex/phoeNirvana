#!/usr/bin/env python3
"""Inspect the actual OS6.4 battery device and records in a strictly read endpoint.

This observer calls no native function and cannot certify freshness from one
snapshot. It reports a missing/invalid device rather than accepting a getter's
integer result as proof of success. It never authorizes Nest transactions.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from si34_lifecycle_stock import pin

BASE=0x10000000
CONTEXT=0x113f6d68
DEVICE_CACHE=0x113cc0d0
RANGES={'voltage_API':(0x10003974,0x10003ae8),
    'native_dispatch':(0x100754b0,0x10075500),
    'filter_and_hysteresis':(0x10102704,0x101027f0),
    'critical_and_BattMon':(0x10102ecc,0x1010311c),
    'serialized_voltage_read':(0x10105020,0x101050b8),
    'actual_CM_ADC_driver':(0x114fa9cc,0x114faf08)}


def observe(run,runtime_path,profile):
    if profile=='power-v2':
        from read_si34_power_endpoint_v2 import read_endpoint
    elif profile=='power-v3':
        from read_si34_power_endpoint_v3 import read_endpoint
    elif profile=='adc-v1':
        from read_si34_cm_adc_endpoint import read_endpoint
    else:raise ValueError('explicit separately admitted profile required')
    initial=[pin(run),pin(runtime_path)]
    ram,sram,provenance=read_endpoint(run)
    runtime=json.loads(runtime_path.read_text());image_pin=runtime['model_image']
    if pin(image_pin['path'])!=image_pin:raise ValueError('runtime image changed')
    if runtime['stock_raw']['sha256']!='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc':
        raise ValueError('exact CM24 original required')
    image=Path(image_pin['path']).read_bytes()
    def read(address,n):
        if not BASE<=address<=BASE+len(ram)-n:raise ValueError('bounded native record required')
        return ram[address-BASE:address-BASE+n]
    def word(address):return struct.unpack('<I',read(address,4))[0]
    if word(0x1042ae90)!=runtime['reserved_end']:raise ValueError('runtime first-free mismatch')
    code={}
    for name,(lo,hi)in RANGES.items():
        data=read(lo,hi-lo)
        if data!=image[lo-BASE:hi-BASE]:raise ValueError('actual native code differs: '+name)
        code[name]=dict(begin=lo,end=hi,sha256=hashlib.sha256(data).hexdigest())
    if word(0x1000399c)!=DEVICE_CACHE or word(0x10103104)!=CONTEXT or word(0x10102fdc)!=CONTEXT:
        raise ValueError('native literal identity differs')
    records=[]
    for offset in (8,32):
        address=CONTEXT+offset;w=struct.unpack('<6I',read(address,24))
        table=w[5];valid_table=BASE<=table<=BASE+len(ram)-56
        records.append(dict(address=address,filtered_value=w[0],latest_value=w[1],
            previous_filtered_value=w[2],filter_count=w[3],hysteresis_index=w[4],
            threshold_table=table,threshold_pairs=[list(x)for x in struct.iter_unpack('<2I',read(table,56))]if valid_table else None,
            initialized_fields=bool(w[3]==8 and w[4]<=6 and valid_table)))
    pointer=word(DEVICE_CACHE);driver=None
    if pointer and BASE<=pointer<=BASE+len(ram)-0x84:
        obj=word(pointer+0x80)if word(pointer+0x74)else pointer+0x24
        valid_obj=BASE<=obj<=BASE+len(ram)-0x28
        driver=dict(address=pointer,open_function=word(pointer+8),
            command_ready=word(pointer+12),status=word(pointer+16),
            command_object=obj,command_wrapper=word(obj+0x24)if valid_obj else None,
            command_function=word(pointer+0x70),device_class=word(pointer+0x64),subclass=word(pointer+0x68))
    summary=json.loads(run.read_text())['summary']
    driver_state=dict(address=0x114fb658,initialized=word(0x114fb658),
        errors=word(0x114fb694),successful_raw_conversions=word(0x114fb698),
        last_requested_channel=word(0x114fb69c),last_physical_channel=word(0x114fb6a0),
        last_raw=word(0x114fb6a4),last_calibrated_result=word(0x114fb6a8))
    result=dict(schema='si34-cm24-native-battery-observation/1',endpoint=provenance,
        runtime=initial[1],runtime_image=image_pin,observer=pin(__file__),verified_native_code=code,
        device_cache_address=DEVICE_CACHE,device_cache_value=pointer,cached_device=driver,
        cached_class4_device_present=bool(driver and driver['device_class']==4 and
            driver['command_ready']==1 and driver['command_wrapper']and driver['command_function']),
        records=records,native_ADC_driver_state=driver_state,
        native_low_flag=read(CONTEXT+4,1)[0],
        native_critical_counter=word(CONTEXT),
        external_ADC=summary.get('cm_adc_input'),serialized_ADC=provenance['state'].get('ADC_words'),
        USB_device=summary['usb_device'],
        current_sample_freshness_qualified=False,native_command_success_observed=False,
        Nest_power_gate_qualified=False,guest_execution=False,guest_memory_modified=False,
        physical_execution=False,input_files_unchanged=True,
        note='One captured record is not a current power authorization; compare actual conversions and successful driver commands across bounded input changes')
    if initial!=[pin(run),pin(runtime_path)]or pin(image_pin['path'])!=image_pin:
        raise ValueError('original input changed')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('run','runtime','output'):p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--profile',choices=('power-v2','power-v3','adc-v1'),required=True)
    a=p.parse_args();r=observe(a.run,a.runtime,a.profile)
    with a.output.open('x')as f:json.dump(r,f,indent=2);f.write('\n')
    print(json.dumps(dict(device=r['cached_device'],records=r['records'],report=pin(a.output))))
