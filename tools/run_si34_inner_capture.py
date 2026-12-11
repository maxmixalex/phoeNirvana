#!/usr/bin/env python3
"""Explicit diagnostic executor for a previously prepared readonly request.

Preparation never invokes this tool. A run executes original3.1 components on
a fresh diagnostic CPU, not the protected Home snapshot or a GUI continuation.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import time
import sys

from prepare_si34_inner_inventory import checked,pin,require,MODEL_SHA,HOME_SHA,ARENA,command_line
from si34_inner_inventory_capture import decode,FILE_BYTES

from si34_inner_admission import inputs_for_home,source_pins,artifact_contract,source_stat,complete_output_pins
from si34_inner_audit import audit,fixed_environment

def output_paths(out):
    return [out/name for name in ('EXECUTION.json','model.stdout','model.stderr','trace.jsonl',
        'summary.json','probe.ram.bin','stats.ram.bin','capture.ram.bin','nand.jsonl','nand.delta','captured.pnsc')]

def validate_request(request):
    require(request['schema']=='si34-inner-inventory-capture-request/2','new closed capture schema required')
    expected,build,cfg=inputs_for_home(Path(__file__).resolve().parents[2])
    require(request['inputs']==expected,'request roles differ from exact original Home and component plan')
    require(request['sources']==source_pins(),'complete exact source closure required')
    require(request['source_NAND_stat']==source_stat(expected['NAND']['path']),'source observational stat changed; prepare a new request')
    expected_budget=dict(max_instructions=6000000000,max_wall_seconds=330,host_timeout_seconds=345,
        maximum_RSS_MiB=768,minimum_free_MiB_prepare=1400,minimum_free_MiB_execute=1200,
        minimum_free_MiB_running=1050,maximum_new_artifacts_MiB=128,NAND_copy_bytes=0,
        diagnostic_export_bytes=ARENA[1]-ARENA[0])
    require(request['budget']==expected_budget,'resource budget differs')
    out=Path(request['execution_directory'])
    require(out.is_absolute()and out.name=='execution'and not out.is_symlink(),'fixed execution path required')
    symbols,loads=artifact_contract(request)
    require(request['argv']==command_line(expected,out.parent/'probe-image.bin',out,symbols,loads),
            'entire fixed native command differs')
    overrides={'PN_NAND_READONLY':'1','PN_NAND_AUDIT':str(out/'nand.jsonl'),'PN_NAND_DELTA':str(out/'nand.delta')}
    require(request['environment']==overrides and request['execution_environment']==fixed_environment(overrides)
        and request['clear_environment_policy']=='allowlist-only-no-LD-injection-no-Python-optimization',
        'complete allowlisted execution environment required')
    return out

def validate_capture_outputs(request,out):
    summary=json.loads((out/'summary.json').read_text())
    require(summary['stop_reason']=='stop-pc' and summary['pc']==request['probe_symbols']['pnr_phys_stop']
        and summary['unsupported_accesses']==0 and summary['machine_resets']==0 and
        not any(summary['fault_state'].values()),'component did not stop cleanly')
    probe=(out/'probe.ram.bin').read_bytes();words=struct.unpack_from('<8I',probe,0x300)
    stats=struct.unpack('<20I',(out/'stats.ram.bin').read_bytes())
    require(words[0]==0x33594850 and words[1]==3 and words[2]==words[3]==words[7]==0 and
            words[4]!=0 and stats[3]==0,'native initialization/format-denial report differs')
    details=struct.unpack_from('<12I',probe,0x320)
    sectors=struct.unpack_from('<I',probe,0x544)[0]
    require(details[3]>0 and details[3]%2048==0 and 0<sectors<=details[3]//2048,'outer geometry invalid')
    hits={v['pc']:v['hits']for v in summary['pc_watches']}
    expected={0x10395630:1,0x10395c58:2,0x1039577c:(FILE_BYTES+8191)//8192+1,
              0x10396164:1,request['probe_symbols']['pnr_phys_deny_format']:0}
    resident=json.loads(Path(request['inputs']['component_build']['path']).read_text())['symbols']
    expected.update({resident[n]:0 for n in ('pnr_initialize','pnr_service_entry','pnr_model_transport')})
    require(all(hits.get(pc)==count for pc,count in expected.items()),'native file API counts differ')
    proof=audit(out/'nand.jsonl',out/'nand.delta')
    payload=decode((out/'capture.ram.bin').read_bytes())
    return dict(audit=proof,summary=pin(out/'summary.json'),
                native_api_counts={hex(k):v for k,v in expected.items()},format_requested=False,
                record_limit_is_not_hit_count=True,complete_native_read_EOF_close=True),payload

def validate_completed_capture(path):
    record=json.loads(Path(path).read_text());request_path=checked(record['request'])
    request=json.loads(request_path.read_text());out=validate_request(request)
    require(request_path.parent==out.parent,'request/execution directory relationship differs')
    require(Path(path).resolve()==out/'RESULT.json','capture result path differs')
    require(record['schema']=='si34-inner-native-capture-result/2'and record['passed'] is True and
        record['returncode']==0 and record['source_NAND_unchanged'] is True and
        record['post_run_inputs_readmitted'] is True and record['outer_monitor_enforced'] is True,
        'successful monitored native capture required')
    execution=json.loads(checked(record['invocation']).read_text())
    require(record['invocation']['path']==str(out/'EXECUTION.json')and execution==dict(
        schema='si34-inner-capture-execution/2',request=pin(request_path),argv=request['argv'],
        environment=request['execution_environment'],budget=request['budget']),
        'actual execution request/argv/environment differs')
    require(record['argv']==request['argv']and record['environment']==request['execution_environment']and
        0<record['elapsed_seconds']<=345 and 0<record['peak_RSS_KiB']<=768*1024,
        'execution bounds differ')
    complete_output_pins(record['output_files'],output_paths(out))
    expected,payload=validate_capture_outputs(request,out)
    for key,value in expected.items():require(record[key]==value,'capture evidence differs: '+key)
    capture=checked(record['captured_container'])
    require(capture==out/'captured.pnsc'and capture.read_bytes()==payload,'captured bytes differ from native evidence')
    return request,out,record


def run(path):
    require(sys.flags.optimize==0,'optimized Python execution forbidden')
    request_pin=pin(path);request=json.loads(Path(path).read_text());out=validate_request(request)
    require(Path(path).resolve().parent==out.parent,'request/execution directory relationship differs')
    # Preparation consumes no NAND space. These are the established preparation,
    # execution and running gates; sharing a readonly source does not relax them.
    require(shutil.disk_usage(out.parent).free>=1400*1024**2,'prepare resource window')
    out.mkdir(exist_ok=False)
    require(shutil.disk_usage(out).free>=1200*1024**2,'execute resource window')
    env=request['execution_environment'];before=pin(request['inputs']['NAND']['path'])
    execution=dict(schema='si34-inner-capture-execution/2',request=request_pin,argv=request['argv'],environment=env,budget=request['budget'])
    with (out/'EXECUTION.json').open('x')as f:f.write(json.dumps(execution,indent=2)+'\n')
    result=dict(schema='si34-inner-native-capture-result/2',request=request_pin,passed=False,
        argv=request['argv'],environment=env,original_NAND=before,invocation=pin(out/'EXECUTION.json'),
        outer_monitor_enforced=True,post_run_inputs_readmitted=False,
        original_snapshot_resumed=False,GUI_qualification=False,hardware=False)
    start=time.monotonic();peak=0;reason=None;process=None
    try:
        with (out/'model.stdout').open('x')as stdout,(out/'model.stderr').open('x')as stderr:
            process=subprocess.Popen(request['argv'],env=env,stdout=stdout,stderr=stderr)
            while process.poll() is None:
                try:
                    for line in Path('/proc',str(process.pid),'status').read_text().splitlines():
                        if line.startswith('VmRSS:'):peak=max(peak,int(line.split()[1]))
                except FileNotFoundError:pass
                if time.monotonic()-start>345:reason='host deadline'
                elif peak>768*1024:reason='resident memory budget'
                elif shutil.disk_usage(out).free<1050*1024**2:reason='running disk window'
                elif sum(p.stat().st_size for p in out.iterdir()if p.is_file())>128*1024**2:reason='output budget'
                if reason:process.kill();process.wait();raise RuntimeError(reason)
                time.sleep(.1)
        result['returncode']=process.returncode;require(process.returncode==0,'native model returned nonzero')
        proof,payload=validate_capture_outputs(request,out)
        with (out/'captured.pnsc').open('xb')as f:f.write(payload);f.flush();os.fsync(f.fileno())
        result.update(proof);result['captured_container']=pin(out/'captured.pnsc')
        validate_request(request);require(pin(path)==request_pin,'request changed')
        require(time.monotonic()-start<=345,'complete admission deadline')
        complete_output_pins([pin(p)for p in output_paths(out)],output_paths(out))
        result['post_run_inputs_readmitted']=True;result['passed']=True
    except BaseException as ex:result['error']=repr(ex)
    finally:
        if process is not None and process.poll() is None:
            process.kill();process.wait();result['passed']=False
            result.setdefault('error','executor stopped incomplete process')
        try:unchanged=pin(request['inputs']['NAND']['path'])==before
        except BaseException as ex:unchanged=False;result['source_check_error']=repr(ex)
        result.update(elapsed_seconds=time.monotonic()-start,peak_RSS_KiB=peak,source_NAND_unchanged=unchanged)
        if not result['source_NAND_unchanged']:result['passed']=False
        result['output_files']=[pin(p)for p in output_paths(out)if p.is_file()]
        (out/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:result.get(k)for k in ('passed','error','elapsed_seconds','peak_RSS_KiB')}))
    return 0 if result['passed']else 1

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--request',type=Path,required=True)
    p.add_argument('--execute-readonly-component',action='store_true',required=True)
    a=p.parse_args();raise SystemExit(run(a.request))
