#!/usr/bin/env python3
"""Prepare, then explicitly execute one exact CX cold observation.

Preparation reads inputs only. Execution reconstructs ONE new owned media file
from the preserved factory+PN0005 block overlay, boots actual Boot1 entry zero,
and retains complete diagnostics. A clean byte-paired candidate is not ordinary
entry admission: independent CX VFS and visible stock UI remain required.
"""
import argparse
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import time

import cx64_cold_evidence as evidence
import cx64_public_abi
import prepare_cx64_cold
import verify_cx64_original_baseline as baseline
from verify_cx64_original_baseline import pin, checked, require

MIB = 1024*1024
BUILD_SHA = 'bb4efd0cb8dbdf347bee6c51a6dc1dd4a1b614c2cd41bcb59f8a295f231de103'
COMPONENT_SHA = '94ef5bc4c894aa8a41e219b4aaf7175b936e7e5644e39f5abc79a1f3d1493a87'
MODEL_SHA = '14fb87d6ea47064684ac002a3ebc824a9c23a63b8002d1682bbc257c6c326c3a'
LIMITS = dict(initial_free_bytes=1400*MIB, before_guest_free_bytes=1200*MIB,
              remaining_free_bytes=1050*MIB, guest_us=60000000,
              instructions=12000000000, wall_seconds=330, rss_KiB=768*1024,
              output_bytes=768*MIB, individual_file_bytes=256*MIB, full_media_files=1)


def write_new(path, value):
    with Path(path).open('x') as stream:
        stream.write(json.dumps(value,indent=2)+'\n'); stream.flush(); os.fsync(stream.fileno())
    directory = os.open(Path(path).parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(directory)
    finally: os.close(directory)


def source_pins():
    return [pin(p) for p in (Path(__file__), Path(evidence.__file__),
            Path(cx64_public_abi.__file__), Path(prepare_cx64_cold.__file__), Path(baseline.__file__))]


def make_request(baseline_dir, source_dir, build_path, components_path, boot1, clock, raw, output):
    baseline_dir = Path(baseline_dir).resolve(strict=True)
    source_dir = Path(source_dir).resolve(strict=True)
    output = Path(output).absolute()
    require(output == output.resolve() and output.parent.is_dir(), 'output parent must be canonical and existing')
    for p in output.parents:
        require(not p.is_symlink(), 'symlink output ancestor')
    roles = dict(build=checked(build_path,{'sha256':BUILD_SHA}),
        components=checked(components_path,{'sha256':COMPONENT_SHA}),
        boot1=checked(boot1,{'bytes':524288,'sha256':baseline.BOOT1_SHA}),
        fixed_time=checked(clock,{'bytes':15016,'sha256':prepare_cx64_cold.CLOCK_SHA}),
        original_raw=checked(raw,{'bytes':11163876,'sha256':cx64_public_abi.RAW_SHA}))
    build, model = prepare_cx64_cold.validate_build(build_path,components_path)
    require(model['sha256'] == MODEL_SHA and model['bytes'] == 3092088, 'not frozen r4 model')
    roles['model'] = model
    observation = baseline.observe(baseline_dir,source_dir,boot1)
    require(observation['effective_endpoint_NAND_sha256'] == evidence.MEDIA_SHA,
            'historical endpoint media differs')
    for key,name in (('factory','factory-preinstall.bin'),('historical_snapshot','10-original-about.snp')):
        roles[key] = next(p for p in observation['input_files'] if p['path'].endswith('/'+name))
        require(not Path(roles[key]['path']).stat().st_mode & 0o222, 'historical media/snapshot must be readonly')
    future = output/'execution'; child = future/'media.owned.raw'
    argv = prepare_cx64_cold.cold_command(model['path'],roles['boot1']['path'],child,future)
    environment = dict(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(future/'nand.jsonl'),
        PN_NAND_AUDIT_MAX_SITES='65536',PN_NAND_DELTA=str(future/'media.delta'),
        LD_PRELOAD=roles['fixed_time']['path'])
    return dict(schema='cx64-controlled-cold-request/1',phase='cold',
        status='PREPARED_NOT_EXECUTED', baseline_directory=str(baseline_dir),
        source_directory=str(source_dir), output=str(output),future_output=str(future),
        roles=roles, historical_observation=observation, tools=source_pins(),
        argv=argv,environment=environment,limits=LIMITS,
        media_reconstruction=dict(method='factory plus exact PN0005 modified raw blocks only',
            expected_sha256=evidence.MEDIA_SHA,bytes=evidence.MEDIA_BYTES,
            future_owned_media=str(child),snapshot_conversion=False),
        stock_endpoint_requirements=dict(original_CX_code='exact signature and eight service entries',
            CX_VFS='PENDING independent CX raw-instruction-derived globals/structures',
            UI='PENDING direct final frame inspection; metadata alone cannot qualify',
            existing_r914='PENDING real cold endpoint dispatch; no installation fallback'),
        guest_executed=False,NAND_created=False,accepted_pair=None,ordinary_parent_admitted=False,
        execution_requires_separate_command=True,hardware_admitted=False)


def validate_request(request):
    require(request['schema'] == 'cx64-controlled-cold-request/1' and request['tools'] == source_pins(),
            'request schema or frozen executor sources differ')
    r = request['roles']
    current = make_request(request['baseline_directory'],request['source_directory'],
        r['build']['path'],r['components']['path'],r['boot1']['path'],
        r['fixed_time']['path'],r['original_raw']['path'],request['output'])
    require(current == request, 'request/input/source/argv/environment/bounds changed')
    return current


def check_space(path, threshold, label):
    free = shutil.disk_usage(path).free
    require(free >= threshold, label+' free-space gate')
    return dict(check=label,free_bytes=free,minimum_bytes=threshold)


def sanitized_environment(values):
    # Inherited audit or preload settings must not alter the fixed experiment.
    env = {k:v for k,v in os.environ.items()
           if not k.startswith(('PN_','PNR_','LD_')) and k not in ('DYLD_INSERT_LIBRARIES',)}
    env.update(values)
    return env


def run_process(argv, env, out):
    start = time.monotonic(); peak = 0; forced = None
    def file_limit():
        resource.setrlimit(resource.RLIMIT_FSIZE,(LIMITS['individual_file_bytes'],)*2)
    with (out/'model.log').open('xb') as log:
        proc = subprocess.Popen(argv,env=env,stdout=log,stderr=subprocess.STDOUT,
                                preexec_fn=file_limit,start_new_session=True)
        try:
            while proc.poll() is None:
                try:
                    rows = Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                    peak = max(peak,next((int(x.split()[1]) for x in rows if x.startswith('VmRSS:')),0))
                except FileNotFoundError: pass
                if peak > LIMITS['rss_KiB']: forced = 'RSS bound'
                if time.monotonic()-start > LIMITS['wall_seconds']: forced = '330-second external wall bound'
                if shutil.disk_usage(out).free < LIMITS['remaining_free_bytes']: forced = '1050 MiB remaining-space bound'
                if sum(p.stat().st_size for p in out.iterdir() if p.is_file()) > LIMITS['output_bytes']:
                    forced = 'output-size bound'
                if forced:
                    os.killpg(proc.pid,signal.SIGTERM)
                    try: proc.wait(timeout=3)
                    except subprocess.TimeoutExpired: os.killpg(proc.pid,signal.SIGKILL); proc.wait()
                    break
                time.sleep(.1)
        except BaseException:
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGKILL); proc.wait()
            raise
        rc = proc.wait()
    elapsed = time.monotonic()-start
    if elapsed > LIMITS['wall_seconds'] and forced is None:
        forced = '330-second total process wall bound'
    return dict(returncode=rc,forced_stop=forced,wall_seconds=elapsed,
                peak_RSS_KiB=peak,model_process_started=True)


def execution_result(request_path, request, out):
    """An exception leaves false acceptance and the artifacts already written."""
    result = dict(schema='cx64-controlled-cold-result/1',request=pin(request_path),
        runner=pin(__file__),tools=request['tools'],limits=LIMITS,
        model_segment_accepted=False,paired_state=None,checked_candidate_state=None,
        clean_model_segment=False,stock_VFS_qualified=False,UI_verified=False,
        ordinary_parent_admitted=False,r914_qualified=False,physical_hardware=False,
        new_installation=False,snapshot_conversion=False,guest_executed=False,
        guest_execution_attempted=False,model_process_started=False)
    child = Path(request['media_reconstruction']['future_owned_media'])
    checks = []
    try:
        require(not out.exists(), 'execution directory already exists')
        checks.append(check_space(out.parent,LIMITS['initial_free_bytes'],'1400 MiB initial'))
        out.mkdir(mode=0o700)
        roles = request['roles']
        reconstruction = evidence.reconstruct(roles['factory']['path'],roles['historical_snapshot']['path'],
            child,request['historical_observation']['modified_NAND_blocks'])
        write_new(out/'RECONSTRUCTION.json',reconstruction)
        result['reconstruction'] = pin(out/'RECONSTRUCTION.json')
        checks.append(check_space(out,LIMITS['before_guest_free_bytes'],'1200 MiB before guest'))
        validate_request(request)
        require(pin(request_path) == result['request'], 'request changed before execution')
        checks.append(check_space(out,LIMITS['before_guest_free_bytes'],'1200 MiB immediately before guest'))
        before = pin(child)
        invocation = dict(schema='cx64-controlled-cold-invocation/1',request=result['request'],
            inputs=roles,tools=request['tools'],argv=request['argv'],environment=request['environment'],
            reconstruction=result['reconstruction'],owned_media_before=before,resource_checks=checks,
            fresh_Boot1_entry_zero=True,snapshot_input=False,guest_state_injection=False)
        write_new(out/'EXECUTION.json',invocation)
        result['invocation'] = pin(out/'EXECUTION.json')
        result['guest_execution_attempted'] = True
        result.update(run_process(request['argv'],sanitized_environment(request['environment']),out))
        result['guest_executed'] = None  # A model process alone does not prove CPU execution.
        if (out/'summary.json').exists():
            result['summary'] = json.loads((out/'summary.json').read_text())
            result['guest_executed'] = result['summary'].get('instructions',0) > 0
        result['owned_media_unchanged_during_guest'] = pin(child) == before
        validate_request(request)
        require(pin(request_path) == result['request'], 'request changed during execution')
        result['source_inputs_unchanged'] = True
        require(result['returncode'] == 0 and not result['forced_stop'] and
                result['owned_media_unchanged_during_guest'], 'process/budget/readonly input failed')
        endpoint_files = {name:pin(out/name) for name in ('summary.json','trace.jsonl','nand.jsonl',
            'media.delta','final.snp','final.ppm','model.log')}
        summary = result['summary']
        evidence.clean_summary(summary)
        result['trace'] = evidence.trace(out/'trace.jsonl')
        delta = evidence.delta_identity(child,out/'media.delta')
        require(delta['base_sha256'] == before['sha256'], 'delta source differs')
        result['delta'] = delta
        result['NAND_audit'] = evidence.audit(out/'nand.jsonl',delta)
        memory, layout = evidence.snapshot(out/'final.snp',child,roles['boot1']['path'],summary,delta)
        result['snapshot_structure'] = layout
        result['stock_code'] = evidence.stock_code(memory,roles['original_raw']['path'])
        del memory
        ppm = (out/'final.ppm').read_bytes()
        require(ppm.startswith(b'P6\n320 240\n255\n') and len(ppm) == 15+320*240*3,
                'missing/full frame format differs')
        result['frame_for_direct_review'] = pin(out/'final.ppm')
        require(all(pin(out/name) == spec for name,spec in endpoint_files.items()),
                'endpoint evidence changed during validation')
        result['endpoint_evidence'] = endpoint_files
        checks.append(check_space(out,LIMITS['remaining_free_bytes'],'1050 MiB before materialization'))
        # Complete audit and snapshot overlay were compared before touching the
        # owned readonly base. Historical sources remain independently immutable.
        write_new(out/'MATERIALIZATION-INTENT.json',dict(schema='cx64-cold-materialization-intent/1',
            owned_base=before,delta=pin(out/'media.delta'),expected_final_sha256=delta['final_sha256'],
            reconstruction=result['reconstruction'],accepted=False))
        final_media = evidence.apply_validated_delta(child,out/'media.delta',delta)
        result['clean_model_segment'] = True
        result['checked_candidate_state'] = dict(snapshot=pin(out/'final.snp'),NAND=final_media)
        result['status'] = 'CLEAN_BYTE_PAIRED_CANDIDATE_PENDING_CX_VFS_AND_UI'
        result['acceptance_blockers'] = request['stock_endpoint_requirements']
        validate_request(request)
        require(pin(request_path) == result['request'], 'request changed after materialization')
        require(all(pin(out/name) == spec for name,spec in endpoint_files.items()),
                'endpoint evidence changed after materialization')
    except (ValueError,OSError,KeyError,TypeError,json.JSONDecodeError,EOFError) as error:
        result['failure'] = str(error); result['status'] = 'NOT_ACCEPTED'
        result['clean_model_segment'] = False; result['checked_candidate_state'] = None
    result['resource_checks'] = checks
    if out.exists():
        result['artifacts'] = [pin(p) for p in sorted(out.iterdir()) if p.is_file()]
        write_new(out/'RESULT.json',result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute-request',type=Path)
    for name in ('baseline','source','build','components','boot1','clock','raw','output'):
        parser.add_argument('--'+name,type=Path)
    args = parser.parse_args()
    names = ('baseline','source','build','components','boot1','clock','raw','output')
    if args.execute_request:
        require(not any(getattr(args,n) is not None for n in names), 'execute accepts its frozen request only')
        path = args.execute_request.resolve(strict=True); request = json.loads(path.read_text())
        require(path == Path(request['output'])/'REQUEST.json', 'request path differs')
        validate_request(request)
        require(not Path(request['future_output']).exists(), 'execution output already exists')
        result = execution_result(path,request,Path(request['future_output']))
        print(json.dumps(dict(status=result['status'],result=str(Path(request['future_output'])/'RESULT.json'),
                              model_segment_accepted=False,ordinary_parent_admitted=False)))
    else:
        require(all(getattr(args,n) is not None for n in names), 'all preparation inputs required')
        request = make_request(*(getattr(args,n) for n in names))
        out = Path(request['output']); require(not out.exists(), 'new request directory required')
        out.mkdir(); write_new(out/'REQUEST.json',request)
        print(json.dumps(dict(request=pin(out/'REQUEST.json'),guest_executed=False,NAND_created=False)))


if __name__ == '__main__': main()
