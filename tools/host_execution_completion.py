#!/usr/bin/env python3
"""Validate a root-recorded external native tool exit; never run the executor.

The root session is the provenance authority for raw tool responses. This
collector checks their strict structure and linkage; it cannot authenticate an
arbitrary JSON file as a tool response. Fixtures cannot be published/admitted.
Bridge responses are unsupported until their exact provider schema is reviewed.
"""
import argparse
import json
from pathlib import Path
import shlex

from host_evidence_resolver import exact, file_read, identity, parse_json, require
import host_new_ui_outputs as outputs

ROOT=Path(__file__).resolve().parents[1]
RECORDING='si34-root-native-command-recording/1'
COMPLETED='si34-new-host-command-completed/1'
PROVIDER='native-exec-command-v1'
MIB=1024*1024


def read(pin,limit=32*MIB):
    actual,data=file_read(pin,limit,True)
    if 'stat' in pin:require(exact(actual,pin),'completion input stat changed')
    return actual,parse_json(data)


def expected_invocation(request_pin,review_pin,request):
    argv=[request['host_profile']['snapshot']['python']['executable']['path'],
          str(ROOT/'tools/execute_host_installed_ui.py'),'--request',request_pin['path'],
          '--review',review_pin['path'],'--execute']
    return dict(argv=argv,cwd='/tmp')


def validate_recording(recording_pin,request_pin,review_pin,request,*,allow_fixture=False):
    recording_actual,record=read(recording_pin,4*MIB)
    require(type(record)is dict and set(record)=={'schema','provider','origin','test_fixture',
        'issued','request','root_review','calls'},'root recording exact fields')
    require(record['schema']==RECORDING and record['provider']==PROVIDER and
        record['origin']=='root-observed-external-tool-results' and type(record['test_fixture'])is bool,
        'only explicit root native recording is supported')
    require(allow_fixture or record['test_fixture'] is False,'fixture is not actual command completion')
    expected=expected_invocation(request_pin,review_pin,request)
    require(exact(record['issued'],expected) and exact(identity(record['request']),identity(request_pin)) and
        exact(identity(record['root_review']),identity(review_pin)),'issued command/request/review differ')
    calls=record['calls'];require(type(calls)is list and 1<=len(calls)<=512,'bounded complete tool transcript')
    session=None;parts=[];response_pins=[];terminal=None
    for index,call in enumerate(calls):
        require(type(call)is dict and set(call)=={'tool','arguments','response'},'exact external call record')
        args=call['arguments'];require(type(args)is dict,'external tool arguments')
        if index==0:
            require(call['tool']=='exec_command' and set(args)<=
                {'cmd','workdir','login','max_output_tokens','yield_time_ms'} and
                args.get('cmd')==shlex.join(expected['argv']) and args.get('workdir')==expected['cwd'] and
                args.get('login') is False,'exact native issued command with login disabled')
        else:
            require(call['tool']=='write_stdin' and set(args)<=
                {'session_id','chars','max_output_tokens','yield_time_ms'} and
                type(args.get('session_id'))is int and args['session_id']==session and
                args.get('chars','')=='','only passive polls of the one actual session')
        rp,response=read(call['response'],4*MIB);response_pins.append(rp)
        require(type(response)is dict and set(response)<=
            {'chunk_id','wall_time_seconds','exit_code','output','session_id','original_token_count'} and
            type(response.get('output'))is str and type(response.get('chunk_id'))is str and
            type(response.get('wall_time_seconds'))in(int,float) and response['wall_time_seconds']>=0,
            'exact native tool result shape')
        require('truncated' not in response['output'].lower() and
                sum(len(x) for x in parts)+len(response['output'])<=8*MIB,'complete bounded command output')
        parts.append(response['output'])
        if index==len(calls)-1:
            require('session_id' not in response and type(response.get('exit_code'))is int and
                    response['exit_code']==0,'external command lacks terminal exit zero')
            terminal=rp
        else:
            require('exit_code' not in response and type(response.get('session_id'))is int and
                    response['session_id']>0,'missing running session before final tool result')
            require(session is None or session==response['session_id'],'external session changed')
            session=response['session_id']
    lines=''.join(parts).splitlines();require(lines,'missing completed executor stdout')
    final=parse_json(lines[-1].encode())
    require(type(final)is dict and set(final)=={'result','completed'} and final['completed'] is True,
            'no final complete executor record in actual command output')
    result=final['result'];require(identity(result)['path']==request['future']['run']+'/RESULT.json',
                                  'external completion returned another result')
    result_actual=file_read(result,32*MIB)[0]
    require(exact(result_actual,result),'returned completed result pin/stat differs')
    for row in [recording_actual,*response_pins]:
        require(exact(file_read(row,row['bytes'])[0],row),'external completion evidence changed')
    return dict(schema=COMPLETED,provider=PROVIDER,root_recording=recording_actual,
        raw_tool_responses=response_pins,terminal_response=terminal,
        issued=expected,request=request_pin,root_review=review_pin,result=result_actual,
        external_terminal_exit_code=0,complete_stdout_record_observed=True,
        executor_self_report_only=False,root_provenance_attestation_required=True,
        test_fixture=record['test_fixture'],model_execution_authorized=False)


def verify(completed_pin,request_pin,review_pin,request):
    row,stored=read(completed_pin,4*MIB)
    expected=validate_recording(stored['root_recording'],request_pin,review_pin,request)
    require(exact(stored,expected) and stored['test_fixture'] is False,'completed receipt does not reproduce')
    return row,expected


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('recording','request','review','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args()
    request_pin,request=read(outputs.pin(args.request.resolve(strict=True),32*MIB))
    review_pin=outputs.pin(args.review.resolve(strict=True),MIB)
    report=validate_recording(outputs.pin(args.recording.resolve(strict=True),4*MIB),request_pin,review_pin,request)
    from execute_host_installed_ui import write_new
    require(args.output.is_absolute() and args.output.parent.resolve(strict=True)==args.output.parent and
            not args.output.is_relative_to(Path(request['future']['root'])),
            'new canonical receipt destination')
    write_new(args.output,report)
    print(json.dumps(dict(receipt=outputs.pin(args.output,4*MIB),external_completion_recorded=True)))

if __name__=='__main__':main()
