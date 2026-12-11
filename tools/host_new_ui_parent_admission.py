"""Read one completed new-host UI pair and its explicit cached admission closure.

The current segment is fully recomputed. Earlier installation/segment semantics
are cached only through a root-recorded successful external command, unchanged
frozen implementation and all exact original input/output pins. They are not
silently replayed or represented as newly executed checks.
"""
import copy
from pathlib import Path

from host_evidence_resolver import exact,file_read,identity,parse_json,require
import host_execution_completion as completion
import host_new_ui_outputs as outputs
import host_paired_snapshot as snapshot
import host_installed_parent_admission as installed
import host_installation_storage as storage

MIB=1024*1024
SCHEMA='si34-new-host-UI-parent-observation/1'
R45=dict(path='/path/to/private-workspace/runs/integrated-standard-r6/python-memoryerror-retention-save-r1/segment/RESULT.json',
         bytes=48553,sha256='1d9a377246d728cffb1a3efa8a755cec759a6c78607d953f0fbcd208a8af07d8')


def checked(pin,limit=32*MIB):
    actual,data=file_read(pin,limit,True)
    if 'stat' in pin:require(exact(actual,pin),'new parent pin/stat drift')
    return actual,parse_json(data)


def put(closure,pin):
    current=file_read(pin,max(pin['bytes'],MIB))[0]
    if 'stat' in pin:require(exact(current,pin),'cached closure drift: '+pin['path'])
    if current['path'] in closure:require(exact(current,closure[current['path']]),'conflicting closure identity')
    closure[current['path']]=current
    return current


def process_finished(result,process_record,invocation,request):
    p=result['process'];c=p['cleanup'];command=request['proposed_execution']
    require(type(p['returncode'])is int and p['returncode']==0 and
            type(p['observed_returncode'])is int and p['observed_returncode']==0 and
            p['forced_stop'] is None and c['leader_reaped'] is True and
            c['errors']==[] and c['remaining']==[],'native process has no completed clean ownership closure')
    require(type(p['sampled_peak_RSS_bytes'])is int and 0<=p['sampled_peak_RSS_bytes']<=768*MIB and
            type(p['minimum_free_bytes'])is int and p['minimum_free_bytes']>=1050*MIB and
            type(p['elapsed_seconds'])in(int,float) and 0<=p['elapsed_seconds']<270,
            'completed native process budget evidence')
    require(type(process_record['pid'])is int and process_record['pid']>0 and
            process_record['pgid']==process_record['pid'] and process_record['foreground_only'] is True and
            process_record['session_owned'] is True,'owned native process identity')
    for rec in (process_record,invocation):
        require(exact(rec['argv'],command['launch_argv']) and exact(rec['environment'],command['environment']) and
                rec['cwd']==command['cwd'],'completed native invocation differs')
    resource=result['whole_command_resources']
    require(type(resource['sampled_peak_RSS_bytes'])is int and resource['sampled_peak_RSS_bytes']<=768*MIB and
            type(resource['minimum_free_bytes'])is int and resource['minimum_free_bytes']>=1050*MIB and
            resource['supervisor_ru_maxrss_checked'] is True,'whole command resource receipt')


def verify(resolver,parent_pin,command_completed_pin,source_manifest,sources,profile):
    import prepare_host_installed_ui as planner
    import execute_host_installed_ui as executor
    closure={};parent_actual,result=checked(parent_pin)
    early_segment=Path(parent_actual['path']).parent
    require(Path(parent_actual['path']).name=='RESULT.json' and not any(
        (early_segment/name).exists() or (early_segment/name).is_symlink()
        for name in ('FAILURE.json','POST-PUBLICATION-FAILURE.json')),
        'failed or uncertain parent publication')
    require(result['schema']==executor.SCHEMA and result['model_segment_accepted'] is True and
        result['source_inputs_unchanged'] is True and result['child_unchanged_during_guest'] is True and
        result['whole_handoff_qualified'] is False and result['physical_execution_allowed'] is False and
        result['future_request_admission_inherited'] is False,'new parent outcome scope')
    request_pin,request=checked(result['request']);review_pin,review=checked(result['root_review'],MIB)
    require(request['schema']==planner.REQUEST_SCHEMA and request['metadata_prepared'] is True and
            request['model_executed'] is False and request['child_created'] is False,
            'parent request was not metadata-only')
    # Caching has one deliberately narrow source policy: exactly this frozen
    # source manifest and implementation. A version migration needs a new gate.
    require(exact(request['source_manifest'],source_manifest) and
            exact(request['implementation_sources'],list(sources.values())),
            'cached admission cannot cross a changed implementation')
    require(exact(request['host_profile'],profile),'cached admission cannot cross a host profile change')
    for row in request['implementation_sources']:put(closure,row)
    source_rows=executor.executor_sources(request);executor.review_gate(review,request_pin,request,source_rows)
    completed_pin,completed=completion.verify(command_completed_pin,request_pin,review_pin,request)
    require(exact(completed['result'],parent_actual),'external completed command binds another parent')
    spec_pin,spec=checked(request['specification_file'],2*MIB)
    require(exact(spec,request['specification']),'parent specification changed')
    future=request['future'];root=Path(future['root']);segment=Path(future['run'])
    require(root.is_absolute() and root.resolve(strict=True)==root and root.is_dir() and
            segment==root/'segment' and segment.resolve(strict=True)==segment and
            future['child']==str(root/'media.child.raw') and parent_actual['path']==str(segment/'RESULT.json'),
            'completed parent paths do not form one canonical run')
    require(not any((segment/name).exists() or (segment/name).is_symlink() for name in
            ('FAILURE.json','POST-PUBLICATION-FAILURE.json')),'failed or uncertain parent publication')
    expected_root=Path(spec['future_parent'])/spec['future_name']
    require(expected_root==root and type(spec['future_name'])is str and '/' not in spec['future_name'],
            'parent future differs from issued specification')
    ui_pin,ui=checked(spec['ui'],MIB);compiled=planner.compile_ui(ui)
    require(exact(ui,request['UI']) and exact(compiled,request['expanded_inputs']) and
        exact(planner.commands(profile,request['bindings'],ui,compiled,future),request['proposed_execution']),
        'completed request UI/semantic argv no longer reproduce')
    for row in result['original_inputs']:put(closure,row)
    expected_protected=executor.protected_inputs(request,request_pin,review_pin)
    require(exact(list(expected_protected.values()),result['original_inputs']),'original input closure was incomplete')
    # Read every original resolved role/proof again. This is byte closure,
    # deliberately not replay of all previous decompression or predicates.
    for row in request['read_set']['inputs']:
        require(exact(resolver.verify(row['original'],max(row['original']['bytes'],MIB)),row),
                'original resolver mapping changed')
    for row in [request['read_set']['catalog'],*request['read_set']['recovery_evidence']]:put(closure,row)
    if spec['schema']==planner.SPEC_SCHEMA:
        require(exact(identity(request['original_parent']),R45) and
                request['full_installed_predicates_recomputed'] is True,'first new-host anchor must be exact fully admitted R45')
        historical=copy.deepcopy(request['parent_observation'])
        depth=1
    else:
        require(spec['schema']==planner.CONTINUATION_SCHEMA and
                request['cached_installed_predicates_verified'] is True and
                request['full_installed_predicates_recomputed'] is False,'unknown cached parent specification')
        prior=request['parent_admission']
        require(prior['schema']==SCHEMA and exact(prior['historical_anchor'],R45) and
                prior['cached_prior_predicates'] is True and prior['replayed_historical_semantics'] is False,
                'prior explicit admission cache missing')
        depth=prior['new_host_depth']+1
        historical=copy.deepcopy(request['historical_parent_observation'])
        for row in prior['physical_closure']:put(closure,row)
    require(type(depth)is int and 1<=depth<=64,'bounded new-host lineage')
    complete=request['completion_observation'];revision=request['runtime_revision_observation']
    require(complete['original_record_recomputed_equal'] is True and
            revision['original_record_fully_recomputed'] is True and
            exact(revision['original_revision'],historical['revision']) and
            exact(revision['revision_predicates'],resolver.read_json(historical['revision'])),
            'cached complete installation/runtime records are not closed')
    plan_pin,plan=checked(result['plan']);inv_pin,invocation=checked(result['invocation'])
    require(exact(plan['request'],request_pin) and exact(plan['review'],review_pin) and
            exact(plan['future'],future) and exact(plan['proposed_execution'],request['proposed_execution']) and
            exact(plan['execution_sources'],source_rows) and exact(plan['original_parent'],request['original_parent']) and
            plan['guest_executed'] is False and plan['physical_execution_allowed'] is False,
            'completed PLAN linkage differs')
    require(invocation['schema']=='si34-new-host-installed-UI-invocation/1' and
            exact(invocation['plan'],plan_pin) and exact(invocation['request'],request_pin) and
            exact(invocation['source_inputs'],result['original_inputs']) and
            exact(invocation['owned_child_before'],plan['owned_child_before']) and
            invocation['guest_state_injection'] is False and invocation['physical_execution_allowed'] is False,
            'completed invocation linkage differs')
    artifacts=executor.artifact_closure(segment,len(compiled['frames_us']),completed=True)
    require(exact(artifacts,result['artifacts']),'completed output set/bytes/stat differs')
    by_name={Path(row['path']).name:row for row in artifacts}
    for k,expected in [('PLAN.json',plan_pin),('EXECUTION.json',inv_pin),('summary.json',result['summary_file']),
                       ('nand.jsonl',result['audit_file'])]:require(exact(by_name[k],expected),'artifact role differs')
    process_pin,process=checked(by_name['PROCESS.json']);process_result_pin,process_result=checked(by_name['PROCESS-RESULT.json'])
    require(exact(process_result,result['process']),'native process result differs')
    process_finished(result,process,invocation,request)
    summary_pin,summary=checked(result['summary_file']);require(exact(summary,result['summary']),'actual final summary differs')
    require(exact(outputs.summary_gate(summary,ui['seconds']),result['clean']),'clean postrun result differs')
    snapshot.validate_sources(request)
    # Read the parent source pair to compare this segment, without replaying all
    # prior ancestry. Its persisted admission is already in the exact closure.
    parent_pair=snapshot.inspect_parent(request)
    audit_pin,events=outputs.read_audit(segment/'nand.jsonl')
    delta,indices=outputs.delta_index(segment/'media.delta')
    observed_audit=outputs.mutation_gate(events,indices,parent_pair['dirty_indices'],installed.cp15_coverage,storage.committed_events)
    require(exact(observed_audit,result['audit']),'actual CP15/NAND audit differs')
    pair=snapshot.inspect_final(segment/'final.snp',summary,request,delta,indices,parent_pair)
    require(exact(pair,result['independent_snapshot_checks']),'actual snapshot proof differs')
    child=put(closure,result['paired_state']['NAND']);before=plan['owned_child_before']
    require(child['path']==future['child'] and child['bytes']==planner.NAND_BYTES and
            child['stat']['st_mode']&0o222==0 and child['stat']['st_nlink']==1 and
            (child['stat']['st_dev'],child['stat']['st_ino'])==(before['stat']['st_dev'],before['stat']['st_ino']) and
            before['bytes']==request['bindings']['NAND']['actual']['bytes'] and
            before['sha256']==request['bindings']['NAND']['actual']['sha256'],
            'independent readonly child origin differs')
    require(exact(pair['snapshot'],result['paired_state']['snapshot']),'final snapshot role differs')
    media=outputs.media_compare(request['bindings']['NAND']['actual'],child,delta,indices)
    require(exact(media,result['independent_media_checks']),'all final NAND bytes differ')
    snapshot.compare_materialized(pair,child)
    output_proof=snapshot.validate_outputs(segment,summary,request)
    require(exact(output_proof,result['output_proof']),'full frame/trace/UI closure differs')
    for row in [parent_actual,request_pin,review_pin,completed_pin,spec_pin,ui_pin,*artifacts,
                completed['root_recording'],*completed['raw_tool_responses']]:put(closure,row)
    for row in list(closure.values()):put(closure,row)
    require(not any((segment/name).exists() or (segment/name).is_symlink() for name in
            ('FAILURE.json','POST-PUBLICATION-FAILURE.json')),'failure appeared during parent validation')
    return dict(schema=SCHEMA,parent=parent_actual,command_completion=completed_pin,new_host_depth=depth,
        historical_anchor=copy.deepcopy(R45),historical_observation=historical,
        completion_observation=copy.deepcopy(complete),runtime_revision_observation=copy.deepcopy(revision),
        runtime_dependencies=copy.deepcopy(request['specification']['runtime_dependencies']),
        prior_bindings=copy.deepcopy(request['bindings']),paired_state=copy.deepcopy(result['paired_state']),
        parent_summary=copy.deepcopy(summary),physical_closure=list(closure.values()),
        cached_prior_predicates=True,replayed_historical_semantics=False,
        current_segment_full_pair_and_outputs_recomputed=True,source_version_changed=False,
        ordinary_parent_admitted=True,model_executed=False,physical_execution_allowed=False)
