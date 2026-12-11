#!/usr/bin/env python3
"""Read restored ordinary parent evidence without granting execution permission."""
from pathlib import Path, PurePosixPath
from host_evidence_resolver import require, exact, file_read
from host_installed_admission import model_transition, bounded_gzip, json_lines, MIB, NEW_MODEL
from host_installation_storage import committed_events, same_bytes
from si34_launcher_handoff import read_stock_vfs

def cp15_coverage(events):
    """Validate every record arithmetically, without materializing 4M rows."""
    try:
        select=lambda kind:[x for x in events if x.get('kind')==kind]
        starts=select('audit-start');footers=select('cp15-run-coverage');runs=select('cp15-write-run')
        coverage=select('audit-coverage')
        require(len(starts)==1 and events[0] is starts[0] and
            starts[0]['schema']=='legacy-cm-nand-audit/2-mva-runs','audit encoding start')
        require(len(coverage)==1 and events[-1] is coverage[0] and
            coverage[0]['complete'] is True and coverage[0]['overflow'] is False,
            'missing unique final successful audit coverage')
        require(len(footers)==1 and events[-2] is footers[0],'missing unique penultimate CP15 coverage footer')
        footer=footers[0];total=0;previous_end=0;complete_tlb_runs=[]
        for row in runs:
            for name in ('pc_raw','insn','first_value','stride','count','last_value','first_hook_ordinal','before_next_event_seq'):
                require(type(row[name])is int and row[name]>=0,'CP15 run integer field')
            require(row['pc_raw']<=0xffffffff and row['insn']==0xee080f37 and row['stride']==1024 and
                row['encoding']=='mva-u32-step1024-v1' and row['observation']=='pre-effect-hook', 'unknown run encoding')
            require(1<=row['count']<=4194304 and row['first_value']%1024==0 and
                row['last_value']==row['first_value']+(row['count']-1)*1024 and row['last_value']<2**32,
                'run is not an exact bounded non-wrapping sequence')
            require(row['first_hook_ordinal']>=1 and row['first_hook_ordinal']>=previous_end and
                row['before_next_event_seq']>=1,'run ordinals overlap')
            previous_end=row['first_hook_ordinal']+row['count'];total+=row['count']
            if row['pc_raw']==0xa40000a0 and row['first_value']==0 and row['count']==4194304:
                complete_tlb_runs.append(row)
        mapped=0
        for row in select('cp15-write-site'):
            require(type(row['count'])is int and 1<=row['count']<2**64,'fallback count bounds')
            mapped+=row['count']
        for name in ('observed_hooks','compressed_hooks','run_records','pending_hooks'):
            require(type(footer[name])is int and 0<=footer[name]<2**64,'CP15 footer integer field')
        require(footer['encoding']=='mva-u32-step1024-v1' and footer['scope']=='pre-effect-observations-not-confirmed-execution' and
            footer['guest_semantics_changed'] is False and footer['pending_hooks']==0 and
            footer['run_records']==len(runs) and footer['compressed_hooks']==total and
            footer['observed_hooks']==total+mapped and previous_end<=footer['observed_hooks']+1,
            'CP15 coverage/count mismatch')
        return dict(passed=True,encoding='mva-u32-step1024-v1',run_records=len(runs),compressed_hooks=total,
            mapped_hooks=mapped,observed_hooks=footer['observed_hooks'],full_SRAM_TLB_sweep_records=complete_tlb_runs,
            final_coverage=True,requires_zero_process_exit=True,confirmed_instruction_effects=False)
    except (KeyError,TypeError,ValueError,IndexError)as error:
        return dict(passed=False,reason=str(error),confirmed_instruction_effects=False)

def checked_profile(r,inputs,profile):
    comp=r.read_json(inputs["model_source_comparison"])
    binary=r.original_for_path(str(PurePosixPath(comp["new_build"])/"headless-usb-pmu-pl022-v2/phoe-harness"))
    observed=model_transition(r,inputs["model_build"],inputs["encoding_tests"],
        inputs["model_source_comparison"],inputs["prior_model"],binary)
    validator=profile["validator"]
    require(validator["bytes"]==8215 and validator["sha256"]==
        "98c516889a65624b59806544fddafd535b5ee17a91b6636507759e4b49fab219","original profile validator")
    r.verify(validator,MIB)
    expected=dict(schema="si34-explicit-host-audit-model-transition/1",
        from_model=inputs["prior_model"],to_model=observed["model_to"],model_build=inputs["model_build"],
        encoding_tests=inputs["encoding_tests"],source_comparison=inputs["model_source_comparison"],
        encoding="mva-u32-step1024-v1",guest_CP15_semantics_changed=False,NAND_semantics_changed=False,
        snapshot_layout_changed=False,new_guest_run_acceptance_inherited=False,
        acceptance_requires_zero_process_exit_and_final_coverage=True,physical_release_allowed=False,
        validator=validator)
    require(exact(expected,profile) and exact(inputs["model"],observed["model_to"]),"original model profile recomputation")
    return observed

def actual_audit(r,result_ref,result):
    pin=r.sibling(result_ref,"nand.jsonl.gz")
    events=json_lines(bounded_gzip(r.read_bytes(pin,32*MIB),128*MIB))
    coverage=cp15_coverage(events)
    require(coverage["passed"] is True and exact(coverage,result["CP15_audit_coverage"]),
        "actual CP15 coverage differs")
    require(result["NAND_mutation_intents"]==result["NAND_commits"],"NAND count receipt")
    committed_events(events,result["NAND_commits"],True)
    return dict(audit=pin,CP15=coverage,mutation_pairs=result["NAND_commits"])

def candidate_inputs(r,inputs,build):
    candidates=[x for x in build["artifacts"] if x["path"].endswith("/launcher-live-vfs-experimental.tns")]
    require(len(candidates)==1,"unique candidate artifact")
    require(exact(inputs["candidate"],candidates[0]) and exact(inputs["payload"],build["paired_payload"]),
        "candidate/payload BUILD relationship")
    r.verify(candidates[0],128*1024);r.verify(build["paired_payload"],0x700000-1)

def exact_upload(r,ref,build_ref,completion_ref,build,revision_ref):
    result=r.read_json(ref);tag=result["installed_launcher"]
    require(result["schema"]=="si34-live-launcher-model-result/2" and
        all(result[k] is True for k in ("upload_and_GET_accepted","model_segment_accepted",
        "source_inputs_unchanged","USB_all_actions_complete")) and tag["phase"]=="upload"
        and exact(tag["build"],build_ref) and exact(tag["completion"],completion_ref)
        and exact(tag.get("runtime_revision"),revision_ref),"exact installed upload required")
    plan=r.read_json(result["plan"]);inv=r.read_json(result["invocation"])
    require(plan["phase"]=="upload" and exact(plan["build"],build_ref) and
        plan["paired_payload_uploaded"] is True and plan["expected_USB_actions"]==4
        and plan["readbacks"]=={"payload":"readback-payload.pncz.tns","candidate":"readback-v2.tns"}
        and exact(result["installed_launcher"],plan["installed_launcher"])
        and exact(inv["plan"],result["plan"]) and exact(inv["argv"],plan["argv"])
        and exact(inv["environment"],plan["environment"]) and exact(inv["installed_launcher"],tag)
        and all(exact(inv["inputs"][k],v) for k,v in plan["inputs"].items()),"upload PLAN/EXEC")
    candidate_inputs(r,plan["inputs"],build)
    for name,expected in (("payload",build["paired_payload"]),("candidate",plan["inputs"]["candidate"])):
        row=result["readbacks"][name];r.verify(row["actual"],8*MIB)
        require(row["exact"] is True and exact(row["expected"],expected) and same_bytes(row["actual"],expected),
            "exact upload GET: "+name)
    acts=result["summary"]["usb_actions"]
    require([(x["kind"],x["remote"]) for x in acts]==[
        ("put-file","/payload.pncz.tns"),("get-file","/payload.pncz.tns"),
        ("put-file","/si34-live-v2.tns"),("get-file","/si34-live-v2.tns")]
        and all(x["finished"] and x["progress"]==100 for x in acts),"four completed native USB transfers")
    require(exact(result["explicit_model_transition"],plan["model_transition"]),"upload transition differs")
    profile=checked_profile(r,plan["inputs"],plan["model_transition"])
    audit=actual_audit(r,ref,result)
    # The exact old upload command is regenerated; no model is invoked.
    i=plan["inputs"];out=PurePosixPath(plan["run_directory"]);seconds=plan["UI"]["seconds"]
    require(type(seconds) is int and 1<=seconds<=90 and set(plan["UI"])<={"seconds","events"}
        and plan["UI"].get("events",[])==[],"upload UI scope")
    argv=[i["model"]["path"],"--model","cm-cas","--cm-identity-profile","observed-cm-cas-20261205",
        "--snapshot-in",i["snapshot"]["path"],"--max-guest-us",str(seconds*1000000),
        "--max-instructions","12000000000","--max-wall-seconds","330","--no-instruction-tail",
        "--stop-on-bad","--stop-on-fault","--trace-limit","0","--io-trace-limit","0",
        "--summary",str(out/"summary.json"),"--trace",str(out/"trace.jsonl"),"--frame",str(out/"final.ppm"),
        "--frame-dir",str(out),"--snapshot-out",str(out/"final.snp"),"--usb-after-us","500000",
        "--send-file",i["payload"]["path"],"/payload.pncz.tns",
        "--get-file","/payload.pncz.tns",str(out/"readback-payload.pncz.tns"),
        "--send-file",i["candidate"]["path"],"/si34-live-v2.tns",
        "--get-file","/si34-live-v2.tns",str(out/"readback-v2.tns"),"--stop-after-usb"]
    require(exact(argv,plan["argv"]) and plan["document_exports"]==[],"exact first upload argv")
    return dict(result=ref,model=profile,audit=audit,actual_readbacks_verified=True,
        exact_four_USB_actions_verified=True,model_executed=False)

def parent_observation(r,parent_ref):
    """Internal evidence component; candidate and completion remain separate."""
    parent=r.read_json(parent_ref);tag=parent["installed_launcher"]
    require(parent["schema"]=="si34-live-launcher-model-result/2" and
        all(parent[k] is True for k in ("model_segment_accepted","source_inputs_unchanged",
        "clean_model_segment","NAND_audit_complete","NAND_intent_commit_order_valid")) and
        parent["returncode"]==0 and parent["forced_stop"] is None and
        tag["schema"]=="si34-installed-launcher-admission/1" and tag["phase"] in ("upload","ui"),
        "closed clean installed parent")
    plan=r.read_json(parent["plan"]);inv=r.read_json(parent["invocation"])
    require(exact(plan["installed_launcher"],tag) and exact(inv["installed_launcher"],tag)
        and exact(inv["plan"],parent["plan"]) and exact(inv["argv"],plan["argv"])
        and exact(inv["environment"],plan["environment"])
        and all(exact(inv["inputs"][k],v) for k,v in plan["inputs"].items())
        and exact(plan["build"],tag["build"]) and exact(plan["installed_launcher"]["completion"],tag["completion"]),
        "current parent PLAN/EXEC relationship")
    for p in parent["paired_state"].values():r.verify(p,138412032)
    nand=r.verify(parent["paired_state"]["NAND"],138412032)
    require(nand["actual"]["stat"]["st_mode"]&0o222==0,"new host parent NAND must be read-only")
    build=r.read_json(tag["build"]);revision_ref=tag.get("runtime_revision")
    require(revision_ref is not None,"this component requires the explicit r6 revision")
    revision=r.read_json(revision_ref)
    require(exact(revision["completion"],tag["completion"]) and exact(revision["new_build"],tag["build"])
        and exact(revision["new_candidate_contract"],tag["candidate_contract"]),
        "revision/current recorded candidate relationship")
    candidate_inputs(r,plan["inputs"],build)
    require(exact(parent["explicit_model_transition"],plan["model_transition"]),"current parent transition")
    model=checked_profile(r,plan["inputs"],plan["model_transition"])
    require(exact(tag["model_evidence"],{k:plan["model_transition"][k] for k in
        ("model_build","encoding_tests","source_comparison")}),"current model evidence")
    require(plan["inputs"]["model"]["sha256"]==NEW_MODEL,"current audit model")
    audit=actual_audit(r,parent_ref,parent)
    upload_ref=parent_ref if tag["phase"]=="upload" else tag["first_upload_result"]
    upload=exact_upload(r,upload_ref,tag["build"],tag["completion"],build,revision_ref)
    reader=Path(read_stock_vfs.__file__).resolve()
    reader_pin=dict(path=str(reader),bytes=10620,sha256="d1bed7fe22d278c3454ed745a177b9410c2dbf35bf3c1e618f97605ca524f723")
    file_read(reader_pin,MIB)
    snapshot=r.verify(parent["paired_state"]["snapshot"],32*MIB)
    ram,layout=read_stock_vfs.read_ram(snapshot["actual"]["path"],parent["summary"])
    require(len(ram)==32*MIB,"complete current snapshot RAM")
    del ram
    require(exact(snapshot,r.verify(parent["paired_state"]["snapshot"],32*MIB)),"current snapshot changed")
    file_read(reader_pin,MIB)
    return dict(schema="si34-host-installed-parent-observation/1",original_parent=parent_ref,
        original_pair=parent["paired_state"],snapshot_layout=layout,original_model_check=model,
        actual_audit=audit,first_upload=upload,completion=tag["completion"],revision=revision_ref,
        recorded_candidate_contract=tag["candidate_contract"],
        completion_recomputed=False,runtime_revision_recomputed=False,
        original_receipts_modified=False,model_executed=False,ordinary_execution_admitted=False)
