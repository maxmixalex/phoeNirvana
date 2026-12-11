#!/usr/bin/env python3
"""Explicit resolver port of the frozen installation completion predicates.

This module re-reads historical bytes. It never loads executable old helper
modules, rewrites receipt paths, creates media, or admits a new model run.
"""
import gzip
import hashlib
import math
from pathlib import PurePosixPath, Path
from host_evidence_resolver import require, exact, identity, file_read
from host_installed_admission import bounded_gzip, json_lines, MIB, NATIVE_MODEL
from host_installation_storage import reconstructed, cold_storage, native_inventory, stock_endpoint, same_bytes, committed_events
import run_si2_ui_step as ui_compiler

LEGACY = "/path/to/private-workspace/phoe-cx64/tools/"
RECOVERY = LEGACY+"si34_launcher_handoff/promotion_recovery.py"
PROMOTION = LEGACY+"si34_launcher_handoff/ordinary_promotion.py"
COLD_SCHEMA="si34-promoter-forensic-cold-result/1"
RESULT_SCHEMA="si34-ordinary-container-promotion-recovery-result/1"
MODEL="c864383b6931e8dd4d10c6e1c62681fdfc4d1086f433ea68c03f895b99259787"
PHASES=("promotion-upload","promotion-ui")

def original_source(r,path,sha=None,size=None):
    p=r.original_for_path(path)
    require(sha is None or p["sha256"]==sha,"unexpected frozen helper identity")
    require(size is None or p["bytes"]==size,"unexpected frozen helper length")
    r.verify(p,4*MIB)
    return p

def exact_readback(r,parent,name,expected):
    row=parent["readbacks"][name]
    require(row["exact"] is True and exact(row["expected"],expected) and
            same_bytes(row["actual"],expected),"readback receipt differs")
    r.verify(row["actual"],32*MIB)

def staged_anchor(r,parent,build):
    require(parent["schema"]=="si34-live-launcher-model-result/2" and
        parent["model_segment_accepted"] is True and parent["source_inputs_unchanged"] is True,
        "accepted alias GET parent required")
    expected=dict(phase="container-alias-get",remote="/phoe-os.pnsc.tns",
        binding=build["inputs"]["binding"],container=build["inputs"]["container"],
        build=build["inputs"]["launcher_build"],PUT_transport_completed=False,
        GET_bytes_exact=True,staged_file_verified=True,launcher_dispatched=False,
        ordinary_stock3_1_code_verified=True,staged_only=True,canonical_container_verified=False,
        promotion_executed=False,existing_container_or_user_files_replaced=False)
    require(exact(parent["container_staging"],expected),"exact complete staged alias GET required")
    exact_readback(r,parent,"container",build["inputs"]["container"])
    plan=r.read_json(parent["plan"]);inv=r.read_json(parent["invocation"])
    require(plan["phase"]=="container-alias-get" and exact(plan["build"],expected["build"]) and
        exact(inv["plan"],parent["plan"]) and exact(inv["argv"],plan["argv"]) and
        exact(inv["environment"],plan["environment"]) and
        exact(inv["inputs"]["container"],expected["container"]),"staged GET execution differs")

def build_identity(old,new):
    for k in ("new_container","expected_old_container","source_transport_remote","source_native_path","target_native_path","backup_native_path"):
        require(exact(old[k],new[k]),"recovery changes installation identity: "+k)
    for k in ("binding","container","launcher_build","previous_launcher"):
        require(exact(old["inputs"][k],new["inputs"][k]),"recovery changes input: "+k)
    require(same_bytes(old["immutable_intent"],new["immutable_intent"]),"immutable intent differs")
    require(new["artifact"]["sha256"]=="be98f5427f16a1094aa5194f9abfb861c6e6cd9886e4a61a17bae7d029fc7ef1"
        and new["artifact"]["bytes"]==6724,"exact r6 promoter required")

def persistent(rows,new,promoter=None,forensic=False):
    by={x["path"]:x for x in rows}
    def item(name,p):
        require(name in by and same_bytes(by[name],p),"persistent file differs: "+name)
    item("A:\\phoe-os.pnsc",new["new_container"])
    item("A:\\phoe-os.previous.pnsc.tns",new["expected_old_container"])
    require("A:\\documents\\phoe-os.pnsc.tns" not in by,"staged alias remains")
    item("A:\\documents\\si34-promote.tns",(promoter or new)["artifact"])
    directory="A:\\phoe-install-"+new["immutable_intent"]["sha256"][:20]
    item(directory+"\\intent",new["immutable_intent"])
    for name,data in (("probe-a",b"PNIA\0\1\2\3"),("probe-b",b"PNIB\4\5\6\7")):
        item(directory+"\\"+name,dict(bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
    if not forensic:require(directory+"\\probe-c" not in by,"rename probe remains")

def forensic_source(r,reconstruction,native,new_build):
    rec=r.read_json(reconstruction);failed,plan,inv=reconstructed(r,reconstruction)
    old_ref=failed["ordinary_promotion"]["build"];old=r.read_json(old_ref);new=r.read_json(new_build)
    build_identity(old,new)
    for build in (old,new):
        for p in [*build["inputs"].values(),*build["sources"].values(),build["artifact"],build["immutable_intent"],build["elf"]]:
            r.verify(p,32*MIB)
    nr=r.read_json(native)
    models=[x for x in nr["source_pins"] if x["sha256"]==NATIVE_MODEL]
    require(len(models)==1,"exact native model required")
    rows,verification=native_inventory(r,native,rec["forensic_media"],models[0])
    require((verification["entries"],verification["files"],verification["native_read_bytes"])==(357,70,67185019),"forensic inventory scope")
    persistent(rows,new,old,True)
    alias=failed["ordinary_promotion"]["initial_staging_result"]
    staged_anchor(r,r.read_json(alias),new)
    roles={k:inv["inputs"][k] for k in ("model","boot1","fixed_time")}
    for p in roles.values():r.verify(p,4*MIB)
    require(roles["model"]["sha256"]==MODEL and roles["boot1"]["sha256"]=="0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80"
        and roles["fixed_time"]["sha256"]=="4dd13a0e6ef5fe0be45dfcd8a980b4eea3e85c1766109c753cd88018692b2428","cold input roles")
    helper=original_source(r,RECOVERY,"abb786ab5defaf63d478e9afdf8582286374d071727d7ac8087dea51481cac87",16735)
    return dict(schema="si34-promoter-forensic-storage-admission/1",reconstruction=reconstruction,
        native_inventory=native,native_verification=verification,failed_RESULT=rec["failed_RESULT"],
        failed_invocation=failed["invocation"],old_build=old_ref,new_build=new_build,
        alias_GET_ancestry=alias,source_media=rec["forensic_media"],roles=roles,
        failed_parent_accepted=False,accepted_old_snapshot_pair=False,resume_failed_CPU=False,validator=helper)

def cold_command(roles,child,out):
    return [roles["model"]["path"],"--model","cm-cas","--cm-identity-profile","observed-cm-cas-20261205",
        "--boot1",roles["boot1"]["path"],"--flash",str(child),"--entry","0","--max-guest-us","60000000",
        "--max-instructions","8000000000","--max-wall-seconds","330","--no-instruction-tail",
        "--stop-on-bad","--stop-on-fault","--trace-limit","0","--io-trace-limit","0",
        "--summary",str(out/"summary.json"),"--trace",str(out/"trace.jsonl"),"--frame",str(out/"final.ppm"),
        "--frame-dir",str(out),"--frame-at-us","30000000","--frame-at-us","60000000","--snapshot-out",str(out/"final.snp")]

def cold_environment(roles,child,out):
    return dict(PN_HISTORY_SPARSE_FLAGS="1",PN_NAND_READONLY="1",PN_AUDIT_SNAPSHOT_FLASH=str(child),
        PN_AUDIT_SNAPSHOT_BOOT1=roles["boot1"]["path"],PN_NAND_AUDIT=str(out/"nand.jsonl"),
        PN_NAND_AUDIT_MAX_SITES="65536",PN_NAND_DELTA=str(out/"media.delta"),LD_PRELOAD=roles["fixed_time"]["path"])

def cold_anchor(r,ref,new_build):
    anchor=r.read_json(ref)
    require(anchor["schema"]=="si34-promoter-cold-recovery-anchor/1","explicit cold anchor required")
    a=anchor["source"]
    admission=forensic_source(r,a["reconstruction"],a["native_inventory"],a["new_build"])
    require(exact(admission,a) and exact(admission["new_build"],new_build),"cold source/build changed")
    cold=r.read_json(anchor["cold_result"]);plan=r.read_json(cold["plan"]);inv=r.read_json(cold["invocation"])
    require(plan["schema"]=="si34-promoter-forensic-cold-plan/1" and inv["schema"]=="si34-promoter-forensic-cold-invocation/1"
        and plan["guest_executed"] is False and plan["physical_execution_allowed"] is False
        and plan["CPU_RAM_controller_fresh"] is True and plan["snapshot_input"] is None
        and plan["payload_input"] is None and plan["ordinary_input_events"]==[]
        and plan["forensic_source_not_accepted_pair"] is True
        and exact(cold["source"],admission) and exact(plan["source"],admission) and exact(inv["source"],admission)
        and cold["failed_parent_accepted"] is False and cold["failed_CPU_resumed"] is False
        and cold["actual_Boot1_entry"]==0 and cold["physical_hardware"] is False,"cold receipt scope")
    sources=plan["source_pins"]
    require(exact(sources,inv["source_pins"]) and len({x["path"] for x in sources})==len(sources),"cold sources")
    for p in sources:r.verify(p,4*MIB)
    runner=original_source(r,LEGACY+"si34_promoter_recovery.py")
    require(runner in sources and admission["validator"] in sources and
        exact(plan["inputs"],dict(admission["roles"],runner=runner)) and exact(inv["inputs"],plan["inputs"]),"cold frozen inputs")
    for p in plan["inputs"].values():r.verify(p,4*MIB)
    require(cold["schema"]==COLD_SCHEMA and all(cold[k] is True for k in
        ("model_segment_accepted","clean_model_segment","source_inputs_unchanged","child_unchanged_during_guest","NAND_audit_complete","NAND_intent_commit_order_valid"))
        and cold["returncode"]==0 and cold["forced_stop"] is None and exact(inv["plan"],cold["plan"]),"cold acceptance receipt")
    out=PurePosixPath(plan["run_directory"]);child=PurePosixPath(plan["expected_task_child"]["path"])
    argv=cold_command(admission["roles"],child,out);env=cold_environment(admission["roles"],child,out)
    require(exact(plan["argv"],argv) and exact(inv["argv"],argv) and exact(plan["environment"],env) and exact(inv["environment"],env)
        and same_bytes(plan["expected_task_child"],admission["source_media"])
        and exact(cold["materialized_media"]["before"],plan["expected_task_child"])
        and exact(cold["materialized_media"]["after"],cold["paired_state"]["NAND"]),"cold exact command")
    for p in cold["paired_state"].values():r.verify(p,138412032)
    cold_storage(r,cold,plan,admission)
    require(cold["summary"]["stop_reason"]=="guest-time-limit" and not cold["summary"]["usb_actions"]
        and not cold["summary"]["unsupported_accesses"] and not any(cold["summary"]["fault_state"].values()),"cold clean summary")
    log=r.read_bytes(cold["model_log"],4*MIB).decode(errors="replace")
    banners=["Boot Loader Stage 1 (3.00.99)","Boot Loader Stage 2 (3.10.16)","System build date: Aug 14 2011, 10:56:18"]
    require(exact(cold["model_log"],r.original_for_path(str(out/"model.log"))) and cold["actual_boot_banners"]==banners
        and all(x in log for x in banners),"original cold banners")
    build=r.read_json(new_build);launcher=r.read_json(build["inputs"]["launcher_build"])
    require(exact(stock_endpoint(r,cold,launcher,True),anchor["stock_observation"]),"cold stock observation")
    review=r.read_json(anchor["visual_review"]);frame=r.original_for_path(str(out/"final.ppm"));r.verify(frame,MIB)
    require(review["schema"]=="si34-promoter-cold-visual-review/1" and exact(review["cold_result"],anchor["cold_result"])
        and exact(review["frame"],frame) and review["original_stock_UI_visible"] is True and
        review["no_fault_screen"] is True and review["guest_state_modified"] is False,"cold visual review")
    for p in (ref,anchor["cold_result"],cold["plan"],cold["invocation"]):r.verify(p)
    return anchor

def validate_ui(r,phase,ui):
    require(phase in PHASES and set(ui)<={"seconds","events","touch","frames","purpose"} and
        type(ui["seconds"]) is int and 1<=ui["seconds"]<=90,"bounded ordinary UI")
    require(type(ui.get("purpose","")) is str and len(ui.get("purpose",""))<=512,"bounded purpose")
    require(type(ui.get("events",[])) is list and len(ui.get("events",[]))<=128 and
        type(ui.get("touch",[])) is list and len(ui.get("touch",[]))<=256 and
        type(ui.get("frames",[])) is list and len(ui.get("frames",[]))<=32,"bounded input count")
    compiler=original_source(r,LEGACY+"run_si2_ui_step.py",
        "a1b386a2e89dca632c4a97725ae1b7c55373d4fb1212a030eea72f976b05dc7d",5617)
    physical=dict(compiler,path=str(Path(ui_compiler.__file__).resolve()))
    file_read(physical,MIB)
    keys=ui_compiler.compile_plan(ui)
    file_read(physical,MIB)
    require(len(keys)<=4096,"bounded keypad expansion")
    def number(x):return type(x) in (int,float) and math.isfinite(x)
    for row in ui.get("touch",[]):
        require(type(row) is list and len(row)==5 and number(row[0]) and
            0<=round(row[0]*1000000)<ui["seconds"]*1000000 and
            all(number(x) and 0<=x<=1 for x in row[1:3]) and
            all(type(x) is int and x in (0,1) for x in row[3:]),"bounded touch")
    for seconds in ui.get("frames",[]):
        require(number(seconds) and 0<round(seconds*1000000)<=ui["seconds"]*1000000,"bounded frame")
    if phase=="promotion-upload":require(not keys and not ui.get("touch") and not ui.get("frames"),"upload with UI")
    return keys

def promotion_command(r,inputs,out,ui,phase,record):
    keys=validate_ui(r,phase,ui)
    if phase=="promotion-upload":
        require(ui.get("events",[])==[],"upload has events")
        actions=["--usb-after-us","500000","--send-file",record["artifact"]["path"],"/si34-promote.tns",
            "--get-file","/si34-promote.tns",str(out/"readback-si34-promote.tns"),"--stop-after-usb"]
    else:
        actions=[]
        for event in keys:actions+=["--key-at-us",*map(str,event)]
        for event in ui.get("touch",[]):actions+=["--touch-at-us",*map(str,[round(event[0]*1000000),*event[1:]])]
        for seconds in ui.get("frames",[]):actions+=["--frame-at-us",str(round(seconds*1000000))]
    return [inputs["model"]["path"],"--model","cm-cas","--cm-identity-profile","observed-cm-cas-20261205",
        "--snapshot-in",inputs["snapshot"]["path"],"--max-guest-us",str(ui["seconds"]*1000000),
        "--max-instructions","12000000000","--max-wall-seconds","330","--no-instruction-tail",
        "--stop-on-bad","--stop-on-fault","--trace-limit","0","--io-trace-limit","0",
        "--summary",str(out/"summary.json"),"--trace",str(out/"trace.jsonl"),"--frame",str(out/"final.ppm"),
        "--frame-dir",str(out),"--snapshot-out",str(out/"final.snp"),*actions]

def recovery_plan(r,plan,anchor_ref,anchor):
    require(plan["schema"]=="si34-ordinary-container-promotion-recovery-plan/1" and
        exact(plan["ordinary_promotion"]["recovery_anchor"],anchor_ref),"recovery plan schema")
    phase=plan["phase"];ui=plan["UI"];validate_ui(r,phase,ui)
    build_ref=plan["build"];build=r.read_json(build_ref);parent=r.read_json(plan["source_result"])
    require(exact(build_ref,anchor["source"]["new_build"]),"recovery build differs")
    require(build["schema"]=="si34-ordinary-container-promoter-build/1" and build["public_Ndless_file_API_only"] is True
        and all(build[k] is False for k in ("launcher_dispatched","guest_executed","hardware_admitted",
        "model_installation_accepted","in_place_upgrade","user_file_migration")),"promoter build scope")
    for p in [*build["inputs"].values(),*build["sources"].values(),build["compiler"],build["artifact"],build["elf"],
            build["expected_header"],build["immutable_intent"],build["pic_audit"]]:r.verify(p,32*MIB)
    inputs=dict(plan["inputs"])
    require(build["artifact"]["bytes"]<=128*1024 and inputs["model"]["sha256"]==MODEL,"promoter size/model")
    require(build["source_transport_remote"]=="/phoe-os.pnsc.tns" and build["source_native_path"]=="/documents/phoe-os.pnsc.tns"
        and build["target_native_path"]=="/phoe-os.pnsc" and build["backup_native_path"]=="/phoe-os.previous.pnsc.tns",
        "transport and native namespaces")
    require(all(parent[k] is True for k in ("model_segment_accepted","source_inputs_unchanged","clean_model_segment",
        "NAND_audit_complete","NAND_intent_commit_order_valid")) and
        exact(inputs["snapshot"],parent["paired_state"]["snapshot"]),"accepted exact parent")
    require(exact({k:inputs[k] for k in ("model","boot1","fixed_time")},anchor["source"]["roles"]),"recovery roles")
    alias=anchor["source"]["alias_GET_ancestry"]
    if phase=="promotion-upload":
        require(parent["schema"]==COLD_SCHEMA and exact(plan["source_result"],anchor["cold_result"]),"exact cold upload parent")
    else:
        require(parent["schema"]==RESULT_SCHEMA and exact(parent["ordinary_promotion"]["build"],build_ref)
            and exact(parent["ordinary_promotion"]["recovery_anchor"],anchor_ref),"recovery UI parent")
        previous=r.read_json(parent["plan"]);inv=r.read_json(parent["invocation"])
        require(previous["schema"]=="si34-ordinary-container-promotion-recovery-plan/1" and
            previous["phase"] in PHASES and exact(previous["build"],build_ref) and
            exact(previous["ordinary_promotion"]["recovery_anchor"],anchor_ref),"previous recovery plan")
        require(inv["schema"]=="si34-ordinary-container-promotion-recovery-invocation/1"
            and exact(inv["plan"],parent["plan"]) and exact(inv["argv"],previous["argv"])
            and exact(inv["environment"],previous["environment"])
            and all(exact(inv["inputs"][k],v) for k,v in previous["inputs"].items())
            and exact(inv["ordinary_promotion"],previous["ordinary_promotion"]),"previous invocation")
        if previous["phase"]=="promotion-upload":exact_readback(r,parent,"promoter",build["artifact"])
    inputs.update(promotion_recovery_anchor=anchor_ref,promotion_recovery_validator=original_source(r,RECOVERY))
    launcher=r.read_json(build["inputs"]["launcher_build"]);endpoint=stock_endpoint(r,parent,launcher)
    inputs.update(promoter=build["artifact"],promotion_build=build_ref,promotion_helper=original_source(r,PROMOTION,
        "3a86d27e88fa87f99b7b25122236e3b58aa130fc4147e6a78cde59e6540c7151",12311),
        promotion_launcher=build["inputs"]["launcher_build"],promotion_initial_staging=alias,
        promotion_stock_source=endpoint["original_source"],
        promotion_snapshot_reader=original_source(r,LEGACY+"si34_launcher_handoff/read_stock_vfs.py"),
        promotion_stock_ranges=original_source(r,LEGACY+"si34_launcher_handoff/collect_static_closure.py"))
    for i,p in enumerate(build["sources"].values()):inputs["promotion_source_"+str(i)]=p
    for name,p in build["inputs"].items():inputs["promotion_input_"+name]=p
    inputs["promotion_compiler"]=build["compiler"]
    record=dict(schema="si34-ordinary-container-promotion-recovery-admission/1",phase=phase,build=build_ref,
        artifact=build["artifact"],initial_staging_result=alias,stock_endpoint=endpoint,launcher_dispatched=False,
        ordinary_file_promotion_possible=phase=="promotion-ui",native_promotion_verified=False,
        canonical_container_verified=False,hardware_admitted=False,recovery_anchor=anchor_ref,
        staged_GET_is_ancestry_only=True,failed_r5_parent_accepted=False,fresh_cold_endpoint=anchor["cold_result"])
    require(exact(inputs,plan["inputs"]) and exact(record,plan["ordinary_promotion"]),"recomputed promotion inputs/admission")
    argv=promotion_command(r,inputs,PurePosixPath(plan["run_directory"]),ui,phase,record)
    count=2 if phase=="promotion-upload" else 0
    require(exact(argv,plan["argv"]) and sum(x in ("--send-file","--get-file") for x in argv)==count,"exact ordinary argv")
    require(plan["expected_USB_actions"]==count and
        plan["readbacks"]==({"promoter":"readback-si34-promote.tns"} if count else {})
        and plan["experimental_live_transition_possible"] is False and plan["NAND_relocation"] is not None
        and not plan["paired_payload_uploaded"] and not plan["document_exports"],"promotion plan scope")
    return record

def segment_receipts(result,plan,inv,build_ref,anchor_ref,roles):
    require(result["schema"]==RESULT_SCHEMA and all(result[k] is True for k in
        ("model_segment_accepted","source_inputs_unchanged","clean_model_segment","child_unchanged_during_guest",
        "NAND_audit_complete","NAND_intent_commit_order_valid")) and result["returncode"]==0
        and result["forced_stop"] is None and result["physical_hardware"] is False,"accepted ordinary result")
    require(plan["schema"]=="si34-ordinary-container-promotion-recovery-plan/1" and plan["guest_executed"] is False
        and plan["physical_execution_allowed"] is False and exact(plan["build"],build_ref)
        and exact(result["ordinary_promotion"]["build"],build_ref)
        and exact(result["ordinary_promotion"]["recovery_anchor"],anchor_ref)
        and exact(plan["ordinary_promotion"]["recovery_anchor"],anchor_ref)
        and exact({k:plan["inputs"][k] for k in ("model","boot1","fixed_time")},roles)
        and roles["model"]["sha256"]==MODEL,"build/anchor/roles")
    require(inv["schema"]=="si34-ordinary-container-promotion-recovery-invocation/1"
        and exact(inv["plan"],result["plan"]) and exact(inv["argv"],plan["argv"])
        and exact(inv["environment"],plan["environment"])
        and all(exact(inv["inputs"][k],v) for k,v in plan["inputs"].items())
        and exact(inv["ordinary_promotion"],plan["ordinary_promotion"]),"ordinary execution receipt")
    expected="usb-actions-complete" if plan["phase"]=="promotion-upload" else "guest-time-limit"
    require(plan["phase"] in PHASES and result["summary"]["stop_reason"]==expected
        and not result["summary"]["unsupported_accesses"] and not any(result["summary"]["fault_state"].values())
        and exact(result["materialized_media"]["after"],result["paired_state"]["NAND"])
        and result["materialized_media"]["applied_only_after_guest_terminated"] is True,"clean paired endpoint")

def recovery_chain(r,final_ref,anchor_ref,promoter_ref,historical_rows):
    anchor=cold_anchor(r,anchor_ref,promoter_ref);build=r.read_json(promoter_ref)
    by_result={x["result"]["sha256"]:x for x in historical_rows}
    require(len(by_result)==len(historical_rows),"duplicate historical cache observation")
    rows=[];seen=set();current=final_ref
    for _ in range(64):
        require(current["sha256"] not in seen,"recovery cycle");seen.add(current["sha256"])
        result=r.read_json(current)
        if exact(current,anchor["cold_result"]):break
        plan=r.read_json(result["plan"]);inv=r.read_json(result["invocation"])
        segment_receipts(result,plan,inv,promoter_ref,anchor_ref,anchor["source"]["roles"])
        r.verify(result["paired_state"]["snapshot"],32*MIB)
        # Preserve the immutable receipt's historical cache-presence observation.
        # It is not interpreted as presence at a new host path. When originally
        # required, actual recovered media is read again with the same identity.
        old=by_result[current["sha256"]]
        require(type(old["intermediate_media_present"]) is bool,"historical cache observation type")
        present=old["intermediate_media_present"]
        if present:r.verify(result["paired_state"]["NAND"],138412032)
        r.verify(inv["runner"],MIB)
        audit=r.sibling(current,"nand.jsonl.gz")
        events=json_lines(bounded_gzip(r.read_bytes(audit,16*MIB),64*MIB))
        require(result["NAND_mutation_intents"]==result["NAND_commits"],"mutation count receipt")
        committed_events(events,result["NAND_commits"],False)
        parent=r.read_json(plan["source_result"])
        require(exact(plan["inputs"]["snapshot"],parent["paired_state"]["snapshot"])
            and exact(plan["NAND_relocation"]["source"],parent["paired_state"]["NAND"])
            and same_bytes(plan["NAND_relocation"]["target"],parent["paired_state"]["NAND"]),"pair ancestry")
        if plan["phase"]=="promotion-upload":
            exact_readback(r,result,"promoter",build["artifact"])
            require(result["USB_all_actions_complete"] is True and exact(plan["source_result"],anchor["cold_result"]),"cold upload/GET")
        recovery_plan(r,plan,anchor_ref,anchor)
        rows.append(dict(result=current,plan=result["plan"],invocation=result["invocation"],audit=audit,
            phase=plan["phase"],paired_state=result["paired_state"],intermediate_media_present=present,
            intermediate_media_not_reconstructed_by_this_reader=True))
        current=plan["source_result"]
    else:raise ValueError("recovery chain exceeded64")
    require(rows and rows[-1]["phase"]=="promotion-upload" and sum(x["phase"]=="promotion-upload" for x in rows)==1,"unique upload")
    return list(reversed(rows))

def inventory_comparison(r,before_ref,after_ref,before_media,after_media,build):
    parsed=[];receipts=[];baseline=[]
    for ref,media in ((before_ref,before_media),(after_ref,after_media)):
        result=r.read_json(ref);models=[x for x in result["source_pins"] if x["sha256"]==NATIVE_MODEL]
        require(len(models)==1,"exact native inventory model")
        rows,receipt=native_inventory(r,ref,media,models[0]);persistent(rows,build)
        parsed.append(rows);receipts.append(receipt);baseline.append(result["inventory"]["exact_matches_baseline"])
    require(exact(parsed[0],parsed[1]),"pre/post full native inventory differs")
    return dict(before=receipts[0],after=receipts[1],differences=dict(added=[],removed=[],changed=[]),
        all_file_bytes_and_entries_unchanged=True,default_native_baseline_verdicts=baseline,
        default_native_baseline_overridden=False,NAND_bytes_or_commit_count_required_equal=False,
        scope="Strictly the retry boundary after r6 ordinary PUT/GET; cold/USB changes are outside this comparison")

def complete(r,completion_ref):
    """Recompute the pinned old record, return a separate migration observation."""
    old=r.read_json(completion_ref);before=old["inputs"]
    require(set(before)=={"anchor","promoter","launcher","before_result","dialog_result","final_result",
        "dialog_review","returned_review","before_inventory","after_inventory"},"completion input roles")
    for p in before.values():r.verify(p,MIB)
    build=r.read_json(before["promoter"]);launcher=r.read_json(before["launcher"])
    require(exact(before["launcher"],build["inputs"]["launcher_build"]),"Launcher binding differs")
    require(launcher["schema"]=="si34-ordinary-launcher-live-VFS-build/2" and
        all(launcher[k] is False for k in ("physical_launch_allowed","installer_created","stock_handoff_qualified")),"Launcher scope")
    rows=recovery_chain(r,before["final_result"],before["anchor"],before["promoter"],old["recovery_chain"])
    refs=[x["result"] for x in rows]
    require(before["before_result"] in refs and before["dialog_result"] in refs and
        refs.index(before["before_result"])<refs.index(before["dialog_result"])<refs.index(before["final_result"]),"retry chronology")
    pre=r.read_json(before["before_result"]);end=r.read_json(before["final_result"])
    dialog=r.read_json(before["dialog_result"])
    frame=r.sibling(before["dialog_result"],"final.ppm");r.verify(frame,MIB)
    review=r.read_json(before["dialog_review"])
    require(review["schema"]=="si34-promoter-success-dialog-review/1" and exact(review["result"],before["dialog_result"])
        and exact(review["frame"],frame) and review["direct_frame_inspection"] is True
        and review["title"]=="Container staging" and review["success_text"]=="Exact new container verified."
        and review["success_dialog_visible"] is True and review["guest_state_modified"] is False,"success dialog review")
    returned_frame=r.sibling(before["final_result"],"final.ppm");r.verify(returned_frame,MIB)
    rr=r.read_json(before["returned_review"])
    require(rr["schema"]=="si34-promoter-returned-stock-review/1" and exact(rr["result"],before["final_result"])
        and exact(rr["frame"],returned_frame) and rr["direct_frame_inspection"] is True
        and rr["original_stock_file_browser_visible"] is True and rr["promotion_dialog_closed"] is True
        and rr["guest_state_modified"] is False,"normal return frame review")
    start=refs.index(before["before_result"])+1;stop=refs.index(before["dialog_result"])+1
    require(any("enter" in e.get("keys",[]) for row in rows[start:stop]
        for e in r.read_json(row["plan"])["UI"].get("events",[])),"ordinary Enter dispatch")
    comparison=inventory_comparison(r,before["before_inventory"],before["after_inventory"],
        pre["paired_state"]["NAND"],end["paired_state"]["NAND"],build)
    endpoint=stock_endpoint(r,end,launcher)
    for p in before.values():r.verify(p,MIB)
    tool=original_source(r,old["tool"]["path"],
        "b37ca3d84f11bad34b78df38a311fa0e7a8f6add5c89efc889abff3774d7380d",13767)
    value=dict(schema="si34-ordinary-installation-completion-proposal/1",inputs=before,recovery_chain=rows,
        stock_endpoint=endpoint,full_retry_inventory=comparison,dialog_frame=frame,
        actual_success_dialog_reviewed=True,actual_normal_return_reviewed=True,returned_frame=returned_frame,
        exact_canonical_and_old_backup_verified=True,installation_retry_completed=True,
        ordinary_parent=end["paired_state"],ordinary_parent_result=before["final_result"],
        Launcher_upload_admission_enabled=False,Launcher_uploaded=False,Launcher_dispatched=False,
        whole_system_accepted=False,physical_execution_allowed=False,model_RESULT_schema_rewritten=False,
        next_extension="Explicit completion argument to phase upload only; retain exact original result/pair and all existing source/model/space guards. Current planner is intentionally unchanged.",
        tool=tool)
    require(exact(value,old),"full recomputed historical completion differs")
    return dict(schema="si34-host-installation-completion-observation/1",original_completion=completion_ref,
        original_record_recomputed_equal=True,recomputed_historical_record=value,
        historical_cache_presence_fields_preserved_as_observations=True,
        original_receipts_modified=False,old_validator_executed=False,model_executed=False,
        runtime_revision_validated=False,ordinary_execution_admitted=False)
