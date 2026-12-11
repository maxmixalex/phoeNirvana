#!/usr/bin/env python3
"""Read-only original installation storage predicates with an explicit resolver.

The return values are historical observations, never run admission. Original
records remain unchanged. PNDELTA reconstruction is compared in memory only.
"""
import gzip
import hashlib
import io
import struct
from pathlib import Path
from host_evidence_resolver import require, exact, identity, parse_json
from host_installed_admission import same_bytes, bounded_gzip, json_lines, MIB, STOCK31, NATIVE_MODEL

MEDIA_BYTES = 138412032
BLOCK_BYTES = 135168
PAGE_BYTES = 2112
FAULT_SHA = "17885853560ca5935e6ee49c54816c8f3a2ff9b9d60ee0e56955094ba7231160"
FORENSIC_SHA = "67dbf3e3eb02e67dca499418d2817d85e00bd49de0823806176bbe3d86e5a20f"

def fnv(data):
    value=2166136261
    for byte in data:
        value=((value ^ byte)*16777619)&0xffffffff
    return value

def delta_blocks(data, expected_count=None):
    require(len(data)>=24 and data[:8]==b"PNDELTA1","PNDELTA header")
    page,pages,log,count=struct.unpack_from("<4I",data,8)
    require((page,pages,log)==(2112,65536,6) and count<=1024,"PNDELTA geometry")
    require(expected_count is None or count==expected_count,"PNDELTA block count")
    require(len(data)==24+count*(4+BLOCK_BYTES),"PNDELTA exact length/EOF")
    blocks={}
    offset=24
    for _ in range(count):
        index=struct.unpack_from("<I",data,offset)[0];offset+=4
        require(index<1024 and (not blocks or index>next(reversed(blocks))),
                "PNDELTA block ordering")
        blocks[index]=data[offset:offset+BLOCK_BYTES];offset+=BLOCK_BYTES
    return blocks

def committed_events(events, count, require_export):
    pending=None;intents=[];commits=0
    for row in events:
        if row["kind"]=="mutation-intent":
            require(pending is None,"overlapping NAND intent")
            pending=row;intents.append(row)
        elif row["kind"]=="mutation-committed":
            require(pending is not None and row["row"]==pending["row"] and
                    row["seq"]==pending["seq"]+1,"NAND commit ordering")
            pending=None;commits+=1
    require(pending is None and len(intents)==commits==count,"incomplete NAND mutations")
    require(any(row["kind"]=="audit-coverage" and row.get("complete") is True
                and row.get("overflow") is False for row in events),"NAND audit incomplete")
    if require_export:
        require(sum(row["kind"]=="delta-export-complete" for row in events)==1,
                "unique delta export missing")
    return intents

def compare_export(resolver, source, final, delta, expected_count=None, changed_pages=False):
    require(source["bytes"]==final["bytes"]==MEDIA_BYTES,"NAND exact geometry")
    blocks=delta_blocks(resolver.read_bytes(delta,MEDIA_BYTES),expected_count)
    before=resolver.read_bytes(source,MEDIA_BYTES)
    after=resolver.read_bytes(final,MEDIA_BYTES)
    changes={}
    for index in range(1024):
        lo=index*BLOCK_BYTES;old=before[lo:lo+BLOCK_BYTES]
        new=blocks.get(index,old)
        require(after[lo:lo+BLOCK_BYTES]==new,"NAND differs from original exported bytes")
        if changed_pages and new!=old:
            for page in range(64):
                a=old[page*PAGE_BYTES:(page+1)*PAGE_BYTES]
                b=new[page*PAGE_BYTES:(page+1)*PAGE_BYTES]
                if a!=b:
                    changes[index*64+page]=(fnv(a),fnv(b),sum(x!=y for x,y in zip(a,b)))
    return list(blocks),changes

def reconstructed(resolver, reconstruction_pin):
    rec=resolver.read_json(reconstruction_pin)
    require(rec["schema"]=="si34-forensic-committed-media-reconstruction/1" and
        rec["failed_RESULT"]["sha256"]==FAULT_SHA and
        rec["forensic_media"]["sha256"]==FORENSIC_SHA and
        rec["forensic_media"]["bytes"]==MEDIA_BYTES and
        rec["accepted_pair_created"] is False and
        rec["failed_CPU_snapshot_restored_or_resumed"] is False and
        rec["previous_model_segment_accepted"] is False,"exact fault storage scope")
    for role in ("failed_RESULT","failed_PLAN","audit","delta","source_media","forensic_media"):
        resolver.verify(rec[role],MEDIA_BYTES)
    failed=resolver.read_json(rec["failed_RESULT"]);plan=resolver.read_json(rec["failed_PLAN"])
    require(failed["model_segment_accepted"] is False and failed["paired_state"] is None and
        failed["materialized_media"] is None and exact(failed["plan"],rec["failed_PLAN"]) and
        exact(plan["expected_task_child"],rec["source_media"]) and
        all(failed[k] is True for k in ("NAND_audit_complete","NAND_intent_commit_order_valid",
            "source_inputs_unchanged","child_unchanged_during_guest")),"fault source identity")
    events=json_lines(bounded_gzip(resolver.read_bytes(rec["audit"],16*MIB),64*MIB))
    intents=committed_events(events,7,True)
    require(all(row["operation"]=="program" and row["write_enabled"] is True
                for row in intents),"fault-cut operation")
    _,changes=compare_export(resolver,rec["source_media"],rec["forensic_media"],
        rec["delta"],204,True)
    require(set(changes)=={row["row"] for row in intents},"unexpected committed page")
    for row in intents:
        require(changes[row["row"]]==(row["before_fnv1a32"],row["predicted_after_fnv1a32"],
            row["predicted_changed_bytes"]),"committed page audit mismatch")
    inv=resolver.read_json(failed["invocation"])
    require(exact(inv["plan"],failed["plan"]) and exact(inv["argv"],plan["argv"]) and
            exact(inv["environment"],plan["environment"]),"fault invocation mismatch")
    return failed,plan,inv

def cold_storage(resolver,cold,plan,admission):
    delta=cold["materialized_media"]["delta"]
    require(exact(delta,resolver.original_for_path(plan["run_directory"]+"/media.delta")) and
        cold["materialized_media"]["applied_only_after_guest_terminated"] is True,
        "cold original delta role")
    audit=resolver.original_for_path(plan["run_directory"]+"/nand.jsonl.gz")
    events=json_lines(bounded_gzip(resolver.read_bytes(audit,16*MIB),64*MIB))
    require(cold["NAND_mutation_intents"]==cold["NAND_commits"],"cold count receipt")
    committed_events(events,cold["NAND_commits"],True)
    indices,_=compare_export(resolver,admission["source_media"],
        cold["paired_state"]["NAND"],delta)
    require(indices==cold["materialized_media"]["completed_exported_blocks"],
            "cold exported block receipt")
    return dict(original_source=admission["source_media"],original_delta=delta,
        original_final=cold["paired_state"]["NAND"],original_audit=audit,
        full_export_bytes_compared=True,exported_blocks=indices,
        model_executed=False,ordinary_execution_admitted=False)

def native_inventory(resolver, result_pin, media, model):
    """Read real source bytes, native inventory RAM, JSON and NAND audit."""
    r = resolver.read_json(result_pin)
    require(r["schema"] == "phoe-si34-stock31-native-controller-probe/1" and
        r["stage"] == "inventory" and r["hardware"] is False and r["full_OS"] is False and
        r["resident_integration"] is False, "inventory component scope")
    require(r["returncode"] == 0 and r["source_files_unchanged_during_run"] is True and
        r["NAND_input_unchanged"] is True and r["NAND_mutation_intents"] == 0 and
        r["NAND_audit_complete"] is True, "inventory mutation or incomplete run")
    for p in r["source_pins"] + [r["original_NAND"], r["device_config"]]:
        resolver.verify(p)
    require(same_bytes(r["original_NAND"], media), "inventory media identity")
    require(model in r["source_pins"] and model["sha256"] == NATIVE_MODEL and
        any(p["sha256"] == STOCK31 for p in r["source_pins"]), "native raw/model")
    s = r["summary"]
    require(s["stop_reason"] == "stop-pc" and s["pc"] == r["probe_symbols"]["pnr_phys_stop"] and
        s["unsupported_accesses"] == 0 and s["halted_exception"] == -1 and
        not any(s["fault_state"].values()) and s["exception_counts"] == [0]*8, "inventory fault")
    w, stats = r["probe_report_words"], r["resident_stats_words"]
    require(w[:4] == [0x33594850,3,0,0] and w[4] and w[7] == 0 and
        stats[3] == stats[12] == 0 and r["native_geometry"]["bounded"], "inventory geometry")
    events = json_lines(resolver.read_bytes(resolver.sibling(result_pin, "nand.jsonl"), 16*MIB))
    require(not any(e["kind"] == "mutation-intent" for e in events) and
        any(e["kind"] == "audit-coverage" and e.get("complete") for e in events),
        "inventory read-only audit")
    ram = resolver.read_bytes(resolver.sibling(result_pin, "inventory.ram.bin"), MIB)
    require(len(ram) == 32 + 512*304, "inventory RAM size")
    header = list(struct.unpack_from("<8I", ram))
    require(header == r["inventory"]["header"] and header[:2] == [0x33564e49,2] and
        0 < header[2] <= 512 and header[6:] == [0,0], "inventory RAM header")
    rows = []
    for i in range(header[2]):
        row = ram[32+i*304:32+(i+1)*304]
        require(b"\0" in row[:256], "unterminated native path")
        name = row[:256].split(b"\0",1)[0].decode("utf-8")
        require(name.startswith("A:\\") and "/" not in name and
            all(p not in ("",".","..") for p in name[3:].split("\\")), "native path")
        size, attr = struct.unpack_from("<II", row, 256)
        read, state = struct.unpack_from("<II", row, 296)
        require(state == 2 and read == (0 if attr & 16 else size), "unfinished native row")
        item = dict(path=name, bytes=size, attr=attr)
        if not attr & 16: item["sha256"] = row[264:296].hex()
        rows.append(item)
    rows.sort(key=lambda x:x["path"])
    require(len({x["path"].casefold() for x in rows}) == len(rows), "duplicate native path")
    files = [x for x in rows if not x["attr"] & 16]
    require(header[3:6] == [len(rows)-len(files)+1, len(files), sum(x["bytes"] for x in files)],
            "native inventory totals")
    require(exact(rows, resolver.read_json(resolver.sibling(result_pin, "inventory-native.json"))),
            "native RAM versus JSON")
    counts = {x["pc"]: x["hits"] for x in s["pc_watches"]}
    require(counts.get(0x10395630) == counts.get(0x10396164) == len(files),
            "native open/close balance")
    receipt=dict(result=result_pin, inventory=resolver.sibling(result_pin,"inventory-native.json"),
        RAM=resolver.sibling(result_pin,"inventory.ram.bin"),
        audit=resolver.sibling(result_pin,"nand.jsonl"),exact_media=media,
        entries=len(rows),files=len(files),directories_excluding_root=len(rows)-len(files),
        native_read_bytes=header[5],all_native_rows_finished=True,
        all_native_file_bytes_read=True,native_open_close_balanced=True,
        zero_NAND_mutations=True,input_NAND_unchanged=True,independent_component_not_UI_flow=True)
    return rows,receipt



def stock_endpoint(resolver,parent,build,observe_vfs=False):
    """Use the unchanged stdlib-only PN0106 reader on recovered physical bytes."""
    import ast
    from si34_launcher_handoff import read_stock_vfs as reader
    from host_evidence_resolver import file_read
    source=Path(reader.__file__).resolve()
    expected=dict(path=str(source),bytes=10620,
        sha256="d1bed7fe22d278c3454ed745a177b9410c2dbf35bf3c1e618f97605ca524f723")
    file_read(expected, MIB)
    ranges_source=source.with_name("collect_static_closure.py")
    ranges_pin=dict(path=str(ranges_source),bytes=5182,
        sha256="6e5ea5893835d81da77ca9fbcf56148cc8f102d693ab7cc74e65b5d7f6257c1a")
    _,ranges_text=file_read(ranges_pin,MIB,True)
    assignments=[n for n in ast.parse(ranges_text).body if isinstance(n,ast.Assign) and
        any(isinstance(t,ast.Name) and t.id=="RANGES" for t in n.targets)]
    require(len(assignments)==1,"stock range definition")
    node=assignments[0].value
    require(isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=="dict"
        and len(node.args)==1 and isinstance(node.args[0],ast.Name) and node.args[0].id=="CODE_RANGES"
        and len(node.keywords)==1 and node.keywords[0].arg is None,"stock range expression")
    ranges=dict(reader.CODE_RANGES,**ast.literal_eval(node.keywords[0].value))
    ranges.update(VFS_mount=(0x1036c4ac,0x1036cbc4),
        native_IRQ_control=(0x102dd578,0x102dd59c),
        native_task_stack_check=(0x102dd758,0x102dd7e0),
        native_protect_unprotect=(0x102dd990,0x102dda58),
        native_current_literal=(0x102dd550,0x102dd554),
        REL_drive_detach=(0x103b2714,0x103b2768),
        REL_drive_list_remove=(0x103b2d18,0x103b2e0c))
    audit=resolver.read_json(build["audit"])
    spec=audit["source_platform_tuple"]["inputs"]["stock31_raw"]
    require(spec["sha256"]==STOCK31 and spec["bytes"]==11513568,"stock source identity")
    raw=resolver.read_bytes(spec,16*MIB)
    expected_ranges=[dict(name=name,address=lo,bytes=hi-lo,
        sha256=hashlib.sha256(raw[lo-reader.BASE:hi-reader.BASE]).hexdigest())
        for name,(lo,hi) in sorted(ranges.items())]
    require(exact(build["original_function_identity"],expected_ranges),
            "build original function identity mismatch")
    snap=parent["paired_state"]["snapshot"]
    before=resolver.verify(snap,32*MIB)
    ram,layout=reader.read_ram(before["actual"]["path"],parent["summary"])
    memory=reader.Memory(ram,parent["summary"]["ttbr"])
    for row in expected_ranges:
        data=memory.read(row["address"],row["bytes"])
        require(hashlib.sha256(data).hexdigest()==row["sha256"],
                "stock mapped function differs: "+row["name"])
    result=dict(snapshot=snap,original_source=spec,code_ranges=expected_ranges,
        snapshot_layout=layout,readonly=True,original3_1_code_equal=True,guest_state_changed=False)
    fields=None
    if observe_vfs:
        fields=reader.inspect(memory,raw)
        require(any(x["letter_index"]==0 for x in fields["mounted_volumes"]) and
                fields["REL_drives"],"stock outer volume not mounted")
    require(exact(resolver.verify(snap,32*MIB),before),"snapshot changed during stock read")
    file_read(expected,MIB);file_read(ranges_pin,MIB)
    if observe_vfs:
        return dict(endpoint=result,VFS=fields,snapshot_layout=layout)
    return result
