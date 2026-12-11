#!/usr/bin/env python3
"""Reproducible current-run REL/NAND versus REL/logical component comparison.

Derives both cases from canonical verify_reliance.py, saves source and diffs,
and never rewrites that reference. --prepare-only compiles but runs no ARM.
--execute then consumes the pinned plan. This is not a full-system benchmark.
"""
from pathlib import Path
import argparse
import collections
import difflib
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
RAW_SHA = "84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc"
J4_SHA = "a5acac25926f27f8ea01aab2ad941a9d5f09d5dbc05e219f4065c8b322cb9139"
SECTORS = 3843  # Exact VBF capacity from preserved SI-1 run: 7,870,464 bytes.
PAYLOAD_SHA = "6ae857c18077f5f095a45fdca4059d5ee18958c3fc0f8dc57505cd0498cefc6e"


def pin(path):
    path = Path(path).resolve(strict=True)
    with path.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": digest}


def replace(source, old, new, count=1):
    if source.count(old) != count:
        raise ValueError("reference anchor changed: " + repr(old[:90]))
    return source.replace(old, new)


def shared_source(original, raw, j4):
    source = replace(original, "ROOT=Path(__file__).resolve().parents[1]", "ROOT=Path(" + repr(str(ROOT)) + ")")
    source = replace(source, "RAW=R/'cm24-work/build/runtime-r1/decoded-raw.bin'", "RAW=Path(" + repr(str(raw)) + ")")
    source = replace(source, "j4=R/'cm23-work/inputs/j4-decoded-raw.bin'", "j4=Path(" + repr(str(j4)) + ")")
    source = replace(source, "'path':str(p.relative_to(ROOT))", "'path':str(p)")
    source = replace(source, "state={'seed':seed", "state={'instruction_entries':0,'host_intercepts':0,'heap_events':[],'seed':seed")
    source = replace(source, "def ret(v=0):u.reg_write", "def ret(v=0):state['host_intercepts']+=1;u.reg_write")
    source = replace(source, "uc.reg_write(UC_ARM_REG_R0,ADAPTER);uc.reg_write", "state['host_intercepts']+=1;uc.reg_write(UC_ARM_REG_R0,ADAPTER);uc.reg_write")
    source = replace(source, "state['allocations'].append({'address':a,'bytes':n});", "state['allocations'].append({'address':a,'bytes':n});state['heap_events'].append(['alloc',a,n]);", count=2)
    source = replace(source, "state['frees'].append(uc.reg_read(UC_ARM_REG_R0));", "state['frees'].append(uc.reg_read(UC_ARM_REG_R0));state['heap_events'].append(['free',uc.reg_read(UC_ARM_REG_R0),0]);", count=2)
    source = replace(source, "  for pc in [0x104cb0f4", "  host_hooks={}\n  for pc in [0x104cb0f4")
    source = replace(source, "]:u.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)", "]:host_hooks[pc]=u.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)")
    source = replace(source, "  def call(name,*args):", "  def counted_instruction(uc,pc,size,unused):state['instruction_entries']+=1\n  def call(name,*args):")
    source = replace(source, "   t=time.monotonic();err=None;", "   measured=state.get('measure_workload',False) and (pc in (0x104cb0f4,0x104cb45c,0x104cb240,0x104cbc28,0x104caac8,0x104caa24) or name in ('pnva_sync','pnvb_sync'))\n   count_hook=None\n   if measured:\n    for token in host_hooks.values():u.hook_del(token)\n    count_hook=u.hook_add(UC_HOOK_CODE,counted_instruction)\n    for address in host_hooks:host_hooks[address]=u.hook_add(UC_HOOK_CODE,hook,begin=address,end=address)\n   instr_start=state['instruction_entries']-state['host_intercepts']\n   t=time.monotonic();err=None;")
    source = replace(source, "   done=u.reg_read(UC_ARM_REG_PC)==STOP", "   if count_hook is not None:u.hook_del(count_hook)\n   done=u.reg_read(UC_ARM_REG_PC)==STOP")
    source = replace(source, "   rec.update({'trace_start':trace_start", "   rec.update({'ARM_instructions':state['instruction_entries']-state['host_intercepts']-instr_start if measured else None,'trace_start':trace_start")
    source = replace(source, ";state['calls'].append(rec);return rec", ";state['calls'].append(rec)\n   with cli.report.with_suffix('.calls.jsonl').open('a') as journal:journal.write(json.dumps(rec)+'\\n');journal.flush()\n   return rec")
    source = replace(source, "            opened=call(0x104cb0f4", "            state['measure_workload']=True\n            opened=call(0x104cb0f4")
    source = replace(source, "  state['cow_pages']=db.db.execute", "  state['backend_final_file_bytes']=(Path(td)/'private.sqlite').stat().st_size\n  state['cow_pages']=db.db.execute")
    return source


def logical_source(shared):
    prefix = shared.split("  u.mem_write(0x30003000,ticket)", 1)[0]
    prefix = replace(prefix, "from phoenand import Geometry,VirtualNand", "from phoedisk import VirtualDisk")
    prefix = replace(prefix, "db=VirtualNand(Path(td)/'private.sqlite',create=True,max_live_pages=256,**opts)", f"db=VirtualDisk(Path(td)/'private.sqlite',create=True,sectors={SECTORS})")
    prefix = replace(prefix, "  for seg in e.iter_segments():", "  u.mem_map(0x12000000,0x10000)\n  for seg in e.iter_segments():")
    start = prefix.index("    if pc==0x20000000:")
    end = prefix.index("    if pc==0x1001b91c:", start)
    transport = """    if pc==0x20000000:
     token,op,lba,buf=[uc.reg_read(r)for r in REGS];count=word(uc.reg_read(UC_ARM_REG_SP));assert token==0
     if op==1:uc.mem_write(buf,db.read(lba,count))
     elif op==2:db.write(lba,bytes(uc.mem_read(buf,count*2048)))
     elif op==3:assert lba==buf==count==0;db.sync()
     elif op==4:assert lba==buf==count==0
     else:raise AssertionError('unknown logical operation')
     state['transport'][str(op)]+=1
     state['trace'].append({'op':{1:'read',2:'write',3:'sync',4:'status'}[op],'lba':lba,'count':count,'length':count*2048,'generation':db.generation})
     ret();return
"""
    prefix = prefix[:start] + transport + prefix[end:]
    start = prefix.index("    if pc==0x1001b91c:")
    end = prefix.index("    if pc==0x103a9614:", start)
    prefix = prefix[:start] + "    if pc in (0x1001b91c,0x100754b0):raise AssertionError('physical NAND/service boundary denied')\n" + prefix[end:]
    setup = f"""  assert call('pnvb_init',CTX,0x20000000,0,{SECTORS},0x30000000,0x30400000)['return']==0
  assert call('pnvb_bind',CTX)['return']==0
  state['native_device_bytes']=call('pnvb_device_bytes')['return']
  descriptor,private=0x114cb478,0x30007100
  put(private,0)
  callbacks=[sym[n] for n in ('pnvb_fx_open','pnvb_fx_close','pnvb_fx_io','pnvb_fx_ioctl','pnvb_fx_status')]
  u.mem_write(descriptor,struct.pack('<11I',*callbacks,0,1,0,0,0,0));u.mem_write(descriptor+0x24,b'fx0\\0fx\\0')
  registry=struct.pack('<7I',1,0,0,0,private,descriptor,0)+b'fx0\\0'+bytes(4);u.mem_write(0x114cbb58,registry)
  address=0x104e0d9c;target=sym['pnvb_rel_flush_bridge'];assert bytes(u.mem_read(address,4))==bytes.fromhex('33ff2fe1')
  assert -0x2000000 <= target-address-8 < 0x2000000
  put(address,0xeb000000|(((target-address-8)>>2)&0xffffff))
  state['logical_geometry']={{'sectors':{SECTORS},'sector_bytes':2048}}
  state['registry_fixture']={{'private':hex(private),'descriptor':hex(descriptor),'callbacks':callbacks,'vfs_entry_hex':registry.hex(),'scope':'component registry, not generic startup registration'}}
"""
    body = shared.split("          # Exact mount-table lookup", 1)[1].split("\n  state['backend_final_file_bytes']", 1)[0]
    body = "          # Exact mount-table lookup" + body
    body = "\n".join(line[8:] if line.startswith("        ") else line for line in body.splitlines()) + "\n"
    obsolete = next(line for line in body.splitlines() if "state['registry_fixture']=" in line)
    body = body.replace(obsolete + "\n", "")
    body = replace(body, "unvbf=call(0x104ad890,vh);state['VBF_unmount_return']=unvbf['return']", "state['VBF_unmount_return']=None # FlashFX omitted")
    body = replace(body, "call('pnva_sync',ADAPTER);old_gen=db.generation;db.close();db=VirtualNand(Path(td)/'private.sqlite',max_live_pages=256);assert db.generation==old_gen", f"call('pnvb_sync',CTX);old_gen=db.generation;db.close();db=VirtualDisk(Path(td)/'private.sqlite',sectors={SECTORS});assert db.generation==old_gen")
    body = replace(body, "remount=call(0x104ad434,fml['return']);put(diskobj+0xc,remount['return']);state['VBF_remount_return']=remount['return']", "state['VBF_remount_return']=None # FlashFX omitted")
    footer = """  state['backend_final_file_bytes']=(Path(td)/'private.sqlite').stat().st_size
  state['logical_state']=db.state();db.close()
  state['pass']=all(c['completed']and c['ABI_preserved']and c['mode']==16 and c['error']is None for c in state['calls'])and not state['invalid']and not state['error']
  rt=state.get('REL_file_roundtrip',{});dt=state.get('REL_durable_roundtrip',{})
  state['pass']&=rt.get('write_return')==6001 and rt.get('close_return')==0 and rt.get('read_return')==6001 and rt.get('matches',False) and dt.get('read_return')==6001 and dt.get('matches',False) and state.get('REL_unmount_return')==0 and state.get('REL_remount_return')==0
  state['model_only']=True;state['no_MMIO_mapped']=True
  return state
if __name__=='__main__':
 result=run('blank-format-reopen');cli.report.write_text(json.dumps(result,indent=2)+'\\n')
 print(json.dumps({'pass':result['pass'],'transport':result['transport'],'error':result['error']}),flush=True)
 if not result['pass']:raise SystemExit(1)
"""
    return prefix + setup + body + footer


def prepare(args):
    out = args.directory.resolve()
    out.mkdir(parents=True, exist_ok=False)
    history, raw, j4 = args.historical_root.resolve(strict=True), args.raw.resolve(strict=True), args.j4.resolve(strict=True)
    assert pin(raw)["sha256"] == RAW_SHA and pin(j4)["sha256"] == J4_SHA
    original = (ROOT / "tools/verify_reliance.py").read_text()
    (out / "reference.verify_reliance.py").write_text(original)
    shared = shared_source(original, raw, j4)
    sources = {"nand": shared, "logical": logical_source(shared)}
    plan = {"schema": "si2-current-component-comparison/1", "raw": pin(raw), "j4": pin(j4),
            "history": str(history), "logical_sectors": SECTORS,
            "source_reference": pin(ROOT / "tools/verify_reliance.py"), "cases": {},
            "host_iterations": args.iterations, "expected_payload_sha256": PAYLOAD_SHA,
            "scope": "same original REL 6001-byte workload; explicit single-thread component fixture; no physical access or full-system qualification"}
    runner = history / "recovery/j3-j4-development/tools/run-native.py"
    for kind, source in sources.items():
        case = out / kind
        case.mkdir()
        script = case / "derived.py"
        script.write_text(source)
        compile(source, str(script), "exec")
        (case / "reference.diff").write_text("".join(difflib.unified_diff(original.splitlines(True), source.splitlines(True), fromfile="canonical/verify_reliance.py", tofile=kind + "/derived.py")))
        if kind == "nand":
            cfiles = [ROOT / "src/virtual_ntm/control_adapter.c", ROOT / "src/virtual_ntm/pnva_service.c", ROOT / "src/pnv/pnv_client.c"]
            headers = [ROOT / "src/virtual_ntm/control_adapter.h", ROOT / "src/virtual_ntm/pnva_service.h", ROOT / "src/pnv/pnv_client.h"]
            text_address, entry = "0x10000000", "pnvf_init"
        else:
            cfiles = [ROOT / "src/virtual_disk/pnvb_block.c"]
            headers = [ROOT / "src/virtual_disk/pnvb_block.h"]
            text_address, entry = "0x12000000", "pnvb_init"
        frozen = case / "source"
        frozen.mkdir()
        for source_file in cfiles + headers:
            shutil.copyfile(source_file, frozen / source_file.name)
        extra = ["-I" + str(frozen)]
        elf = case / "adapter.elf"
        command = [sys.executable, str(runner), "--work", str(history / "recovery/j4-native-rebuild/work"), "--writable", str(out), "--", "arm-none-eabi-gcc", "-std=c11", "-mcpu=arm926ej-s", "-marm", "-Os", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-Wall", "-Wextra", "-Werror", "-fstack-usage", "-nostdlib", f"-Wl,-Ttext={text_address},--entry={entry}", *extra, *[str(frozen / p.name) for p in cfiles], "-o", str(elf)]
        build = subprocess.run(command, capture_output=True, text=True, timeout=60)
        (case / "build.log").write_text(build.stdout + build.stderr)
        if build.returncode:
            raise RuntimeError("compile failed: " + kind + ": " + build.stderr)
        plan["cases"][kind] = {"script": pin(script), "elf": pin(elf), "source_files": [pin(p) for p in cfiles + headers] + [pin(frozen / p.name) for p in cfiles + headers], "build_command": command,
            "run_command": [sys.executable, str(script), "--historical-root", str(history), "--elf", str(elf), "--report", str(case / "RESULT.json")]}
    plan["dependencies"] = [pin(p) for p in sorted((ROOT / "host").glob("phoe*/*.py"))]
    plan["dependencies"] += [pin(ROOT / "tools/verify_virtual_disk.py"), pin(Path(__file__))]
    (out / "PLAN.json").write_text(json.dumps(plan, indent=2) + "\n")
    return out


def summarize(case, kind):
    selected = [c for c in case["calls"] if c.get("ARM_instructions") is not None]
    trace = [item for c in selected for item in case["trace"][c["trace_start"]:c["trace_end"]]]
    counts, byte_counts = collections.Counter(), collections.Counter()
    for item in trace:
        op = ({1: "read", 2: "program", 3: "erase", 4: "sync", 5: "reset", 6: "status"}.get(item["op"], str(item["op"])) if kind == "nand" else item["op"])
        counts[op] += 1
        byte_counts[op] += item.get("length", 0)
    live, peak, unknown = {}, 0, 0
    for op, address, size in case["heap_events"]:
        if op == "alloc":
            assert address not in live
            live[address] = size
            peak = max(peak, sum(live.values()))
        elif address in live:
            del live[address]
        else:
            unknown += 1
    assert case["pass"] and case["REL_file_roundtrip"]["payload_sha256"] == PAYLOAD_SHA
    assert (case["VBF_capacity_bytes"] if kind == "nand" else case["logical_geometry"]["sectors"] * 2048) == SECTORS * 2048
    assert selected and all(c["ARM_instructions"] > 0 for c in selected)
    return {"pass": True, "measured_calls": [{k: c[k] for k in ("entry", "name", "args", "return", "ARM_instructions", "elapsed_seconds", "transport_delta", "generation_before", "generation_after")} for c in selected],
            "ARM_instructions_in_selected_calls": sum(c["ARM_instructions"] for c in selected),
            "transport_counts_selected_calls": dict(counts), "transport_bytes_selected_calls": dict(byte_counts),
            "lower_write_bytes_per_file_byte_selected_calls": byte_counts["program" if kind == "nand" else "write"] / 6001,
            "all_phase_transport_counts": case["transport"],
            "all_call_seconds_including_initialization": sum(c["elapsed_seconds"] for c in case["calls"]),
            "fixture_heap": {"bump_reserved_bytes": case["heap"]-0x30010000,
                "requested_allocation_bytes_total": sum(a["bytes"] for a in case["allocations"]),
                "live_requested_bytes_peak": peak, "live_requested_bytes_final": sum(live.values()),
                "free_unknown_count": unknown, "note": "explicit component allocation shim; not original RTOS heap high-water"},
            "backend_final_file_bytes": case["backend_final_file_bytes"],
            "payload": case["REL_file_roundtrip"], "durable_readback": case["REL_durable_roundtrip"]}


def execute(out):
    out = out.resolve(strict=True)
    plan = json.loads((out / "PLAN.json").read_text())
    pins = [plan["raw"], plan["j4"], plan["source_reference"], *plan["dependencies"]]
    for case in plan["cases"].values():
        pins.extend([case["script"], case["elf"], *case["source_files"]])
    for expected in pins:
        assert pin(expected["path"]) == expected, "prepared input/source changed"
    records = {}
    for kind in ("logical", "nand"):
        case = out / kind
        if (case / "RESULT.json").exists() or (case / "run.log").exists():
            raise FileExistsError("a prepared benchmark case was already executed")
        start = time.monotonic()
        with (case / "run.log").open("x") as log:
            done = subprocess.run(plan["cases"][kind]["run_command"], stdout=log, stderr=subprocess.STDOUT, timeout=180)
        if done.returncode:
            raise RuntimeError("case failed: " + kind + "; inspect " + str(case / "run.log"))
        records[kind] = summarize(json.loads((case / "RESULT.json").read_text()), kind)
        records[kind]["process_seconds"] = time.monotonic() - start
        print(json.dumps({"completed": kind, "seconds": records[kind]["process_seconds"]}), flush=True)
    signatures = [[(c["entry"], c["args"], c["return"]) for c in records[k]["measured_calls"] if not c["name"].startswith("pnv")] for k in ("logical", "nand")]
    assert signatures[0] == signatures[1], "the original REL call sequence differs"
    spec = importlib.util.spec_from_file_location("reused_host_benchmark", ROOT / "tools/verify_virtual_disk.py")
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    benchmarks = [helper.benchmark(size, plan["host_iterations"]) for size in (64, 256)]
    for expected in pins:
        assert pin(expected["path"]) == expected, "input/source changed during execution"
    record = {"schema": plan["schema"], "pass": True, "plan": pin(out / "PLAN.json"), "cases": records,
        "host_logical_benchmarks": benchmarks,
        "limitations": ["Counted dispatches minus explicit host interception, scoped only to listed calls; not hardware cycles or CPU speedup",
            "Native VBF construction/remount instructions are outside selected-call counts; elapsed initialization reported separately",
            "Single-thread fixture heap allocation metrics are not actual OS heap peaks",
            "NAND payload bytes include spare area; logical bytes are sectors; syscall amplification is a different layer",
            "Host /tmp throughput and SQLite fsync contract do not establish physical-device performance or power-loss durability",
            "Same ARM instance reconstructs REL and NAND VBF; this is not a cold full-system boot",
            "Logical component registry is explicitly prebuilt; generic full-OS registration has separate evidence"]}
    (out / "RESULT.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps({"pass": True, "report": str(out / "RESULT.json")}), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--historical-root", type=Path)
    ap.add_argument("--raw", type=Path)
    ap.add_argument("--j4", type=Path)
    ap.add_argument("--directory", type=Path)
    ap.add_argument("--prepare-only", action="store_true")
    ap.add_argument("--execute", type=Path)
    ap.add_argument("--iterations", type=int, default=256)
    args = ap.parse_args()
    if args.execute:
        execute(args.execute)
    else:
        if not all((args.historical_root, args.raw, args.j4, args.directory)) or not 1 <= args.iterations <= 2048:
            ap.error("preparation requires historical-root, raw, j4, directory and iterations 1..2048")
        out = prepare(args)
        print(json.dumps({"prepared": str(out), "ARM_executed": False}), flush=True)
        if not args.prepare_only:
            execute(out)


if __name__ == "__main__":
    main()
