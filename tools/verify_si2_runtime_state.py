#!/usr/bin/env python3
"""Read an SI-2 boot's ELF, RAM dump, PN0106 snapshot and disk; execute no guest.

This is an observer for the pinned CM32/PN0106 layout, not a general snapshot
converter. It refuses an unknown layout and does not infer a heap high-water
mark from endpoint availability. Inputs remain read-only and SHA-pinned.
"""
import argparse
import gzip
import hashlib
import io
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAM_BASE, RAM_BYTES = 0x10000000, 32 * 1024 * 1024
MODULE, RESERVED = 0x11538000, 16384
POOL_COUNT, POOL_HEAD = 0x11486a5c, 0x11486a68
RAW_SHA = "84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pin(path):
    path = Path(path).resolve(strict=True)
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return dict(path=str(path), bytes=path.stat().st_size, sha256=h.hexdigest())


def same_pin(actual, expected):
    return all(actual[k] == expected[k] for k in ("bytes", "sha256"))


def word(data, offset=0):
    return struct.unpack_from("<I", data, offset)[0]


def read_at(path, offset, size):
    with Path(path).open("rb") as f:
        f.seek(offset)
        data = f.read(size)
    require(len(data) == size, "truncated file region")
    return data


class Snapshot:
    """Bounded gzip reader: retain only requested regions, never whole RAM."""
    def __init__(self, path, sizes):
        require(sizes == {"nand": 4232, "arm": 204, "cpu_events": 4},
                "unsupported actual model ELF structure sizes")
        self.f = gzip.open(path, "rb")
        header = self.exact(1032)
        require(struct.unpack_from("<II", header) == (0xcafebee0, 0x504e0106),
                "expected known-controller PN0106 snapshot")
        tag = struct.unpack("<8I", self.exact(32))
        require(tag == (0x44494e50, 1, 32, 2, 0x10000101, 2, 0x8c001cc4, 0),
                "unexpected CM identity tag")
        nand = self.exact(sizes["nand"])
        require(struct.unpack_from("<BBHB3xI", nand) == (0xec, 0xa1, 2112, 6, 65536),
                "unexpected NAND layout")
        dirty = nand[49:49+2048]
        require(all(x in (0, 1) for x in dirty) and not any(dirty[1024:]),
                "invalid NAND dirty flags")
        extension = struct.unpack("<4I", self.exact(16))
        require(extension[:2] == (0x31434e50, 1) and extension[2] <= 5 and extension[3] == 0,
                "invalid PN0106 controller extension")
        self.skip(sum(dirty) * 0x21000)
        cpu_offset = self.f.tell()
        cpu = self.exact(sizes["arm"])
        self.exact(sizes["cpu_events"])
        require(word(self.exact(4)) == RAM_BYTES, "snapshot is not 32 MiB CM")
        self.memory_offset = self.f.tell()
        self.ram_offset = self.memory_offset + 0x80000  # preceding boot ROM
        self.layout = dict(version="0x504e0106", identity_tag=list(tag),
                           actual_elf_sizes=sizes, dirty_blocks=sum(dirty),
                           controller_extension=list(extension), cpu_offset=cpu_offset,
                           memory_blob_offset=self.memory_offset, sdram_offset=self.ram_offset,
                           snapshot_pc=word(cpu, 60), retained_read_limit_bytes=65536)

    def exact(self, size):
        require(0 <= size <= 65536, "unbounded retained snapshot read")
        data = self.f.read(size)
        require(len(data) == size, "truncated snapshot")
        return data

    def skip(self, size):
        while size:
            n = min(size, 65536)
            self.exact(n)
            size -= n

    def physical(self, address, size):
        require(RAM_BASE <= address < address + size <= RAM_BASE + RAM_BYTES,
                "observation outside physical CM RAM")
        require(size <= 65536, "oversize physical read")
        self.f.seek(self.ram_offset + address - RAM_BASE)
        return self.exact(size)

    def finish(self):
        # Read through gzip EOF/CRC using bounded buffers. The serialized memory
        # blob is 65 MiB even for CM32; this is a host format, not guest capacity.
        while self.f.read(65536):
            require(self.f.tell() <= 256 * 1024 * 1024, "oversize snapshot")
        require(self.f.tell() >= self.memory_offset + 65 * 1024 * 1024,
                "truncated serialized memory blob")
        self.layout["decompressed_bytes"] = self.f.tell()
        self.f.close()


def observe_pools(snapshot, max_pools=32):
    # Keep historical bounds unless an exact supplemental-pool contract is used.
    require(type(max_pools) is int and 1 <= max_pools <= 128,
            "invalid native pool observation bound")
    count = word(snapshot.physical(POOL_COUNT, 4))
    head = word(snapshot.physical(POOL_HEAD, 4))
    require(0 < count <= max_pools, "unbounded or empty native pool list")
    pools, addresses, address = [], set(), head
    for _ in range(count):
        require(address not in addresses and address % 4 == 0, "invalid pool list cycle")
        addresses.add(address)
        data = snapshot.physical(address, 68)
        w = struct.unpack("<17I", data)
        require(w[5] == 0x44594e41 and w[11] <= w[9], "invalid DYNA pool metadata")
        require(RAM_BASE <= w[8] < w[8] + w[9] <= RAM_BASE + RAM_BYTES,
                "pool outside CM memory")
        pools.append(dict(address=hex(address), previous=hex(w[0]), next=hex(w[1]),
                          name=data[24:32].split(b"\0", 1)[0].decode("ascii"),
                          start=hex(w[8]), bytes=w[9], minimum_allocation=w[10],
                          endpoint_available_bytes=w[11], waiting_tasks=w[15],
                          raw_hex=data.hex()))
        address = w[1]
    require(address == head, "native pool list count does not close its cycle")
    for i, pool in enumerate(pools):
        require(pool["previous"] == pools[i-1]["address"], "pool reverse links disagree")
    overlaps = []
    for i, a in enumerate(pools):
        for b in pools[i+1:]:
            lo = max(int(a["start"], 16), int(b["start"], 16))
            hi = min(int(a["start"], 16)+a["bytes"], int(b["start"], 16)+b["bytes"])
            if lo < hi:
                overlaps.append(dict(pools=[a["name"], b["name"]], bytes=hi-lo))
    return dict(count_global=hex(POOL_COUNT), head_global=hex(POOL_HEAD), count=count,
                pools=pools, overlaps=overlaps, additive_totals_valid=False,
                peak_or_minimum_over_time_measured=False,
                scope="Endpoint availability of original native pools; overlapping child pools must not be summed.")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--historical-root", required=True, type=Path)
    ap.add_argument("--runtime", required=True, type=Path)
    ap.add_argument("--run-directory", required=True, type=Path)
    ap.add_argument("--directory", required=True, type=Path)
    a = ap.parse_args()
    sys.path[:0] = [str(a.historical_root/"recovery/review-python-deps"), str(ROOT/"host")]
    from elftools.elf.elffile import ELFFile
    from phoedisk import VirtualDisk
    import capstone

    run = a.run_directory.resolve(strict=True)
    runtime = json.loads(a.runtime.read_text())
    result = json.loads((run/"result.json").read_text())
    summary = json.loads((run/"summary.json").read_text())
    server = json.loads((run/"disk-result.json").read_text())
    invocation = json.loads((run/"invocation.json").read_text())
    require(not invocation["resume_without_payload"], "counter baseline requires a fresh boot")
    require(not runtime["physical_execution_allowed"] and not result["physical_execution"],
            "observer only accepts model artifacts")
    require(result["returncode"] == result["server_returncode"] == 0, "run failed")
    require(result["storage"] == server and result["summary"] == summary, "run reports disagree")
    require(summary["ram_mib"] == 32, "model summary is not CM32")
    raw = Path(runtime["stock_raw"]["path"])
    elf_path, image = Path(runtime["elf"]["path"]), Path(runtime["model_image"]["path"])
    model = Path(invocation["argv"][0])
    model_core = model.parent.parent/"core-usb-pmu-pl022-v2"
    sources = [model_core/n for n in ("emu.h", "emu.cpp", "flash.h", "flash.cpp", "cpu.h", "cpu.cpp", "mem.h", "mem.c")]
    paths = [a.runtime, elf_path, image, raw, model, run/"result.json", run/"summary.json",
             run/"disk-result.json", run/"invocation.json", run/"module.ram.bin", run/"final.snp",
             run/"trace.jsonl.gz", Path(__file__), ROOT/"host/phoedisk/store.py", *sources]
    pins = {str(Path(p).resolve()): pin(p) for p in paths}
    require(pins[str(raw.resolve())]["sha256"] == RAW_SHA, "unrecognized original firmware")
    require(same_pin(pin(raw), runtime["stock_raw"]), "original firmware pin changed")
    for field in ("elf", "model_image"):
        require(same_pin(pin(runtime[field]["path"]), runtime[field]), "runtime build pin changed")
    for p in (a.runtime, model, image):
        expected = next(x for x in invocation["inputs"] if Path(x["path"]).resolve() == p.resolve())
        require(same_pin(pin(p), expected), "run input pin changed")
    for name in ("module.ram.bin", "final.snp", "disk.img"):
        expected = next(x for x in result["artifacts"] if Path(x["path"]).name == name)
        require(same_pin(pin(run/name), expected), "completed run artifact changed: "+name)

    elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbols = {s.name: s for s in elf.get_section_by_name(".symtab").iter_symbols() if s.name}
    require(elf["e_machine"] == "EM_ARM" and elf.elfclass == 32, "not ARM32")
    for name, s in symbols.items():
        if s["st_info"]["type"] != "STT_FILE" and name in runtime["symbols"]:
            # ARM mapping symbols may be duplicated; the public/object symbols
            # used below have unique names and must agree with the build report.
            if not name.startswith("$"):
                require(s["st_value"] == runtime["symbols"][name], "runtime symbol changed: "+name)
    module = (run/"module.ram.bin").read_bytes()
    require(len(module) == RESERVED == runtime["reserved_bytes"], "wrong module reservation")
    allocated = symbols["__pnsi_end"]["st_value"] - MODULE
    require(0 < allocated <= RESERVED and allocated == runtime["allocated_module_bytes"], "module bounds")
    def object_bytes(name, size):
        s = symbols[name]
        require(s["st_size"] == size and MODULE <= s["st_value"] <= MODULE+allocated-size,
                "unexpected native object layout: "+name)
        return module[s["st_value"]-MODULE:s["st_value"]-MODULE+size]
    native_fields = ("transfer", "opaque", "sectors", "buffer_lo", "buffer_hi", "poisoned",
                     "read_sectors", "written_sectors", "sync_calls", "status_calls", "advisory_discard_sectors")
    device = dict(zip(native_fields, struct.unpack("<11I", object_bytes("device", 44))))
    native = dict(device=device, registered_handles=list(struct.unpack("<2I", object_bytes("registered_handles", 8))),
                  logical_index=struct.unpack("<H", object_bytes("logical_index", 2))[0],
                  stage=word(object_bytes("pnsi_stage", 4)), result=word(object_bytes("pnsi_result", 4)),
                  bound=word(object_bytes("bound", 4)), sectors=word(object_bytes("pnsi_sectors", 4)))
    require(native["stage"] == 3 and native["result"] == 0 and native["logical_index"] == 0,
            "native registration did not complete")
    require(native["registered_handles"] == [0, 1] and native["bound"] == symbols["device"]["st_value"],
            "native handles or bound device differ")
    require(device["transfer"] == symbols["pnsi_model_transfer"]["st_value"] and device["opaque"] == 0
            and not device["poisoned"] and device["sectors"] == native["sectors"] == runtime["sectors"],
            "native device state inconsistent")
    immutable, writable = [], []
    for section in elf.iter_sections():
        if not section["sh_flags"] & 2:
            continue
        start, size = section["sh_addr"]-MODULE, section["sh_size"]
        require(0 <= start <= start+size <= allocated, "ELF section outside reservation")
        item = dict(name=section.name, address=hex(section["sh_addr"]), bytes=size,
                    postboot_sha256=digest(module[start:start+size]))
        if section["sh_flags"] & 1:
            writable.append(item)
        else:
            item.update(elf_sha256=digest(section.data()), unchanged=module[start:start+size] == section.data())
            require(item["unchanged"], "native code/RO data changed")
            immutable.append(item)
    require(immutable and not any(module[allocated:]), "unused reserved tail was overwritten")

    with model.open("rb") as f:
        e = ELFFile(f)
        sizes = {s.name: s["st_size"] for s in e.get_section_by_name(".symtab").iter_symbols()
                 if s.name in ("nand", "arm", "cpu_events")}
    snapshot = Snapshot(run/"final.snp", sizes)
    require(snapshot.layout["snapshot_pc"] == summary["pc"], "snapshot and summary PC differ")
    require(snapshot.physical(MODULE, RESERVED) == module, "snapshot and module dump differ")
    patches = []
    for patch in runtime["patches"]:
        address = int(patch["address"], 16)
        before, after = bytes.fromhex(patch["before"]), bytes.fromhex(patch["after"])
        original = read_at(raw, address-RAM_BASE, len(before))
        loaded = read_at(image, address-RAM_BASE, len(after))
        observed = snapshot.physical(address, len(after))
        require(original == before and loaded == after and observed == after, "runtime patch mismatch")
        patches.append({**patch, "postboot_hex": observed.hex(), "original_image_snapshot_match": True})
    heap_patch = next(p for p in patches if p["address"] == "0x1042ae90")
    require(word(bytes.fromhex(heap_patch["before"])) == MODULE and
            word(bytes.fromhex(heap_patch["after"])) == MODULE+RESERVED, "incorrect first-free reservation")
    registry = []
    expected_callbacks = object_bytes("callbacks.0", 20)
    for h, name in enumerate((b"fx0", b"fx000")):
        entry = snapshot.physical(0x114cbb58+h*36, 36)
        private, desc = struct.unpack_from("<2I", entry, 16)
        require(word(entry) == 1 and entry[28:36].split(b"\0", 1)[0] == name, "native alias missing")
        require(private == symbols["logical_index"]["st_value"], "native alias private pointer differs")
        require(snapshot.physical(desc, 20) == expected_callbacks, "registered descriptor differs")
        registry.append(dict(handle=h, name=name.decode(), private=hex(private), descriptor=hex(desc),
                             descriptor_matches_elf=True, entry_hex=entry.hex()))
    pools = observe_pools(snapshot)
    snapshot.finish()

    counts = {int(k): v for k, v in server["counts"].items()}
    require(not any(server.get(k) for k in ("error", "state_error", "close_error")), "server failed")
    require(server["requests"] == server["acknowledgements_written"] == sum(counts.values()), "request/ack counts differ")
    require(server["after"]["generation"] - server["before"]["generation"] == counts.get(2, 0), "write generation delta differs")
    require(device["sync_calls"] == counts.get(3, 0) and device["status_calls"] == counts.get(4, 0),
            "native/server control counts differ")
    for op, key in ((1, "read_sectors"), (2, "written_sectors")):
        require(counts.get(op, 0) <= device[key] <= counts.get(op, 0)*4, "native sector count outside transfer bounds")
    with gzip.open(run/"trace.jsonl.gz", "rt") as f:
        trace = [j for line in f if (j := json.loads(line)).get("kind", "").startswith("si2-storage")]
    require(not any(x["kind"] == "si2-storage-error" for x in trace), "guest transport error")
    observed_controls = {op: sum(x.get("op") == op for x in trace) for op in (3, 4)}
    require(all(observed_controls[op] == counts.get(op, 0) for op in (3, 4)), "guest acknowledged control counts differ")
    # A shared read lock covers both semantic verification and final byte pin.
    disk = VirtualDisk(run/"disk.img", readonly=True, expected_uuid=server["after"]["uuid"])
    try:
        final_disk = disk.state()
        disk_pin = pin(run/"disk.img")
        require(final_disk == server["after"], "reopened disk differs from final server state")
    finally:
        disk.close()

    # Include exact original instructions establishing the passive pool fields,
    # plus the first-free literal's load/use. No allocator calls are injected.
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.skipdata = True
    disassembly = []
    for address, size in ((0x1042af38, 12), (0x103a3634, 96), (0x103a92b8, 332),
                          (0x103a96e4, 20), (0x103a91b0, 12)):
        for insn in md.disasm(read_at(raw, address-RAM_BASE, size), address):
            disassembly.append(f"{insn.address:08x}: {insn.bytes.hex():8s}  {insn.mnemonic:8s} {insn.op_str}")
    require(all(pin(p) == expected for p, expected in pins.items()), "input changed during observation")
    require(pin(run/"disk.img") == disk_pin, "disk changed after shared observation")
    a.directory.mkdir(parents=True, exist_ok=False)
    disasm_path = a.directory/"original-memory-pools.disasm.txt"
    disasm_path.write_text("Original raw SHA256: "+RAW_SHA+"\n"+"\n".join(disassembly)+"\n")
    report = dict(schema="si2-runtime-state-observer/1", passed=True, command=sys.argv,
        input_pins=list(pins.values()), original_pool_disassembly=pin(disasm_path),
        immutable_sections=immutable, writable_sections=writable, native_state=native,
        registered_native_aliases=registry, runtime_patches=patches,
        memory_budget=dict(linked_module_bytes=allocated, reserved_bytes=RESERVED,
            native_device_bytes=44, unused_reserved_bytes=RESERVED-allocated,
            unused_reserved_bytes_all_zero=True, guest_ram_bytes=RAM_BYTES,
            guest_sram_bytes=summary["sram_bytes"], guest_heap_high_water_bytes=None,
            host_model_peak_RSS_KiB=result["peak_RSS_KiB"],
            scope="Static module and endpoint RAM evidence; host RSS and component fixture heap are not OS heap measurements."),
        native_pools=pools, snapshot_layout=snapshot.layout,
        reconciliation=dict(server_requests=server["requests"], server_requests_by_op=counts,
            acknowledgements_written=server["acknowledgements_written"],
            generation_delta=server["after"]["generation"]-server["before"]["generation"],
            native_read_sectors=device["read_sectors"], native_written_sectors=device["written_sectors"],
            native_and_guest_trace_sync_status_exact=True, sector_counts_within_one_to_four_per_request=True,
            all_read_write_lengths_logged=False,
            scope="Native read/write counters count sectors; server counters count requests. Truncated data trace cannot prove their exact per-request sum."),
        snapshot_disk_pair=dict(snapshot=pin(run/"final.snp"), disk=disk_pin, disk_state=final_disk,
            runtime=pin(a.runtime), module_dump=pin(run/"module.ram.bin"), model_binary=pin(model),
            same_completed_run=True, snapshot_contains_same_native_state=True,
            disk_identity_embedded_in_snapshot=False, independent_atomic_two_file_commit=False,
            resume_requires_exact_pair_pins=True),
        model_observation=dict(instructions=summary["instructions"], guest_elapsed_ns=summary["guest_elapsed_ns"],
            stop_reason=summary["stop_reason"], faults=summary["fault_state"], halted_exception=summary["halted_exception"],
            nand_mutation_intents=result["nand_mutation_intents"], nand_audit_complete=result["nand_audit_complete"]),
        inputs_unchanged=True, target_cpu_executed_by_observer=False, target_state_written=False,
        physical_execution=False,
        limits=["Snapshot endpoint pool availability does not establish a historical minimum or a full OS heap peak.",
                "Reserved tail remaining zero is an endpoint observation, not hardware memory protection.",
                "Snapshot and logical disk are a hash-pinned pair; either file alone is insufficient for safe resume.",
                "READ/WRITE lengths are not fully logged in this run; exact request-to-sector totals are not asserted.",
                "This observer does not grant full-system workflow or physical-device acceptance."])
    (a.directory/"RESULT.json").write_text(json.dumps(report, indent=2)+"\n")
    print(json.dumps(dict(passed=True, report=str(a.directory/"RESULT.json"),
                         immutable_bytes=sum(x["bytes"] for x in immutable), memory=report["memory_budget"],
                         disk_generation=final_disk["generation"], native_pools=len(pools["pools"]))))


if __name__ == "__main__":
    main()
