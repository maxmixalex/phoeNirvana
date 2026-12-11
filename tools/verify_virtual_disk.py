#!/usr/bin/env python3
"""Host logical disk tests and reproducible bounded-memory IO measurements."""
from pathlib import Path
import argparse
import hashlib
import io
import json
import os
import random
import resource
import sys
import tempfile
import time
import tracemalloc
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"host"), str(ROOT/"tests")]
from phoedisk import VirtualDisk


def proc_io():
    return {key: int(value.strip()) for key, value in
            (line.split(":", 1) for line in Path("/proc/self/io").read_text().splitlines())}


def rss_bytes():
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) * 1024
    return None


def benchmark(capacity_mib, iterations):
    with tempfile.TemporaryDirectory(prefix="si2-disk-benchmark-", dir="/tmp") as temp:
        path = Path(temp)/"benchmark.sqlite"
        with VirtualDisk(path, create=True, capacity_bytes=capacity_mib*1024*1024) as disk:
            result = {"logical_capacity_bytes": disk.capacity_bytes,
                      "empty_container_bytes": path.stat().st_size,
                      "sqlite_cache_kib": disk.CACHE_KIB,
                      "max_transfer_bytes": disk.MAX_TRANSFER_BYTES,
                      "operations_per_workload": iterations}
            payload = bytes((i*79+(i >> 8)*13) & 255 for i in range(8192))
            rng = random.Random(711004)
            sequential = [4*i for i in range(iterations)]
            random_lbas = [rng.randrange(disk.sectors//4)*4 for _ in range(iterations)]
            rss_start = rss_bytes()
            tracemalloc.start()
            for name, lbas, write in [("sequential_write", sequential, True),
                                      ("random_write", random_lbas, True),
                                      ("random_read", random_lbas, False)]:
                io_before = proc_io()
                size_before = path.stat().st_size
                start = time.perf_counter()
                for lba in lbas:
                    if write:
                        disk.write(lba, payload)
                    elif disk.read(lba, 4) != payload:
                        raise AssertionError("benchmark read mismatch")
                disk.sync()
                elapsed = time.perf_counter()-start
                io_after = proc_io()
                guest_bytes = iterations*8192
                entry = {"seconds": elapsed, "guest_bytes": guest_bytes,
                         "MiB_per_second": guest_bytes/1048576/elapsed,
                         "host_syscall_write_bytes": io_after["wchar"]-io_before["wchar"],
                         "host_storage_write_bytes": io_after["write_bytes"]-io_before["write_bytes"],
                         "container_growth_bytes": path.stat().st_size-size_before}
                if write:
                    entry["syscall_write_amplification"] = entry["host_syscall_write_bytes"]/guest_bytes
                result[name] = entry
            result["python_current_traced_bytes"], result["python_peak_traced_bytes"] = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            result["rss_start_bytes"], result["rss_end_bytes"] = rss_start, rss_bytes()
            result["process_maxrss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024
            result["final_container_bytes"] = path.stat().st_size
            result["final_allocated_bytes"] = path.stat().st_blocks*512
            result["stored_sectors"] = disk.state()["stored_sectors"]
            result["bounded_trace_records"] = len(disk.trace)
            identity = disk.image_uuid
        start = time.perf_counter()
        with VirtualDisk(path, expected_uuid=identity) as disk:
            for lba in random_lbas:
                assert disk.read(lba, 4) == payload
        result["verified_reopen_and_reads_seconds"] = time.perf_counter()-start
        # The test is on tmpfs in this environment: these are container/syscall
        # costs, explicitly not SSD/NAND throughput or electrical durability.
        result["measurement_scope"] = "host container on /tmp; syscall bytes include rollback journal; no physical-device inference"
        return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--directory", type=Path, required=True)
    ap.add_argument("--iterations", type=int, default=512)
    args = ap.parse_args()
    if not 1 <= args.iterations <= 2048:
        ap.error("iterations must be 1..2048")
    output = args.directory.resolve()
    output.mkdir(parents=True, exist_ok=False)
    suite = unittest.defaultTestLoader.discover(str(ROOT/"tests"), pattern="test_virtual_disk.py")
    log = io.StringIO()
    start = time.perf_counter()
    result = unittest.TextTestRunner(stream=log, verbosity=2).run(suite)
    tests = {"passed": result.wasSuccessful(), "tests_run": result.testsRun,
             "failures": len(result.failures), "errors": len(result.errors),
             "seconds": time.perf_counter()-start}
    (output/"tests.log").write_text(log.getvalue())
    metrics = [benchmark(capacity, args.iterations) for capacity in (64, 256)] if tests["passed"] else []
    source_paths = [ROOT/"host/phoedisk/store.py", ROOT/"tests/test_virtual_disk.py", Path(__file__)]
    report = {"pass": tests["passed"], "model_only": True, "tests": tests, "benchmarks": metrics,
              "sources": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in source_paths},
              "durability_scope": "SQLite FULL-sync rollback transactions and explicit host fsync; real SIGKILL boundaries tested; not hardware power-cut qualification",
              "limitations": ["64MiB and256MiB logical volumes have bounded userspace buffers; kernel page cache is not a guest RAM allocation",
                              "SQLite B-tree and journaling amplify writes; measured values are workload-dependent",
                              "No physical seed, physical NAND, original user file or stock volume modified"]}
    (output/"RESULT.json").write_text(json.dumps(report, indent=2)+"\n")
    print(json.dumps({"pass": report["pass"], "tests": tests,
                      "benchmarks": [{"capacity": b["logical_capacity_bytes"],
                                      "python_peak": b["python_peak_traced_bytes"],
                                      "container_bytes": b["final_container_bytes"],
                                      "sequential_write_MiB_s": b["sequential_write"]["MiB_per_second"],
                                      "random_write_MiB_s": b["random_write"]["MiB_per_second"],
                                      "random_read_MiB_s": b["random_read"]["MiB_per_second"]} for b in metrics]}))
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
