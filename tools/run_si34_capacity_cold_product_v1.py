#!/usr/bin/env python3
"""Run only the reviewed three-file product transfer after a real cold Boot1.

No UI, reset, arbitrary USB action, alternative model or budget override exists
in this entry. The output remains a separate schema and is usable only through
its strict read-only NAND receipt followed by another actual cold Boot1.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import traceback

import si34_capacity_cold_product_v1 as contract
from si34_capacity_cold_product_v1 import require, pin


def mem_available():
    for line in Path('/proc/meminfo').read_text().splitlines():
        if line.startswith('MemAvailable:'):
            return int(line.split()[1]) * 1024
    raise ValueError('host MemAvailable is unavailable')


def oom_kills():
    for line in Path('/proc/vmstat').read_text().splitlines():
        if line.startswith('oom_kill '):
            return int(line.split()[1])
    raise ValueError('host oom_kill counter is unavailable')


def save_new(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')


def monitor_process(process, output, usb, budget, oom_before, hostlog, started):
    """Always reap the one owned process, including host-observer failures."""
    from si34_fixed_product_usb import check_readback_bounds
    peak, forced, failure, next_sample = 0, None, None, 0
    try:
        while process.poll() is None:
            try:
                rows = Path('/proc/%d/status' % process.pid).read_text().splitlines()
                peak = max(peak, next((int(row.split()[1]) for row in rows if row.startswith('VmRSS:')), 0))
            except FileNotFoundError:
                pass
            elapsed = time.monotonic() - started
            available, disk = mem_available(), shutil.disk_usage(output).free
            if elapsed >= next_sample:
                current_oom = oom_kills()
                hostlog.write(json.dumps(dict(seconds=elapsed, peak_RSS_KiB=peak,
                    MemAvailable_bytes=available, output_free_bytes=disk, oom_kill=current_oom)) + '\n')
                hostlog.flush()
                next_sample = elapsed + 1
                if current_oom != oom_before:
                    forced = 'host OOM counter changed'
            try:
                check_readback_bounds(usb, output)
            except ValueError as error:
                forced = str(error)
            if peak > budget['rss_mib'] * 1024:
                forced = 'RSS bound exceeded'
            if elapsed > budget['wall_seconds'] + 30:
                forced = 'external wall bound exceeded'
            if disk < budget['disk_floor_mib'] * (1 << 20):
                forced = 'disk bound exceeded'
            if available < budget['runtime_mem_floor_mib'] * (1 << 20):
                forced = 'host MemAvailable floor exceeded'
            audit_path = output / 'nand.jsonl'
            if audit_path.exists() and audit_path.stat().st_size > budget['nand_audit_bytes']:
                forced = 'NAND evidence byte bound exceeded'
            if forced:
                break
            time.sleep(.1)
    except BaseException as error:
        forced = 'host observation failed: ' + type(error).__name__ + ': ' + str(error)
        failure = dict(reason=forced, exception_type=type(error).__name__, traceback=traceback.format_exc())
    finally:
        if process.poll() is None:
            try:
                process.terminate()
            except OSError:
                # The process may have just exited; otherwise still attempt kill.
                if process.poll() is None:
                    process.kill()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        returncode = process.wait()
    if failure is not None:
        # This record deliberately does not repin potentially unavailable inputs.
        save_new(output / 'HOST-MONITOR-FAILURE.json', dict(failure, returncode=returncode,
            owned_process_reaped=True, snapshot_execution_resume_permitted=False,
            cold_boot1_NAND_input_qualified=False, source_result_fabricated=False))
    return returncode, peak, forced


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    admission = contract.validate_request(args.request)
    inputs, usb, budget = (admission[k] for k in ('inputs', 'contract', 'budget'))
    output = args.output.resolve()
    require(not output.exists(), 'new independent output directory required')
    existing = next(path for path in output.parents if path.exists())
    require(shutil.disk_usage(existing).free >= budget['minimum_free_mib'] * (1 << 20),
            'insufficient space for the unchanged fixed product budget')
    require(mem_available() >= budget['minimum_mem_available_mib'] * (1 << 20),
            'insufficient MemAvailable for the unchanged fixed product budget')
    oom_before = oom_kills()
    output.mkdir(parents=True, exist_ok=False)
    media = output / 'media.raw'
    with Path(inputs['nand']['path']).open('rb') as source, media.open('xb') as destination:
        shutil.copyfileobj(source, destination, 1 << 20)
        destination.flush()
        os.fsync(destination.fileno())
    preimage = pin(media)
    require(all(preimage[k] == inputs['nand'][k] for k in ('bytes', 'sha256')) and
            media.stat().st_ino != Path(inputs['nand']['path']).stat().st_ino,
            'independent exact NAND working copy required')
    media.chmod(0o444)
    shutil.copy2(__file__, output / 'runner-source.py')
    shutil.copy2(contract.__file__, output / 'contract-source.py')
    plan = contract.plan_for(admission, output)
    require(plan['media_preimage'] == preimage, 'actual working copy preimage differs')
    save_new(output / 'PLAN.json', plan)
    require(all(pin(row['path']) == row for row in inputs.values()), 'input changed before execution')
    require(oom_kills() == oom_before, 'OOM counter changed during preparation')
    from si34_fixed_product_usb import (readback_receipts, expected_actions,
                                       product_receipt, scan_nand_audit)
    from si34_lifecycle_stock import apply_delta
    from read_si34_capacity_geometry_v1 import delta_blocks, protected_audit
    environment = {k: v for k, v in os.environ.items() if not k.startswith(('PN_', 'PNR_')) and k != 'LD_PRELOAD'}
    environment.update(plan['environment'])
    started = time.monotonic()
    with (output / 'console.log').open('xb') as log, (output / 'HOST-OBSERVATIONS.jsonl').open('x') as hostlog:
        process = subprocess.Popen(plan['argv'], env=environment, stdout=log, stderr=subprocess.STDOUT)
        returncode, peak, forced = monitor_process(process, output, usb, budget, oom_before, hostlog, started)
    summary_path = output / 'summary.json'
    summary = json.loads(summary_path.read_text()) if summary_path.exists() else None
    unchanged = all(pin(row['path']) == row for row in inputs.values())
    media_unchanged = pin(media) == preimage
    oom_after = oom_kills()
    clean = bool(returncode == 0 and forced is None and unchanged and media_unchanged and
        oom_after == oom_before and summary and summary['stop_reason'] == 'usb-actions-complete' and
        summary['unsupported_accesses'] == 0 and summary['halted_exception'] == -1 and
        all(summary['fault_state'][k] == 0 for k in ('address', 'data_status', 'instruction_status')))
    actions = summary.get('usb_actions', []) if summary else []
    clean = clean and [(row['kind'], row['remote']) for row in actions] == expected_actions(usb) and all(
        row['finished'] and row['progress'] == 100 for row in actions)
    receipts = readback_receipts(usb, output)
    clean = clean and len(receipts) == 3 and all(row['received'] and row['exact'] for row in receipts)
    audit, pairs, audit_error = None, None, None
    try:
        audit = scan_nand_audit(output / 'nand.jsonl', budget['nand_audit_bytes'])
        with (output / 'final.delta').open('rb') as stream:
            indices = [index for index, _ in delta_blocks(stream)]
        pairs = protected_audit(output / 'nand.jsonl', indices)
    except (ValueError, OSError, KeyError) as error:
        audit_error = str(error)
    coverage = bool(audit and audit['complete'] and pairs and
                    pairs['commits'] == audit['commits'] == audit['mutation_intents'])
    clean = bool(clean and coverage and audit_error is None)
    materialized, paired, materialize_error = None, None, None
    if clean:
        media.chmod(0o644)
        try:
            materialized = apply_delta(media, output / 'final.delta')
        except (ValueError, OSError, AssertionError) as error:
            clean, materialize_error = False, str(error)
        finally:
            media.chmod(0o444)
        if clean:
            paired = dict(snapshot=pin(output / 'final.snp'), media=pin(media))
    result = dict(schema=contract.RESULT_SCHEMA, inputs=inputs, plan=pin(output / 'PLAN.json'),
        clean=clean, returncode=returncode, forced_stop=forced, peak_RSS_KiB=peak,
        wall_seconds=time.monotonic() - started, inputs_unchanged=unchanged,
        media_unchanged_during_guest=media_unchanged, summary=summary, NAND_audit_complete=coverage,
        NAND_audit=audit, NAND_audit_error=audit_error, NAND_mutation_pairs=pairs,
        mutation_intents=audit['mutation_intents'] if audit else 0, commits=audit['commits'] if audit else 0,
        materialized_media=materialized, materialization_error=materialize_error, paired_state=paired,
        USB_readbacks=receipts, product_transfer=product_receipt(usb, clean), USB_exact_backup_qualified=False,
        host_usb_protocol='native', host_observations=pin(output / 'HOST-OBSERVATIONS.jsonl'),
        snapshot_rewritten=False, RAM_or_register_injection=False, physical_execution=False,
        snapshot_execution_resume_permitted=False, oom_kill_before=oom_before, oom_kill_after=oom_after)
    save_new(output / 'RESULT.json', result)
    qualification = None
    if clean:
        try:
            qualification = contract.read_uploaded_nand(output / 'RESULT.json')
        except (ValueError, OSError, AssertionError, KeyError) as error:
            save_new(output / 'QUALIFICATION-FAILURE.json', dict(result=pin(output / 'RESULT.json'),
                reason=str(error), exception_type=type(error).__name__, traceback=traceback.format_exc(),
                source_result_unchanged=True, cold_boot1_NAND_input_qualified=False,
                snapshot_execution_resume_permitted=False, model_reexecution=False))
        else:
            save_new(output / 'COLD-NAND-READ.json', qualification)
    print(json.dumps(dict(result=pin(output / 'RESULT.json'), clean=clean,
        cold_boot1_NAND_input_qualified=qualification is not None, snapshot_execution_resume_permitted=False,
        qualification=pin(output / 'COLD-NAND-READ.json') if qualification else None)))
    if not qualification:
        raise SystemExit(2)


if __name__ == '__main__':
    main()
