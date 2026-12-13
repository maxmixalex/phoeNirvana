#!/usr/bin/env python3
"""Read-only verifier for the two fixed 6c Nest stop observations.

Uses the unchanged PN0306 byte parser with this separate admission contract.
It never relabels a cut as an ordinary endpoint and exposes no CPU continuation.
The only follow-up input it can qualify is exported NAND for original cold Boot1.
"""
import argparse
import json
from pathlib import Path

from si34_nest_cut_6c import (require, pin, checked, read_json, validate_case, ordinary_parent,
    ordinary_inputs, invocation, model_summary, scan_export, verify_materialization,
    boundary_view, check_boundary, check_trace_and_inputs, cold_ancestry,
    PLAN_SCHEMA, RESULT_SCHEMA, READ_SCHEMA, BEFORE, AFTER, BUDGET, MIB, TOTAL)

# Filled from the reviewed files, never supplied by a request or result.
SOURCE_HASHES = {
    "build_si34_boot_display.py": "c67f0dab29d90f460474d6a4f6f698bf313444efe58cfdcced629d6a7ae4f9d6",
    "build_si34_browser.py": "7caee89bba6b94213895887288bab45450cedf6a5a04d1e111a34a25bdf6924a",
    "build_si34_log_progress.py": "ff0b43caa9946bfd94df367408b16299d6311636c9d479c8eecb0f72b9c7bfe9",
    "build_si34_native_oom_probe.py": "e67cb96c0fc3cfb478120f4d35d5cc3194bd41ffd20d80d5a944d4b906b672e5",
    "build_si34_nest.py": "838a878012cc4ce9d3e7f970b7721a72cfa1ec54a5a240e1aaca648f7b34b5d1",
    "build_si34_save_publish.py": "711b6c370622460a3bc1c2a52626e9d157a1ba67bfd9898f633ef383fc6a8fa0",
    "observe_si34_nest_endpoint_v3.py": "fae18fc2f7ae99d41cc7e797e82aa92ecc37e804ecbbc92362a0a448b5f25c9d",
    "read_si34_power_endpoint.py": "f077bd6eaa2626d90807a9d809d6e326d1278eb0afc1e40ff90eb7734252ad0f",
    "read_si34_power_endpoint_v2.py": "aedaaeab2d02d6b34ccfbbe535f9273f18128317d22043b63071253f5cff3a1f",
    "read_si34_power_endpoint_v3.py": "eb554c643bb45513b6ab69a0001ce418ec64e74b30603a74b84246ca0330407b",
    "read_si34_power_endpoint_v4.py": "855741088f3fcf7d7bc9c9563a762d149c8896d07b9b004d2e521392f6ee7b99",
    "read_si34_power_endpoint_v5.py": "6e53f2c60ce63df176122947e65180a77726ec6bbc9742ef59b020a113671193",
    "review_si34_cm_power_functional.py": "7161caf4d1c90c937cfb9e80100ed3563b95ec5ad2e947390fb81013a4d2b71d",
    "run_si34_nest_cut_6c.py": "b11206aeb2f8ebb089e7c8d21a074decfc2fcc2d16970585b91f4a3d92998c07",
    "run_si34_wfi_stock.py": "a2f05b910a778c5b8df9b10182b3ab715dce0a38c895982872c3be3232e20161",
    "run_si34_wfi_stock_v2.py": "06485931236c8ab0367c76eb8d36d46a1358ed8782ec6cf5e617f36302b5f255",
    "run_si34_wfi_stock_v3.py": "89fbea97ff0f897befeab1911bd628005839cc75c95b24d8ee21a636afa3cca9",
    "run_si34_wfi_stock_v4.py": "977d40cdcc87a1649fc97f98aa54a492d705dbc5386c9f531b3b417af595787d",
    "run_si34_wfi_stock_v5.py": "533b2270edbd621de1a88b86773d885baf0a640009d5d0f499d0dd842fd2e924",
    "si34_boot_font.py": "85ee964faf25b93b9230659f3975f9b63e15f54d45acb1e4914bbd1e206c005e",
    "si34_cm24_cleanup.py": "4493d9e5463209583ab248dd4b2c90e8726f00a4980be64f2d8d1205686b513d",
    "si34_cm24_return.py": "10b65f61d95af77bc8250ef071cfdde29b9c65ab756d2847f3510950ec26f7e1",
    "si34_cm24_save_guard.py": "73ca83ebc6a2478ac2b99cf6015f88cc5371d497c6f2f2674fc0e040a195d9c6",
    "si34_compact_ordinary_media.py": "7f35a691dd47ab1e7753d8d76265cc3f49c3f1915361a1f9c6b3ea0b763ec17a",
    "si34_fixed_product_usb.py": "1c2e98759b360e223d9977f45959d9d6bb0ee722edebba5c1b4dc36233ff40c8",
    "si34_fixed_seed_usb.py": "62d78b1b9c139a2d6b7d3259abc48572d34a14d1cbfa9ebe89757109a803454c",
    "si34_lifecycle_stock.py": "1a807c7929c2e25e08827e5338bb1644786d84e69b9ee8527adcd8c7d7001bf8",
    "si34_nest_cut_6c.py": "77b0d260cdd79b24762232e7c04a7255f85e8bb9bf8caa859b556879c1c03997",
    "si34_nest_layout.py": "4ee209a1346698858917697d0861de7e316eb53edff6cbb871611a502e9b2da2",
    "si34_usb_cable_profile.py": "6f80c9264817f5e513d8356ba5a8435752eac0063952db425061c971724e2cb2",
    "verify_si2_runtime_state.py": "cc456ca92f5cafb94a2d0e23fb8db9fe2b6baf01ba9d9332e8ae0d066d77d183"
}


def source_pins():
    require(bool(SOURCE_HASHES), 'Nest cut contract source identities are not frozen')
    root = Path(__file__).resolve().parent
    out = {}
    for name, expected in SOURCE_HASHES.items():
        row = pin(root/name)
        require(row['sha256'] == expected, 'changed cut/dependency source: '+name)
        out[name] = row
    out[Path(__file__).name] = pin(__file__)
    return out


def gate(result, plan):
    sources = source_pins()
    require(result.get('schema') == RESULT_SCHEMA and plan.get('schema') == PLAN_SCHEMA,
        'distinct fixed Nest cut schema required')
    require(read_json(checked(result['plan'])) == plan and plan['inputs'] == result['inputs'],
        'exact recorded cut plan/input closure required')
    for owner in (result, plan):
        require(all(owner.get(k) is False for k in ('clean', 'ordinary_clean', 'snapshot_resume_permitted',
            'RAM_or_register_injection', 'snapshot_rewritten', 'device_controls_modified', 'physical_execution')),
            'cut must never grant ordinary/CPU-resume/physical admission')
    require(type(result.get('returncode')) is int and result['returncode'] == 0 and result.get('forced_stop') is None and
        result.get('inputs_unchanged') is True and result.get('media_unchanged_during_guest') is True and
        result.get('NAND_audit_complete') is True, 'cut process/output did not complete normally')
    require(plan['tool_sources'] == sources and set(plan['preserved_sources']) == set(sources),
        'reviewed cut/dependency source closure differs')
    output = Path(result['plan']['path']).parent
    for name, record in plan['preserved_sources'].items():
        checked(record, 2*MIB)
        require(Path(record['path']) == output/'sources'/name and
            all(record[k] == sources[name][k] for k in ('bytes', 'sha256')), 'preserved tool source differs')
    require(plan['preserved_runner'] == plan['preserved_sources']['run_si34_nest_cut_6c.py'],
        'actual passive runner source differs')
    case = read_json(checked(result['inputs']['case'], 32768))
    contract = validate_case(case)
    require(case == plan['case'] and plan['budget'] == BUDGET and plan['stop_pc'] == contract['stop_pc'],
        'fixed case/boundary/budget differs')
    parent, parent_plan, _ = ordinary_parent(checked(result['inputs']['parent'], MIB), case, full=False)
    expected_inputs = dict(contract['inputs'], case=result['inputs']['case'], parent=result['inputs']['parent'],
        **{k:parent['inputs'][k] for k in ('binary', 'boot1', 'fixed_time')},
        nand=parent['paired_state']['media'], snapshot=parent['paired_state']['snapshot'])
    require(result['inputs'] == expected_inputs, 'exact ordinary parent/candidate/test input closure differs')
    for row in expected_inputs.values():
        checked(row)
    keys, touches = ordinary_inputs(plan['ordinary_key_events'], plan['ordinary_touch_events'])
    argv, environment = invocation(expected_inputs, case, output, keys, touches)
    require(plan['argv'] == argv and plan['environment'] == environment and
        plan.get('cold_boot1') is False and plan.get('ordinary_USB_actions') is None and
        plan.get('CPU_only_reset') is None and plan.get('ordinary_VBUS_events') == [],
        'actual argv/environment is not the bounded passive cut contract')
    require(result['summary_file']['path'] == str(output/'summary.json') and
        read_json(checked(result['summary_file'])) == result['summary'], 'actual summary file differs')
    model_summary(result['summary'], case['boundary'])
    for key, name in (('audit', 'nand.jsonl'), ('trace', 'trace.jsonl'), ('delta', 'final.delta')):
        require(result[key]['path'] == str(output/name), 'exact local observation output required')
        checked(result[key], BUDGET['nand_audit_bytes'] if key == 'audit' else TOTAL+8192)
    require(type(result.get('commits')) is int and result['commits'] > 0 and
        result['commits'] == result['mutation_intents'], 'complete NAND mutation count required')
    paired = result.get('paired_state')
    materialized = result.get('materialized_media')
    require(type(paired) is dict and set(paired) == {'snapshot', 'media'} and
        paired['snapshot']['path'] == str(output/'stop-readonly.snp') and
        paired['media']['path'] == str(output/'media.raw') and paired['media']['bytes'] == TOTAL and
        materialized['before'] == plan['media_preimage'] and materialized['after'] == paired['media'] and
        materialized['delta'] == result['delta'] and materialized['applied_only_after_guest_terminated'] is True and
        all(plan['media_preimage'][k] == expected_inputs['nand'][k] for k in ('bytes', 'sha256')),
        'paired read-only stop evidence or source-derived committed media differs')
    require(plan['media_preimage']['path'] == paired['media']['path'], 'working NAND provenance differs')
    require(not Path(paired['media']['path']).stat().st_mode & 0o222, 'exported NAND must be read-only')
    require(not Path(paired['snapshot']['path']).stat().st_mode & 0o222, 'stop snapshot is read-only evidence')


def previous_cut_proof(case, parent_path):
    if case['boundary'] != AFTER:
        return None
    previous = read_cut(case['prior_cut']['path'], _depth=1)
    require(previous['boundary_observed'] is True and previous['case']['boundary'] == BEFORE and
        all(previous['case'][k] == case[k] for k in
            ('source_commit', 'capacity_mib', 'build_identity', 'family', 'runtime', 'storage', 'files')),
        'second interruption is not the same fixed first-cut case')
    prior_result = read_json(checked(case['prior_cut']))
    return cold_ancestry(parent_path, case['cold_boot'], prior_result)


def read_cut(path, _depth=0):
    require(_depth in (0, 1), 'only one first-cut ancestry may be inspected')
    path = Path(path)
    result_pin = pin(path)
    result = read_json(path)
    plan = read_json(checked(result['plan']))
    gate(result, plan)
    case = plan['case']
    require(not _depth or case['boundary'] == BEFORE, 'previous cut must be the first publication boundary')
    parent, _, parent_proof = ordinary_parent(result['inputs']['parent']['path'], case)
    require(parent_proof == plan['parent_observation'], 'parent byte/code proof changed')
    audit = scan_export(result['audit']['path'], result['delta']['path'])
    require(audit == result['export_audit'] and audit['commits'] == result['commits'],
        'recorded complete export proof differs')
    verify_materialization(result['inputs']['nand']['path'], result['paired_state']['media']['path'],
                           result['delta']['path'])
    from read_si34_power_endpoint import _read_endpoint
    ram, sram, provenance = _read_endpoint(path, gate)
    require(provenance['every_cumulative_dirty_block_compared_to_snapshot_and_NAND'] and
        provenance['complete_original_device_tail'] and provenance['gzip_trailer_verified'],
        'full original SNP/delta/media correspondence required')
    view = boundary_view(ram, case, result['summary'])
    observed = check_boundary(view, case, result['summary'])
    del ram, sram, view
    check_trace_and_inputs(result['trace']['path'], result['summary'], case,
        plan['ordinary_key_events'], plan['ordinary_touch_events'])
    ancestry = previous_cut_proof(case, result['inputs']['parent']['path'])
    require(plan['prior_cut_cold_ancestry'] == ancestry, 'pre-execution cold ancestry differs')
    require(pin(path) == result_pin and all(pin(row['path']) == row for row in result['inputs'].values()),
        'cut input changed during read-only verification')
    return dict(schema=READ_SCHEMA, result=result_pin, reader=pin(__file__), case=case,
        boundary_observed=True, observation=observed, export_audit=audit,
        full_original_PN0306_checked=True, complete_media_derived_from_exact_parent=True,
        source_protected_prefix_bytes=4325376, cold_ancestry=ancestry,
        cold_boot1_only_input=result['paired_state']['media'],
        cold_boot1_runner='run_si34_wfi_stock.py (no --parent or snapshot input)',
        ordinary_clean=False, snapshot_resume_permitted=False, physical_execution=False,
        whole_system_recovery_qualified=False, independent_cold_content_readback_qualified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--result', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        result = read_cut(args.result)
    except (ValueError, AssertionError, OSError, KeyError, TypeError, IndexError) as error:
        result = dict(schema=READ_SCHEMA, boundary_observed=False, not_qualified=str(error),
            ordinary_clean=False, snapshot_resume_permitted=False, physical_execution=False,
            whole_system_recovery_qualified=False)
    with args.output.open('x') as f:
        json.dump(result, f, indent=2); f.write('\n')
    print(json.dumps(dict(output=pin(args.output), boundary_observed=result['boundary_observed'],
        not_qualified=result.get('not_qualified'), ordinary_clean=False, snapshot_resume_permitted=False)))
    if not result['boundary_observed']:
        raise SystemExit(2)


if __name__ == '__main__':
    main()
