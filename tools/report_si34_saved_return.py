#!/usr/bin/env python3
"""Verify one exact ordinary saved-document Return/relaunch/export chain.

Read-only provenance and file comparison. This never executes a guest, edits a
prior result or inherits a later candidate's memory or crash qualification.
"""
import argparse
import json
from pathlib import Path
from si34_native_return_observe import ordinary, pin, checked_pin, check


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('candidate', 'before-result', 'save-receipt', 'runs-root',
                 'prepared', 'boot', 'relaunch-pools', 'relaunch-save', 'output'):
        ap.add_argument('--' + name, type=Path, required=True)
    ap.add_argument('--visual-reviewed', action='store_true', required=True,
                    help='Reviewer inspected exact Return, stock Home, selected Launcher and CM24 Home frames')
    a = ap.parse_args()
    check(not a.output.exists(), 'new output required')
    candidate = json.loads(a.candidate.read_text())
    build = candidate['launcher_build']
    checked_pin(build)
    for key in ('runtime_image', 'payload', 'launcher'):
        checked_pin(candidate[key])
    before, before_plan = ordinary(a.before_result)
    check(before_plan['build'] == build, 'before candidate identity differs')
    saved = json.loads(a.save_receipt.read_text())
    check(saved['result'] == pin(a.before_result) and saved['completed_save_receipt'] and
          saved['publication_complete_in_receipt'] and not saved['consistency_issues'] and
          saved['receipt']['stage'] == 7 and saved['receipt']['result'] == 0 and
          not saved['receipt']['busy'] and not saved['receipt']['faulted'] and
          saved['actual_module_RX_and_hooks_verified'], 'actual prior native save did not complete')
    check(saved['module'] == candidate['features']['native_save'], 'saved native module differs')
    prior = a.before_result
    chain = []
    results = {}
    for name in ('prepare', 'continue', 'browse', 'select-launcher', 'relaunch', 'export-documents'):
        path = a.runs_root / name / 'segment/RESULT.json'
        result, plan = ordinary(path)
        check(plan['build'] == build and plan['source_result'] == pin(prior),
              'exact candidate/parent chain differs at ' + name)
        check(plan['phase'] == 'ui' and not plan.get('paired_payload_uploaded'),
              'roundtrip must retain installed Launcher and payload')
        check(result['summary']['machine_resets'] == (1 if name == 'continue' else 0),
              'unexpected reset count at ' + name)
        chain.append(dict(name=name, result=pin(path), plan=result['plan'],
                          snapshot=result['paired_state']['snapshot'], NAND=result['paired_state']['NAND'],
                          actual_model_resets=result['summary']['machine_resets'],
                          PRG_dispatch_PC_trace_observed=result['ordinary_PRG_dispatch_observed']))
        results[name] = result
        prior = path
    prepared = json.loads(a.prepared.read_text())
    boot = json.loads(a.boot.read_text())
    check(prepared['result'] == chain[0]['result'] and
          prepared['actual_native_module_and_resident_RX_verified'] and
          prepared['actual_inner_detach_observed'] and prepared['actual_outer_shutdown_observed'],
          'native shutdown proof differs')
    check(boot['prepared'] == pin(a.prepared) and boot['result'] == chain[1]['result'] and
          boot['actual_native_restart_observed'] and boot['watchdog_timeout_observed'] and
          boot['actual_machine_resets'] == 1 and boot['stock31_code_observed'] and
          not boot['host_Reset_requested'], 'native watchdog/stock31 proof differs')
    pools = json.loads(a.relaunch_pools.read_text())
    check(pools['passed'] and pools['sources_unchanged'] and
          pools['inputs'][0] == chain[4]['result'] and pools['inputs'][1] == build and
          pools['actual_private_PTEs_verified'] == 383,
          'native relaunch RAM witness differs')
    relaunched_save = json.loads(a.relaunch_save.read_text())
    check(relaunched_save['result'] == chain[4]['result'] and
          relaunched_save['module'] == candidate['features']['native_save'] and
          relaunched_save['actual_module_RX_and_hooks_verified'] and
          not relaunched_save['receipt']['busy'] and not relaunched_save['receipt']['faulted'],
          'restarted save-module identity or state differs')
    docs = []
    before_exports = {x['remote']: x for x in before['native_document_exports']}
    after = results['export-documents']
    after_exports = {x['remote']: x for x in after['native_document_exports']}
    check(set(before_exports) == set(after_exports) == {'/si34copy.tns', '/si34native.tns'},
          'exact two saved documents required')
    check(before['USB_all_actions_complete'] and after['USB_all_actions_complete'], 'unfinished USB')
    for remote in sorted(before_exports):
        old, new = before_exports[remote], after_exports[remote]
        check(all(x['accepted'] and x['native_USB_completed'] and
                  x['native_USB_action']['finished'] and x['native_USB_action']['progress'] == 100
                  for x in (old, new)), 'native USB export incomplete')
        p, q = checked_pin(old['actual']), checked_pin(new['actual'])
        check(p.read_bytes() == q.read_bytes(), 'confirmed saved file changed: ' + remote)
        docs.append(dict(remote=remote, before=old['actual'], after=new['actual'],
                         all_bytes_identical=True, native_USB_before_and_after=True))
    frames = [a.runs_root / n / 'segment' / frame for n, frame in
              (('prepare', 'frame-002.ppm'), ('continue', 'final.ppm'),
               ('select-launcher', 'final.ppm'), ('relaunch', 'final.ppm'))]
    report = dict(schema='si34-ordinary-saved-document-return/1',
        candidate=pin(a.candidate), source_commit=candidate['source_commit'],
        runtime=candidate['runtime_image'], payload=candidate['payload'], launcher=candidate['launcher'],
        before_result=pin(a.before_result), prior_completed_save=pin(a.save_receipt),
        shutdown=pin(a.prepared), native_watchdog_boot=pin(a.boot),
        actual_relaunch_memory=pin(a.relaunch_pools), actual_relaunch_save=pin(a.relaunch_save),
        chain=chain, documents=docs,
        visual_review=dict(reviewed=True, frames=[pin(p) for p in frames],
            observations=['native Return confirmation', 'stock31 Chinese Home',
                          'si34-live-v2 selected in stock file browser', 'restarted CM24 English Home']),
        same_candidate_for_whole_cycle=True, ordinary_Launcher_UI_without_reupload=True,
        explicit_PRG_dispatch_PC_trace=False, new_and_overwritten_saved_files_persisted=True,
        complete_saved_document_roundtrip_observed=True, completed_cycle_count=1,
        repeated_cycles_qualified=False, later_memory_or_temp_owner_candidate_qualified=False,
        whole_system_acceptance=False, crash_consistency_qualified=False,
        Ndless_installation_proven=False, physical_execution=False,
        inputs_unchanged=True, guest_executed_by_reporter=False, tool=pin(__file__))
    with a.output.open('x') as f:
        json.dump(report, f, indent=2)
        f.write('\n')
    print(json.dumps(dict(report=pin(a.output), cycle_count=1, documents=len(docs),
                          exact_file_bytes=True, whole_system_acceptance=False)))


if __name__ == '__main__':
    main()
