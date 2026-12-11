#!/usr/bin/env python3
"""Compare every outer native file after each actual cut/ordinary reopen.

PNSC is expected to change because the Save and recovery boot perform real
transactions. Report its complete native-read hash separately; require every
other path, attribute, length and file hash to remain unchanged. This is not
an assertion that all inner document edits survived an unacknowledged Save.
"""
import argparse
import json
from pathlib import Path

from report_si34_return_inventory import diff
from si34_reset_integrated_baseline import source_record
from si34_reset_inventory_compare import inventory, CONTAINER
from si34_reset_run import pin
from validate_si34_usb_cable_model import check, exact


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('baseline','before','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--case',action='append',nargs=3,required=True,metavar=('NAME','REOPEN','INVENTORY'))
    a=p.parse_args();baseline=json.loads(a.baseline.read_text())
    check(baseline['passed'] and baseline['source_inputs_unchanged'],'fresh passive baseline required')
    exact(baseline['plan']);bp=json.loads(Path(baseline['plan']['path']).read_text());transition=bp['transition']
    check(source_record(Path(transition['accepted_source_root']),Path(transition['fresh_build']['path']).parent)==transition,
          'fresh model changed')
    before,br=inventory(a.before,bp['inputs']['NAND'],transition['to_model'])
    original_container=next(x for x in before if x['path']==CONTAINER)
    cases=[]
    for name,reopen_path,inventory_path in a.case:
        path=Path(reopen_path);reopen=json.loads(path.read_text())
        check(reopen['schema']=='si34-reset-ordinary-strict-reopen-observation/1' and reopen['passed'] and
              reopen['strict_reopen_completed'] and reopen['actual_legacy_open_calls']==0 and
              reopen['startup_completed_and_lease_released'] and not reopen['physical_hardware'],
              'strict normal-UI reopen not completed')
        exact(reopen['run']);run=json.loads(Path(reopen['run']['path']).read_text())
        after,ar=inventory(Path(inventory_path),run['final_pair']['NAND'],transition['to_model'])
        all_changes=diff(before,after)
        unrelated=diff([x for x in before if x['path']!=CONTAINER],[x for x in after if x['path']!=CONTAINER])
        containers=[x for x in after if x['path']==CONTAINER]
        check(len(containers)==1 and containers[0]['bytes']==original_container['bytes'],
              'container missing, duplicated or resized')
        cases.append(dict(name=name,reopen=pin(path),native_inventory=ar,
            recovered=reopen['recovered'],all_entry_differences=all_changes,
            unrelated_outer_differences=unrelated,all_unrelated_outer_entries_and_contents_equal=not any(unrelated.values()),
            complete_container_before=original_container,complete_container_after=containers[0],
            complete_container_equal=original_container==containers[0],
            container_change_expected_from_real_Save_and_recovery_transactions=True,
            inner_document_or_Save_intent_recovery_claimed=False))
    report=dict(schema='si34-reset-cut-native-file-comparison/1',baseline=pin(a.baseline),before=br,cases=cases,
        selected_strict_reopen_and_outer_preservation_cases_passed=all(x['all_unrelated_outer_entries_and_contents_equal']for x in cases),
        each_distinct_after_media_read_independently=True,whole_system_acceptance=False,
        all_reset_actions_or_transaction_boundaries_tested=False,physical_hardware=False,runner=pin(__file__))
    with a.output.open('x')as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),passed=report['selected_strict_reopen_and_outer_preservation_cases_passed'],
        cases=[dict(name=x['name'],entries=x['native_inventory']['entries'],files=x['native_inventory']['files'],
                    unrelated_equal=x['all_unrelated_outer_entries_and_contents_equal'],container=x['complete_container_after'])for x in cases])))


if __name__=='__main__':main()
