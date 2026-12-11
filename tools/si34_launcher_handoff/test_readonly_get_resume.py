#!/usr/bin/env python3
"""Negative admission controls for the narrow clean unfinished-GET branch."""
import argparse
import copy
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from readonly_get_resume import admit,check_parent
from si34_launcher_manifest import check,read_json,pinned,file_pin


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();r=read_json(a.parent);inv=read_json(pinned(r['invocation'],1024*1024));proof=admit(a.parent)
    cases=['actual-completed-snapshot-and-media-overlay-byte-comparison']
    def reject(name,edit):
        rr=copy.deepcopy(r);ii=copy.deepcopy(inv);edit(rr,ii)
        try:check_parent(rr,ii)
        except (ValueError,TypeError,KeyError):cases.append(name)
        else:raise ValueError('unsafe recovery admitted: '+name)
    for name,field,value in [('nonzero-process','returncode',1),('forced-stop','forced_stop','wall'),
        ('originally-accepted','model_segment_accepted',True),('dirty-stop','clean_model_segment',False),
        ('input-changed','source_inputs_unchanged',False),('media-changed','child_unchanged_during_guest',False),
        ('incomplete-audit','NAND_audit_complete',False),('unmatched-write-intent','NAND_intent_commit_order_valid',False)]:
        reject(name,lambda rr,ii,field=field,value=value:rr.update({field:value}))
    reject('native-fault',lambda rr,ii:rr['summary']['fault_state'].update(data_status=1))
    reject('unmodeled-access',lambda rr,ii:rr['summary'].update(unsupported_accesses=1))
    reject('other-pending-action',lambda rr,ii:rr['summary']['usb_host'].update(pending_actions=2))
    reject('USB-error',lambda rr,ii:rr['summary']['usb_actions'][0].update(progress=-1))
    reject('USB-finished',lambda rr,ii:rr['summary']['usb_actions'][0].update(finished=True))
    reject('SEND-action',lambda rr,ii:rr['summary']['usb_actions'][0].update(kind='put-file'))
    reject('SEND-argv',lambda rr,ii:ii['argv'].extend(['--send-file','local.tns','/remote.tns']))
    reject('different-remote',lambda rr,ii:rr['summary']['usb_actions'][0].update(remote='/different.tns'))
    reject('unbound-media',lambda rr,ii:rr['materialized_media']['after'].update(sha256='0'*64))
    report=dict(schema='si34-unfinished-readonly-GET-admission-tests/1',passed=True,cases=cases,
        actual_admission=proof,tool=file_pin(Path(__file__)),new_guest_execution=False,
        original_failed_action_promoted=False,physical_hardware=False)
    with a.output.open('x')as stream:stream.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=file_pin(a.output),passed=True,cases=len(cases))))


if __name__=='__main__':main()
