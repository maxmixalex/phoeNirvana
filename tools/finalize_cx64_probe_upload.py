#!/usr/bin/env python3
"""Prepare or explicitly materialize the separately verified ended CX upload.

Preparation never copies media or runs a guest. Finalization owns one new file,
keeps the old false RESULT and old base unchanged, and never rewrites a snapshot.
"""
import argparse,json,time
from pathlib import Path
from cx64_frozen_probe import c,media,cold,old_runner,verify_frozen
import cx64_upload_finalization as f


def finalize(path,q):
    out=Path(q['future_output']);created=False;checks=[];start=time.monotonic()
    failure=dict(schema='cx64-upload-finalization-failure/1',request=c.pin(path),
                 status='NOT_FINALIZED',independently_verified_state=None,new_guest_executed=False,
                 original_failed_RESULT_unchanged=True)
    try:
        f.validate_request(q);c.pinned(failure['request'])
        c.require(not out.exists(),'independent finalization output already exists')
        checks.append(cold.check_space(out.parent,c.LIMITS['initial_free_bytes'],'1400 MiB initial'))
        out.mkdir(mode=0o700);created=True;target=out/'media.finalized.raw';state=q['proof']['state']
        before=old_runner.copy_media(state['original_unmaterialized_base'],target)
        checks.append(cold.check_space(out,c.LIMITS['before_guest_free_bytes'],'1200 MiB after copy'))
        f.validate_request(q);c.pinned(failure['request'])
        delta=q['proof']['independent_observation']['full_media_delta']
        c.require(media.delta_identity(target,state['delta']['path'])==delta,'independent copied base/delta differs')
        cold.write_new(out/'MATERIALIZATION-INTENT.json',dict(schema='cx64-independent-upload-materialization-intent/1',
            request=failure['request'],original_failed_result=q['proof']['inputs']['original_result'],
            original_base=state['original_unmaterialized_base'],owned_copy_before=before,delta=state['delta'],
            expected_final_sha256=state['target_sha256'],source_pins=f.source_pins(),
            new_guest_executed=False,guest_NAND_commands_added=0,snapshot_header_rewritten=False))
        checks.append(cold.check_space(out,c.LIMITS['remaining_free_bytes'],'1050 MiB before materialization'))
        final=media.apply_validated_delta(target,state['delta']['path'],delta)
        f.validate_request(q);c.pinned(failure['request']);c.require(time.monotonic()-start<=330,'330-second host finalization bound')
        checks.append(cold.check_space(out,c.LIMITS['remaining_free_bytes'],'1050 MiB after materialization'))
        receipt=dict(schema='cx64-independent-upload-materialization/1',request=failure['request'],
            intent=c.pin(out/'MATERIALIZATION-INTENT.json'),original_base=state['original_unmaterialized_base'],
            owned_before=before,materialized=final,delta=state['delta'],expected_delta=delta,
            resource_checks=checks,wall_seconds=time.monotonic()-start,source_pins=f.source_pins(),
            new_guest_executed=False,guest_NAND_commands_added=0,old_base_unchanged=True,
            original_RESULT_unchanged=True,snapshot_header_rewritten=False)
        cold.write_new(out/'MATERIALIZATION.json',receipt)
        r=f.record(path,q,out,final);cold.write_new(out/'FINALIZATION.json',r)
        f.validate_record(out/'FINALIZATION.json')
        return dict(status=r['status'],record=c.pin(out/'FINALIZATION.json'),guest_executed=False)
    except (ValueError,OSError,KeyError,TypeError,json.JSONDecodeError,EOFError) as error:
        failure.update(reason=str(error),resource_checks=checks,created_output=created)
        if created:cold.write_new(out/'FAILURE.json',failure)
        return dict(status='NOT_FINALIZED',failure=c.pin(out/'FAILURE.json') if created else None,reason=str(error))


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('prepare')
    for name in ('original-result','postobservation','decoder-tests','output'):a.add_argument('--'+name,type=Path,required=True)
    a=sub.add_parser('finalize');a.add_argument('--request',type=Path,required=True)
    a=p.parse_args()
    if a.command=='prepare':
        q=f.prepare(a.original_result,a.postobservation,a.decoder_tests,a.output)
        out=Path(q['output']);out.mkdir();cold.write_new(out/'REQUEST.json',q)
        print(json.dumps(dict(request=c.pin(out/'REQUEST.json'),new_guest_executed=False,media_created=False)))
    else:
        path=a.request.resolve(strict=True);q=json.loads(path.read_text())
        c.require(path==Path(q['output'])/'REQUEST.json','request path differs')
        f.validate_request(q);print(json.dumps(finalize(path,q)))

if __name__=='__main__':main()
