"""Explicitly resume a clean paired endpoint whose only USB action was unfinished GET."""
import gzip
import json
from pathlib import Path
import struct
from si34_launcher_manifest import check,pinned,file_pin,read_json
from live_model_profile import cp15_coverage,AUDIT_MODEL_SHA


def check_parent(parent,invocation):
    check(parent['schema']=='si34-live-launcher-model-result/2' and
        parent['model_segment_accepted'] is False and parent['returncode']==0 and
        parent['forced_stop'] is None and parent['clean_model_segment'] is True and
        parent['source_inputs_unchanged'] is True and parent['child_unchanged_during_guest'] is True and
        parent['NAND_audit_complete'] is True and parent['NAND_intent_commit_order_valid'] is True,
        'only a completed clean model segment with an explicitly failed USB result')
    summary=parent['summary'];actions=summary['usb_actions'];argv=invocation['argv']
    check(summary['stop_reason']=='guest-time-limit' and summary['unsupported_accesses']==0 and
        summary['halted_exception']==-1 and
        all(summary['fault_state'][k]==0 for k in ('address','data_status','instruction_status')),
        'failed CPU/device execution cannot be resumed by this branch')
    check(summary['usb_actions_started'] is True and len(actions)==1 and
        actions[0]['kind']=='get-file' and actions[0]['finished'] is False and actions[0]['progress']==-2 and
        summary['usb_host']['pending_actions']==1 and summary['usb_host']['sending'] is False and
        summary['usb_host_packet_queue']==0,'only one not-started read-only GET is admitted')
    check(argv.count('--get-file')==1 and all(flag not in argv for flag in
        ('--send-file','--send-os','--new-dir','--delete','--usb-list')),
        'unfinished SEND or other host action cannot inherit this endpoint')
    index=argv.index('--get-file')
    check(argv[index+1]==actions[0]['remote'],'recorded USB action direction/path differs')
    check(invocation['inputs']['model']['sha256']==AUDIT_MODEL_SHA and
        summary['usb_protocol']=='navnet' and '--usb-protocol'not in argv,
        'this explicit recovery is only the documented old-protocol GET attempt')
    materialized=parent['materialized_media']
    check(materialized['applied_only_after_guest_terminated'] is True and
        materialized['after']==parent['paired_state']['NAND'],'completed media pairing missing')
    return actions[0]['remote']


def check_overlay(snapshot,media):
    def exact(stream,n):
        data=stream.read(n);check(len(data)==n,'truncated snapshot');return data
    with gzip.open(snapshot,'rb')as stream,media.open('rb')as raw:
        header=exact(stream,1064)
        check(struct.unpack_from('<II',header)==(0xcafebee0,0x504e0106),'snapshot version')
        nand=exact(stream,4232)
        check((struct.unpack_from('<H',nand,2)[0],nand[4],struct.unpack_from('<I',nand,8)[0])==
            (2112,6,65536),'snapshot NAND geometry')
        flags=nand[49:49+2048]
        check(set(flags)<={0,1}and not any(flags[1024:]),'snapshot overlay flags')
        extension=struct.unpack('<4I',exact(stream,16))
        check(extension[:2]==(0x31434e50,1)and extension[2]<=5 and extension[3]==0,'NAND extension')
        count=0
        for block in range(1024):
            if flags[block]:
                data=exact(stream,135168);raw.seek(block*135168)
                check(exact(raw,135168)==data,'snapshot overlay differs from actual paired raw block')
                count+=1
        tail=0
        for chunk in iter(lambda:stream.read(65536),b''):
            tail+=len(chunk);check(tail<=160*1024*1024,'snapshot tail bound')
    return dict(overlay_blocks=count,all_overlay_bytes_equal_paired_media=True,gzip_trailer_verified=True)


def admit(parent_path):
    parent=read_json(parent_path);invocation=read_json(pinned(parent['invocation'],1024*1024))
    remote=check_parent(parent,invocation)
    check(invocation['plan']==parent['plan'],'failed invocation/plan mismatch')
    original_plan=read_json(pinned(parent['plan'],1024*1024))
    check(original_plan['argv']==invocation['argv'],'failed invocation argv differs')
    source_directory=parent_path.parent/'executed-source'
    source_receipt=source_directory/'SOURCES.json';sources=read_json(source_receipt)
    required={'runner':invocation['runner'],'planner':original_plan['planner'],
        'document-helper':original_plan['document_export_helper']}
    check(sources==required,'failed executed source receipt differs')
    for expected in required.values():
        actual=file_pin(source_directory/Path(expected['path']).name)
        check(all(actual[k]==expected[k]for k in ('bytes','sha256')),'failed executed source bytes lost')
    audit_path=parent_path.parent/'nand.jsonl.gz'
    events=[json.loads(line)for line in gzip.open(audit_path,'rt')]
    check(cp15_coverage(events)['passed'] is True,'failed parent has incomplete audit')
    snapshot=pinned(parent['paired_state']['snapshot'],32*1024*1024)
    media=pinned(parent['paired_state']['NAND'],138412032)
    pinned(parent['materialized_media']['delta'],138412032+65536)
    overlay=check_overlay(snapshot,media)
    check(file_pin(snapshot)==parent['paired_state']['snapshot'] and
        file_pin(media)==parent['paired_state']['NAND'],'pair changed during check')
    return dict(schema='si34-explicit-unfinished-readonly-GET-resume/1',
        reason='First OS6.4 GET used the retained host NavNet default; the next ordinary attempt explicitly uses supported NNSE.',
        failed_parent=file_pin(parent_path),failed_invocation=parent['invocation'],failed_plan=parent['plan'],
        failed_audit=file_pin(audit_path),original_result_accepted=False,original_progress=-2,
        failed_executed_source_receipt=file_pin(source_receipt),
        unfinished_remote=remote,paired_state=parent['paired_state'],NAND_overlay_check=overlay,
        no_unfinished_SEND_or_write_action=True,prior_failure_promoted_to_pass=False,
        CPU_RAM_PC_ready_flags_modified=False,validator=file_pin(Path(__file__)))
