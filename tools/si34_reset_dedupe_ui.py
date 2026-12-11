#!/usr/bin/env python3
"""Deduplicate a completed read-only reset-UI media copy by exact host hardlink.

Only a clean run with zero native NAND mutations and byte-identical input and
output qualifies. Both paths remain present and read-only. Later UI execution
still creates a fresh independent COW input copy; no guest state is changed.
"""
import argparse
import json
import os
from pathlib import Path

from si34_reset_run import pin
from validate_si34_usb_cable_model import check, exact


def inode_record(path):
    s=path.stat()
    return dict(path=str(path),device=s.st_dev,inode=s.st_ino,links=s.st_nlink,
        mode=oct(s.st_mode&0o777),bytes=s.st_size)


def no_active_writers(paths):
    """Refuse deduplication if either inode has a writable live process fd."""
    identities={(p.stat().st_dev,p.stat().st_ino)for p in paths}
    examined=0
    for process in Path('/proc').iterdir():
        if not process.name.isdigit():continue
        try:fds=list((process/'fd').iterdir())
        except FileNotFoundError:continue
        for fd in fds:
            try:
                stat=fd.stat()
                if(stat.st_dev,stat.st_ino)not in identities:continue
                info=(process/'fdinfo'/fd.name).read_text()
                flags=int(next(x.split()[1]for x in info.splitlines()if x.startswith('flags:')),8)
                check(flags&os.O_ACCMODE==os.O_RDONLY,'active writable media descriptor: '+str(fd))
                examined+=1
            except FileNotFoundError:continue
    return dict(matching_open_descriptors=examined,writable_descriptors=0,
        inspected='/proc/*/fd and /proc/*/fdinfo',unreadable_processes_ignored=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();check(not a.output.exists(),'new receipt required')
    r=json.loads(a.run.read_text());check(r['schema']=='si34-reset-recovery-UI/1' and
        r['clean_test_segment'] and r['source_inputs_unchanged'] and r['NAND']['NAND_mutation_intents']==0 and
        r['NAND']['NAND_mutation_completions']==0 and r['NAND']['NAND_audit_complete'] and
        r['NAND']['NAND_delta_complete'] and not r['physical_hardware'],'only clean zero-mutation reset UI')
    exact(r['request']);request=json.loads(Path(r['request']['path']).read_text())
    source=request['input_pair']['NAND'];target=r['final_pair']['NAND'];exact(source);exact(target)
    left,right=Path(source['path']),Path(target['path'])
    check(all(source[k]==target[k]for k in ('bytes','sha256'))and target['bytes']==138412032,
          'UI media changed; preserve it independently')
    check(right.parent==a.run.parent and right.name=='media.child.raw' and
          not left.is_symlink() and not right.is_symlink(),'unexpected owned media path')
    ls,rs=left.stat(),right.stat()
    check(not(ls.st_mode&0o222)and not(rs.st_mode&0o222),'media must already be read-only')
    check(ls.st_dev==rs.st_dev and ls.st_ino!=rs.st_ino,'requires separate same-filesystem original copies')
    original_inodes=[inode_record(x)for x in(left,right)]
    writer_check_before=no_active_writers((left,right))
    with left.open('rb')as x,right.open('rb')as y:
        while True:
            a_bytes,b_bytes=x.read(65536),y.read(65536)
            check(a_bytes==b_bytes,'full raw byte comparison failed')
            if not a_bytes:break
    temporary=right.with_name(right.name+'.dedupe-link')
    check(not temporary.exists(),'temporary hardlink already exists')
    os.link(left,temporary);os.replace(temporary,right)
    exact(source);exact(target)
    check(left.stat().st_ino==right.stat().st_ino,'hardlink did not preserve the exact media')
    writer_check_after=no_active_writers((left,right))
    report=dict(schema='si34-verified-reset-UI-readonly-deduplication/1',run=pin(a.run),request=r['request'],
        source=source,target=target,all_138412032_bytes_compared=True,zero_guest_NAND_mutations=True,
        source_and_target_paths_retained=True,both_readonly=True,
        separate_original_inodes_during_guest_execution=True,hardlinked_only_after_completed_result=True,
        inode_relationship_before=original_inodes,inode_relationship_after=[inode_record(x)for x in(left,right)],
        live_writer_check_before=writer_check_before,live_writer_check_after=writer_check_after,
        future_UI_execution_requires_new_independent_child=True,
        reclaimed_complete_media_copy_bytes=target['bytes'],guest_snapshot_and_result_unchanged=True,
        physical_hardware=False,tool=pin(__file__))
    with a.output.open('x')as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(receipt=pin(a.output),reclaimed_bytes=target['bytes'])))


if __name__=='__main__':main()
