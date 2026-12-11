#!/usr/bin/env python3
"""Bounded original-CM24 lock/dispatch evidence, including unresolved edges."""
import argparse
import hashlib
import json
from pathlib import Path
from verify_si2_runtime_state import pin
from verify_si34_native_heap_probe import RAW_SHA,BASE

RANGES={
 'preemption':(0x103a84a0,0x103a853c),'current_task':(0x10429b58,0x10429b88),
 'suspend_context':(0x103a7e4c,0x103a7e84),'semaphore_checked_obtain':(0x10a4d5d4,0x10a4d634),
 'semaphore_obtain':(0x103a7aac,0x103a7b78),'semaphore_release':(0x103a7964,0x103a79d8),
 'kernel_protect_unprotect':(0x1042c188,0x1042c250),
 'REL_list_obtain':(0x104e9240,0x104e9264),'REL_list_release':(0x104e9268,0x104e928c),
 'REL_lookup_and_lock':(0x104e9400,0x104e947c),
 'REL_drive_obtain':(0x104e94ac,0x104e95b0),'REL_drive_release':(0x104e95bc,0x104e96a4),
 'REL_owner_enter':(0x104e96ac,0x104e9744),'REL_owner_leave':(0x104e9744,0x104e97e0),
 'REL_mutex_obtain':(0x104e8eb0,0x104e8f10),'REL_mutex_release':(0x104e90d8,0x104e9138),
 'REL_table_obtain':(0x104d03b0,0x104d03f4),'REL_table_release':(0x104d03f4,0x104d0438),
 'REL_table_get':(0x104d0994,0x104d0a44),'REL_open_count':(0x104d0630,0x104d0720),
 'REL_resolve_file_and_lock_drive':(0x104cfe8c,0x104cff74),
 'REL_record_owner_assignment':(0x104d077c,0x104d07e0),
 'REL_record_index_assignment':(0x104d02bc,0x104d02e0),
 'REL_record_open_mode_assignment':(0x104cd98c,0x104cd99c),
 'NU_seek':(0x10496e48,0x10496e98),'NU_write':(0x10496e9c,0x10496eec),
 'NU_read':(0x10496ef0,0x10496f40),'NU_rename':(0x10496f44,0x10496f88),
 'NU_delete':(0x10496f8c,0x10496fc8),'NU_close':(0x10496fcc,0x10497020),
 'NU_open':(0x10497024,0x104970a8),'VFS_user_context':(0x104995f4,0x1049966c),
 'VFS_lock_adapters':(0x1049aed8,0x1049af00),
}

def main():
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();before=pin(a.raw)
    if before['sha256']!=RAW_SHA:raise ValueError('requires pinned CM24 raw')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);raw=a.raw.read_bytes();md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
    ranges={};lines=[]
    for name,(lo,hi) in RANGES.items():
        data=raw[lo-BASE:hi-BASE];rows=list(md.disasm(data,lo));text=[];branches=[]
        for r in rows:
            text.append(f'{r.address:08x}: {r.mnemonic} {r.op_str}')
            if r.mnemonic in ('bl','b','blx') and r.op_str.startswith('#0x'):
                branches.append(dict(site=hex(r.address),target=r.op_str[1:],kind=r.mnemonic))
        ranges[name]=dict(start=hex(lo),end=hex(hi),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),
                          decoded_instruction_bytes=sum(r.size for r in rows),direct_branches=branches)
        lines.extend([name,*text,''])
    (out/'original-functions.asm.txt').write_text('\n'.join(lines))
    report=dict(schema='si34-namespace-static-lock-evidence/1',raw=before,ranges=ranges,
        established_edges=[
          'REL_table_get releases the handle-table mutex before returning a handle pointer',
          'REL_resolve_file_and_lock_drive next calls REL_lookup_and_lock',
          'REL_lookup_and_lock holds list while calling drive_obtain and releases list only afterwards',
          'drive_obtain acquires drive mutex then REL serial mutex unless current owner-depth matches',
          'drive_release skips real mutexes for matching owner-depth; otherwise releases serial then drive',
          'owner_enter/leave only track native current task and depth; they do not acquire any mutex',
          'current_task checks TASK magic but does not inspect CPSR',
          'checked REL semaphore waits reject non-TASK/HISR context; raw VFS semaphore adapter does not',
          'NU_open/read/write/seek/rename/delete/close enter VFS_user_context before driver dispatch',
          'VFS_user_context releases semaphore6 before normal return; it is not an IRQ guard',
        ],
        unresolved_closure=[
          'All IRQ handlers that can run while current still names the interrupted TASK',
          'Every explicit suspend/yield or callback in file serialization, REL, FFX, and lower physical service',
          'USB/other tasks retaining a higher-level lock while waiting for list/drive',
          'Logger pause acknowledgement, queue drain, and verified restore protocol in the complete model',
          'Direct driver calls that bypass NU entry points and indirect function-table targets',
        ],
        inferred_deadlock_condition='If the GUI holds drive and yields, another task can acquire list and block on drive; a subsequent GUI lookup then needs that list. Task preemption disable alone does not exclude this interleaving.',
        full_static_call_graph_closed=False,whole_OS_namespace_qualification=False,
        source_unchanged=pin(a.raw)==before,tool=pin(__file__))
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(function_slices=len(ranges),full_static_call_graph_closed=False,output=str(out))))

if __name__=='__main__':main()
