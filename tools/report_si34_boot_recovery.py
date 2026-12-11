#!/usr/bin/env python3
"""Read actual startup-recovery state from a pinned ordinary model endpoint.

The layout comes from the ARM compiler and exact module's frozen headers.
No native calls, filesystem writes, guest mutation, or replay occur here.
"""
import argparse,io,json,struct,subprocess,sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from si34_cm24_return import BASE,pin,check
from build_si34_boot_recovery import load_module
sys.path.insert(0,str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram

SCALARS={
 '':'magic stage active task original_init_calls original_init_status result lease_status release_status ready_bits_before documents_initialized logger_backing_before expected_lower lower_calls foreign_lower_calls lower_status last_nu_status last_recovery_status native_cursor_active cursor_first_calls cursor_next_calls cursor_close_calls lower_expected_sequence completed terminal_irq_masks terminal_preemption_before'.split(),
 'lease':'active task old_preemption old_if mount drive volume table list_mutex serial_mutex drive_mutex table_mutex handle drive_acquired owner_entered list_acquired preemption_changed open_files release_fault stage native_status result readonly_entry readonly_owner observed_readonly_entries log_entry log_owner log_backing_file paused_events paused_task_state teardown_transferred'.split(),
 'sync':'task mount drive volume handle lock_status list_lock drive_lock list_release commit_status drive_release vfs_release result commit_called release_fault'.split(),
 'files':'api durable_sync sync_owner faulted open_descriptors opened closed last_native_status last_errno'.split(),
 'walk':'directories entries scans closed recovered absent orphans depth max_depth iterator_open finished result callback_status'.split()}
SIGNED={'original_init_status','result','lease_status','release_status','lower_status','last_nu_status','last_recovery_status','terminal_preemption_before','native_status','lock_status','list_lock','drive_lock','list_release','commit_status','drive_release','vfs_release','last_native_status','last_errno','callback_status'}
ARRAYS=['files.directory','walk.path','walk.after','walk.best','walk.lengths','walk.entry.name','pattern','journal','dstat']

def arm_layout(module,out):
    out.mkdir(parents=True,exist_ok=False)
    headers={Path(x['path']).name:Path(x['path']) for x in module['sources']}
    compiler=module['compiler'];check(pin(compiler['path'])==compiler,'layout compiler differs')
    fields=[(group+'.'if group else '')+name for group,names in SCALARS.items()for name in names]+ARRAYS
    rows=['sizeof(struct pnbr_cm24_receipt)']
    for name in fields:
        rows+=['offsetof(struct pnbr_cm24_receipt,'+name+')','sizeof(((struct pnbr_cm24_receipt*)0)->'+name+')']
    src=out/'layout.c';obj=out/'layout.o'
    src.write_text('#include <stddef.h>\n#include "cm24_boot_recover.h"\nconst unsigned int pnbr_layout[] = {\n'+',\n'.join(rows)+'\n};\n')
    cmd=[compiler['path'],'-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-pic','-fno-pie',
         '-I'+str(headers['cm24_boot_recover.h'].parent),'-I'+str(headers['cm24_fs_sync.h'].parent),
         '-c',str(src),'-o',str(obj)]
    r=subprocess.run(cmd,capture_output=True);(out/'compiler.stdout').write_bytes(r.stdout);(out/'compiler.stderr').write_bytes(r.stderr);r.check_returncode()
    elf=ELFFile(io.BytesIO(obj.read_bytes()));check(elf['e_machine']=='EM_ARM' and elf.little_endian and elf.elfclass==32,'layout object ABI')
    symbols=[s for s in elf.get_section_by_name('.symtab').iter_symbols()if s.name=='pnbr_layout'];check(len(symbols)==1,'layout symbol')
    symbol=symbols[0];sec=elf.get_section(symbol['st_shndx']);raw=sec.data()[symbol['st_value']:symbol['st_value']+symbol['st_size']]
    check(len(raw)==4*(1+2*len(fields)),'layout object length');words=struct.unpack('<'+'I'*(len(raw)//4),raw)
    layout=dict(size=words[0],fields={name:dict(offset=words[1+2*i],bytes=words[2+2*i])for i,name in enumerate(fields)},compiler=compiler,command=cmd,source=pin(src),object=pin(obj))
    for x in layout['fields'].values():check(0<=x['offset']<x['offset']+x['bytes']<=layout['size'],'layout field bounds')
    (out/'LAYOUT.json').write_text(json.dumps(layout,indent=2)+'\n');return layout

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('run','build','module','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--layout-output',type=Path,required=True,
                   help='new workspace directory accessible to the pinned ARM compiler')
    a=p.parse_args();check(not a.output.exists(),'new output required');a.output.parent.mkdir(parents=True,exist_ok=True)
    run=json.loads(a.run.read_text());build=json.loads(a.build.read_text());plan_pin=run['plan']
    check(pin(plan_pin['path'])==plan_pin,'run plan differs');plan=json.loads(Path(plan_pin['path']).read_text())
    check(plan['build']==pin(a.build),'ordinary build differs')
    check(pin(build['runtime']['path'])==build['runtime'],'runtime metadata differs');runtime=json.loads(Path(build['runtime']['path']).read_text())
    rows=[x for x in runtime['native_modules']if x['id']=='native-boot-recovery-cm24-v1'];check(len(rows)==1 and rows[0]['manifest']==pin(a.module),'module candidate binding')
    module,blob,symbols=load_module(a.module)
    # A stopped diagnostic endpoint may be unqualified. It still needs its exact
    # recorded output snapshot; do not create a qualified pair for failed runs.
    pair=run.get('paired_state');check(pair is not None,'exact recorded paired endpoint required')
    snapshot=pair['snapshot'];check(pin(snapshot['path'])==snapshot,'snapshot identity differs')
    inputs=[pin(x)for x in (a.run,a.build,a.module,Path(snapshot['path']))]
    ram,serialized_layout=read_ram(snapshot['path'],run['summary'])
    layout=arm_layout(module,a.layout_output)
    elf=ELFFile(io.BytesIO(Path(module['elf']['path']).read_bytes()))
    objects=[s for s in elf.get_section_by_name('.symtab').iter_symbols()if s.name=='pnbr_cm24']
    check(len(objects)==1 and objects[0]['st_size']==layout['size'] and objects[0]['st_value']==symbols['pnbr_cm24'],'receipt ARM object size/address')
    start=module['module_start'];addr=symbols['pnbr_cm24'];size=layout['size'];off=addr-BASE
    check(start<=addr<addr+size<=start+len(blob),'receipt fits module')
    actual=bytearray(ram[start-BASE:start-BASE+len(blob)])
    actual[addr-start:addr-start+size]=blob[addr-start:addr-start+size]
    check(bytes(actual)==blob,'startup code/constant bytes differ outside exact declared receipt')
    for h in module['patches']:
        check(ram[h['address']-BASE:h['address']-BASE+len(bytes.fromhex(h['after']))]==bytes.fromhex(h['after']),'startup native hook differs')
    decoded={}
    for group,names in SCALARS.items():
        dst=decoded.setdefault(group,{})if group else decoded
        for name in names:
            field=layout['fields'][(group+'.'if group else '')+name];check(field['bytes']==4,'ARM scalar width')
            dst[name]=struct.unpack_from('<i'if name in SIGNED else '<I',ram,off+field['offset'])[0]
    arrays={}
    for name in ARRAYS:
        f=layout['fields'][name];data=ram[off+f['offset']:off+f['offset']+f['bytes']]
        if name=='walk.lengths':arrays[name]=list(struct.unpack('<128H',data))
        elif name=='dstat':arrays[name]=list(struct.unpack('<77I',data))
        else:arrays[name]=dict(raw_hex=data.hex(),text_utf8=data.split(b'\0')[0].decode('utf-8',errors='replace'))
    completed=(decoded['magic']==0x52424e50 and decoded['stage']==5 and decoded['completed']==1 and
        decoded['result']==0 and decoded['lease_status']==0 and decoded['release_status']==0 and
        decoded['original_init_calls']==1 and decoded['original_init_status']==0 and
        not decoded['active'] and not decoded['native_cursor_active'] and not decoded['files']['open_descriptors'] and
        not decoded['files']['faulted'] and not decoded['lease']['active'] and not decoded['lease']['release_fault'] and
        decoded['lease']['stage']==5 and not decoded['lease']['preemption_changed'] and
        not decoded['lease']['drive_acquired'] and not decoded['lease']['owner_entered'] and not decoded['lease']['list_acquired'] and
        decoded['walk']['finished']==1 and decoded['walk']['result']==0 and not decoded['walk']['iterator_open'])
    check(inputs==[pin(x['path'])for x in inputs],'read-only inputs changed')
    report=dict(schema='si34-native-startup-recovery-observation/1',run=pin(a.run),build=pin(a.build),module=pin(a.module),snapshot=snapshot,
        original_model_segment_accepted=run.get('model_segment_accepted'),serialized_layout=serialized_layout,ARM_layout=layout,
        module_code_and_hooks_equal=True,mutable_bytes=layout['size'],receipt=decoded,arrays=arrays,
        startup_scan_completed_and_lease_released=completed,terminal_failure=decoded['stage']==0xff,
        recovery_failure_recorded=decoded['result']<0,
        stopped_before_terminal_entry=(run['summary']['pc']==symbols['pnbr_cm24_terminal'] and
            run.get('native_observation_stop_before_pc')==symbols['pnbr_cm24_terminal']),
        filesystem_ready_at_endpoint=bool(struct.unpack_from('<I',ram,0x11458c18-BASE)[0]&2),
        original_ready_before_scan=bool(decoded['ready_bits_before']&2),native_error_UI_implemented=False,
        recovered_journal_count=decoded['walk']['recovered'],real_interrupted_save_recovery_inferred=False,
        new_guest_execution=False,guest_memory_modified=False,whole_system_qualified=False,tool=pin(__file__))
    a.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),completed=completed,terminal_failure=report['terminal_failure'],stage=decoded['stage'],result=decoded['result'],directories=decoded['walk']['directories'],entries=decoded['walk']['entries'])))

if __name__=='__main__':main()
