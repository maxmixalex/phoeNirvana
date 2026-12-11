#!/usr/bin/env python3
"""Prepare ordinary return UI plans and inspect paired shutdown/reset observations.

This tool writes small plans/reports only. It never executes a guest, copies
media, injects CPU/RAM state or requests a host Reset.
"""
import argparse
import gzip
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile
from si34_cm24_outer_return import load_outer, pin, checked_pin, check
from si34_cm24_inner_return import load_inner
from si34_cm24_return import load_module, SITE, LOG_SITE
from si34_cm24_return import RAW_SHA as CM24_SHA
sys.path.insert(0,str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram, Memory, CODE_RANGES, RAW_SHA


def write_new(path,value):
    with Path(path).open('x')as f:f.write(json.dumps(value,indent=2)+'\n')


def save_report(path,report):
    path=Path(path);source=path.with_suffix('.tool.py')
    check(not path.exists() and not source.exists(),'observation output must be new')
    with source.open('xb')as f:f.write(Path(__file__).read_bytes())
    report['tool']=pin(source)
    write_new(path,report)


def fields(mem,address,fmt,names):
    return dict(zip(names.split(),struct.unpack(fmt,mem.physical(address,struct.calcsize(fmt)))))


def trace(result_path):
    path=Path(result_path).parent/'trace.jsonl.gz'
    with gzip.open(path,'rt')as f:events=[json.loads(line)for line in f]
    return path,events


def ordinary(path):
    r=json.loads(Path(path).read_text())
    check(r['model_segment_accepted'] and r['source_inputs_unchanged'] and
          r['guest_registers_or_PC_changed']is False and r['physical_hardware']is False,
          'accepted ordinary paired observation required')
    check(pin(r['paired_state']['snapshot']['path'])==r['paired_state']['snapshot'],'snapshot pin differs')
    check(pin(r['paired_state']['NAND']['path'])==r['paired_state']['NAND'],'paired NAND pin differs')
    plan=json.loads(checked_pin(r['plan']).read_text())
    check(not any(k.startswith('PN_SI34')for k in plan['environment']),'host reset profile not allowed')
    return r,plan


def plans(module_path,out):
    m,_,s=load_outer(module_path)
    _,_,inner=load_inner(m['inner_module']['path'])
    runtime=json.loads(checked_pin(m['bindings']['runtime']).read_text())
    b=m['bindings']['macros']
    with checked_pin(m['bindings']['resident_elf']).open('rb')as f:
        elf=ELFFile(f);rs={x.name:x['st_value']for x in elf.get_section_by_name('.symtab').iter_symbols()}
    out.mkdir(parents=True,exist_ok=False)
    write_new(out/'upload.json',dict(seconds=90,events=[]))
    write_new(out/'open.json',dict(seconds=90,events=[dict(at=1,keys=['enter']),dict(at=3,keys=['enter'])],frames=[60,85]))
    watches=[s['pnret_cm24_outer_entry'],s['pnret_cm24_outer_close'],s['pnret_cm24_native_restart'],
        s['pnret_cm24_outer_failed'],b['PNOUT_SHUTDOWN'],rs['pnr_physical31_release'],
        0x103743e8,0x1037c6d4,0x1037b094,0x10385058,0x10387784,0x10390cc0,
        0x10395004,0x10396164,rs['pnr_model_transport'],inner['pnret_cm24_inner_failed']]
    write_new(out/'prepare.json',dict(seconds=15,events=[dict(at=t,keys=[k])for t,k in
        ((1,'home'),(2,'5'),(4,'9'),(7,'enter'))],frames=[3,6],watch_pc=watches,
        stop_before_pc=s['pnret_cm24_native_restart']))
    watches=[s['pnret_cm24_native_restart'],s['pnret_cm24_outer_failed'],0x10339074,0x10338fec,
        *[p['wrapper']for p in m['patches']],0x10339084,0x10339098,0x103390a0,0x103390b0,
        0x1042a624,0x1042a850,0x103a8eec]
    write_new(out/'continue.json',dict(seconds=90,events=[],frames=[1,10,30,60,85],watch_pc=watches))
    write_new(out/'PLANS.json',dict(schema='si34-native-return-ordinary-UI-plans/1',module=pin(module_path),
        runtime=m['bindings']['runtime'],plans=[pin(out/(n+'.json'))for n in ('upload','open','prepare','continue')],
        guest_executed=False,NAND_copied=False,guest_state_injected=False,host_Reset_requested=False,
        instruction='Use prepare_live_run/execute_live_run with accepted paired parents. Inspect the prepare endpoint before continuing.'))
    return dict(plans=pin(out/'PLANS.json'))


def cancelled(module_path,result_path,raw_path,out):
    """Read an ordinary dirty-document cancellation, without resuming its guest."""
    outer,_,osym=load_outer(module_path)
    inner,_,isym=load_inner(outer['inner_module']['path'])
    menu,page,msym=load_module(inner['return_module']['path'])
    r,plan=ordinary(result_path)
    check(r['summary']['machine_resets']==0 and
          all(e['applied']for e in r['summary']['timed_key_events']),
          'cancel endpoint reset or has pending key transitions')
    ram,_=read_ram(r['paired_state']['snapshot']['path'],r['summary'])
    mem=Memory(ram,r['summary']['ttbr'])
    for load in menu['loads']:
        if load['flags']==5:
            a,n=load['address'],load['bytes']
            check(mem.physical(a,n)==page[a-0x116c2000:a-0x116c2000+n],
                  'observed menu code differs')
    raw=Path(raw_path).read_bytes();check(pin(raw_path)['sha256']==CM24_SHA,'exact CM24 source required')
    code=[]
    for a,n in ((0x1004b6cc,72),(0x10028684,32)):
        check(mem.physical(a,n)==raw[a-0x10000000:a-0x10000000+n],
              'native document controller/getter code differs')
        code.append(dict(address=a,bytes=n,actual_snapshot_equal=True))
    # Derive the watched return from the exact module's BL, rather than assume
    # a stable compiler-dependent instruction address across module builds.
    returns=[]
    for offset in range(0,len(page)-4,4):
        word=struct.unpack_from('<I',page,offset)[0]
        if word>>24!=0xeb:continue
        displacement=word&0xffffff
        if displacement&0x800000:displacement-=1<<24
        pc=0x116c2000+offset
        if pc+8+displacement*4==msym['pnret_cm24_close_documents']:
            returns.append(pc+4)
    check(len(returns)==1,'ambiguous native close adapter call site')
    return_pc=returns[0]
    check(mem.p32(return_pc)==0xe3500000,'caller does not test the close result')
    trace_path,events=trace(result_path)
    watched=[e for e in events if e.get('kind')=='pc-watch']
    at=lambda pc:[e for e in watched if e['pc']==pc]
    adapter=at(msym['pnret_cm24_close_documents']);native=at(0x10028684);returned=at(return_pc)
    check(len(adapter)==len(native)==len(returned)==1 and
          adapter[0]['step']<native[0]['step']<returned[0]['step'],
          'not one complete ordinary document-close request')
    check(returned[0]['registers'][0]==1 and native[0]['registers'][0]!=0 and
          returned[0]['registers'][3]==native[0]['registers'][0],
          'document was not preserved by the native cancellation')
    counts={e['pc']:e['hits']for e in r['summary']['pc_watches']}
    check(counts.get(isym['pnret_cm24_inner_probe'])==0 and
          counts.get(osym['pnret_cm24_outer_entry'])==0,
          'cancellation entered a shutdown backend or was not watched')
    check(mem.p32(msym['pnret_cm24_dialog_result'])==0x13ef,
          'return confirmation did not reach the document close request')
    report=dict(schema='si34-native-return-dirty-cancel-observation/1',module=pin(module_path),
        result=pin(result_path),snapshot=r['paired_state']['snapshot'],NAND=r['paired_state']['NAND'],
        trace=pin(trace_path),raw=pin(raw_path),native_code=code,adapter_return_pc=return_pc,
        close_observations=adapter+native+returned,document=native[0]['registers'][0],
        same_document_preserved=True,adapter_result=1,inner_entries=0,outer_entries=0,
        all_key_transitions_applied=True,guest_state_injected=False,host_Reset_requested=False,
        physical_execution=False,dialog_visual_review_required=True)
    save_report(out,report)
    return dict(report=pin(out),outcome='dirty-document-cancel-preserved-document')


def native_locale(result,raw):
    """Translate the original locale getter's buffer through captured SRAM tables."""
    from verify_si2_runtime_state import Snapshot
    path=result['paired_state']['snapshot']['path']
    ram,_=read_ram(path,result['summary'])
    snap=Snapshot(path,{'nand':4232,'arm':204,'cpu_events':4})
    snap.f.seek(snap.memory_offset+0x80000+len(ram))
    sram=snap.exact(65536)+snap.exact(65536);snap.finish()
    class NativeMemory(Memory):
        def physical(self,address,n):
            if 0xa4000000<=address<=0xa4020000-n:
                return sram[address-0xa4000000:address-0xa4000000+n]
            return super().physical(address,n)
        def pa(self,address):
            first=self.p32(self.ttbr+4*(address>>20))
            if first&3==2:return(first&0xfff00000)|(address&0xfffff)
            check(first&3==1,'unmapped native locale first level')
            second=self.p32((first&0xfffffc00)+4*((address>>12)&255))
            if second&3==1:return(second&0xffff0000)|(address&0xffff)
            check(second&3 in (2,3),'unmapped native locale second level')
            return(second&0xfffff000)|(address&4095)
    check(result['summary']['control']&1 and result['summary']['ttbr']==0xa4004000,
          'not the ordinary new OS address space')
    mem=NativeMemory(ram,result['summary']['ttbr'])
    original=raw[0x61c3c:0x61c48]
    check(struct.unpack_from('<2I',original)==(0xe59f0000,0xe12fff1e) and
          mem.read(0x10061c3c,12)==original,'native locale getter identity differs')
    address=struct.unpack_from('<I',original,8)[0]
    text=mem.read(address,16)
    check(b'\0'in text,'native locale string is not bounded')
    locale=text.split(b'\0',1)[0].decode('ascii')
    l1=mem.p32(mem.ttbr+4*(address>>20))
    l2=mem.p32((l1&0xfffffc00)+4*((address>>12)&255))if l1&3==1 else None
    return mem,dict(getter_address=0x10061c3c,getter_hex=original.hex(),
        locale_virtual_address=address,locale_physical_address=mem.pa(address),
        first_level_descriptor=l1,second_level_descriptor=l2,
        buffer_hex=text.hex(),locale=locale,actual_SRAM_page_tables_used=True,
        snapshot=result['paired_state']['snapshot'])


def language_roundtrip(language_path,cancel_path,prepared_path,boot_path,browse_path,result_path,raw_path,expected,out):
    cancel=json.loads(Path(cancel_path).read_text());pre=json.loads(Path(prepared_path).read_text())
    restarted=json.loads(Path(boot_path).read_text())
    check(cancel['same_document_preserved'] and cancel['inner_entries']==cancel['outer_entries']==0 and
          pre['actual_inner_detach_observed'] and pre['actual_outer_shutdown_observed'] and
          restarted['actual_native_restart_observed'] and restarted['actual_machine_resets']==1 and
          restarted['prepared']==pin(prepared_path),'incomplete native dirty/return observations')
    check(cancel['module']==pre['module']==restarted['module'],'return candidate identity differs')
    paths=[language_path,checked_pin(cancel['result']),checked_pin(pre['result']),
        checked_pin(restarted['result']),browse_path,result_path]
    observed=[]
    for path in paths:
        r,plan=ordinary(path)
        check(not plan['expected_USB_actions'] and
              all(e['applied']for e in r['summary']['timed_key_events']),
              'roundtrip includes an upload or pending normal input')
        if observed:
            prior=observed[-1]
            check(plan['source_result']==prior['result'] and
                  plan['inputs']['snapshot']==prior['paired_state']['snapshot'] and
                  plan['NAND_relocation']['source']==prior['paired_state']['NAND'] and
                  plan['build']==observed[0]['build'],
                  'ordinary roundtrip continuity/build differs')
        observed.append(dict(result=pin(path),plan=pin(r['plan']['path']),build=plan['build'],
            paired_state=r['paired_state'],machine_resets=r['summary']['machine_resets'],
            NAND_commits=r['NAND_commits'],all_key_transitions_applied=True))
    check([r['machine_resets']for r in observed]==[0,0,0,1,0,0],
          'unexpected reset in the ordinary roundtrip')
    raw=Path(raw_path).read_bytes();check(pin(raw_path)['sha256']==CM24_SHA,'exact CM24 source required')
    first,_=ordinary(language_path);last,_=ordinary(result_path)
    _,before=native_locale(first,raw);mem,after=native_locale(last,raw)
    check(before['locale']==after['locale']==expected,'native language was not preserved')
    outer,opage,osym=load_outer(checked_pin(pre['module']))
    inner,ipage,isym=load_inner(outer['inner_module']['path'])
    menu,mpage,msym=load_module(inner['return_module']['path'])
    identities=[]
    for manifest,data,base in ((outer,opage,0x116c3000),(inner,ipage,0x116ca000),(menu,mpage,0x116c2000)):
        for load in manifest['loads']:
            if load['flags']==5:
                address,n=load['address'],load['bytes']
                check(all(mem.pa(address+i)==address+i for i in range(0,n,4096)),
                      'native module is not identity mapped')
                check(mem.physical(address,n)==data[address-base:address-base+n],
                      'reopened native module executable differs')
                identities.append(dict(address=address,bytes=n,exact_executable_match=True))
    for site,name in ((SITE,'pnret_cm24_settings'),(LOG_SITE,'pnlog_cm24_close_stream')):
        check(mem.read(site,8)==struct.pack('<II',0xe51ff004,msym[name]),'reopened native hook differs')
    check(mem.p32(isym['pnret_cm24_inner_receipt'])==mem.p32(osym['pnret_cm24_outer_receipt'])==0,
          'shutdown receipt is not fresh after Launcher entry')
    bindings=outer['bindings']['macros']
    gateway={name:mem.p32(bindings['PNOUT_'+name])for name in ('BUSY','FAULT','CLOSED','READY')}
    check(gateway==dict(BUSY=0,FAULT=0,CLOSED=0,READY=1),'reopened resident service is not ready')
    report=dict(schema='si34-native-return-language-roundtrip-observation/1',
        language_set_result=pin(language_path),cancelled=pin(cancel_path),prepared=pin(prepared_path),
        boot=pin(boot_path),chain=observed,raw=pin(raw_path),before=before,after=after,
        native_module_executable_identity=identities,reopened_gateway=gateway,
        same_candidate_and_payload=True,additional_USB_uploads=0,
        continuous_ordinary_input_chain_verified=True,native_language_persisted=True,
        native_language=expected,completed_second_native_return=True,third_Launcher_reached_new_OS=True,
        fresh_inner_outer_receipts=True,Home_UI_requires_visual_review=True,
        guest_state_injected=False,host_Reset_requested=False,physical_execution=False,
        snapshot_reader=pin(Path(__file__).with_name('verify_si2_runtime_state.py')))
    save_report(out,report)
    return dict(report=pin(out),outcome='native-language-persisted-across-return-and-ordinary-Launcher')


def prepared(module_path,result_path,out):
    m,page,s=load_outer(module_path);b=m['bindings']['macros'];r,plan=ordinary(result_path)
    check(r['summary']['stop_reason']=='stop-pc' and r['summary']['pc']==s['pnret_cm24_native_restart'] and
          r['summary']['machine_resets']==0,'not the pre-restart ordinary endpoint')
    check(all(e['applied']for e in r['summary']['timed_key_events']),'pending key transitions at stop')
    inner,ipage,isym=load_inner(m['inner_module']['path'])
    menu,mpage,msym=load_module(inner['return_module']['path'])
    ram,_=read_ram(r['paired_state']['snapshot']['path'],r['summary']);mem=Memory(ram,r['summary']['ttbr'])
    for manifest,data,base in ((m,page,0x116c3000),(inner,ipage,0x116ca000),(menu,mpage,0x116c2000)):
        for load in manifest['loads']:
            if load['flags']==5:
                a,n=load['address'],load['bytes']
                check(mem.physical(a,n)==data[a-base:a-base+n],'actual native module RX differs')
    for p in m['patches']:
        check(mem.physical(p['address'],4)==bytes.fromhex(p['after']),'actual watchdog cleanup hook differs')
    for site,name in ((SITE,'pnret_cm24_settings'),(LOG_SITE,'pnlog_cm24_close_stream')):
        check(mem.physical(site,8)==struct.pack('<II',0xe51ff004,msym[name]),'actual native UI/logger hook differs')
    receipt=fields(mem,s['pnret_cm24_outer_receipt'],'<6I2i9I3i',
        'magic stage task ttbr gateway_calls sequence result shutdown_status physical_state heap_live locks_live '
        'controller nand proof restart_requested watchdog_stack cleanup_mask terminate_status delete_status free_status')
    check(receipt['magic']==0x34524f50 and receipt['stage']==3 and receipt['result']==receipt['shutdown_status']==0 and
          receipt['proof']==0x7f and receipt['restart_requested']==receipt['cleanup_mask']==0,'outer close receipt incomplete')
    ir=fields(mem,isym['pnret_cm24_inner_receipt'],'<7I2i',
        'magic stage task unmounted removed last_object release_fault result native_status')
    logger=fields(mem,isym['pnret_cm24_inner_receipt']+36,'<6I3i',
        'state task close_before close_after paused_events paused_task_state pause_status resume_status result')
    lease=fields(mem,isym['pnret_cm24_inner_receipt']+72,'<20I2i9I',
        'active task old_preemption old_if mount drive volume table list_mutex serial_mutex drive_mutex table_mutex '
        'handle drive_acquired owner_entered list_acquired preemption_changed open_files release_fault stage native_status '
        'result readonly_entry readonly_owner observed_readonly_entries log_entry log_owner log_backing_file paused_events '
        'paused_task_state teardown_transferred')
    closes=fields(mem,msym['pnlog_cm24_closes'],'<2I2i','calls sticky_error flush_status close_status')
    check(ir['stage']==6 and ir['result']==ir['release_fault']==0 and ir['task']==receipt['task'] and
          logger['state']==2 and logger['result']==logger['pause_status']==0 and
          logger['close_after']==logger['close_before']+1 and lease['stage']==6 and lease['teardown_transferred']==1 and
          lease['active']==lease['result']==lease['release_fault']==0 and
          closes['sticky_error']==closes['flush_status']==closes['close_status']==0,'inner barrier incomplete')
    gateway={name:mem.p32(b['PNOUT_'+name])for name in ('BUSY','FAULT','CLOSED','READY','CALLS')}
    aliases=[mem.p32(b['PNOUT_HANDLES']+4*i)for i in range(2)]
    check(aliases==[0xffffffff,0xffffffff],'native fx aliases are not closed')
    request=list(struct.unpack('<10I',mem.physical(b['PNOUT_REQUEST'],40)))
    check(gateway['BUSY']==gateway['FAULT']==gateway['READY']==0 and gateway['CLOSED']==1 and
          gateway['CALLS']==receipt['gateway_calls']+1 and
          request==[0x33524e50,1,4,b['PNOUT_EPOCH'],0,0,0,receipt['sequence']+1,0,0],'PNR_SHUTDOWN ACK differs')
    stats=list(struct.unpack('<20I',mem.physical(b['PNOUT_STATS'],80)))
    physical=list(struct.unpack('<9I',mem.physical(b['PNOUT_PHYSICAL'],36)))
    release=list(struct.unpack('<12I',mem.physical(b['PNOUT_RELEASE'],48)))
    check(stats[:4]==[0]*4 and stats[4]==request[7] and physical[:5]==[4,0,0,0,0] and physical[8]==0 and
          release[:2]==[1,4] and release[5:8]==[0,0,0] and mem.p32(b['PNOUT_LIFECYCLE'])==3 and
          mem.p32(b['PNOUT_CONTROLLER'])&0x20 and mem.p32(b['PNOUT_NAND'])&0xc1==0x40,'released resident state differs')
    blocks,live,offset,previous=0,0,0,0xffffffff
    while offset<b['PNOUT_HEAP_BYTES']:
        check(offset<=b['PNOUT_HEAP_BYTES']-16,'heap header overrun')
        magic,size,used,prev=struct.unpack('<4I',mem.physical(b['PNOUT_HEAP']+offset,16))
        check(magic==0x314b4c42 and size>=16 and not size&15 and size<=b['PNOUT_HEAP_BYTES']-offset-16 and
              used<=1 and prev==previous,'heap chain differs')
        blocks+=1;live+=size if used else 0;previous=offset;offset+=16+size
    check(offset==b['PNOUT_HEAP_BYTES'] and (blocks,live)==(stats[15],stats[13]),'heap accounting differs')
    locks=[]
    for i in range(128):
        key,count,capacity=struct.unpack('<3I',mem.physical(b['PNOUT_LOCKS']+12*i,12))
        if key:
            check(1<=capacity<=128 and count==capacity,'resident lock remains held')
            locks.append(dict(slot=i,key=key,count=count,capacity=capacity))
        else:check(count==capacity==0,'empty lock contains state')
    check(len(locks)==stats[17],'resident lock accounting differs')
    check(mem.p32(0x1149a060)==mem.p32(0x1149a068)==receipt['task'] and
          mem.physical(receipt['task']+0x1b,1)==b'\0' and not r['summary']['cpsr']&0xc0,'native task/IRQ state differs')
    check(not mem.p32(0x11415f24) and not mem.p32(0x114fb63c) and not mem.p32(0x114fb640),'inner backing remains')
    for i in range(20):check(not mem.p32(0x114cc7d8+40*i+12)&1,'inner mount remains')
    for i in range(40):check(mem.p32(0x114cb478+44*i+24)==mem.p32(0x114cb478+44*i+28)==0,'inner device remains')
    trace_path,events=trace(result_path)
    counts={e['pc']:e['hits']for e in r['summary']['pc_watches']}
    runtime=json.loads(checked_pin(m['bindings']['runtime']).read_text())
    runtime_image=checked_pin(runtime['model_image']).read_bytes()
    with checked_pin(runtime['elf']).open('rb')as f:
        gateway_elf=ELFFile(f)
        for section in gateway_elf.iter_sections():
            if section['sh_flags']&4 and section['sh_size']:
                a,n=section['sh_addr'],section['sh_size']
                check(mem.physical(a,n)==runtime_image[a-0x10000000:a-0x10000000+n],
                      'actual gateway executable differs')
    with checked_pin(m['bindings']['resident_elf']).open('rb')as f:
        elf=ELFFile(f);rs={x.name:x['st_value']for x in elf.get_section_by_name('.symtab').iter_symbols()}
        pmap={p['va']:p['pa']for p in runtime['physical_pages']if p['mapped']}
        for section in elf.iter_sections():
            if section['sh_flags']&4 and section['sh_size']:
                a=section['sh_addr'];done=0
                while done<section['sh_size']:
                    va=a+done;take=min(4096-(va&4095),section['sh_size']-done)
                    pa=pmap[va&~4095]+(va&4095)
                    check(mem.physical(pa,take)==runtime_image[pa-0x10000000:pa-0x10000000+take],
                          'actual bound resident executable differs')
                    done+=take
    for pc in (b['PNOUT_SHUTDOWN'],rs['pnr_physical31_release'],0x103743e8,0x1037c6d4,0x1037b094,
               0x10385058,0x10387784,0x10390cc0,0x10395004,0x10396164):
        check(counts.get(pc)==1,'native close entry count differs '+hex(pc))
    check(counts.get(rs['pnr_model_transport'],0)==counts.get(s['pnret_cm24_outer_failed'],0)==0,'forbidden/error path observed')
    wd=dict(mode=mem.physical(0x11406f40,1)[0],magic=mem.p32(0x11406f50),state=mem.physical(0x11406f5c,1)[0],
        entry=mem.p32(0x11406fa0),stack=mem.p32(0x11406fec),stack_low=mem.p32(0x11406f68),stack_high=mem.p32(0x11406f6c))
    # Full native prerequisite checks still occur in the compiled restart
    # function after this observation stop, before any watchdog call.
    report=dict(schema='si34-native-return-prepared-observation/1',module=pin(module_path),result=pin(result_path),
        snapshot=r['paired_state']['snapshot'],NAND=r['paired_state']['NAND'],trace=pin(trace_path),
        receipt=receipt,inner_receipt=ir,logger=logger,namespace_lease=lease,close_record=closes,
        gateway=gateway,closed_fx_aliases=aliases,request_words=request,resident_stats=stats,physical_stats=physical,release_stats=release,
        heap=dict(blocks=blocks,live_bytes=live),remaining_idle_locks=locks,watchdog=wd,
        actual_native_module_and_resident_RX_verified=True,actual_inner_detach_observed=True,
        actual_outer_shutdown_observed=True,native_restart_observed=False,NAND_commits=r['NAND_commits'],
        guest_state_injected=False,completed_exit=False,physical_execution=False,tool=pin(__file__))
    save_report(out,report);return dict(report=pin(out),outcome='inner-and-outer-closed-before-native-restart')


def boot(prepared_path,result_path,stock_path,out):
    prior=json.loads(Path(prepared_path).read_text());m,_,s=load_outer(checked_pin(prior['module']))
    r,plan=ordinary(result_path)
    check(prior['actual_outer_shutdown_observed'] and plan['source_result']==prior['result'] and
          plan['inputs']['snapshot']==prior['snapshot'] and not plan['UI']['events'] and
          not plan['expected_USB_actions'],'continuation is not the exact prepared pair')
    check(r['summary']['machine_resets']==r['summary']['scheduler_resets']==1,'exactly one native model reset required')
    trace_path,events=trace(result_path)
    reset=next((i for i,e in enumerate(events)if e.get('kind')=='scheduler-phase-real-reset'),None)
    check(reset is not None,'real scheduler reset not observed')
    watches=[e for e in events[:reset]if e.get('kind')=='pc-watch']
    pcs=[e['pc']for e in watches]
    for pc in (s['pnret_cm24_native_restart'],0x10339074,0x10338fec,*[p['wrapper']for p in m['patches']],0x10339084):
        check(pcs.count(pc)==1,'native restart path count differs '+hex(pc))
    check(s['pnret_cm24_outer_failed']not in pcs,'restart cleanup failed')
    for pc,register,value in ((0x10339098,0,0x1acce551),(0x103390a0,12,3),(0x103390b0,2,3)):
        e=next((e for e in watches if e['pc']==pc),None)
        check(e and e['registers'][3]==0x90060000 and e['registers'][register]==value and e['cpsr']&0xc0==0xc0,
              'original watchdog register sequence differs')
    log_path=Path(result_path).parent/'model.log';log=log_path.read_text(errors='replace')
    check(log.count('Resetting due to watchdog timeout')==1,'watchdog reset cause not observed')
    source=pin(stock_path);check(source['sha256']==RAW_SHA,'exact original3.1 reference required')
    raw=Path(stock_path).read_bytes();ram,_=read_ram(r['paired_state']['snapshot']['path'],r['summary'])
    mem=Memory(ram,r['summary']['ttbr']);identity=[]
    for name in ('REL_registration_constructor','native_preemption_control','VFS_file_flush'):
        lo,hi=CODE_RANGES[name]
        check(mem.physical(lo,hi-lo)==raw[lo-0x10000000:hi-0x10000000],'stock31 code identity differs '+name)
        identity.append(dict(name=name,address=lo,bytes=hi-lo))
    report=dict(schema='si34-native-watchdog-return-observation/1',prepared=pin(prepared_path),module=prior['module'],
        result=pin(result_path),snapshot=r['paired_state']['snapshot'],NAND=r['paired_state']['NAND'],
        trace=pin(trace_path),model_log=pin(log_path),restart_pc_watches=watches,stock31_reference=source,
        stock31_code_identity=identity,actual_native_restart_observed=True,watchdog_timeout_observed=True,
        actual_machine_resets=1,stock31_code_observed=True,Home_UI_requires_visual_review=True,
        guest_state_injected=False,host_Reset_requested=False,physical_execution=False,tool=pin(__file__))
    save_report(out,report);return dict(report=pin(out),outcome='native-watchdog-reset-and-stock31-code')


def main():
    p=argparse.ArgumentParser(description=__doc__);subs=p.add_subparsers(dest='action',required=True)
    ui=subs.add_parser('plans');ui.add_argument('--module',type=Path,required=True);ui.add_argument('--output',type=Path,required=True)
    pre=subs.add_parser('prepared')
    for name in ('module','result','output'):pre.add_argument('--'+name,type=Path,required=True)
    end=subs.add_parser('boot')
    for name in ('prepared','result','stock31-raw','output'):end.add_argument('--'+name,type=Path,required=True)
    cancel=subs.add_parser('cancelled')
    for name in ('module','result','cm24-raw','output'):cancel.add_argument('--'+name,type=Path,required=True)
    language=subs.add_parser('language-roundtrip')
    for name in ('language-set','cancelled','prepared','boot','browse','result','cm24-raw','output'):
        language.add_argument('--'+name,type=Path,required=True)
    language.add_argument('--expected-language',required=True)
    a=p.parse_args()
    if a.action=='plans':answer=plans(a.module,a.output)
    elif a.action=='prepared':answer=prepared(a.module,a.result,a.output)
    elif a.action=='cancelled':answer=cancelled(a.module,a.result,a.cm24_raw,a.output)
    elif a.action=='language-roundtrip':answer=language_roundtrip(a.language_set,a.cancelled,a.prepared,
        a.boot,a.browse,a.result,a.cm24_raw,a.expected_language,a.output)
    else:answer=boot(a.prepared,a.result,a.stock31_raw,a.output)
    print(json.dumps(answer))


if __name__=='__main__':main()
