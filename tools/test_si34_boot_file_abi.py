#!/usr/bin/env python3
"""Execute frozen startup file wrappers as ARM ABI component fixtures.

The original file APIs and original watchdog-feed address are explicit host
service substitutes in THIS test. No native filesystem, watchdog hardware,
ordinary /dev recovery, scheduler or media result is asserted.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess

from elftools.elf.elffile import ELFFile
from build_si34_save_publish import load_module as load_save
from si34_cm24_return import pin,check,RAW_SHA

EXPECTED='99ffbac5bdc31436900d87e55ad169d8b317dd942a8fc81928239a1da493515c'
BASE,HOST,STOP=0x10000000,0x18000000,0x20000000
PATH1,PATH2,STAT,BUFFER,ERRNO,SP=(HOST+x for x in (0x1000,0x2000,0x3000,0x4000,0x5000,0xf000))
FEED=0x10338ee4
API_NAMES=('stat','open','read','write','close','rename','unlink','errno_addr')
NATIVE_API=(0x104945f0,0x10492c18,0x10493df0,0x10494b54,0x10491ca8,0x1049420c,0x104948cc,0x1048e0e0)
LAYOUT_NAMES=('receipt_bytes','watchdog_feed_calls','native_path_rejections','file_api_bytes',
              *API_NAMES,'native_stat_bytes')
INITIAL_FEEDS,INITIAL_REJECTIONS,INITIAL_ERRNO=0x10203040,0x20304050,0x5a71

def sha(data):return hashlib.sha256(data).hexdigest()

def load_frozen(path,expected):
    mp=pin(path);check(mp['sha256']==expected,'startup manifest does not match explicit expected SHA256')
    m=json.loads(path.read_text())
    check(m['schema']=='si34-native-boot-recovery-build/1' and m['explicit_A_paths'] is True and
          m['native_path_max_canonical_bytes']==253 and m['original_native_watchdog_feed'] is True and
          m['watchdog_CONTROL_modified'] is False and m['physical_execution_allowed'] is False and
          m['whole_system_qualified'] is False,'unsupported startup scope')
    inputs=[mp,m['compiler'],m['elf'],m['pages'],m['original'],m['save_module'],*m['sources']]
    for spec in inputs:check(pin(spec['path'])==spec,'changed frozen input: '+spec['path'])
    check(m['original']['sha256']==RAW_SHA,'exact CM24 original required')
    sm,save,ss=load_save(m['save_module']['path'])
    shared=dict(ss)
    if m.get('nest_module'):
        from build_si34_nest import load_module as load_nest
        nm,_,ns=load_nest(m['nest_module']['path'])
        check(pin(m['nest_module']['path'])==m['nest_module'] and nm['save_module']==m['save_module'],
              'startup/Nest import pairing')
        shared.update(ns)
    if m.get('boot_display_module'):
        from build_si34_boot_display import load_module as load_display
        dm,_,ds=load_display(m['boot_display_module']['path'])
        check(pin(m['boot_display_module']['path'])==m['boot_display_module'] and
              dm.get('startup_error_display') is True and m['native_error_UI_implemented'] is True,
              'startup/error display import pairing')
        inputs+=[m['boot_display_module'],dm['elf'],dm['pages'],*dm['sources']]
        shared['pnna_error']=ds['pnna_error']
    check(all(shared[k]==v for k,v in m['imports'].items()),'startup shared import binding')
    elf=ELFFile(io.BytesIO(Path(m['elf']['path']).read_bytes()))
    check(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','ARM32 LE ELF required')
    symbols={s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    check({n:s['st_value'] for n,s in symbols.items()}==m['symbols'],'ELF symbols differ from manifest')
    blob=bytearray(m['module_bytes']);used=bytearray(len(blob));loads=[]
    for segment in elf.iter_segments():
        if segment['p_type']!='PT_LOAD' or not segment['p_memsz']:continue
        a,n,f=(segment[k] for k in ('p_vaddr','p_memsz','p_filesz'));off=a-m['module_start']
        check(0<=off<off+n<=len(blob) and 0<=f<=n and segment['p_flags'] in (5,6),'ELF load range/permissions')
        check(not any(used[off:off+n]),'overlapping ELF loads');used[off:off+n]=bytes([1])*n
        blob[off:off+f]=segment.data();loads.append(dict(address=a,bytes=n,file_bytes=f,flags=segment['p_flags']))
    check(bytes(blob)==Path(m['pages']['path']).read_bytes() and loads==m['loads'],'ELF/pages/loads differ')
    check(m['module_start']==0x116d2000 and m['reserved_end']==0x116d4000 and len(blob)==8192,'startup reservation')
    for name in ('boot_stat','boot_open','boot_read','boot_rename','boot_unlink'):
        s=symbols[name];a=s['st_value']&~1;check(s['st_size']>0 and any(x['flags']==5 and
            x['address']<=a<a+s['st_size']<=x['address']+x['bytes'] for x in loads),'wrapper outside RX')
    return m,bytes(blob),symbols,sm,save,inputs

def compile_layout(m,symbols,out):
    expr=['sizeof(struct pnbr_cm24_receipt)',
          'offsetof(struct pnbr_cm24_receipt,watchdog_feed_calls)',
          'offsetof(struct pnbr_cm24_receipt,native_path_rejections)',
          'sizeof(struct cm24_file_api)']
    expr+=['offsetof(struct cm24_file_api,'+n+')' for n in API_NAMES]
    expr+=['sizeof(struct cm24_nuc_stat)']
    names=LAYOUT_NAMES
    if m.get('pending_save_notice_implemented'):
        names+=('pending_offset','pending_bytes','pending_notice_armed','pending_notice_shown')
        expr+=['offsetof(struct pnbr_cm24_receipt,pending)','sizeof(((struct pnbr_cm24_receipt*)0)->pending)',
               'offsetof(struct pnbr_cm24_receipt,pending_notice_armed)',
               'offsetof(struct pnbr_cm24_receipt,pending_notice_shown)']
    source=out/'abi-layout.c';obj=out/'abi-layout.o'
    source.write_text('#include <stddef.h>\n#include "cm24_boot_recover.h"\n'
        'const unsigned pnbr_test_layout[]={\n'+',\n'.join(expr)+'\n};\n')
    includes=sorted({str(Path(x['path']).parent) for x in m['sources'] if x['path'].endswith('.h')})
    cmd=[m['compiler']['path'],'-std=c11','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin',
         '-fno-pic','-fno-pie','-Wall','-Wextra','-Werror',*['-I'+x for x in includes],'-c',str(source),'-o',str(obj)]
    r=subprocess.run(cmd,capture_output=True);(out/'abi-build.stdout').write_bytes(r.stdout);(out/'abi-build.stderr').write_bytes(r.stderr)
    r.check_returncode();elf=ELFFile(io.BytesIO(obj.read_bytes()))
    check(elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM','layout must use ARM ABI')
    s=next(x for x in elf.get_section_by_name('.symtab').iter_symbols() if x.name=='pnbr_test_layout')
    check(s['st_size']==4*len(names),'layout object size')
    data=elf.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+s['st_size']]
    layout=dict(zip(names,struct.unpack('<'+'I'*len(names),data)))
    check(layout['receipt_bytes']==symbols['pnbr_cm24']['st_size'],'compiled receipt size differs from linked object')
    counter_end=layout['pending_offset']if m.get('pending_save_notice_implemented')else layout['receipt_bytes']
    check(layout['watchdog_feed_calls']==counter_end-8 and
          layout['native_path_rejections']==counter_end-4,'receipt counter boundary differs')
    if m.get('pending_save_notice_implemented'):
        check(layout['pending_bytes']==260 and layout['pending_notice_armed']==counter_end+260 and
              layout['pending_notice_shown']==counter_end+264 and layout['receipt_bytes']==counter_end+268,
              'pending-save suffix ABI differs')
    check(layout['file_api_bytes']==32 and all(layout[n]==4*i for i,n in enumerate(API_NAMES)),'file table ARM pointer ABI')
    result=dict(compiler=m['compiler'],command=cmd,source=pin(source),object=pin(obj),layout=layout,
        offsets_from_frozen_ARM_headers=True,linked_receipt_size=symbols['pnbr_cm24']['st_size'])
    (out/'ABI-LAYOUT.json').write_text(json.dumps(result,indent=2)+'\n');return layout

def cases():
    rows=[]
    def add(name,op,**kw):rows.append(dict(name=name,op=op,returned=0,errno_after=None,**kw))
    dev='/dev/.pn34-save.intent';maximum='/'+'x'*252
    for op in ('stat','open','unlink'):
        for label,path in (('root','/'),('dev',dev),('utf8','/documents/中文.tns'),('253-byte',maximum)):
            add(op+'-'+label,op,paths=[path],flags=0xa5a50132,mode=0xdead0180)
        for errno in (2,82):
            row=dict(name=op+'-native-error-'+str(errno),op=op,paths=[dev],returned=-1,errno_after=errno,
                     flags=0x32,mode=0x180);rows.append(row)
        for label,path in (('254-byte','/'+'x'*253),('255-byte','/'+'x'*254),
                           ('256-byte','/'+'x'*255),('relative','dev/file'),('empty',''),
                           ('already-drive','A:/dev/file'),('backslash','\\dev\\file')):
            add(op+'-reject-'+label,op,paths=[path],reject=True,flags=0x32,mode=0x180)
    for label,paths in (('normal',[dev,'/dev/recovered.tns']),('old-253',[maximum,'/new']),
                        ('new-253',['/old',maximum]),('both-253',[maximum,maximum]),
                        ('old-254',['/'+'x'*253,'/new']),('new-254',['/old','/'+'x'*253]),
                        ('both-invalid',['relative','/'+'x'*255]),('new-relative',['/old','relative'])):
        add('rename-'+label,'rename',paths=paths,reject=any(not p.startswith('/') or len(p.encode())>253 for p in paths))
    for errno in (2,82):rows.append(dict(name='rename-native-error-'+str(errno),op='rename',paths=[dev,'/new'],returned=-1,errno_after=errno))
    for name,fd,n,rc,errno in (('partial',7,512,73,None),('EOF',37,512,0,82),
                              ('error',-9,7,-1,5),('zero-length',0x12345678,0,0,None),
                              ('opaque-negative',3,512,-3024,82)):
        rows.append(dict(name='read-'+name,op='read',fd=fd,length=n,returned=rc,errno_after=errno))
    add('stat-reject-null-errno-pointer','stat',paths=['relative'],reject=True,errno_null=True)
    add('rename-second-reject-null-errno-pointer','rename',paths=['/valid','relative'],reject=True,errno_null=True)
    add('stat-256-no-terminator','stat',paths=['/'+'x'*255],reject=True,unterminated=True)
    for op,rc in (('write',17),('write',-1),('close',0),('close',-1)):
        rows.append(dict(name='table-'+op+'-'+str(rc),op=op,table=True,fd=-17,length=128,returned=rc,errno_after=82 if rc<0 else None))
    add('table-errno-pointer','errno_addr',table=True)
    add('table-errno-null','errno_addr',table=True,errno_null=True)
    return rows

def exercise(m,blob,symbols,save_m,save,layout,case):
    import unicorn as uc
    from unicorn import arm_const as ar
    u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    u.mem_map(BASE,32<<20);u.mem_map(HOST,0x10000);u.mem_map(STOP,4096)
    u.mem_write(save_m['module_start'],save);u.mem_write(m['module_start'],blob)
    u.mem_write(HOST,bytes([0x6d])*0x10000)
    reg=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(13)]
    state=symbols['pnbr_cm24']['st_value'];size=layout['receipt_bytes'];u.mem_write(state,bytes(size))
    def put(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
    put(state+layout['watchdog_feed_calls'],INITIAL_FEEDS);put(state+layout['native_path_rejections'],INITIAL_REJECTIONS)
    put(ERRNO,INITIAL_ERRNO);before_receipt=bytes(u.mem_read(state,size));paths=[p.encode() for p in case.get('paths',[])]
    input_regions=[]
    for address,path in zip((PATH1,PATH2),paths):
        data=path+(b'' if case.get('unterminated') else b'\0');u.mem_write(address,data)
        input_regions.append(dict(address=address,bytes=data,allowed_read_bytes=min(256,len(data)),reads=0,max_read_offset=-1))
    u.mem_write(STAT,bytes([0xc3])*layout['native_stat_bytes']);u.mem_write(BUFFER,bytes([0xd4])*1024)
    api_address=symbols['cm24_native_file_api']['st_value'];native=struct.unpack('<8I',u.mem_read(api_address,32))
    check(native==NATIVE_API,'paired original file API table differs')
    table_address=symbols['boot_file_api']['st_value'];table=struct.unpack('<8I',u.mem_read(table_address,32))
    expected=tuple(symbols['boot_'+n]['st_value'] if n in ('stat','open','read','rename','unlink') else NATIVE_API[i]
                   for i,n in enumerate(API_NAMES))
    check(table==expected and symbols['boot_file_api']['st_size']==32,'boot_file_api binding differs')
    op=case['op'];fn=table[API_NAMES.index(op)] if case.get('table') else symbols['boot_'+op]['st_value']
    arguments=dict(stat=[PATH1,STAT],open=[PATH1,case.get('flags',0),case.get('mode',0)],
        rename=[PATH1,PATH2],unlink=[PATH1],read=[case.get('fd',0)&0xffffffff,BUFFER,case.get('length',0)],
        write=[case.get('fd',0)&0xffffffff,BUFFER,case.get('length',0)],close=[case.get('fd',0)&0xffffffff],errno_addr=[])[op]
    for rr,v in zip(reg,arguments):u.reg_write(rr,v)
    saved=list(range(0xa4c00004,0xa4c0000c))
    for rr,v in zip(reg[4:12],saved):u.reg_write(rr,v)
    u.reg_write(ar.UC_ARM_REG_CPSR,0xa0000013);u.reg_write(ar.UC_ARM_REG_SP,SP);u.reg_write(ar.UC_ARM_REG_LR,STOP)
    events=[];invalid=[];ticks=0;minimum_sp=SP;writes=[]
    rx=[(x['address'],x['address']+x['bytes']) for x in m['loads'] if x['flags']==5]
    services={a:n for a,n in zip(native,API_NAMES)};services[FEED]='watchdog-feed-host-substitute'
    def cstr(address):
        data=bytes(u.mem_read(address,256));check(b'\0' in data,'native path is not terminated within 256 bytes')
        return data.split(b'\0',1)[0]
    def return_stub(value):
        lr=u.reg_read(ar.UC_ARM_REG_LR)
        for i in (1,2,3,12):u.reg_write(reg[i],0xd000a000+i)
        u.reg_write(ar.UC_ARM_REG_R0,value&0xffffffff)
        u.reg_write(ar.UC_ARM_REG_CPSR,(u.reg_read(ar.UC_ARM_REG_CPSR)&0x0fffffff)|0x50000000)
        u.reg_write(ar.UC_ARM_REG_PC,lr)
    def code(cpu,pc,width,ignored):
        nonlocal ticks,minimum_sp
        ticks+=1;minimum_sp=min(minimum_sp,cpu.reg_read(ar.UC_ARM_REG_SP))
        if pc not in services:
            check(any(a<=pc<pc+width<=b for a,b in rx),'unexpected non-wrapper instruction '+hex(pc));return
        name=services[pc];r=[cpu.reg_read(rr) for rr in reg[:4]]
        check(cpu.reg_read(ar.UC_ARM_REG_SP)%8==0,'AAPCS service-call stack alignment')
        event=dict(service=name,address=pc,arguments=r,sp=cpu.reg_read(ar.UC_ARM_REG_SP));events.append(event)
        if name=='watchdog-feed-host-substitute':return_stub(0xfeedcafe);return
        if name=='errno_addr':return_stub(0 if case.get('errno_null') else ERRNO);return
        check(not case.get('reject'),'rejected path reached original file service')
        check(name==op,'wrong original file service')
        if name in ('stat','open','rename','unlink'):
            actual=[cstr(r[0])]+([cstr(r[1])] if name=='rename' else [])
            check(actual==[b'A:'+p for p in paths],'path is not exact A:+canonical bytes')
            event['paths_hex']=[p.hex() for p in actual];event['paths_UTF8']=[p.decode('utf-8') for p in actual]
            event['path_bytes']=[len(p) for p in actual]
        if name=='stat':
            check(r[1]==STAT,'stat output pointer changed');u.mem_write(STAT,bytes(range(layout['native_stat_bytes'])))
        if name=='open':check(r[1:3]==[case['flags'],case['mode']],'open flags or mode changed')
        if name in ('read','write'):
            check(r[:3]==[case['fd']&0xffffffff,BUFFER,case['length']],'fd/buffer/length changed')
            if name=='read' and case['returned']>0:u.mem_write(BUFFER,bytes([0x73])*case['returned'])
            if name=='write':check(bytes(u.mem_read(BUFFER,1024))==bytes([0xd4])*1024,'write input buffer changed')
        if name=='close':check(r[0]==case['fd']&0xffffffff,'close fd changed')
        if case.get('errno_after') is not None:put(ERRNO,case['errno_after'])
        return_stub(case['returned'])
    def memory_read(cpu,access,address,n,value,ignored):
        for region in input_regions:
            a=region['address']
            if a<=address<a+1024:
                check(address+n<=a+region['allowed_read_bytes'],'path reader exceeded bounded input')
                region['reads']+=1;region['max_read_offset']=max(region['max_read_offset'],address+n-a-1)
    def memory_write(cpu,access,address,n,value,ignored):
        check(SP-1024<=address<address+n<=SP or
              any(state+layout[field]<=address<address+n<=state+layout[field]+4
                  for field in ('watchdog_feed_calls','native_path_rejections')) or
              case.get('reject') and not case.get('errno_null') and address==ERRNO and n==4 and value==0x26,
              'wrapper wrote outside its stack/counter/rejection-errno fields at '+hex(address))
        writes.append(dict(address=address,bytes=n))
    def bad(cpu,access,address,n,value,ignored):
        invalid.append(dict(pc=cpu.reg_read(ar.UC_ARM_REG_PC),access=access,address=address,bytes=n));return False
    u.hook_add(uc.UC_HOOK_CODE,code);u.hook_add(uc.UC_HOOK_MEM_READ,memory_read)
    u.hook_add(uc.UC_HOOK_MEM_WRITE,memory_write);u.hook_add(uc.UC_HOOK_MEM_INVALID,bad)
    u.emu_start(fn,STOP,count=200000,timeout=2000000)
    check(u.reg_read(ar.UC_ARM_REG_PC)==STOP,'bounded wrapper did not return')
    check(u.reg_read(ar.UC_ARM_REG_SP)==SP and [u.reg_read(rr) for rr in reg[4:12]]==saved,'AAPCS SP or r4-r11 changed')
    check(u.reg_read(ar.UC_ARM_REG_CPSR)&0xff==0x13,'mode/IRQ/FIQ state changed')
    returned=u.reg_read(reg[0]);expected_return=(-1 if case.get('reject') else case['returned'])&0xffffffff
    if op=='errno_addr':expected_return=0 if case.get('errno_null') else ERRNO
    check(returned==expected_return,'original return value changed')
    wanted_errno=(0x26 if case.get('reject') and not case.get('errno_null') else
                  INITIAL_ERRNO if case.get('errno_after') is None else case['errno_after'])
    check(word(ERRNO)==wanted_errno,'errno changed or wrong rejection errno')
    names=[e['service'] for e in events]
    expected_events=([op] if case.get('table') else ['watchdog-feed-host-substitute','errno_addr' if case.get('reject') else op])
    check(names==expected_events,'watchdog/file/error service order differs')
    feed_count=word(state+layout['watchdog_feed_calls'])-INITIAL_FEEDS
    reject_count=word(state+layout['native_path_rejections'])-INITIAL_REJECTIONS
    check(feed_count==int(not case.get('table')) and reject_count==int(bool(case.get('reject'))),'receipt counter delta')
    after_receipt=bytearray(u.mem_read(state,size))
    for field in ('watchdog_feed_calls','native_path_rejections'):
        at=layout[field];after_receipt[at:at+4]=before_receipt[at:at+4]
    check(bytes(after_receipt)==before_receipt,'unrelated receipt state changed')
    for region in input_regions:check(bytes(u.mem_read(region['address'],len(region['bytes'])))==region['bytes'],'input path modified')
    if case['name']=='rename-both-invalid':check(input_regions[1]['reads']==0,'second rename path read after first rejected')
    if op=='stat' and not case.get('reject'):check(bytes(u.mem_read(STAT,layout['native_stat_bytes']))==bytes(range(layout['native_stat_bytes'])),'stat output not propagated')
    if op=='read':
        n=max(0,case['returned']);check(bytes(u.mem_read(BUFFER,1024))==bytes([0x73])*n+bytes([0xd4])*(1024-n),'read output/count boundary')
    check(bytes(u.mem_read(SP,64))==bytes([0x6d])*64 and not invalid,'stack guard or memory access failure')
    return dict(name=case['name'],operation=op,entry=fn,passed=True,input_paths_hex=[x.hex() for x in paths],
        input_arguments=arguments,returned_uint32=returned,returned_int32=struct.unpack('<i',struct.pack('<I',returned))[0],
        final_errno=word(ERRNO),watchdog_feed_calls_delta=feed_count,native_path_rejections_delta=reject_count,
        events=events,path_read_bounds=[{k:v for k,v in x.items() if k!='bytes'} for x in input_regions],
        AAPCS_r4_through_r11_and_SP_preserved=True,all_service_stack_calls_aligned_8=True,
        caller_saved_registers_and_condition_flags_clobbered_by_stubs=True,maximum_observed_stack_depth=SP-minimum_sp,
        instruction_count=ticks,unrelated_receipt_and_input_paths_unchanged=True,invalid=invalid)

def run(module_path,expected,out):
    out.mkdir(parents=True,exist_ok=False);m,blob,symbols,sm,save,inputs=load_frozen(module_path,expected)
    layout=compile_layout(m,symbols,out);rows=[];active=None
    try:
        for case in cases():active=case;rows.append(exercise(m,blob,symbols,sm,save,layout,case))
        for spec in inputs:check(pin(spec['path'])==spec,'frozen input changed during fixtures')
    except Exception as e:
        failure=dict(schema='si34-boot-file-ABI-fixture-failure/1',error=str(e),active_case=active,completed=rows,
            inputs=inputs,original_file_and_feed_services_are_host_substitutes=True,
            ordinary_dev_or_startup_success_observed=False,physical_execution=False)
        (out/'FAILED.json').write_text(json.dumps(failure,indent=2)+'\n');raise
    table_address=symbols['boot_file_api']['st_value'];table=struct.unpack_from('<8I',blob,table_address-m['module_start'])
    result=dict(schema='si34-boot-file-ARM-ABI-fixture/1',passed=True,inputs=inputs,tool=pin(__file__),
        ARM_layout=pin(out/'ABI-LAYOUT.json'),receipt_layout=layout,boot_file_api_address=table_address,
        boot_file_api=dict(zip(API_NAMES,table)),original_file_api=dict(zip(API_NAMES,NATIVE_API)),
        cases=rows,case_count=len(rows),all_original_return_values_and_errno_preserved_on_service_dispatch=True,
        invalid_path_errno_is_explicit_ENAMETOOLONG_38=True,invalid_paths_never_reach_file_service=True,
        original_file_and_watchdog_feed_services_are_explicit_host_substitutes=True,
        original_watchdog_feed_machine_code_executed=False,hardware_feed_proof_inferred=False,
        wrappers_executed_from_exact_frozen_ARM_ELF=True,original_source_inputs_unchanged=True,
        actual_native_filesystem_executed=False,ordinary_dev_or_startup_success_observed=False,
        whole_system_qualification=False,physical_execution=False)
    (out/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n');return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--module',type=Path,required=True)
    p.add_argument('--expected-module-sha256',default=EXPECTED);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();r=run(a.module.resolve(),a.expected_module_sha256,a.output.resolve())
    print(json.dumps(dict(passed=True,cases=r['case_count'],report=str(a.output/'RESULT.json'))))

if __name__=='__main__':main()
