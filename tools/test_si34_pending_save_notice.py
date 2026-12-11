#!/usr/bin/env python3
"""Actual ARM/Thumb pending-save callback with explicit modal/language stubs.

This is a component ABI and one-shot check, not an original UI or media test.
"""
import argparse,io,json,struct,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from build_si34_boot_recovery import load_module,START
from si34_cm24_return import pin,check

FIELDS=('magic','stage','completed','result','pending.files','pending_notice_armed',
        'pending_notice_shown','active','lease.active','native_cursor_active','files.open_descriptors')
def main():
    import unicorn as uc
    import unicorn.arm_const as ar
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--module',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();m,blob,s=load_module(a.module)
    check(m.get('pending_save_notice_implemented')is True,'explicit pending-save callback required')
    out=a.output;out.mkdir(parents=True,exist_ok=False)
    source=out/'layout.c';obj=out/'layout.o'
    source.write_text('#include <stddef.h>\n#include "cm24_boot_recover.h"\nconst unsigned layout[]={'
        'sizeof(struct pnbr_cm24_receipt),'+','.join('offsetof(struct pnbr_cm24_receipt,'+f+')'for f in FIELDS)+'};\n')
    include=sorted({str(Path(x['path']).parent)for x in m['sources']if x['path'].endswith('.h')})
    cmd=[m['compiler']['path'],'-mcpu=arm926ej-s','-marm','-ffreestanding',*['-I'+x for x in include],
         '-c',str(source),'-o',str(obj)]
    subprocess.run(cmd,check=True,capture_output=True)
    elf=ELFFile(io.BytesIO(obj.read_bytes()));symbol=elf.get_section_by_name('.symtab').get_symbol_by_name('layout')[0]
    data=elf.get_section(symbol['st_shndx']).data()[symbol['st_value']:symbol['st_value']+symbol['st_size']]
    values=struct.unpack('<'+'I'*(1+len(FIELDS)),data);offset=dict(zip(FIELDS,values[1:]));size=values[0]
    boot=ELFFile(io.BytesIO(Path(m['elf']['path']).read_bytes()))
    check(boot.get_section_by_name('.symtab').get_symbol_by_name('pnbr_cm24')[0]['st_size']==size,'compiled receipt ABI')
    rows=[];cases=[('english',None),('chinese',None),('null-language',None)]
    for field,value in [('magic',0),('stage',7),('completed',0),('result',0),('pending.files',0),
                        ('pending_notice_armed',0),('pending_notice_shown',1),('active',1),
                        ('lease.active',1),('native_cursor_active',1),('files.open_descriptors',1)]:
        cases.append((field,(field,value)))
    for name,changed in cases:
        u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        u.mem_map(0x10000000,32<<20);u.mem_map(0x18000000,65536);u.mem_map(0x20000000,4096)
        u.mem_write(START,blob);rec=s['pnbr_cm24'];stop=0x20000000;sp=0x1800f000;language=0x18001000
        def put(field,value):u.mem_write(rec+offset[field],struct.pack('<I',value))
        def word(field):return struct.unpack('<I',u.mem_read(rec+offset[field],4))[0]
        for field,value in [('magic',0x52424e50),('stage',8),('completed',1),('result',2),
                            ('pending.files',2),('pending_notice_armed',1)]:put(field,value)
        if changed:put(*changed)
        u.mem_write(language,b'zh-CN\0'if name=='chinese'else b'en\0')
        before=bytes(u.mem_read(rec,size));events=[]
        def utf16(address):
            words=[]
            for i in range(192):
                value=bytes(u.mem_read(address+2*i,2))
                if value==b'\0\0':return b''.join(words).decode('utf-16-le')
                words.append(value)
            raise AssertionError('unterminated bounded modal text')
        def hook(cpu,pc,width,_):
            if pc not in (0x10061c3c,0x10041648):return
            check(cpu.reg_read(ar.UC_ARM_REG_SP)%8==0,'native callback call alignment')
            if pc==0x10061c3c:
                events.append({'service':'language'});value=0 if name=='null-language'else language
            else:
                check(word('pending_notice_armed')==0 and word('pending_notice_shown')==1,
                      'one-shot state must be consumed before entering reentrant modal dispatch')
                check(cpu.reg_read(ar.UC_ARM_REG_R0)==0,'unexpected modal parent')
                title=utf16(cpu.reg_read(ar.UC_ARM_REG_R1));body=utf16(cpu.reg_read(ar.UC_ARM_REG_R2))
                check('.pn34tmp.tns'in body,'temporary spelling missing')
                check(('另存为'in body and '保留副本'in body)if name=='chinese'else
                      ('Save As a new name'in body and 'Keep unreadable copies'in body),'recovery instruction changed')
                events.append(dict(service='modal',title=title,body=body));value=0
            cpu.reg_write(ar.UC_ARM_REG_R0,value);cpu.reg_write(ar.UC_ARM_REG_PC,cpu.reg_read(ar.UC_ARM_REG_LR))
        u.hook_add(uc.UC_HOOK_CODE,hook)
        for _ in range(2):
            u.reg_write(ar.UC_ARM_REG_CPSR,0x13);u.reg_write(ar.UC_ARM_REG_SP,sp);u.reg_write(ar.UC_ARM_REG_LR,stop)
            for i in range(4,12):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
            u.emu_start(s['pnbr_cm24_pending_notice'],stop,count=10000)
            check(u.reg_read(ar.UC_ARM_REG_PC)==stop and u.reg_read(ar.UC_ARM_REG_SP)==sp and
                  all(u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==0xabc00000+i for i in range(4,12)),
                  'native callback ARM/Thumb return ABI')
        expected=not changed
        check([x['service']for x in events]==(['language','modal']if expected else []),'unexpected repeat or unsafe notice')
        after=bytearray(u.mem_read(rec,size))
        if expected:
            for field in ('pending_notice_armed','pending_notice_shown'):
                at=offset[field];after[at:at+4]=before[at:at+4]
        check(bytes(after)==before,'callback mutated unrelated recovery state')
        for load in m['loads']:
            if load['flags']==5:
                at=load['address'];n=load['bytes'];check(bytes(u.mem_read(at,n))==blob[at-START:at-START+n],'callback modified code')
        rows.append(dict(case=name,passed=True,events=events,repeat_did_not_show_again=True,unrelated_state_unchanged=True))
    report=dict(schema='si34-pending-save-notice-ARM-component/1',passed=True,module=pin(a.module),
        tool=pin(__file__),layout_source=pin(source),layout_object=pin(obj),ARM_offsets=offset,cases=rows,
        native_language_and_modal_are_host_substitutes=True,original_native_UI_executed=False,
        media_or_save_recovery_tested=False,physical_execution=False)
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=len(rows),report=pin(out/'RESULT.json'))))
if __name__=='__main__':main()
