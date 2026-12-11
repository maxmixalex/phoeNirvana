#!/usr/bin/env python3
"""Execute compiled ARM directory-status wrappers against explicit ABI fixtures.

Lower directory calls and current-task lookup are host substitutes. This tests
argument/return preservation and observer isolation, never native I/O or EOF.
"""
import argparse,json,struct
from pathlib import Path
from build_si34_boot_recovery import load_module,START
from si34_cm24_return import pin,check

def main():
    import unicorn as uc
    import unicorn.arm_const as ar
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--module',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    m,blob,s=load_module(a.module);results=[];stop=0x20000000;sp=0x1800ff00;owner=0x114aefbc
    for kind,name,callee,args in [(1,'pnbr_cm24_find_first_lower',0x104d3110,[0x11972e18,0x18001000,0,65535,0x11935c20]),
                                  (2,'pnbr_cm24_find_next_lower',0x104d325c,[0x11935c20])]:
        for active,current,expected,label in [(0,owner,kind,'inactive'),(1,owner,kind,'owner'),(1,owner+0x100,kind,'foreign'),(1,owner,3-kind,'unexpected-call')]:
            for status in (0,18,23,4,-1,-3036):
                u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
                u.mem_map(0x10000000,0x2000000);u.mem_map(0x18000000,0x10000);u.mem_map(stop,4096);u.mem_write(START,blob)
                rec=s['pnbr_cm24'];put=lambda at,v:u.mem_write(at,struct.pack('<I',v&0xffffffff))
                word=lambda at:struct.unpack('<I',u.mem_read(at,4))[0]
                put(rec+8,active);put(rec+12,owner);put(rec+48,expected);calls=[]
                u.reg_write(ar.UC_ARM_REG_CPSR,0x13);u.reg_write(ar.UC_ARM_REG_SP,sp);u.reg_write(ar.UC_ARM_REG_LR,stop)
                for i,v in enumerate(args[:4]):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),v)
                if len(args)>4:put(sp,args[4])
                saved={i:0x5a000000+i for i in range(4,12)}
                for i,v in saved.items():u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),v)
                def code(cpu,pc,size,unused):
                    event=s.get('pnnest_cm24_directory_event')
                    if pc not in (callee,0x10429b58,event):return
                    check(cpu.reg_read(ar.UC_ARM_REG_SP)%8==0,'AAPCS call stack alignment')
                    if pc==callee:
                        seen=[cpu.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))for i in range(min(4,len(args)))]
                        if len(args)>4:seen.append(word(cpu.reg_read(ar.UC_ARM_REG_SP)))
                        check(seen==args,'directory-call arguments changed');calls.append('lower');value=status
                    elif pc==event:
                        check(cpu.reg_read(ar.UC_ARM_REG_R0)==kind and
                              cpu.reg_read(ar.UC_ARM_REG_R1)==status&0xffffffff,'Nest observer arguments changed')
                        calls.append('event');value=0
                    else:calls.append('task');value=current
                    cpu.reg_write(ar.UC_ARM_REG_R0,value&0xffffffff);cpu.reg_write(ar.UC_ARM_REG_PC,cpu.reg_read(ar.UC_ARM_REG_LR))
                u.hook_add(uc.UC_HOOK_CODE,code);u.emu_start(s[name],stop,count=5000)
                check(u.reg_read(ar.UC_ARM_REG_PC)==stop and u.reg_read(ar.UC_ARM_REG_SP)==sp,'wrapper failed to return normally')
                check(u.reg_read(ar.UC_ARM_REG_R0)==status&0xffffffff,'original lower return changed')
                check(all(u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==v for i,v in saved.items()),'callee-saved register changed')
                own=active and current==owner
                check(word(rec+52)==int(bool(own)) and word(rec+56)==int(bool(active and current!=owner)),'observer task isolation')
                if own:check(word(rec+60)==(status if expected==kind else -6007)&0xffffffff,'observed original status changed')
                check(calls==['lower']+(['event']if 'pnnest_cm24_directory_event'in s else [])+
                      (['task']if active else []),'unexpected service calls')
                results.append(dict(wrapper=name,case=label,status=status,args_unchanged=True,return_unchanged=True,callee_saved_and_stack_preserved=True))
    report=dict(schema='si34-compiled-ARM-boot-directory-ABI-fixtures/1',module=pin(a.module),tool=pin(__file__),cases=results,count=len(results),all_passed=True,
        original_native_directory_function_executed=False,filesystem_or_media_tested=False,whole_system_qualified=False,physical_execution=False)
    a.output.parent.mkdir(parents=True,exist_ok=True);check(not a.output.exists(),'new report required');a.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),cases=len(results),all_passed=True)))

if __name__=='__main__':main()
