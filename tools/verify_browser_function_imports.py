#!/usr/bin/env python3
"""Execute actual linked browser call sites and inspect callee instruction state.

The native functions, ownership check and scheduler yield return zero through
explicit fixtures. This checks ARM/Thumb wiring, not native ownership, power,
storage behavior or whole-system acceptance. An optional old build demonstrates
the original untyped-import regression without executing its invalid ARM decode.
"""
import argparse
import json
from pathlib import Path
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP
from build_si34_browser import START, load_module, function_import_abi
from si34_cm24_return import pin, check


def inspect(path):
    m,data,sy=load_module(path)
    abi=function_import_abi(m['save_module']['path'],m['nest_module']['path'],m['imports'])
    cases={'begin_lease':['pnlog_cm24_pause','pnns_cm24_acquire'],
           'end_lease':['pnns_cm24_release','pnlog_cm24_resume'],
           'sync_fs':['pnfs_cm24_sync'],'poll':['pnnest_cm24_power_poll']}
    output=[]
    for caller,expected in cases.items():
        uc=Uc(UC_ARCH_ARM,UC_MODE_ARM);uc.mem_map(0x10000000,32*1024*1024)
        uc.mem_write(START,data)
        uc.reg_write(UC_ARM_REG_CPSR,0x13);uc.reg_write(UC_ARM_REG_SP,0x11fff000)
        stop=0x10001000;uc.reg_write(UC_ARM_REG_LR,stop);uc.reg_write(UC_ARM_REG_R0,0)
        observed=[];ended=[]
        native={row['address']&~1:(name,row)for name,row in abi.items()}
        fixture={sy['held']&~1,0x10338ee4}
        def returned():
            uc.reg_write(UC_ARM_REG_R0,0);uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
        def code(unused,address,size,context):
            if address==stop:ended.append(True);uc.emu_stop();return
            if address in fixture:returned();return
            if address in native:
                name,row=native[address]
                state='thumb'if uc.reg_read(UC_ARM_REG_CPSR)&0x20 else'arm'
                observed.append(dict(function=name,address=address,state=state,expected=row['state']))
                returned()
        uc.hook_add(UC_HOOK_CODE,code)
        uc.emu_start(sy[caller],0,count=3000)
        check(ended and uc.reg_read(UC_ARM_REG_R0)==0,'linked call did not return: '+caller)
        check([r['function']for r in observed]==expected,'linked service call order differs: '+caller)
        output.append(dict(caller=caller,calls=observed,all_states_match=all(r['state']==r['expected']for r in observed)))
    return dict(module=pin(path),cases=output,all_states_match=all(c['all_states_match']for c in output))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--browser',type=Path,required=True)
    p.add_argument('--reproducer',type=Path)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();result=dict(schema='si34-browser-linked-call-state/1',verifier=pin(__file__),fixed=inspect(a.browser),
        native_service_results_stubbed=True,ownership_and_scheduler_stubbed=True,
        physical_execution=False,whole_system_qualified=False)
    check(result['fixed']['all_states_match'],'fixed browser has an invalid instruction-state import')
    if a.reproducer:
        result['old_untyped_reproducer']=inspect(a.reproducer)
        rows=result['old_untyped_reproducer']['cases']
        bad=[r for c in rows for r in c['calls']if r['state']!=r['expected']]
        check(len(bad)==1 and bad[0]['function']=='pnnest_cm24_power_poll'and
              bad[0]['state']=='arm'and bad[0]['expected']=='thumb','old specific ABI regression was not reproduced')
    with a.output.open('x')as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps(dict(output=pin(a.output),all_six_imports_match=True,
                         old_regression_reproduced=bool(a.reproducer),whole_system_qualified=False)))


if __name__=='__main__':main()
