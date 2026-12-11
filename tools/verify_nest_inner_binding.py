#!/usr/bin/env python3
"""Check the paired inner coordinator's actual Nest call and status ordering.

Uses the existing synthetic namespace/logger component fixture. The final
Nest call is an explicit result fixture; no original filesystem or UI runs.
"""
import argparse,json
from pathlib import Path
from unicorn.arm_const import UC_ARM_REG_R0
from test_si34_cm24_inner_return import Machine,TASK
from si34_cm24_inner_return import pin

class BoundMachine(Machine):
    def __init__(self,module,status):
        self.nest_status=status;self.held=0
        super().__init__(module)
        assert self.manifest['nest_module']
    def hook(self,u,pc,size,user):
        if pc==self.symbols['pnns_cm24_acquire']:
            self.held=u.reg_read(UC_ARM_REG_R0)
        if pc==(self.symbols['pnnest_cm24_before_return']&~1):
            assert u.reg_read(UC_ARM_REG_R0)==self.held and self.word(self.held)==1 and self.word(self.held+4)==TASK
            assert [e['name']for e in self.events]==['pause_logger','acquire_namespace']
            self.event('actual_paired_nest_before_return',fallible=False);self.ret(self.nest_status);return
        return super().hook(u,pc,size,user)

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--module',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
    a=ap.parse_args();assert not a.output.exists();rows=[]
    for label,status in (('ok',0),('absent',1),('pending',2),('conflict',-6104),('limit',-6109),('low_battery',4),('io',-6102)):
        m=BoundMachine(a.module,status);rc=m.call('pnret_cm24_inner_quiesce');receipt=m.receipt()
        assert [e['name']for e in m.events]==['pause_logger','acquire_namespace','actual_paired_nest_before_return']
        accepted=status in (0,1,2,-6104,-6109)
        assert (rc==0 and receipt['stage']==2)if accepted else(rc==status and receipt['stage']&0x80000000)
        self_owned=m.word(m.held)==1;assert self_owned
        rows.append(dict(name=label,status=status,returned=rc,passed=True,lease_held=self_owned,receipt=receipt,events=m.events))
    report=dict(schema='nest-inner-paired-order-component/1',passed=True,inner=pin(a.module),
                nest=m.manifest['nest_module'],tool=pin(__file__),cases=rows,
                whole_system=False,original_storage_executed=False,native_NAND=False)
    a.output.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(dict(result=pin(a.output),cases=len(rows),passed=True)))
if __name__=='__main__':main()
