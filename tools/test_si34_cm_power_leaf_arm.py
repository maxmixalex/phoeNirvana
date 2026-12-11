#!/usr/bin/env python3
"""Execute exact original and adapted SRAM leaf instructions in ARM926.

This is an explicit two-phase component fixture, not an ON/whole-OS test.
Unicorn executes its own CP15/MMU/cache instructions and stops at native WFI.
The second phase represents an external wake; no guest instruction/register
is replaced. DMC command responses use the pinned model's existing semantics.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UcError,UC_MEM_READ,UC_MEM_WRITE
from unicorn.arm_const import UC_CPU_ARM_926,UC_ARM_REG_CPSR,UC_ARM_REG_SP,UC_ARM_REG_PC
from si34_usb_cable_profile import pin
STOCK='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
BASE=0xa4001000;SIZE=1004;WFI_NEXT=BASE+0xac;CONTROL=0x5107f

def execute(code,ttbr,expect_wrong_L1=False,stall_pause=False):
 u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(UC_CPU_ARM_926)
 u.mem_map(0xa4000000,0x20000);u.mem_write(BASE,code)
 if ttbr==0x10afc000:u.mem_map(ttbr,0x4000)
 table=[(i<<20)|0xc12 for i in range(4096)];table[0]=0xa4000c12
 u.mem_write(ttbr,struct.pack('<4096I',*table))
 for a in (0x8fff0000,0x90000000,0x900b0000):u.mem_map(a,4096)
 u.mem_write(0x900b0018,struct.pack('<I',0x0c002a7d))
 u.reg_write(UC_ARM_REG_CPSR,0xd3);u.reg_write(UC_ARM_REG_SP,0x119f7000)
 for cr,value in ((2,ttbr),(3,3),(1,CONTROL)):u.cpr_write(15,0,cr,0,0,0,False,value)
 status=1;commands=[];events=[];memory=[];armed=False
 def memory_access(uc,access,a,n,v,_):
  nonlocal status,armed
  pc=uc.reg_read(UC_ARM_REG_PC)
  if BASE<=a and a+n<=BASE+SIZE and access==UC_MEM_READ:return
  if a==ttbr and access==UC_MEM_WRITE:
   assert n==4 and v==0xc12 and status==1;memory.append(dict(pc=pc,address=a,value=v));return
  assert n==4,(hex(a),n)
  if access==UC_MEM_READ:
   assert a in (0x8fff0000,0x900b0018,0x90000154),hex(a)
   if a==0x8fff0000:uc.mem_write(a,struct.pack('<I',status|0x80))
   v=int.from_bytes(uc.mem_read(a,n),'little')
  else:
   assert a in (0x8fff0004,0x8fff0008,0x900b0018,0x90000154,0x900b000c,0x900b0014),hex(a)
   if a==0x8fff0004:
    assert v in (0,1,2,3);commands.append(v)
    if not(stall_pause and v==3):status={0:1,1:3,2:2,3:2}[v]
   elif a==0x8fff0008:assert v==0x40000
   elif a==0x900b000c:assert status==3 and v==0x3a;armed=True
   elif a==0x900b0014:assert v==0x3f
  events.append(dict(pc=pc,write=access==UC_MEM_WRITE,address=a,value=v))
 u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory_access)
 u.emu_start(BASE+0x14,0,count=1000)
 if stall_pause:
  assert not armed and commands==[3]and status==1 and not memory
  return dict(expected_DMC_wait=True,PC=u.reg_read(UC_ARM_REG_PC),PMU_command_issued=False)
 assert u.reg_read(UC_ARM_REG_PC)==WFI_NEXT and status==3 and armed and commands==[3,1]
 sleep=dict(PC=WFI_NEXT,DMC_status=status,CP15_control=u.cpr_read(15,0,1,0,0,0,False),SP=u.reg_read(UC_ARM_REG_SP))
 assert sleep['CP15_control']==CONTROL&~0x1007
 error=None
 try:u.emu_start(WFI_NEXT,0,count=1000)
 except UcError as e:error=str(e)
 if expect_wrong_L1:
  assert error and u.reg_read(UC_ARM_REG_PC)==BASE+0xdc and status==1
  return dict(expected_unmapped_old_L1_rejection=True,error=error,PC=u.reg_read(UC_ARM_REG_PC),sleep=sleep,MMIO=events)
 assert error is None and u.reg_read(UC_ARM_REG_PC)==0 and status==1 and commands==[3,1,2,0]
 assert u.cpr_read(15,0,1,0,0,0,False)==CONTROL and u.cpr_read(15,0,2,0,0,0,False)==ttbr
 assert u.reg_read(UC_ARM_REG_SP)==0x119f7000 and len(memory)==1 and memory[0]['address']==ttbr
 assert bytes(u.mem_read(BASE,SIZE))==code
 return dict(sleep=sleep,ROM_branch_reached=True,DMC_commands=commands,DMC_status=status,MMIO=events,memory_writes=memory,
  CP15_control_restored=True,TTBR_preserved=True,SP_unchanged=True,stack_unmapped=True,code_unchanged=True,
  DRAM_access_during_DMC_sleep=False)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--stock',type=Path,required=True);p.add_argument('--leaf',type=Path,required=True);p.add_argument('--model-misc',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 paths=[a.stock,a.leaf,a.model_misc,Path(__file__)];pins=[pin(x)for x in paths];assert pins[0]['sha256']==STOCK
 original=a.stock.read_bytes()[0xb6db4:0xb71a0];adapted=a.leaf.read_bytes();assert len(original)==len(adapted)==SIZE
 expected=bytearray(original);struct.pack_into('<I',expected,0x3e4,0xa4004000);assert adapted==expected
 model=a.model_misc.read_text();assert 'case 1: memctl_cx.status = 3;'in model and 'case 2: case 3: memctl_cx.status = 2;'in model and 'case 0: memctl_cx.status = 1;'in model
 runs=dict(stock_original=execute(original,0x10afc000),modern_original_rejected=execute(original,0xa4004000,True),modern_adapted=execute(adapted,0xa4004000),DMC_pause_stalled=execute(adapted,0xa4004000,stall_pause=True))
 assert runs['stock_original']['MMIO']==runs['modern_adapted']['MMIO']
 assert pins==[pin(x)for x in paths];a.output.mkdir(parents=True,exist_ok=False)
 j=dict(schema='si34-CM-modern-SRAM-leaf-actual-ARM/1',passed=True,inputs=pins,runs=runs,
  execution_engine='Unicorn ARM926, native CP15/MMU instruction execution',native_instruction_or_return_substitution=False,
  declared_fixtures=['identity section L1 with original/modern TTBR','128KiB SRAM','DMC responses matching retained model switch','observed stock PMU/gpio values','external wake represented by second emulation phase'],
  leaf_SP_memory_unmapped=True,NAND_opened=False,ROM_executed=False,ON_input_qualified=False,modern_whole_sleep_resume_qualified=False,physical_execution=False,input_files_unchanged=True)
 (a.output/'RESULT.json').write_text(json.dumps(j,indent=2)+'\n');print(json.dumps(dict(passed=True,cases=len(runs),output=str(a.output))))
if __name__=='__main__':main()
