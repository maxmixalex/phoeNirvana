#!/usr/bin/env python3
"""Execute the pinned resident volume barrier with explicit original-API fixtures.

Compiled identity, lock pairing, policy, lease, completion and error checks run
as ARM/Thumb instructions. Native callbacks and completion hardware are fixtures;
this report is neither a NAND run nor whole-system qualification.
"""
import argparse,hashlib,io,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
import unicorn as uc
import unicorn.arm_const as ar

def pin(path):
 p=Path(path);return dict(path=str(p.resolve()),bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest())
def execute(build,case):
 b=json.loads(build.read_text());assert pin(b['elf']['path'])==b['elf'];s=b['symbols']
 e=ELFFile(io.BytesIO(Path(b['elf']['path']).read_bytes()));u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
 u.mem_map(0x10000000,0x2000000);u.mem_map(0x18000000,0x10000);u.mem_map(0x19000000,4096)
 for p in e.iter_segments():
  if p['p_type']=='PT_LOAD':u.mem_write(p['p_vaddr'],p.data())
 def put(p,v):u.mem_write(p,struct.pack('<I',v&0xffffffff))
 def word(p):return struct.unpack('<I',u.mem_read(p,4))[0]
 def ret(v):u.reg_write(ar.UC_ARM_REG_R0,v&0xffffffff);u.reg_write(ar.UC_ARM_REG_PC,u.reg_read(ar.UC_ARM_REG_LR))
 context,other,file,anchor=0x110f0000,0x110f0400,0x110f0800,0x110f0c00
 for p in (context,other):u.mem_write(p+12,struct.pack('<H',0xfa6 if case=='wrong_policy'else 0xfa7))
 for p in (file,anchor):u.mem_write(p,b'\x01\0')
 receipt=0x18000000;lease=0x19000100;stop=0x19000000;stack=0x1800f000
 state=dict(locks=0,resolves=0,releases=0,helper=0,complete=0,lease=0);events=[]
 watched={lease,0x1039a38c,0x1039a3c8,0x103b29c8,0x10399f98,s['pnr_physical31_complete']&~1}
 def hook(cpu,pc,size,unused):
  if pc not in watched:return
  a=cpu.reg_read(ar.UC_ARM_REG_R0);b0=cpu.reg_read(ar.UC_ARM_REG_R1);c=cpu.reg_read(ar.UC_ARM_REG_R2)
  if pc==lease:
   state['lease']+=1;assert b0==83
   ret(int(case=='wrong_epoch'or(case=='lost_lease'and state['helper']>0)));return
  if pc==0x1039a38c:ret(0);return
  if pc==0x1039a3c8:
   state['resolves']+=1
   if case=='wrong_fd'and a==7:ret(-1);return
   assert a in (7,8);ctx=other if (case=='wrong_volume'and a==7)or(case=='remounted'and state['helper'])else context
   put(b0,file if a==7 else anchor);put(c,ctx);state['locks']+=1;events.append(dict(op='acquire',fd=a,context=ctx));ret(0);return
  if pc==0x103b29c8:
   assert state['locks']==1 and a in (context,other);state['releases']+=1
   if case=='release_error'and state['releases']==3:events.append(dict(op='failed_release'));ret(0);return
   state['locks']-=1;events.append(dict(op='release',context=a));ret(1);return
  if pc==0x10399f98:
   assert state['locks']==1 and a==context and b0==0;state['helper']+=1
   assert word(receipt+32)==1,'Readonly flags were replaced or synthesized'
   events.append(dict(op='original_full_commit_fixture',context=a,mask=b0,lock_held=True));ret(-1 if case=='commit_error'else 0);return
  assert state['locks']==0;state['complete']+=1;events.append(dict(op='controller_completion_fixture'))
  if case!='completion_error':put(s['pnr_physical31_stats']+28,word(s['pnr_physical31_stats']+28)+1)
  put(s['pnr_physical31_last_controller'],0 if case=='controller_not_ready'else 0x20)
  put(s['pnr_physical31_last_nand'],0x41 if case=='nand_error'else 0x40)
  if case=='identity_changed':u.mem_write(file,b'\x05\0')
  ret(-1 if case=='completion_error'else 0)
 u.hook_add(uc.UC_HOOK_CODE,hook)
 symbol='pnnest_commit31_file'if case=='readonly_public_flush_refused'else'pnnest_commit31_volume'
 u.reg_write(ar.UC_ARM_REG_CPSR,0x13);u.reg_write(ar.UC_ARM_REG_SP,stack);u.reg_write(ar.UC_ARM_REG_LR,stop)
 for i in range(4,12):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),0x69000000+i)
 for i,v in enumerate((receipt,7,8,83,lease,0)):
  if i<4:u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),v)
  else:put(stack+4*(i-4),v)
 u.emu_start(s[symbol],stop,count=200000,timeout=3000000)
 assert u.reg_read(ar.UC_ARM_REG_PC)==stop and u.reg_read(ar.UC_ARM_REG_SP)==stack
 assert all(u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==0x69000000+i for i in range(4,12))
 result=struct.unpack('<i',struct.pack('<I',u.reg_read(ar.UC_ARM_REG_R0)))[0]
 expected=0 if case=='readonly_volume_complete'else -6103 if case in ('wrong_epoch','wrong_policy','lost_lease')else -6104 if case in ('readonly_public_flush_refused','wrong_volume','remounted','identity_changed')else -6102
 assert result==expected,(case,result,expected,state,events)
 assert word(receipt)==(2 if result==0 else 3)
 assert state['locks']==int(case=='release_error')
 if case in ('wrong_epoch','wrong_fd','wrong_volume','wrong_policy','readonly_public_flush_refused'):assert state['helper']==state['complete']==0
 if case in ('commit_error','release_error','lost_lease'):assert state['helper']==1 and state['complete']==0
 assert word(receipt+36)==word(receipt+40),'A direct volume barrier claimed a public file flush'
 return dict(name=case,passed=True,result=result,events=events,counts=state,receipt=list(struct.unpack('<16I',u.mem_read(receipt,64))),source_delete_operation=False)
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();assert not a.output.exists()
 cases=('readonly_public_flush_refused','readonly_volume_complete','wrong_fd','wrong_volume','wrong_epoch','wrong_policy','lost_lease','release_error','commit_error','completion_error','controller_not_ready','nand_error','remounted','identity_changed')
 rows=[execute(a.build,c)for c in cases]
 r=dict(schema='nest-resident-volume-barrier-arm/1',passed=True,build=pin(a.build),tool=pin(__file__),cases=rows,native_callbacks_are_explicit_fixtures=True,actual_compiled_guard=True,native_NAND=False,whole_system=False)
 a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(dict(passed=True,cases=len(rows),report=pin(a.output))))
if __name__=='__main__':main()
