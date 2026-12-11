#!/usr/bin/env python3
"""Actual ARM bounded-completion negative tests with explicit MMIO fixtures.

The hardware model cannot produce these busy/error states; these are component
contract fixtures, not physical error observations or timing qualification.
"""
from pathlib import Path
import argparse,hashlib,io,json,struct
def pin(p):
 b=p.read_bytes();return dict(path=str(p.resolve()),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
 from elftools.elf.elffile import ELFFile
 import unicorn as un
 import unicorn.arm_const as ar
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--probe',type=Path,required=True);p.add_argument('--raw',type=Path,required=True)
 p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 e=ELFFile(io.BytesIO(a.probe.read_bytes()));s={x.name:x['st_value'] for x in e.get_section_by_name('.symtab').iter_symbols()}
 cases=[]
 for name,controller,nand,interface,expect in [
     ('ready-success',32,64,0x81000000,0),('controller-not-ready',0,64,0x81000000,32),
     ('nand-not-ready',32,0,0x81000000,33),('nand-program-failure',32,65,0x81000000,33),
     ('write-enable-still-set',32,192,0x81000000,33),('wrong-interface',32,64,0x80000000,31)]:
  u=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
  for va,n in [(0x10000000,0xc00000),(0x11000000,0x100000),(0x11e10000,0x30000),
               (0x81000000,4096),(0x81280000,4096),(0x8fff1000,4096)]:u.mem_map(va,n)
  u.mem_write(0x10000000,a.raw.read_bytes())
  for seg in e.iter_segments():
   if seg['p_type']=='PT_LOAD' and seg['p_filesz']:u.mem_write(seg['p_vaddr'],seg.data())
  u.mem_write(s['pnr_physical31_stats'],struct.pack('<9I',1,0,1,1,1,120930304,59008,0,0))
  u.mem_write(0x10b22d38,struct.pack('<III',0x8fff1000,interface,1))
  u.mem_write(0x8fff1000,struct.pack('<I',controller));u.mem_write(0x81280000,bytes([nand]))
  accesses=[];instructions=[0]
  def memory(uc,access,address,size,value,unused):
   if address>=0x80000000:accesses.append(dict(access=access,address=address,bytes=size))
  def code(uc,address,size,unused):instructions[0]+=1
  u.hook_add(un.UC_HOOK_MEM_READ|un.UC_HOOK_MEM_WRITE,memory);u.hook_add(un.UC_HOOK_CODE,code)
  def call():
   u.reg_write(ar.UC_ARM_REG_CPSR,0xd3);u.reg_write(ar.UC_ARM_REG_SP,0x11100000)
   u.reg_write(ar.UC_ARM_REG_LR,0x11e30000);u.reg_write(ar.UC_ARM_REG_R0,0)
   for i in range(4,12):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
   u.emu_start(s['pnr_physical31_complete'],0x11e30000,count=1000)
   assert u.reg_read(ar.UC_ARM_REG_PC)==0x11e30000 and u.reg_read(ar.UC_ARM_REG_SP)==0x11100000
   assert all(u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==0xabc00000+i for i in range(4,12))
   return u.reg_read(ar.UC_ARM_REG_R0)
  rc=call();state=list(struct.unpack('<9I',u.mem_read(s['pnr_physical31_stats'],36)))
  assert rc==(0 if not expect else 0xffffffff) and state[1]==expect
  assert state[0]==(1 if not expect else 3) and state[7]==(1 if not expect else 0)
  before=len(accesses)
  if expect:
   assert call()==0xffffffff and len(accesses)==before,'failed lifecycle retried MMIO'
  cases.append(dict(name=name,returncode=rc,physical_state=state,MMIO=accesses,instructions=instructions[0],passed=True))
 out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
 report=dict(schema='phoe-si34-arm-completion-contract/1',passed=True,cases=cases,source=pin(Path(__file__)),
     probe=pin(a.probe),raw=pin(a.raw),hardware=False,MMIO_is_explicit_fixture=True,original_NTM_status_code_executed=True)
 (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(dict(passed=True,cases=len(cases),report=str(out/'RESULT.json'))))
if __name__=='__main__':main()
