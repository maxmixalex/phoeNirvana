#!/usr/bin/env python3
"""Execute exact promoter ARM instructions; intercept only public SDK boundaries.

This verifies fresh-install CX promoter dialogs; original OS/filesystem remain unqualified.
"""
import argparse,json,hashlib,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_SP,UC_ARM_REG_CPSR

def pin(p):return {'path':str(p.resolve()),'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
def verify(build_path):
 b=json.loads(build_path.read_text())
 for spec in [b['artifact'],b['elf'],*b['sources'].values()]:
  p=pin(Path(spec['path']));assert p==spec,('input changed',spec['path'])
 with open(b['elf']['path'],'rb')as f:
  elf=ELFFile(f);sy={s.name:s.entry.st_value for s in elf.get_section_by_name('.symtab').iter_symbols()}
 blob=Path(b['artifact']['path']).read_bytes();assert blob[:4]==b'PRG\0';blob=blob[4:]
 for name,number in [('pn_control_irqs',14),('pn_show_dialog',30)]:
  assert name in sy,('missing public ABI wrapper',name)
  assert struct.unpack_from('<I',blob,sy[name]+4)[0]==0xef000000|number
 cases=[]
 for label,alloc,result,message in [('memory',0,-5601,'No validation memory.'),('success',0x12000000,0,'Exact new container verified.'),('incomplete',0x12000000,-5603,'Promotion incomplete.')]:
  for base in [0x11000000,0x111eab6c]:
   u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.mem_map(base&~4095,65536);u.mem_write(base,blob)
   u.mem_map(0x18000000,65536);u.mem_map(0x12000000,65536);u.mem_map(0x40000000,4096)
   u.reg_write(UC_ARM_REG_CPSR,0x13);u.reg_write(UC_ARM_REG_SP,0x1800fff0);u.reg_write(UC_ARM_REG_LR,0x40000000)
   calls=[];mask=7;dialog=[]
   def ret(v=0):u.reg_write(UC_ARM_REG_R0,v&0xffffffff);u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))
   def utf16(p,limit):
    assert 0x18000000<=p<p+limit*2<=0x18010000
    data=bytes(u.mem_read(p,limit*2));w=struct.unpack('<'+'H'*limit,data);assert 0 in w
    return ''.join(chr(x)for x in w[:w.index(0)])
   def hook(uc,pc,size,userdata):
    nonlocal mask
    if pc==0x40000000:u.emu_stop();return
    for name in ['pn_malloc','pn_free','pni_promote','pn_control_irqs','pn_show_dialog']:
     if pc!=base+sy[name]:continue
     r=[u.reg_read(k)for k in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)];calls.append(name)
     if name=='pn_malloc':assert r[0]==4096;ret(alloc)
     elif name=='pn_free':assert r[0]==alloc;ret()
     elif name=='pni_promote':assert r[1]==alloc and r[2]==0;ret(result)
     elif name=='pn_control_irqs':previous=mask;mask=r[0];ret(previous)
     else:
      assert r[0]==0 and mask==0;assert utf16(r[1],24)=='Container staging'
      body=utf16(r[2],160);assert body.startswith(message),body
      p,z=struct.unpack('<2I',u.mem_read(r[3],8));assert z==0 and bytes(u.mem_read(p,4))==b'DLG\0'
      dialog.append({'kind':r[0],'body':body,'UTF16':True,'DLG_descriptor':True});ret()
     return
   handle=u.hook_add(UC_HOOK_CODE,hook);u.emu_start(base+sy['pn_main'],0x40000004,count=20000,timeout=1000000)
   assert u.reg_read(UC_ARM_REG_PC)==0x40000000 and u.reg_read(UC_ARM_REG_R0)==result&0xffffffff
   assert len(dialog)==1 and mask==7 and calls.count('pn_control_irqs')==2
   cases.append({'path':label,'load_address':hex(base),'result':result,'SDK_calls':calls,'dialog':dialog[0],'original_interrupt_mask_restored':True})
   u.hook_del(handle);u = None
 return {'schema':'cx64-promoter-dialog-ARM-boundary/1','result':'pass','build':pin(build_path),'tester':pin(Path(__file__)),'cases':cases,'original_OS_executed':False,'NAND_or_guest_files_touched':False,'filesystem_semantics_qualified_by_this_test':False,'instruction_boundary':'Actual compiled ARM pn_main/message; malloc/free/promotion and public SDK calls intercepted at their entry boundaries.'}
if __name__=='__main__':
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--build',type=Path,required=True);ap.add_argument('--output',type=Path,required=True);a=ap.parse_args();r=verify(a.build)
 with a.output.open('x')as f:json.dump(r,f,indent=2);f.write('\n')
 print(json.dumps(pin(a.output)))
