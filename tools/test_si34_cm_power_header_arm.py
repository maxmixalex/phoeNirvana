#!/usr/bin/env python3
"""Execute the complete native modern record builder and CRC in bounded ARM.

Only RAM/SRAM and the exact PMU or FTDDR register are declared component
fixtures. No native callee is intercepted, no return value is substituted,
no NAND is opened, and this is not a boot or whole-power qualification.
"""
import argparse,hashlib,json,struct,time
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UcError
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_CPSR
from si34_usb_cable_profile import pin
BASE=0x10000000;GLOBAL=0x113f724c;STOP=0x0fff0000;STACK=0x11ff8000

def execute(image,modern_mmio=False,unmapped=False):
 raw=image.read_bytes();u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.mem_map(BASE,32<<20);u.mem_write(BASE,raw)
 u.mem_map(0xa4000000,0x20000);u.mem_write(0xa4004000,struct.pack('<I',0xa4000c12))
 u.mem_map(0x90030000,0x1000);u.mem_write(0x90030000,bytes([0xa5])*256)
 if not unmapped:
  address=0x90120028 if modern_mmio else 0x900b0000
  u.mem_map(address&~4095,4096);u.mem_write(address,struct.pack('<I',0x01234000 if modern_mmio else 0x161002))
 u.mem_write(GLOBAL,bytes(0x300));u.mem_write(GLOBAL+0x28,struct.pack('<I',2))
 # Prepared CPU-context record is a declared fixture; original constructor
 # and checksum code run without interception and must preserve this slot.
 context=bytes((i^0x5a)for i in range(256));u.mem_write(0x11900000,context)
 u.reg_write(UC_ARM_REG_CPSR,0xd3);u.reg_write(UC_ARM_REG_SP,STACK);u.reg_write(UC_ARM_REG_LR,STOP)
 u.reg_write(UC_ARM_REG_R0,0x11900000);u.reg_write(UC_ARM_REG_R1,256);u.reg_write(UC_ARM_REG_R2,1)
 u.emu_start(0x100fea98,STOP,timeout=1000000,count=100000)
 assert u.reg_read(UC_ARM_REG_PC)==STOP
 context_row=struct.pack('<4I',0x11900000,0x11900100,1,u.reg_read(UC_ARM_REG_R0))
 u.mem_write(GLOBAL+0x3c,context_row);u.mem_write(GLOBAL+0x118,b'CONTEXT!')
 u.reg_write(UC_ARM_REG_CPSR,0xd3);u.reg_write(UC_ARM_REG_SP,STACK);u.reg_write(UC_ARM_REG_LR,STOP)
 reads=[];writes=[];bad=[]
 def reading(uc,access,a,n,v,user):
  reads.append(dict(address=a,bytes=n,value=int.from_bytes(uc.mem_read(a,n),'little')))
 def writing(uc,access,a,n,v,user):
  if not(GLOBAL<=a and a+n<=GLOBAL+0x300 or 0x11ff0000<=a and a+n<0x12000000 or 0x90030000<=a and a+n<=0x90030100):bad.append((a,n));uc.emu_stop()
  writes.append(dict(address=a,bytes=n,value=v))
 u.hook_add(UC_HOOK_MEM_READ,reading,begin=0x90000000,end=0x901fffff)
 u.hook_add(UC_HOOK_MEM_WRITE,writing)
 started=time.monotonic();error=None
 try:u.emu_start(0x10107188,STOP,timeout=60000000,count=250000000)
 except UcError as e:error=str(e)
 elapsed=time.monotonic()-started;pc=u.reg_read(UC_ARM_REG_PC)
 if unmapped:
  assert error and pc==0x101071a8
  return dict(expected_MMIO_rejection=True,PC=pc,error=error,elapsed_seconds=elapsed)
 assert error is None and pc==STOP and not bad,(error,hex(pc),bad)
 result=bytes(u.mem_read(0x90030000,256));assert result==bytes(u.mem_read(GLOBAL+0x10,256))
 words=struct.unpack('<64I',result);assert words[:5]==(0xb1a7e3b1,1,0x101072e4,0xa4004000,0xa4000c12)
 expected=(0x01234000>>12)&0x1ffe if modern_mmio else 0x161002
 assert words[5]==expected and words[6]==5
 assert bytes(u.mem_read(GLOBAL+0x3c,16))==context_row
 # Run the actual native CRC again over the published record with its CRC
 # field zero, matching the pre-publication state of the native builder.
 zeroed=bytearray(result);zeroed[0x28:0x2c]=bytes(4);u.mem_write(0x11901000,bytes(zeroed))
 u.reg_write(UC_ARM_REG_R0,0x11901000);u.reg_write(UC_ARM_REG_R1,256);u.reg_write(UC_ARM_REG_R2,1)
 u.reg_write(UC_ARM_REG_SP,STACK);u.reg_write(UC_ARM_REG_LR,STOP)
 u.emu_start(0x100fea98,STOP,timeout=1000000,count=100000)
 assert u.reg_read(UC_ARM_REG_PC)==STOP and u.reg_read(UC_ARM_REG_R0)==words[10]
 assert len(reads)==1 and reads[0]['address']==(0x90120028 if modern_mmio else 0x900b0000)
 return dict(returned=True,elapsed_seconds=elapsed,header_hex=result.hex(),header_sha256=hashlib.sha256(result).hexdigest(),
  header_words=list(words),MMIO_reads=reads,native_CRC_recomputed=True,context_record_preserved=True,
  writes=len(writes),writes_outside_declared_spans=bad,SP_restored=u.reg_read(UC_ARM_REG_SP)==STACK)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--header',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
 a=p.parse_args();j=json.loads(a.header.read_text());source=Path(j['input_runtime']['path']);new=Path(j['model_image']['path'])
 assert pin(source)==j['input_runtime']and pin(new)==j['model_image'];a.output.mkdir(parents=True,exist_ok=False)
 runs=dict(CXII_original=execute(source,True),CM_original_rejected=execute(source,unmapped=True),CM_candidate=execute(new))
 assert pin(source)==j['input_runtime']and pin(new)==j['model_image']
 r=dict(schema='si34-modern-CM-header-actual-ARM-component/1',passed=True,inputs=[pin(a.header),pin(source),pin(new),pin(__file__)],
  runs=runs,native_functions_executed=['10107188 complete header','10107024/1010709c/10107114 record constructors','100fea98 CRC and native helpers','10106ce8 fastboot publication'],
  native_callees_intercepted=False,declared_fixtures=['initialized 32MiB RAM containing complete compiled image','SRAM L1 first PTE','prepared CPU-context row','stack','one real-platform-shaped MMIO word'],
  NAND_opened=False,whole_boot_or_resume_qualified=False,physical_execution=False)
 (a.output/'RESULT.json').write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(dict(passed=True,cases=len(runs),output=str(a.output))))
if __name__=='__main__':main()
