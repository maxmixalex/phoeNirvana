#!/usr/bin/env python3
"""Read current modern bytes and real CM sleep/Boot1 evidence; execute no guest."""
import argparse,gzip,hashlib,json,struct
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
from si34_usb_cable_profile import pin
from pack_si34_cm_power_evidence import ram_offset
BASE=0x10000000
RANGES={
 'modern_record_header':(0x10107188,0x10107218),
 'modern_record_dispatch':(0x10107218,0x101072d4),
 'modern_SRAM_save':(0x10106db8,0x10106f64),
 'modern_resume_callback':(0x101072e4,0x10107354),
 'modern_context_save':(0x101077b4,0x101078a8),
 'modern_context_restore':(0x101078a8,0x10107980),
 'modern_restore_TTBR':(0x101079a8,0x101079d4),
 'modern_SRAM_initializer_stub':(0x10104a2c,0x10104a30),
 'modern_final_PMU':(0x10002158,0x10002184),
 'modern_class15_lookup':(0x10001df8,0x10001e24),
 'modern_Off_quiesce_resume':(0x10107584,0x10107614)}
STOCK={'stock_record_header':(0x100b4e18,0x100b4eac),
 'stock_resume_callback':(0x100b4fb8,0x100b5094),
 'stock_SRAM_leaves':(0x100b6db4,0x100b71a0)}

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--runtime',type=Path,required=True)
 p.add_argument('--baseline',type=Path,required=True);p.add_argument('--stock',type=Path,required=True)
 p.add_argument('--sleep',type=Path,required=True);p.add_argument('--wake-trace',type=Path,required=True)
 p.add_argument('--output',type=Path,required=True);a=p.parse_args();names=('runtime','baseline','stock','sleep','wake_trace')
 pins={k:pin(getattr(a,k))for k in names};runtime=a.runtime.read_bytes();baseline=a.baseline.read_bytes();stock=a.stock.read_bytes()
 assert pins['baseline']['sha256']=='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
 assert pins['stock']['sha256']=='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
 cs=Cs(CS_ARCH_ARM,CS_MODE_ARM);cs.skipdata=True;code={}
 for source,ranges in ((runtime,RANGES),(stock,STOCK)):
  for name,(lo,hi)in ranges.items():
   b=source[lo-BASE:hi-BASE];assert len(b)==hi-lo
   code[name]=dict(start=lo,end=hi,sha256=hashlib.sha256(b).hexdigest(),hex=b.hex(),
    disassembly=[dict(pc=i.address,instruction=i.mnemonic+' '+i.op_str)for i in cs.disasm(b,lo)])
   if source is runtime:code[name]['equal_retained_CM24']=b==baseline[lo-BASE:hi-BASE]
 assert all(v['equal_retained_CM24']for k,v in code.items()if k.startswith('modern_'))
 assert runtime[0x104a2c:0x104a30].hex()=='1eff2fe1'
 off=ram_offset(a.sleep);memory=off-0x80000
 with gzip.open(a.sleep,'rb')as f:
  f.seek(memory+(65<<20)+12+48+102);fastboot=f.read(4096);assert len(fastboot)==4096
  f.seek(off+(32<<20)+0x9700);leaf=f.read(1004)
 assert leaf==stock[0xb6db4:0xb71a0]
 words=list(struct.unpack('<64I',fastboot[:256]));assert words[:6]==[0xb1a7e3b1,1,0x100b4fb8,0x10afc000,0xa4000c12,0x161002]
 reads=[]
 for l in a.wake_trace.open():
  x=json.loads(l)
  if x.get('kind')=='mmio'and not x['write']and 0x90030000<=x['address']<0x90030100 and x['pc']<0x80000:reads.append(x)
 assert len(reads)>64 and any(x['address']==0x90030014 and x['value']==words[5]for x in reads)
 for k in names:assert pin(getattr(a,k))==pins[k]
 result=dict(schema='si34-modern-CM-fastboot-contract-readonly/1',inputs=pins,code=code,
  actual_CM_sleep_header=dict(words=words,hex=fastboot[:256].hex(),sha256=hashlib.sha256(fastboot[:256]).hexdigest()),
  actual_Boot1_fastboot_reads=reads,original_CM_SRAM_1004_bytes_equal=True,
  shared_header=dict(address=0x90030000,bytes=256,magic=0xb1a7e3b1,version=1,resume_offset=8,TTBR_offset=12,first_PTE_offset=16,platform_word_offset=20,checksum_offset=40),
  modern_header=dict(global_base=0x113f724c,record_base=0x113f725c,resume=0x101072e4,TTBR=0xa4004000,
   platform_word='(FTDDR3030[0x28] >> 12) & 0x1ffe',context_save=0x101077b4,context_restore=0x101078a8),
  CM_header=dict(resume=0x100b4fb8,TTBR=0x10afc000,platform_word='full PMU[0x00] clock load word'),
  modern_SRAM_saved_extents=[[0xa4004000,0xa4008000],[0xa4000000,0xa4000100],[0xa4001000,0xa40019f4],[0xa40019f4,0xa4002a10],[0xa4012eb0,0xa40130b0]],
  integration_required=['CM header encoder retains modern resume callback/context/checksum while supplying CM clock word',
   'CM-specific PMU request backend; current class15 Aladdin predicate does not match CM ASIC',
   'Explicit runtime SRAM ownership for CM capsule and DDR-safe stack; old stock addresses are not ownership',
   'Preserve modern MMU/vector/SRAM save-and-restore and resident-private tables; test OS6.4 itself from new model cold boot'],
  caveats=['Header compatibility is code and stock evidence, not modern resume execution qualification',
   'Current 10104a2c is BX LR; cannot rely on it to reinstall a CM SRAM backend',
   'No CXII MMIO alias, no bypassed PMU failure, no old snapshot migration'],
  guest_executed=False,inputs_unchanged=True,guest_or_model_modified=False,physical_qualification=False)
 a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(dict(passed=True,modern_ranges=len(RANGES),stock_ranges=len(STOCK),Boot1_reads=len(reads))))
if __name__=='__main__':main()
