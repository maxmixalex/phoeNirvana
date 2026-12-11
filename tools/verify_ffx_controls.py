from pathlib import Path
import argparse,io,json,struct,sys,tempfile,hashlib
ROOT=Path(__file__).resolve().parents[1]
ap=argparse.ArgumentParser()
ap.add_argument('--historical-root',type=Path,required=True)
ap.add_argument('--elf',type=Path,required=True)
ap.add_argument('--report',type=Path,required=True)
cli=ap.parse_args();R=cli.historical_root
sys.path[:0]=[str(R/'recovery/review-python-deps'),str(ROOT/'host')]
from unicorn import *
from unicorn.arm_const import *
from elftools.elf.elffile import ELFFile
from phoenand import VirtualNand
from phoenand.protocol import decode_request
ELF=cli.elf;e=ELFFile(io.BytesIO(ELF.read_bytes()));sym={s.name:s['st_value']for s in e.get_section_by_name('.symtab').iter_symbols()}
C=0x30000000;A=C+0x2000;Q=C+0x4000;STOP=0x21000000;SP=0x3001ff00
regs=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3];checks=[];events=[]
def check(name,v):assert v,name;checks.append(name)
with tempfile.TemporaryDirectory(prefix='ffx-control-',dir='/tmp')as td:
 db=VirtualNand(Path(td)/'cow.sqlite',create=True,bad_blocks=(100,101))
 u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(UC_CPU_ARM_926)
 for a,n in [(0x10000000,0x10000),(0x20000000,0x1000),(STOP,0x1000),(C,0x20000)]:u.mem_map(a,n)
 for seg in e.iter_segments():
  if seg['p_type']=='PT_LOAD'and seg['p_filesz']:u.mem_write(seg['p_vaddr'],seg.data())
 def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
 def put(a,v):u.mem_write(a,struct.pack('<I',v))
 state={'offline':False}
 ticket=b'ffx-control-test'
 def transport(uc,pc,n,d):
  p,sz,out=[uc.reg_read(r)for r in regs[1:]];sp=uc.reg_read(UC_ARM_REG_SP)
  q=bytes(uc.mem_read(p,sz));f=decode_request(q);events.append({'op':f.opcode,'page':f.page,'column':f.column,'length':f.length})
  if state['offline']:uc.reg_write(UC_ARM_REG_R0,0xffffffff)
  else:
   reply=db.exchange(q,ticket=ticket);assert len(reply)<=word(sp);uc.mem_write(out,reply);put(word(sp+4),len(reply));uc.reg_write(UC_ARM_REG_R0,0)
  uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
 u.hook_add(UC_HOOK_CODE,transport,begin=0x20000000,end=0x20000000)
 def call(name,*args):
  u.reg_write(UC_ARM_REG_CPSR,0x10);u.reg_write(UC_ARM_REG_SP,SP);u.reg_write(UC_ARM_REG_LR,STOP)
  for i,v in enumerate(args):
   if i<4:u.reg_write(regs[i],v)
   else:put(SP+4*(i-4),v)
  u.emu_start(sym[name],STOP,count=100000000,timeout=10000000)
  assert u.reg_read(UC_ARM_REG_PC)==STOP and u.reg_read(UC_ARM_REG_SP)==SP
  return struct.unpack('<i',struct.pack('<I',u.reg_read(regs[0])))[0]
 u.mem_write(C+0x3000,ticket);u.mem_write(C+0x3020,bytes.fromhex(db.image_uuid))
 check('PNV session',call('pnv_init',C,0x20000000,0,C+0x3000,C+0x3020,1,db.generation,65536)==0)
 check('explicit service context outside arena',call('pnvf_init',A,C,Q,C+0x20000)==0)
 def packet(op,inline=0):
  u.mem_write(Q,struct.pack('<5I',op,0,0xdeadbeef,inline,0));r=call('pnvf_handler',A,Q);assert word(Q+8)==(r&0xffffffff);return r
 check('delete requires initialized lifecycle',packet(7)==-1)
 before=len(events);check('scan before init refused without transport',packet(0x3f6,0xdeadbeef)==-1 and len(events)==before and word(Q+12)==0xdeadbeef)
 check('media operation before init refused without transport',packet(0x3ef)==-1 and len(events)==before)
 before=len(events);check('init validates actual PNV STATUS',packet(1)==0 and len(events)==before+1 and events[-1]['op']==6 and word(A+20)==1)
 before=len(events)
 check('verified event64 no media operation',packet(0x64)==0 and len(events)==before)
 check('mode1 supported',packet(0x3f4,1)==0)
 check('mode2 explicitly unsupported',packet(0x3f4,2)==-1)
 check('unknown mode explicitly unsupported',packet(0x3f4,99)==-1)
 check('mode query reports1',packet(0x3f5)==0 and word(Q+12)==1)
 check('unrelated notification ignored as original',packet(0x82,2)==0)
 check('physical capability notification17 refused',packet(0x82,0x17)==-1)
 check('mode and event calls emit no media operations',len(events)==before)
 before=len(events);check('full virtual bad scan returns2',packet(0x3f6,0xdeadbeef)==0 and word(Q+12)==2)
 scan=events[before:];check('bounded marker-only scan with early exit',len(scan)==3068 and all(x['op']==1 and x['column']==2048 and x['length']==1 for x in scan))
 check('delete destroys only lifecycle and emits no media operation',packet(7)==0 and word(A+20)==0 and len(events)==before+3068)
 check('repeat deletion fails',packet(7)==-1)
 before=len(events);check('scan after deletion refused without transport',packet(0x3f6,0xdeadbeef)==-1 and len(events)==before and word(Q+12)==0xdeadbeef)
 check('media operation after deletion refused without transport',packet(0x3ef)==-1 and len(events)==before)
 check('explicit lifecycle restart',packet(1)==0)
 check('failed rebind removes old service capability',call('pnvf_init',A,C,Q,Q)==-1 and word(A)==0 and word(A+20)==0)
 before=len(events);check('failed rebind cannot revive old lifecycle',call('pnvf_handler',A,Q)==-1 and len(events)==before)
 check('valid explicit rebind',call('pnvf_init',A,C,Q,C+0x20000)==0 and packet(1)==0)
 check('adapter inside PNV frame storage rejected',call('pnvf_init',C+128,C,Q,C+0x20000)==-1)
 check('plain adapter inside PNV frame storage rejected',call('pnva_init',C+128,C,Q,C+0x20000)==-1)
 state['offline']=True;before=len(events)
 check('scan transport failure unpublished and retry bounded',packet(0x3f6,0xdeadbeef)==-1 and word(Q+12)==0xdeadbeef and len(events)==before+2)
 check('failure closes PNV client',packet(1)==-1 and word(A+20)==0)
 closed_client=bytes(u.mem_read(C,4440));check('client is actually closed before alias case',word(C+52)==1)
 check('control alias cannot reopen closed client',call('pnvf_init',C+52,C,Q,C+0x20000)==-1 and bytes(u.mem_read(C,4440))==closed_client)
 check('plain alias cannot reopen closed client',call('pnva_init',C+52,C,Q,C+0x20000)==-1 and bytes(u.mem_read(C,4440))==closed_client)
 check('context overlap refused',call('pnvf_init',A,C,A,C+0x20000)==-1)
 check('PNV state overlap refused',call('pnvf_init',A,C,C,C+0x1000)==-1)
 db.close()
pins=[{'path':str(p.relative_to(ROOT)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}for p in [Path(__file__),ROOT/'src/virtual_ntm/control_adapter.c',ROOT/'src/virtual_ntm/control_adapter.h']]
cli.report.parent.mkdir(parents=True,exist_ok=True)
cli.report.write_text(json.dumps({'checks':checks,'pass':True,'elf_sha256':hashlib.sha256(ELF.read_bytes()).hexdigest(),'source_pins':pins,'transport_calls':len(events),'scan_reads':3068,'mode':16,'no_MMIO_mapped':True},indent=2)+'\n')
print(str(len(checks))+' virtual control ARM checks passed')
