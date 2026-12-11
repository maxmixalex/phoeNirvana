#!/usr/bin/env python3
"""Actual ARM926 service+PNV against SQLite COW; only transport is host hooked.
No MMIO, production patch, physical write, full OS, or native transport.
"""
from pathlib import Path
import argparse,hashlib,io,json,struct,sys,tempfile
ROOT=Path(__file__).resolve().parents[1]
ap=argparse.ArgumentParser(description=__doc__)
ap.add_argument('--historical-root',type=Path,required=True)
ap.add_argument('--elf',type=Path,required=True)
ap.add_argument('--nand',type=Path,required=True)
ap.add_argument('--report',type=Path,required=True)
args=ap.parse_args();R=args.historical_root;O=ROOT/'src/virtual_ntm'
sys.path.insert(0,str(R/'recovery/review-python-deps'));sys.path.insert(0,str(ROOT/'host'))
from unicorn import *
from unicorn.arm_const import *
from elftools.elf.elffile import ELFFile
from phoenand import Geometry,VirtualNand
from phoenand.protocol import decode_request
def pin(p):
 p=Path(p);b=p.read_bytes();return {'path':str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
ELF=args.elf
e=ELFFile(io.BytesIO(ELF.read_bytes()));sym={s.name:s['st_value']for s in e.get_section_by_name('.symtab').iter_symbols()}
CTX=0x30000000;ADAPTER=0x30002000;REQ=0x30004000;ARGS=0x30004100
IN=0x30005000;OUT=0x30009000;TAGS=0x3000d000;SP=0x3100ff00;STOP=0x21000000
REGS=(UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)
SAVED=(UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11)
checks=[];trace=[];oracle_cases=[];oem_dispatch=[]
def check(label,v):assert v,label;checks.append(label)

class FrozenOracle:
 def __init__(self):
  self.u=Uc(UC_ARCH_ARM,UC_MODE_ARM);self.u.ctl_set_cpu_model(UC_CPU_ARM_926)
  self.u.mem_map(0x10000000,0x2000000)
  self.raw=R/'cm24-work/build/runtime-r1/decoded-raw.bin';b=self.raw.read_bytes()
  assert hashlib.sha256(b).hexdigest()=='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
  self.u.mem_write(0x10000000,b);self.u.mem_map(0x20000000,0x10000)
  self.u.mem_map(0x21000000,0x1000);self.u.mem_map(0x22000000,0x10000)
  # No MMIO mapped. Actual frozen helper calls original frozen ECC code.
 def call(self,pc,args):
  u=self.u;u.reg_write(UC_ARM_REG_CPSR,0xd3);u.reg_write(UC_ARM_REG_SP,0x2200ff00);u.reg_write(UC_ARM_REG_LR,STOP)
  for r,v in zip(REGS,args):u.reg_write(r,v)
  u.emu_start(pc,STOP,count=1000000);assert u.reg_read(UC_ARM_REG_PC)==STOP
  return u.reg_read(UC_ARM_REG_R0)
 def ecc(self,data,axes=11):
  self.u.mem_write(0x20000000,data)
  # Frozen pn_original_ecc is114f90b4, return24bit code.
  return self.call(0x114f90b4,[0x20000000,len(data),axes])
 def check(self,page):
  self.u.mem_write(0x20000000,page);result=0
  for i in range(8):
   r=self.call(0x1153366c,[0x20000000+i*256,0x20000800+(i//2)*16+(2 if i%2==0 else 8),256,11])
   if r:result=-1;break
  return result,bytes(self.u.mem_read(0x20000000,2048))
oracle=FrozenOracle()
def ffx_page(main,tags=b''):
 q=bytearray(main+b'\xff'*64)
 for i in range(8):
  v=oracle.ecc(main[i*256:(i+1)*256]);packed=((v>>6)|(v<<18))&0xffffff
  at=2048+(i//2)*16+(2 if i%2==0 else 8);q[at:at+3]=packed.to_bytes(3,'little')
 for i in range(4):q[2048+i*16+7]=15
 for i,v in enumerate(tags):q[2048+(i//4)*16+12+i%4]=v
 return bytes(q)

with tempfile.TemporaryDirectory(prefix='pnva-',dir='/tmp')as tmp:
 path=Path(tmp)/'cow.sqlite';db=VirtualNand(path,geometry=Geometry(),max_live_pages=256,create=True)
 u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(UC_CPU_ARM_926)
 u.mem_map(0x10000000,0x10000)
 for s in e.iter_segments():
  if s['p_type']=='PT_LOAD'and s['p_filesz']:
   assert 0x10000000<=s['p_vaddr']<s['p_vaddr']+s['p_filesz']<=0x10010000
   u.mem_write(s['p_vaddr'],s.data())
 u.mem_protect(0x10000000,0x10000,UC_PROT_READ|UC_PROT_EXEC)
 for a,n in((0x20000000,0x1000),(STOP,0x1000),(0x30000000,0x20000),(0x31000000,0x10000)):u.mem_map(a,n)
 u.mem_write(0x20000000,bytes.fromhex('1eff2fe1'))
 state={'ticket':bytes.fromhex('03112233445566778899aabbccddeeff'),'mode':'normal','fail':None,'calls':0,'instructions':0,'minsp':SP}
 def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
 def code(uc,pc,n,d):
  state['instructions']+=1;state['minsp']=min(state['minsp'],uc.reg_read(UC_ARM_REG_SP))
  if state.get('OEM',False)and pc==0x1001b91c:
   # Model integration shim: resolve OS NAND handle to explicit context.
   uc.reg_write(UC_ARM_REG_R0,ADAPTER);uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR));return
  if state.get('OEM',False)and pc==0x100754b0:
   request=uc.reg_read(UC_ARM_REG_R1)
   oem_dispatch.append({'packet_address':hex(request),'opcode':hex(word(request)),'arguments':bytes(uc.mem_read(word(request+16),28)).hex()})
   uc.reg_write(UC_ARM_REG_R0,ADAPTER);uc.reg_write(UC_ARM_REG_PC,sym['pnva_handler']);return
  if pc!=0x20000000:return
  state['calls']+=1
  try:
   request,n,reply=[uc.reg_read(r)for r in REGS[1:]]
   sp=uc.reg_read(UC_ARM_REG_SP);capacity,outlen=word(sp),word(sp+4)
   assert n<=2192 and capacity==2192
   raw=bytes(uc.mem_read(request,n));f=decode_request(raw)
   trace.append({'opcode':f.opcode,'sequence':f.sequence,'page':f.page,'column':f.column,'bytes':f.length})
   if state['mode']=='offline':uc.reg_write(UC_ARM_REG_R0,0xffffffff);return
   response=db.exchange(raw,ticket=state['ticket'])
   if state['mode']=='lose-ack':state['mode']='normal';uc.reg_write(UC_ARM_REG_R0,0xffffffff);return
   if state['mode']=='corrupt':response=response[:-1]+bytes([response[-1]^1])
   uc.mem_write(reply,response);uc.mem_write(outlen,struct.pack('<I',len(response)));uc.reg_write(UC_ARM_REG_R0,0)
  except BaseException as ex:state['fail']=repr(ex);uc.emu_stop()
 def written(uc,kind,a,n,v,d):
  assert 0x30000000<=a<a+n<=0x30020000 or 0x31000000<=a<a+n<=SP,hex(a)
 u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_WRITE,written)
 def call(name,*args,stack=SP):
  # Run the new component in actual ARM user mode. It needs no CP15/CPSR change.
  u.reg_write(UC_ARM_REG_CPSR,0x10);u.reg_write(UC_ARM_REG_SP,stack);u.reg_write(UC_ARM_REG_LR,STOP)
  for r,v in zip(SAVED,range(0xabb00000,0xabb00008)):u.reg_write(r,v)
  for i,v in enumerate(args):
   if i<4:u.reg_write(REGS[i],v)
   else:u.mem_write(stack+(i-4)*4,struct.pack('<I',v))
  u.emu_start(sym[name]if isinstance(name,str)else name,STOP,count=5000000)
  assert state['fail']is None,state['fail'];assert u.reg_read(UC_ARM_REG_PC)==STOP,name
  assert u.reg_read(UC_ARM_REG_SP)==stack and[u.reg_read(r)for r in SAVED]==list(range(0xabb00000,0xabb00008))
  assert u.reg_read(UC_ARM_REG_CPSR)&0x1f==0x10
  return struct.unpack('<i',struct.pack('<I',u.reg_read(UC_ARM_REG_R0)))[0]
 def session(mode='normal'):
  state['ticket']=hashlib.sha256(state['ticket']).digest()[:16];state['mode']=mode
  u.mem_write(0x30003000,state['ticket']);u.mem_write(0x30003020,bytes.fromhex(db.image_uuid))
  assert call('pnv_init',CTX,0x20000000,0,0x30003000,0x30003020,1,db.generation,65536)==0
  assert call('pnva_init',ADAPTER,CTX,REQ,0x30020000)==0
 def packet(op,a=None,inline=0):
  if a is not None:u.mem_write(ARGS,bytes(a))
  u.mem_write(REQ,struct.pack('<5I',op,0,0xdeadbeef,inline,ARGS if a is not None else 0))
  r=call('pnva_handler',ADAPTER,REQ);assert word(REQ+8)==(r&0xffffffff)
  return r
 def pagearg(address=0x400000,count=1,main=IN,tags=TAGS,magic=0x20464658,tagbytes=16,raw=False):
  a=bytearray(28);struct.pack_into('<6I',a,0,magic,main,0 if raw else tags,tags if raw else 0,address,tagbytes);struct.pack_into('<H',a,24,count);return a
 def sparearg(address,count=1,data=IN,tagged=False,stride=16):
  a=bytearray(24);struct.pack_into('<I',a,4,address);struct.pack_into('<I',a,16 if tagged else 8,data);a[20]=stride;struct.pack_into('<H',a,22,count);return a
 def raw_program(page,payload):
  u.mem_write(IN,bytes(payload));return call('pnv_program',CTX,page,0,IN,len(payload))
 session();check('client plus explicit adapter initialized',word(ADAPTER)==CTX)
 check('adapter context inside guest arena rejected',call('pnva_init',ADAPTER,CTX,ADAPTER,0x30020000)==-1)
 check('PNV context inside guest arena rejected',call('pnva_init',ADAPTER,CTX,CTX,0x30001000)==-1)
 assert call('pnva_init',ADAPTER,CTX,REQ,0x30020000)==0
 a=bytearray(44);check('recovered geometry packet succeeds',packet(0x3e8,a)==0)
 check('geometry exact ten numeric fields',struct.unpack('<10I',u.mem_read(ARGS,40))==(0xa1ec,8,4,11,64,64,1024,1004,1,16))
 check('geometry name is readable code-resident virtual descriptor',bytes(u.mem_read(word(ARGS+40),23)).startswith(b'PNV virtual legacy NAND'))
 main=bytes((i*29+(i>>8)*17+3)&255 for i in range(2048));tags=bytes(range(16));expected=ffx_page(main,tags)
 u.mem_write(IN,main);u.mem_write(TAGS,tags)
 check('FFX page write succeeds and completes one',packet(0x3ea,pagearg())==0 and struct.unpack('<H',u.mem_read(ARGS+24,2))[0]==1)
 check('stored main OOB tags ECC match frozen ARM oracle',db.read(2048)==expected)
 u.mem_write(OUT,b'\xa5'*4096);u.mem_write(TAGS,b'\xa5'*64)
 check('FFX read returns main and sixteen tags',packet(0x3e9,pagearg(main=OUT))==0 and bytes(u.mem_read(OUT,2048))==main and bytes(u.mem_read(TAGS,16))==tags)
 check('raw main plus full OOB returns exact bytes',packet(0x3f0,pagearg(main=OUT,raw=True))==0 and bytes(u.mem_read(TAGS,64))==expected[2048:])
 a=bytearray(12);struct.pack_into('<I',a,4,0x400000)
 check('page status written marker is2',packet(0x3f3,a)==0 and word(ARGS+8)==2)
 struct.pack_into('<I',a,4,0x400800)
 check('page status erased marker is4',packet(0x3f3,a)==0 and word(ARGS+8)==4)
 check('block status checks first second last markers',packet(0x3ef,a)==0 and word(REQ+12)==0)
 p=0x401000;spare=bytes([255]*7+[15]+[255]*56);u.mem_write(IN,spare)
 check('OOB-only write succeeds',packet(0x3ec,sparearg(p))==0)
 u.mem_write(OUT,b'\xa5'*64)
 check('OOB-only read returns same64 bytes',packet(0x3eb,sparearg(p,data=OUT))==0 and bytes(u.mem_read(OUT,64))==spare)
 p=0x401800;u.mem_write(IN,tags)
 check('tag-only write succeeds',packet(0x3f2,sparearg(p,tagged=True))==0)
 u.mem_write(OUT,b'\xa5'*16)
 check('tag-only read returns same16 bytes',packet(0x3f1,sparearg(p,data=OUT,tagged=True))==0 and bytes(u.mem_read(OUT,16))==tags)
 # Loss occurs after durable COMMIT, then exact PNV retry; no adapter-level reprogram.
 u.mem_write(IN,main);u.mem_write(TAGS,tags);state['mode']='lose-ack';before=state['calls']
 check('adapter lost ACK retries identical request exactly once',packet(0x3ea,pagearg(address=0x402000))==0 and state['calls']==before+2)
 check('lost ACK used one program count',db.db.execute('SELECT programs FROM pages WHERE page=2052').fetchone()==(1,))
 # Genuine media error from virtual partial-program limit, not a function stub.
 check('exhaust second page program count via four real PNV programs',all(raw_program(2061,b'\0'*2112)==0 for _ in range(4)))
 u.mem_write(IN,main*2);u.mem_write(TAGS,tags*2)
 check('multi-page program returns completed prefix1 on real backend denial',packet(0x3ea,pagearg(address=2060*2048,count=2))==-1 and struct.unpack('<H',u.mem_read(ARGS+24,2))[0]==1)
 check('first page durable second page unchanged after failure',db.read(2060)==expected and db.read(2061)==b'\0'*2112)
 # Compare actual final CM24 FFX corrector against newly compiled adapter.
 for label,mutate in [('clean',None),('one-data-bit',0),('two-data-bits',1),('unused-ECC-plus-data',2),('different-marker',3)]:
  q=bytearray(expected)
  if mutate==0:q[0]^=1
  elif mutate==1:q[0]^=3
  elif mutate==2:q[0]^=1;q[2052]^=3
  elif mutate==3:q[2055]=255
  result,corrected=oracle.check(bytes(q));u.mem_write(OUT,bytes(q))
  got=call('pnva_check_ffx',OUT);after=bytes(u.mem_read(OUT,2048))
  check('actual CM24 ECC agreement '+label,got==result and after==corrected)
  oracle_cases.append({'case':label,'return':got,'input_sha256':hashlib.sha256(q).hexdigest()})
 bad=bytearray(expected);bad[0]^=3
 check('seed good and invalid-ECC virtual pages',raw_program(2080,expected)==0 and raw_program(2081,bad)==0)
 u.mem_write(OUT,b'\xa5'*4096);u.mem_write(TAGS,b'\xa5'*32)
 check('FFX read invalid ECC preserves completed prefix and unpublished second page',packet(0x3e9,pagearg(address=2080*2048,count=2,main=OUT))==-1 and struct.unpack('<H',u.mem_read(ARGS+24,2))[0]==1 and bytes(u.mem_read(OUT,2048))==main and bytes(u.mem_read(OUT+2048,2048))==b'\xa5'*2048)
 check('raw read preserves same corrupt page',packet(0x3f0,pagearg(address=2081*2048,main=OUT,raw=True))==0 and bytes(u.mem_read(OUT,2048))==bytes(bad[:2048]))
 # Two real post-reinstall dump pages, never modified or copied as an archive.
 rawpath=args.nand
 with rawpath.open('rb')as f:
  for j,physical in enumerate((1022*64,1023*64)):
   f.seek(physical*2112);q=f.read(2112);vr=2100+j;ref,corrected=oracle.check(q)
   assert raw_program(vr,q)==0
   u.mem_write(OUT,b'\xa5'*2048)
   got=packet(0x3e9,pagearg(address=vr*2048,main=OUT,tags=0))
   check('physical-dump page agrees with frozen FFX oracle '+str(physical),got==ref and bytes(u.mem_read(OUT,2048))==(corrected if ref==0 else b'\xa5'*2048))
   oracle_cases.append({'case':'post-reinstall-page','physical_page':physical,'virtual_page':vr,'bytes_sha256':hashlib.sha256(q).hexdigest(),'oracle_return':ref,'adapter_return':got})
 before=state['calls'];u.mem_write(IN,main)
 check('4MiB service write guard never contacts transport',packet(0x3ea,pagearg(address=0,main=IN))==-1 and state['calls']==before)
 check('out-of-arena main pointer denied before transport',packet(0x3e9,pagearg(main=0x81000000))==-1 and state['calls']==before)
 check('overflowing count denied before transport',packet(0x3e9,pagearg(address=0x7fff800,count=2))==-1 and state['calls']==before)
 for op in(1,7,0x64,0x82,0x3f4,0x3f5,0x3f6,0x3ff):
  check('unproved or unbounded control fails '+hex(op),packet(op,None,inline=1)==-1 and state['calls']==before)
 check('explicit virtual status actually exchanges',call('pnva_status',ADAPTER)==0 and state['calls']==before+1)
 check('explicit sync actually exchanges',call('pnva_sync',ADAPTER)==0 and state['calls']==before+2)
 # Reopen backend with same client binding, proving persisted bytes survive process state.
 oldid=db.image_uuid;gen=db.generation;db.close();db=VirtualNand(path,geometry=Geometry(),max_live_pages=256)
 check('durable backend reopen retains identity generation and completed page',db.image_uuid==oldid and db.generation==gen and db.read(2060)==expected)
 a=bytearray(12);struct.pack_into('<II',a,4,0x400000,1)
 check('block erase packet acknowledges and reads erased',packet(0x3ee,a)==0 and db.read(2048)==b'\xff'*2112)
 # Frozen NTM and real packet/tag codecs. Two explicit OS dispatch shims.
 frozen=oracle.raw.read_bytes();u.mem_map(0x10010000,0x1600000-0x10000)
 u.mem_write(0x10010000,frozen[0x10000:]);u.mem_protect(0x10010000,0x1600000-0x10000,UC_PROT_READ|UC_PROT_EXEC)
 state['OEM']=True
 ntm,ret,ntm_tag=0x3000e000,0x3000f000,0x3000f100
 context=bytearray(0x24);struct.pack_into('<I',context,0,0x400000);struct.pack_into('<H',context,0x1a,2)
 u.mem_write(ntm,bytes(context));u.mem_write(IN,main);u.mem_write(ntm_tag,b'\x12\x34')
 logical=0x60000;vp=(logical+0x400000)//2048
 check('actual frozen NTM page-write entry returns status object',call(0x104c09e8,ret,ntm,logical,IN,ntm_tag,1,1,stack=0x3001ff00)==ret)
 check('actual NTM writer reports completed1 status0',word(ret)==1 and word(ret+4)==0)
 check('actual NTM writer adds prefix once and persists correct main',db.read(vp)[:2048]==main and trace[-1]['page']==vp)
 u.mem_write(OUT,b'\xa5'*2048);u.mem_write(ntm_tag,b'\xa5\xa5')
 check('actual frozen NTM reader and tag decoder return main and two-byte tag',call(0x104c071c,ret,ntm,logical,OUT,ntm_tag,1,1,stack=0x3001ff00)==ret and word(ret)==1 and word(ret+4)==0 and bytes(u.mem_read(OUT,2048))==main and bytes(u.mem_read(ntm_tag,2))==b'\x12\x34')
 check('actual NTM erase enters virtual backend and reports success',call(0x104c12c8,ret,ntm,logical,stack=0x3001ff00)==ret and word(ret)==1 and word(ret+4)==0 and db.read(vp)==b'\xff'*2112)
 state['OEM']=False
 state['mode']='corrupt';u.mem_write(OUT,b'\xa5'*2048)
 check('corrupt transport frame returns failure and leaves read output untouched',packet(0x3e9,pagearg(main=OUT,tags=0))==-1 and bytes(u.mem_read(OUT,2048))==b'\xa5'*2048 and word(ADAPTER+16)==0xfffffffc)
 before=state['calls'];check('closed PNV client never falls back',call('pnva_status',ADAPTER)==-1 and state['calls']==before)
 session('offline');before=state['calls']
 check('offline retries bounded then closes',call('pnva_status',ADAPTER)==-1 and state['calls']==before+2 and word(ADAPTER+16)==0xfffffffe)
 db.close();summary=dict(state);summary.pop('ticket');summary.pop('last_request',None)

# Executable sections only: reject all CP15, CPSR, SVC instructions in new component.
from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
md=Cs(CS_ARCH_ARM,CS_MODE_ARM);badins=[]
for section in e.iter_sections():
 if section['sh_flags']&4:
  for i in md.disasm(section.data(),section['sh_addr']):
   if i.mnemonic in('mcr','mrc','svc','msr','cps'):badins.append([hex(i.address),i.mnemonic,i.op_str])
check('compiled adapter and PNV contain no privileged instruction',not badins)
report={'schema':'PNVA-recovered-service-actual-ARM-component/1','status':'PASS','checks':checks,'count':len(checks),'runtime':summary,'transport_transactions':trace,'ECC_oracle_cases':oracle_cases,
 'original_NTM_dispatch_records':oem_dispatch,'original_NTM_shims':['1001b91c: OS handle lookup returns explicit adapter context','100754b0: redirect service dispatcher to actual compiled pnva_handler'],
 'inputs':[pin(O/'pnva_service.c'),pin(O/'pnva_service.h'),pin(ROOT/'src/pnv/pnv_client.c'),pin(ROOT/'src/pnv/pnv_client.h'),pin(ROOT/'host/phoenand/store.py'),pin(ROOT/'host/phoenand/protocol.py'),pin(oracle.raw),pin(ELF),pin(__file__)],
 'ARM_mode':'user0x10','callee_saved_registers_and_stack_preserved':True,'MMIO_mapped':False,'host_boundary':'pnv_transport host hook throughout; three original NTM calls additionally use explicit OS handle/dispatch shims. Actual NTM, tag codecs, prefix and return processing execute ARM.',
 'model_only':True,'bootable_TNS_produced':False,'full_NTM_constructor_or_OS_executed':False,'native_transport_built':False,'physical_containment_proven':False}
args.report.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({'status':'PASS','checks':len(checks),'instructions':summary['instructions'],'transport_calls':summary['calls'],'report':str(args.report)}))
