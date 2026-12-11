#!/usr/bin/env python3
"""Three-process original REL guest-reset experiment; frozen adapter; model only."""
from pathlib import Path
import argparse,hashlib,io,json,struct,sys,tempfile,time,collections,contextlib
ROOT=Path(__file__).resolve().parents[1]
ap=argparse.ArgumentParser(description=__doc__)
ap.add_argument('--historical-root',type=Path,required=True)
ap.add_argument('--elf',type=Path,required=True)
ap.add_argument('--directory',type=Path,required=True)
ap.add_argument('--phase',choices=['baseline','cut','recover'],required=True)
ap.add_argument('--report',type=Path,required=True)
cli=ap.parse_args();R=cli.historical_root;O=ROOT/'tests/fixtures/ffx';MODE=cli.phase
DIRECTORY=cli.directory.resolve();DIRECTORY.mkdir(parents=True,exist_ok=True)
cli.report.parent.mkdir(parents=True,exist_ok=True)
sys.path[:0]=[str(R/'recovery/review-python-deps'),str(ROOT/'host')]

from unicorn import *
from unicorn.arm_const import *
from elftools.elf.elffile import ELFFile
from phoenand import Geometry,VirtualNand
from phoenand.protocol import decode_request
ELF=cli.elf;RAW=R/'cm24-work/build/runtime-r1/decoded-raw.bin'
e=ELFFile(io.BytesIO(ELF.read_bytes()));sym={s.name:s['st_value']for s in e.get_section_by_name('.symtab').iter_symbols()}
raw=RAW.read_bytes();assert hashlib.sha256(raw).hexdigest()=='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
CTX=0x30000000;ADAPTER=0x30002000;DEV=0x30005000;OBJ=0x30005100;RET=0x30005400;REQ=0x30005500;SP=0x303fff00;STOP=0x21000000
fixture=json.loads((O/'model-device-fixture.json').read_text())
def run(seed):
 with contextlib.nullcontext(str(DIRECTORY))as td:
  opts={}
  db=VirtualNand(Path(td)/'private.sqlite',create=MODE=='baseline',max_live_pages=256,**opts)
  u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(UC_CPU_ARM_926)
  u.mem_map(0x10000000,0x1600000);u.mem_write(0x10010000,raw[0x10000:])
  patches=[]
  if MODE=='baseline':
   # Restore only original prologues in this isolated Unicorn RAM image.
   # No output firmware image is created; original files remain unchanged.
   j4=R/'cm23-work/inputs/j4-decoded-raw.bin';old=j4.read_bytes()
   assert hashlib.sha256(old).hexdigest()=='a5acac25926f27f8ea01aab2ad941a9d5f09d5dbc05e219f4065c8b322cb9139'
   for a,w in [(0x1049574c,'0500000a'),(0x104cad58,'00482de9'),(0x104bb550,'10482de9'),(0x104c6a14,'00482de9')]:
    orig=bytes.fromhex(w);off=a-0x10000000
    assert old[off:off+4]==orig and raw[off:off+4]!=orig
    # A-mount has further CM21 diagnostics nearby; only this branch is
    # restored. The three format function bodies have unchanged next124B.
    assert a==0x1049574c or old[off+4:off+128]==raw[off+4:off+128]
    patches.append({'address':hex(a),'before':raw[off:off+4].hex(),'restored':orig.hex(),'J4_sha256':hashlib.sha256(old).hexdigest()});u.mem_write(a,orig)
  for seg in e.iter_segments():
   if seg['p_type']=='PT_LOAD'and seg['p_filesz']:u.mem_write(seg['p_vaddr'],seg.data())
  for a,n in[(0x20000000,0x1000),(STOP,0x1000),(0x30000000,0x400000)]:u.mem_map(a,n)
  u.mem_write(0x20000000,bytes.fromhex('1eff2fe1'))
  state={'seed':seed,'phase':MODE,'fresh_ARM_instance':True,'powerloss_armed':False,'cut_after_commit_ordinal':1,'armed_commits':0,'model_RAM_only_restorations':patches,'heap':0x30010000,'shims':collections.Counter(),'service':collections.Counter(),'transport':collections.Counter(),'calls':[],'invalid':[],'logs':[],'trace':[],'allocations':[],'frees':[],'options':[],'visited':collections.Counter(),'error':None}
  semaphores={}
  ticket=hashlib.sha256(('REL-model-cut-'+MODE).encode()).digest()[:16]
  def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
  def put(a,v):u.mem_write(a,struct.pack('<I',v))
  def ret(v=0):u.reg_write(UC_ARM_REG_R0,v&0xffffffff);u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))
  def hook(uc,pc,n,d):
   try:
    if pc==0x20000000:
     request,n,reply=[uc.reg_read(r)for r in REGS[1:]];sp=uc.reg_read(UC_ARM_REG_SP)
     f=decode_request(bytes(uc.mem_read(request,n)));state['transport'][hex(f.opcode)]+=1
     state['trace'].append({'op':f.opcode,'page':f.page,'column':f.column,'length':f.length,'request_sha256':hashlib.sha256(bytes(uc.mem_read(request,n))).hexdigest()})
     generation_before_request=db.generation
     response=db.exchange(bytes(uc.mem_read(request,n)),ticket=ticket)
     if state['powerloss_armed'] and db.generation>generation_before_request:
      state['armed_commits']+=1
      if state['armed_commits']==state['cut_after_commit_ordinal']:
       state['power_loss']={'at':'after backend COMMIT, before ARM response delivery','op':f.opcode,'page':f.page,'column':f.column,'length':f.length,'generation_before':generation_before_request,'generation_after':db.generation,'request_sha256':hashlib.sha256(bytes(uc.mem_read(request,n))).hexdigest(),'guest_pc':hex(uc.reg_read(UC_ARM_REG_PC)),'guest_lr':hex(uc.reg_read(UC_ARM_REG_LR)),'stage':state['cut_stage']}
       state['error']='MODEL_POWER_LOSS_AFTER_COMMIT';uc.emu_stop();return
     assert len(response)<=word(sp);uc.mem_write(reply,response);put(word(sp+4),len(response));ret();return
    if pc==0x1001b91c:state['shims']['NAND_handle_lookup']+=1;ret(ADAPTER);return
    if pc==0x100754b0:
     q=uc.reg_read(UC_ARM_REG_R1);state['service'][hex(word(q))]+=1
     uc.reg_write(UC_ARM_REG_R0,ADAPTER);uc.reg_write(UC_ARM_REG_PC,sym['pnvf_handler']);return
    if pc==0x103a9614:
     out=uc.reg_read(UC_ARM_REG_R1);n=uc.reg_read(UC_ARM_REG_R2);assert n<0x100000
     a=state['heap'];state['heap']+=(n+7)&~7;assert state['heap']<0x30300000
     uc.mem_write(a,b'\xcd'*n);put(out,a);state['allocations'].append({'address':a,'bytes':n});state['shims']['REL_OS_allocate']+=1;ret();return
    if pc==0x10a4ce24:
     state['frees'].append(uc.reg_read(UC_ARM_REG_R0));state['shims']['REL_OS_free']+=1;ret();return
    if pc==0x10017dac:
     a=uc.reg_read(UC_ARM_REG_R0);state['logs'].append(bytes(uc.mem_read(a,256)).split(b'\0')[0].decode('ascii','replace'));state['shims']['console_log']+=1;ret();return
    if pc==0x104b9c0c:
     n=uc.reg_read(UC_ARM_REG_R0);assert n<0x100000
     a=state['heap'];state['heap']+=(n+7)&~7;assert state['heap']<0x30300000
     uc.mem_write(a,b'\xcd'*n);state['allocations'].append({'address':a,'bytes':n});state['shims']['OS_allocate']+=1;ret(a);return
    if pc==0x104b9c78:
     state['frees'].append(uc.reg_read(UC_ARM_REG_R0));state['shims']['OS_free']+=1;ret();return
    if pc==0x104b8990:
     a=uc.reg_read(UC_ARM_REG_R0);s=bytes(uc.mem_read(a,256)).split(b'\0')[0].decode('ascii','replace')
     state['logs'].append(s);state['shims']['diagnostic_log']+=1;ret();return
    if pc in (0x10a4d660,0x10a4d638,0x10a4d5d4,0x10a4d5ac,0x103a79dc,0x103a7b80,0x103a7aac,0x103a7964):
     a=uc.reg_read(UC_ARM_REG_R0);state['shims'][hex(pc)]+=1
     if pc in (0x10a4d660,0x103a79dc):
      assert a not in semaphores;semaphores[a]=uc.reg_read(UC_ARM_REG_R2)
     elif pc in (0x10a4d638,0x103a7b80):assert a in semaphores;del semaphores[a]
     elif pc in (0x10a4d5d4,0x103a7aac):assert semaphores.get(a,0)>0;semaphores[a]-=1
     else:assert a in semaphores;semaphores[a]+=1
     ret();return
    if pc==0x104b7378:state['options'].append({'option':uc.reg_read(UC_ARM_REG_R0),'device':uc.reg_read(UC_ARM_REG_R1),'bytes':uc.reg_read(UC_ARM_REG_R3)})
    if pc in (0x104cb0f4,0x104cb45c,0x104cb240,0x104cbc28,0x104caac8,0x104ca93c,0x104cad58,0x104caa24,0x104e37a4,0x104e0944,0x104e1088,0x104a9898,0x104a9994,0x104ab130,0x104ab1b8,0x104c0568,0x104c427c,0x104c5128,0x11533eac,0x104c6a14,0x104c09e8,0x104c12c8):state['visited'][hex(pc)]+=1
   except BaseException as ex:state['error']=repr(ex);uc.emu_stop()
  for pc in [0x104cb0f4,0x104cb45c,0x104cb240,0x104cbc28,0x104caac8,0x104ca93c,0x104cad58,0x104caa24,0x104e37a4,0x104e0944,0x104e1088,0x104a9898,0x104a9994,0x104ab130,0x104ab1b8,0x103a9614,0x10a4ce24,0x10017dac,0x103a79dc,0x103a7b80,0x103a7aac,0x103a7964,0x20000000,0x1001b91c,0x100754b0,0x104b9c0c,0x104b9c78,0x104b8990,0x104b7378,0x104c0568,0x104c427c,0x104c5128,0x11533eac,0x104c6a14,0x104c09e8,0x104c12c8,0x10a4d660,0x10a4d638,0x10a4d5d4,0x10a4d5ac]:u.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)
  def invalid(uc,access,a,n,value,data):
   state['invalid'].append({'pc':hex(uc.reg_read(UC_ARM_REG_PC)),'address':hex(a),'bytes':n,'access':access,'lr':hex(uc.reg_read(UC_ARM_REG_LR)),'registers':[hex(uc.reg_read(r))for r in REGS]});return False
  u.hook_add(UC_HOOK_MEM_INVALID,invalid)
  def call(name,*args):
   pc=sym[name]if isinstance(name,str)else name
   u.reg_write(UC_ARM_REG_CPSR,0x10);u.reg_write(UC_ARM_REG_SP,SP);u.reg_write(UC_ARM_REG_LR,STOP)
   for reg,v in zip(SAVED,range(0xabb00000,0xabb00008)):u.reg_write(reg,v)
   for i,v in enumerate(args):
    if i<4:u.reg_write(REGS[i],v)
    else:put(SP+(i-4)*4,v)
   t=time.monotonic();err=None;trace_start=len(state['trace']);transport_before=state['transport'].copy();generation_before=db.generation
   try:u.emu_start(pc,STOP,count=300000000,timeout=20000000)
   except UcError as ex:err=str(ex)
   done=u.reg_read(UC_ARM_REG_PC)==STOP
   rec={'entry':hex(pc),'name':str(name),'args':args,'return':u.reg_read(UC_ARM_REG_R0),'pc':hex(u.reg_read(UC_ARM_REG_PC)),'completed':done,'elapsed_seconds':time.monotonic()-t,'error':err or state['error'],'ABI_preserved':done and u.reg_read(UC_ARM_REG_SP)==SP and[u.reg_read(r)for r in SAVED]==list(range(0xabb00000,0xabb00008)),'mode':u.reg_read(UC_ARM_REG_CPSR)&31}
   rec.update({'trace_start':trace_start,'trace_end':len(state['trace']),'transport_delta':dict(state['transport']-transport_before),'generation_before':generation_before,'generation_after':db.generation});state['calls'].append(rec);return rec
  u.mem_write(0x30003000,ticket);u.mem_write(0x30003020,bytes.fromhex(db.image_uuid))
  assert call('pnv_init',CTX,0x20000000,0,0x30003000,0x30003020,1,db.generation,65536)['return']==0
  assert call('pnvf_init',ADAPTER,CTX,0x30004000,0x30400000)['return']==0
  put(DEV,OBJ);u.mem_write(OBJ,bytes.fromhex(fixture['object_hex']))
  # Only config fields read by original options are relevant; referenced
  # pointers in the historical object's other fields are not dereferenced.
  u.mem_write(0x113cf264,b'\0'*4) # invalidate original geometry cache
  u.mem_write(REQ,struct.pack('<5I',1,0,0xdeadbeef,0,0));call('pnvf_handler',ADAPTER,REQ)
  n=call(0x104c0568,DEV,RET)
  if n['completed']and n['return']:
   state['NTM_context_hex']=bytes(u.mem_read(n['return'],0x24)).hex();state['NTM_geometry_pointer']=word(RET)
   call(0x104c06fc,n['return'])
   lower=call(0x104be29c,DEV,RET)
   if lower['completed']and lower['return']:
    a=lower['return'];state['lower_hex']=bytes(u.mem_read(a,0x3c)).hex()
    for key,off,size in [('lower_ntm',4,0x24),('lower_bbm',8,0x54)]:
     p=word(a+off);state[key]={'address':p,'hex':bytes(u.mem_read(p,size)).hex()if p else None}
    if seed=='blank-format-reopen':
     state['after_format_transport']=dict(state['transport']);state['after_format_generation']=db.generation
     call(0x104be58c,a);call('pnva_sync',ADAPTER)
     old_id=db.image_uuid;old_gen=db.generation;db.close()
     db=VirtualNand(Path(td)/'private.sqlite',max_live_pages=256)
     assert db.image_uuid==old_id and db.generation==old_gen
     # New lower/NTM/BBM instances; the COW has survived close/reopen.
     reopened=call(0x104be29c,DEV,RET);state['reopened_lower_return']=reopened['return']
     state['after_reopen_transport']=dict(state['transport']);state['after_reopen_generation']=db.generation
     if reopened['completed']and reopened['return']:
      call(0x104be58c,reopened['return'])
      # Actual upper FIM constructor; real options and real single-device
      # selector, with only counted OS semaphore primitives shimmed.
      fim=call(0x104b3fd4,DEV,0)
      if fim['completed']and fim['return']:
       state['FIM']={'address':fim['return'],'hex':bytes(u.mem_read(fim['return'],0x48)).hex()}
       # Create a bounded64-block disk in the fresh virtual namespace.
       # Opaque disk options come from the recovered model config, with
       # runtime handles/volume geometry cleared before original format.
       disk,diskobj=0x30006000,0x30006100
       df=json.loads((O/'model-disk-fixture.json').read_text())
       cfg=bytearray.fromhex(df['disk_object_hex']);cfg[:0x14]=b'\0'*0x14;cfg[0x34:0x78]=b'\0'*0x44;cfg[0x88:0x90]=b'\0'*8
       struct.pack_into('<II',cfg,0x18,0,64);put(disk,diskobj);u.mem_write(diskobj,bytes(cfg))
       state['virtual_disk_config_hex']=cfg.hex()
       fml=call(0x104b5768,disk,fim['return'],0,0,64)
       if fml['completed']and fml['return']:
        put(diskobj+8,fml['return']);state['FML']={'address':fml['return'],'hex':bytes(u.mem_read(fml['return'],0x28)).hex()}
        vbf_ready=MODE!='baseline'
        if MODE=='baseline':
         fmt=call(0x104bdcf0,fml['return'],0x504e5601,0x7fffffff,0x7fffffff)
         state['VBF_format_return']=fmt['return'];vbf_ready=fmt['completed']and fmt['return']==0
        else:state['VBF_format_skipped_existing_namespace']=True
        if vbf_ready:
         mounted=call(0x104ad434,fml['return']);state['VBF_mount_return']=mounted['return']
         if mounted['completed']and mounted['return']:
          vh=mounted['return']
          # Bind a fresh single-volume driver registry. All five callbacks
          # are exact original FX functions; original REL block routines
          # resolve this entry by name and execute the callback ABI.
          driver=0x30007000;private=0x30007100;descriptor=0x114cb478
          put(driver+8,diskobj);put(0x114ce738,driver);put(diskobj+0xc,vh)
          put(private,0)
          # Sector size comes from recovered config; VBF page size=2048.
          # The original driver expresses sector offsets in VBF pages;
          # shift=(sector_size/page_size)-1, here exactly zero.
          assert word(diskobj+0x28)==2048
          capacity=call(0x104ac64c,vh);state['VBF_capacity_bytes']=capacity['return']
          geometry=call(0x104b7614,diskobj+0x34,capacity['return']//2048)
          state['FX_geometry']={'return':geometry['return'],'hex':bytes(u.mem_read(diskobj+0x34,0x14)).hex()}
          desc=struct.pack('<11I',0x104a9714,0x104a97bc,0x104a9898,0x104a9994,0x104a9b74,0,1,0,0,0,0)
          u.mem_write(descriptor,desc);u.mem_write(descriptor+0x24,b'fx0\0fx\0')
          registry=struct.pack('<7I',1,0,0,0,private,descriptor,0)+b'fx0\0'+b'\0'*4
          u.mem_write(0x114cbb58,registry)
          # Exact mount-table lookup 1049abe8: active flags +0xc,
          # drive number +0x14, block-volume number +0x16.
          mounttable=word(0x1049ac74);assert mounttable==0x114cc7d8
          u.mem_write(mounttable,b'\0'*40);put(mounttable+0xc,1)
          u.mem_write(mounttable+0x14,struct.pack('<HH',0,0))
          state['registry_fixture']={'driver':hex(driver),'private':hex(private),'descriptor_hex':bytes(u.mem_read(descriptor,44)).hex(),'vfs_entry_hex':registry.hex(),'disk_object_hex':bytes(u.mem_read(diskobj,0x90)).hex(),'mount_table_entry_hex':bytes(u.mem_read(mounttable,40)).hex()}
          call(0x1049af04) # real VFS semaphore setup; OS primitives counted
          reli=call(0x104ca93c);state['REL_init_return']=reli['return']
          put(REQ,REQ+8);put(REQ+8,2048)
          rel_ready=MODE!='baseline'
          if MODE=='baseline':
           form=call(0x104cad58,0,REQ);state['REL_format_return']=form['return'];rel_ready=form['completed']and form['return']==0
          else:state['REL_format_skipped_existing_namespace']=True
          if rel_ready:
           mount=call(0x104caa24,0,0);state['REL_mount_return']=mount['return']
           if mount['completed'] and mount['return']==0:
            name,inp,out=0x30007a00,0x30008000,0x3000a000
            u.mem_write(name,b'A:\\pnv-proof.bin\0')
            payload=bytes((i*37+(i>>8)*11+19)&255 for i in range(6001))
            u.mem_write(inp,payload);u.mem_write(out,b'\xa5'*len(payload))
            if MODE=='baseline':
             opened=call(0x104cb0f4,0,name,0x102,0x100)
             state['REL_create_return']=opened['return']
             if opened['completed'] and opened['return']<0x80000000:
              fd=opened['return'];written=call(0x104cb45c,fd,inp,len(payload))
              closed=call(0x104cbc28,fd)
              readopen=call(0x104cb0f4,0,name,0,0x100)
              state['REL_file_roundtrip']={'write_return':written['return'],'close_return':closed['return'],'read_open_return':readopen['return'],'payload_sha256':hashlib.sha256(payload).hexdigest(),'bytes':len(payload)}
              if readopen['completed'] and readopen['return']<0x80000000:
               rr=call(0x104cb240,readopen['return'],out,len(payload))
               state['REL_file_roundtrip'].update({'read_return':rr['return'],'matches':bytes(u.mem_read(out,len(payload)))==payload})
               call(0x104cbc28,readopen['return'])
               unrel=call(0x104caac8,0);state['REL_unmount_return']=unrel['return']
               unvbf=call(0x104ad890,vh);state['VBF_unmount_return']=unvbf['return']
               call('pnva_sync',ADAPTER);old_gen=db.generation;db.close();db=VirtualNand(Path(td)/'private.sqlite',max_live_pages=256);assert db.generation==old_gen
               remount=call(0x104ad434,fml['return']);put(diskobj+0xc,remount['return']);state['VBF_remount_return']=remount['return']
               remrel=call(0x104caa24,0,0);state['REL_remount_return']=remrel['return']
               if remrel['completed'] and remrel['return']==0:
                ropen=call(0x104cb0f4,0,name,0,0x100)
                state['REL_durable_roundtrip']={'open_return':ropen['return'],'generation_before_read':db.generation}
                if ropen['completed'] and ropen['return']<0x80000000:
                 u.mem_write(out,b'\xa5'*len(payload));reread=call(0x104cb240,ropen['return'],out,len(payload))
                 state['REL_durable_roundtrip'].update({'read_return':reread['return'],'matches':bytes(u.mem_read(out,len(payload)))==payload})
                 call(0x104cbc28,ropen['return'])
            else:
             oldopen=call(0x104cb0f4,0,name,0,0x100)
             state['old_file']={'open_return':oldopen['return'],'expected_sha256':hashlib.sha256(payload).hexdigest()}
             if oldopen['completed'] and oldopen['return']<0x80000000:
              oldread=call(0x104cb240,oldopen['return'],out,len(payload))
              oldbytes=bytes(u.mem_read(out,len(payload)))
              state['old_file'].update({'read_return':oldread['return'],'matches':oldbytes==payload,'actual_sha256':hashlib.sha256(oldbytes).hexdigest()})
              call(0x104cbc28,oldopen['return'])
             if state['old_file'].get('matches',False):
              u.mem_write(name,b'A:\\pnv-unfinished.bin\0')
              newpayload=bytes((i*53+(i>>7)*7+97)&255 for i in range(12033))
              state['new_file_expected']={'bytes':len(newpayload),'sha256':hashlib.sha256(newpayload).hexdigest()}
              if MODE=='cut':
               u.mem_write(inp,newpayload)
               newopen=call(0x104cb0f4,0,name,0x102,0x100);state['new_file_create_return']=newopen['return']
               if newopen['completed'] and newopen['return']<0x80000000:
                state['powerloss_armed']=True;state['cut_stage']='original_REL_write'
                call(0x104cb45c,newopen['return'],inp,len(newpayload))
                if 'power_loss' not in state:
                 state['cut_stage']='original_REL_close';call(0x104cbc28,newopen['return'])
                # Never resume ARM or deliver response after the stop.
              else:
               newopen=call(0x104cb0f4,0,name,0,0x100);state['new_file_recovery']={'open_return':newopen['return']}
               if newopen['completed'] and newopen['return']<0x80000000:
                out=0x3000c000;u.mem_write(out,b'\xa5'*len(newpayload))
                nr=call(0x104cb240,newopen['return'],out,len(newpayload))
                state['new_file_recovery']['read_return']=nr['return']
                if nr['return']<=len(newpayload):
                 actual=bytes(u.mem_read(out,nr['return']))
                 state['new_file_recovery'].update({'sha256':hashlib.sha256(actual).hexdigest(),'matches_entire_intended_payload':actual==newpayload,'matches_prefix':actual==newpayload[:len(actual)]})
                call(0x104cbc28,newopen['return'])
  state['cow_pages']=db.db.execute('SELECT count(*) FROM pages').fetchone()[0]
  state['cow_generation']=db.generation;db.close();state['base_verified_on_close']=seed=='post-reinstall'
  state['model_only']=True;state['no_MMIO_mapped']=True;state['raw_sha256']=hashlib.sha256(raw).hexdigest()
  state['adapter_sha256']=hashlib.sha256(ELF.read_bytes()).hexdigest();state['frozen_raw_unchanged']=hashlib.sha256(RAW.read_bytes()).hexdigest()==state['raw_sha256']
  sources=[Path(__file__),O/'model-device-fixture.json',O/'model-disk-fixture.json']
  sources+=sorted((ROOT/'src').rglob('*.c'))+sorted((ROOT/'src').rglob('*.h'))+sorted((ROOT/'host/phoenand').glob('*.py'))
  state['source_pins']=[{'path':str(p.relative_to(ROOT)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}for p in sources]
  state['format_denials_retained_for_existing_namespace']=MODE!='baseline'
  state['pass']=all(c['completed']and c['ABI_preserved']and c['mode']==16 and c['error']is None for c in state['calls'])and not state['invalid']and not state['error']
  state['cow_database']=str(Path(td)/'private.sqlite')
  state['cow_database_sha256']=hashlib.sha256((Path(td)/'private.sqlite').read_bytes()).hexdigest()
  if MODE=='baseline':
   rt=state.get('REL_file_roundtrip',{});dt=state.get('REL_durable_roundtrip',{})
   state['pass']&=rt.get('write_return')==6001 and rt.get('read_return')==6001 and rt.get('matches',False) and dt.get('read_return')==6001 and dt.get('matches',False)
  elif MODE=='cut':
   state['pass']=bool(state.get('power_loss')) and state['old_file'].get('matches',False) and not state['invalid'] and state['error']=='MODEL_POWER_LOSS_AFTER_COMMIT' and all(c['completed'] and c['ABI_preserved'] for c in state['calls'][:-1]) and not state['calls'][-1]['completed']
   state['expected_guest_termination']=state['pass']
  else:
   state['pass']&=state.get('old_file',{}).get('matches',False) and state.get('REL_mount_return')==0
  state['pass']&=state['frozen_raw_unchanged']
  return state
if __name__=='__main__':
 result=run('blank-format-reopen')
 cli.report.write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps({k:result[k]for k in ['phase','pass','transport','invalid','error','cow_pages','cow_generation']},indent=2),flush=True)

 if not result['pass']:raise SystemExit(1)
