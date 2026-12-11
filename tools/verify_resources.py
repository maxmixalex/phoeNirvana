#!/usr/bin/env python3
"""Reliance follow-on probe; separate from finalized VBF harness; host/model only."""
from pathlib import Path
import argparse,hashlib,io,json,struct,sys,tempfile,time,collections,contextlib,os,zipfile,zlib,gzip,traceback
ROOT=Path(__file__).resolve().parents[1]
ap=argparse.ArgumentParser(description='Original ARM REL resource import into a new virtual namespace; no physical NAND seed')
ap.add_argument('--historical-root',type=Path,required=True)
ap.add_argument('--elf',type=Path,required=True)
ap.add_argument('--embed',type=Path,required=True)
ap.add_argument('--resources',type=Path,required=True)
ap.add_argument('--resource-profile',type=Path,help='explicit verified profile-v2 for a fresh synthetic volume')
ap.add_argument('--raw',type=Path,help='relocated exact CM24 raw; SHA remains pinned')
ap.add_argument('--j4',type=Path,help='relocated exact J4 raw; SHA remains pinned')
ap.add_argument('--call-timeout-scale',type=int,choices=range(1,11),default=1,help='bounded host-speed adjustment; instruction budgets and 900s total stay fixed')
ap.add_argument('--run-dir',type=Path,required=True)
ap.add_argument('--output',type=Path,required=True)
cli=ap.parse_args();R=cli.historical_root.resolve(strict=True);O=cli.output.resolve();O.mkdir(parents=True,exist_ok=True)
FIX=ROOT/'tests/fixtures/ffx'
sys.path[:0]=[str(R/'recovery/review-python-deps'),str(ROOT/'host')]
from unicorn import *
from unicorn.arm_const import *
from elftools.elf.elffile import ELFFile
from phoenand import Geometry,VirtualNand
from phoenand.protocol import decode_request
ELF=cli.elf.resolve(strict=True);assert hashlib.sha256(ELF.read_bytes()).hexdigest()=='f74ac96b89a8466d3296f9563893c60b69083b8fb518cf7da06873117d327a08';RAW=cli.raw or R/'cm24-work/build/runtime-r1/decoded-raw.bin'
e=ELFFile(io.BytesIO(ELF.read_bytes()));sym={s.name:s['st_value']for s in e.get_section_by_name('.symtab').iter_symbols()}
raw=RAW.read_bytes();assert hashlib.sha256(raw).hexdigest()=='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3]
SAVED=[UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11]
CTX=0x30000000;ADAPTER=0x30002000;DEV=0x30005000;OBJ=0x30005100;RET=0x30005400;REQ=0x30005500;SP=0x303fff00;STOP=0x21000000
fixture=json.loads((FIX/'model-device-fixture.json').read_text())
def run(seed):
 assert seed=='blank-format-reopen'
 with contextlib.nullcontext(str(RUN))as td:
  opts={}
  db=VirtualNand(Path(td)/'private.sqlite',create=True,max_live_pages=16384,**opts)
  u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(UC_CPU_ARM_926)
  u.mem_map(0x10000000,0x1600000);u.mem_write(0x10010000,raw[0x10000:])
  patches=[]
  if seed.startswith('blank-format'):
   # Restore only original prologues in this isolated Unicorn RAM image.
   # No output firmware image is created; original files remain unchanged.
   j4=cli.j4 or R/'cm23-work/inputs/j4-decoded-raw.bin';old=j4.read_bytes()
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
  state={'seed':seed,'model_RAM_only_restorations':patches,'heap':0x30010000,'shims':collections.Counter(),'service':collections.Counter(),'transport':collections.Counter(),'calls':[],'invalid':[],'logs':[],'trace':[],'allocations':[],'frees':[],'options':[],'visited':collections.Counter(),'error':None}
  global LAST_STATE
  LAST_STATE=state
  semaphores={}
  ticket=bytes.fromhex('03112233445566778899aabbccddeeff')
  def word(a):return struct.unpack('<I',u.mem_read(a,4))[0]
  def put(a,v):u.mem_write(a,struct.pack('<I',v))
  def ret(v=0):u.reg_write(UC_ARM_REG_R0,v&0xffffffff);u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))
  def hook(uc,pc,n,d):
   try:
    if pc==0x20000000:
     request,n,reply=[uc.reg_read(r)for r in REGS[1:]];sp=uc.reg_read(UC_ARM_REG_SP)
     f=decode_request(bytes(uc.mem_read(request,n)));state['transport'][hex(f.opcode)]+=1
     state['trace'].append({'op':f.opcode,'page':f.page,'column':f.column,'length':f.length,'request_sha256':hashlib.sha256(bytes(uc.mem_read(request,n))).hexdigest()})
     response=db.exchange(bytes(uc.mem_read(request,n)),ticket=ticket)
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
   budget_instructions=1200000000 if pc==0x104cad58 else 300000000;budget_us=(90000000 if pc==0x104cad58 else 20000000)*cli.call_timeout_scale
   try:u.emu_start(pc,STOP,count=budget_instructions,timeout=budget_us)
   except UcError as ex:err=str(ex)
   done=u.reg_read(UC_ARM_REG_PC)==STOP
   rec={'entry':hex(pc),'name':str(name),'args':args,'return':u.reg_read(UC_ARM_REG_R0),'pc':hex(u.reg_read(UC_ARM_REG_PC)),'completed':done,'elapsed_seconds':time.monotonic()-t,'error':err or state['error'],'ABI_preserved':done and u.reg_read(UC_ARM_REG_SP)==SP and[u.reg_read(r)for r in SAVED]==list(range(0xabb00000,0xabb00008)),'mode':u.reg_read(UC_ARM_REG_CPSR)&31}
   rec.update({'instruction_budget':budget_instructions,'wall_timeout_us':budget_us,'trace_start':trace_start,'trace_end':len(state['trace']),'transport_delta':dict(state['transport']-transport_before),'generation_before':generation_before,'generation_after':db.generation});state['calls'].append(rec);return rec
  def import_resource(vh,fml_handle,diskobj):
   nonlocal db
   name,inp,out=0x30007a00,0x30008000,0x3000a000;chunk=8192;records=[]
   def checked(label,rec,expected=None):
    if not(rec['completed']and rec['ABI_preserved']and rec['mode']==16 and rec['error']is None):raise RuntimeError(label+': ARM execution failed')
    if expected is not None and rec['return']!=expected:raise RuntimeError(label+': unexpected return '+str(rec['return']))
    return rec['return']
   for spec in SPECS:
    u.mem_write(name,spec['target'].encode()+b'\0');fd=checked('create',call(0x104cb0f4,0,name,0x102,0x100));assert fd<0x80000000
    wrote=0;h=hashlib.sha256();chunks=[]
    with spec['path'].open('rb')as src:
     src.seek(spec['offset'])
     while wrote<spec['bytes']:
      data=src.read(min(chunk,spec['bytes']-wrote));assert data
      u.mem_write(inp,data);n=checked('write',call(0x104cb45c,fd,inp,len(data)),len(data));h.update(data)
      chunks.append({'offset':wrote,'bytes':n,'sha256':hashlib.sha256(data).hexdigest()});wrote+=n
      if len(chunks)%64==0:print(json.dumps({'phase':'REL-write','file':spec['target'],'bytes':wrote,'total':spec['bytes']}),flush=True)
    assert wrote==spec['bytes']and h.hexdigest()==spec['sha256'];checked('close writer',call(0x104cbc28,fd),0)
    records.append({'target':spec['target'],'bytes':wrote,'write_sha256':h.hexdigest(),'write_chunks':chunks})
   checked('REL unmount',call(0x104caac8,0),0);checked('VBF unmount',call(0x104ad890,vh),0);checked('PNV sync',call('pnva_sync',ADAPTER),0)
   oldgen=db.generation;oldid=db.image_uuid;db.close();db=VirtualNand(Path(td)/'private.sqlite',max_live_pages=16384)
   assert db.generation==oldgen and db.image_uuid==oldid
   remount=checked('VBF remount',call(0x104ad434,fml_handle));assert remount and remount<0x80000000;put(diskobj+0xc,remount);checked('REL remount',call(0x104caa24,0,0),0)
   before_reads=db.generation
   for spec,record in zip(SPECS,records):
    u.mem_write(name,spec['target'].encode()+b'\0');fd=checked('reopen',call(0x104cb0f4,0,name,0,0x100));assert fd<0x80000000
    h=hashlib.sha256();gotbytes=0;chunks=[];dest=Path(td)/('readback-'+spec['target'].split('\\')[-1]);print(json.dumps({'phase':'REL-readback','file':spec['target'],'bytes':spec['bytes']}),flush=True)
    with dest.open('xb')as f:
     while gotbytes<spec['bytes']:
      want=min(chunk,spec['bytes']-gotbytes);u.mem_write(out,b'\xa5'*chunk);n=checked('read',call(0x104cb240,fd,out,want),want);data=bytes(u.mem_read(out,n));f.write(data);h.update(data)
      chunks.append({'offset':gotbytes,'bytes':n,'sha256':hashlib.sha256(data).hexdigest()});gotbytes+=n
      if len(chunks)%64==0:print(json.dumps({'phase':'REL-readback','file':spec['target'],'bytes':gotbytes,'total':spec['bytes']}),flush=True)
     f.flush();os.fsync(f.fileno())
    eof=checked('EOF',call(0x104cb240,fd,out,1),0);checked('close reader',call(0x104cbc28,fd),0)
    directory=zip_directory(dest);record.update({'readback_sha256':h.hexdigest(),'read_bytes':gotbytes,'read_chunks':chunks,'readback_file':str(dest),'EOF_return':eof,'zip_directory':directory,'zip_directory_equal':directory==spec['directory'],'all_member_CRCs_verified':True})
    record['verified']=gotbytes==spec['bytes']and h.hexdigest()==spec['sha256']and chunks==record['write_chunks']and record['zip_directory_equal']and pin(spec['path'])==spec['before']
    assert record['verified']
   after_reads=db.generation
   checked('final REL unmount',call(0x104caac8,0),0);checked('final VBF unmount',call(0x104ad890,remount),0);checked('final PNV sync',call('pnva_sync',ADAPTER),0)
   return {'verified':all(x['verified']for x in records),'files':records,'total_bytes':sum(x['bytes']for x in records),'chunk_bytes':chunk,'guest_input_buffer':[hex(inp),chunk],'guest_output_buffer':[hex(out),chunk],'generation_at_backing_reopen':oldgen,'generation_before_read':before_reads,'generation_after_read':after_reads,'sqlite_reopened':True,'fresh_ARM_instance':False,'UI_resource_load_tested':False,'UI_resource_load_passed':False}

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
     db=VirtualNand(Path(td)/'private.sqlite',max_live_pages=16384)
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
       # Create a bounded256-block disk in the fresh virtual namespace.
       # Opaque disk options come from the recovered model config, with
       # runtime handles/volume geometry cleared before original format.
       disk,diskobj=0x30006000,0x30006100
       df=json.loads((FIX/'model-disk-fixture.json').read_text())
       cfg=bytearray.fromhex(df['disk_object_hex']);cfg[:0x14]=b'\0'*0x14;cfg[0x34:0x78]=b'\0'*0x44;cfg[0x88:0x90]=b'\0'*8
       struct.pack_into('<II',cfg,0x18,0,256);put(disk,diskobj);u.mem_write(diskobj,bytes(cfg))
       state['virtual_disk_config_hex']=cfg.hex()
       fml=call(0x104b5768,disk,fim['return'],0,0,256)
       if fml['completed']and fml['return']:
        put(diskobj+8,fml['return']);state['FML']={'address':fml['return'],'hex':bytes(u.mem_read(fml['return'],0x28)).hex()}
        fmt=call(0x104bdcf0,fml['return'],0x504e5601,0x7fffffff,0x7fffffff)
        state['VBF_format_return']=fmt['return']
        if fmt['completed']and fmt['return']==0:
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
          form=call(0x104cad58,0,REQ);state['REL_format_return']=form['return']
          if form['completed'] and form['return']==0:
           mount=call(0x104caa24,0,0);state['REL_mount_return']=mount['return']
           if mount['completed'] and mount['return']==0:
            state['resource_result']=import_resource(vh,fml['return'],diskobj)

  state['cow_pages']=db.db.execute('SELECT count(*) FROM pages').fetchone()[0]
  state['cow_generation']=db.generation;db.close();state['base_verified_on_close']=seed=='post-reinstall'
  state['model_only']=True;state['no_MMIO_mapped']=True;state['raw_sha256']=hashlib.sha256(raw).hexdigest()
  state['adapter_sha256']=hashlib.sha256(ELF.read_bytes()).hexdigest();state['frozen_raw_unchanged']=hashlib.sha256(RAW.read_bytes()).hexdigest()==state['raw_sha256']
  state['source_pins']=[{'path':str(p),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}for p in [Path(__file__),ROOT/'src/virtual_ntm/control_adapter.c',ROOT/'src/virtual_ntm/control_adapter.h',FIX/'model-device-fixture.json',FIX/'model-disk-fixture.json']]
  state['pass']=all(c['completed']and c['ABI_preserved']and c['mode']==16 and c['error']is None for c in state['calls'])and not state['invalid']and not state['error']
  state['pass']&=state.get('resource_result',{}).get('verified',False) and state['frozen_raw_unchanged']
  state['UI_resource_load_tested']=False;state['UI_resource_load_passed']=False
  return state
def pin(p):
 with p.open('rb')as f:h=hashlib.file_digest(f,'sha256').hexdigest()
 return {'path':str(p),'bytes':p.stat().st_size,'sha256':h}
def zip_directory(p):
 entries=[]
 with zipfile.ZipFile(p)as z:
  for x in z.infolist():
   crc=0;size=0
   with z.open(x)as f:
    while b:=f.read(8192):crc=zlib.crc32(b,crc);size+=len(b)
   assert size==x.file_size and (crc&0xffffffff)==x.CRC
   entries.append({'name':x.filename,'bytes':x.file_size,'compressed_bytes':x.compress_size,'CRC32':f'{x.CRC:08x}','method':x.compress_type,'flags':x.flag_bits})
 return entries
def range_sha(spec):
 h=hashlib.sha256();remaining=spec['bytes']
 with spec['path'].open('rb')as f:
  f.seek(spec['offset'])
  while remaining:
   b=f.read(min(8192,remaining));assert b;h.update(b);remaining-=len(b)
 return h.hexdigest()
if __name__=='__main__':
 import signal
 def timeout(*args):raise TimeoutError('Explicit900s resource integration wall budget exceeded')
 signal.signal(signal.SIGALRM,timeout);signal.alarm(900)
 RUN=cli.run_dir.resolve();RUN.mkdir(parents=True,exist_ok=False)
 SPECS=[{'path':cli.embed.resolve(strict=True),'target':'A:\\phoe-embed.zip','offset':0,'bytes':1728059,'sha256':'1a2749d4e6fa9467ea5f5ee6927a8dc31575bea766e2e7ddd955a31b6b04c00f'}, {'path':cli.resources.resolve(strict=True),'target':'A:\\phoe-os.tcc2','offset':1024,'bytes':14544630,'sha256':'7a7fea033432820d204d0daeec73fdbf64dfaed9e1d56bf55d47381e0d0d39a0'}]
 profile_record=None
 if cli.resource_profile:
  from lean.resource_profiles import import_specs, verify
  profile_record=verify(cli.resource_profile)
  SPECS=import_specs(cli.resource_profile)
 for spec in SPECS:
  spec['before']=pin(spec['path']);assert range_sha(spec)==spec['sha256'];spec['directory']=zip_directory(spec['path'])
 if not profile_record:
  assert SPECS[1]['before']['sha256']=='d8d75feb8accbed263af3450f423205c267b300aef67387e4b18fb26755f64b8'
  assert [len(s['directory'])for s in SPECS]==[272,14]
 LAST_STATE={};start=time.monotonic()
 try:result=run('blank-format-reopen')
 except BaseException:result=LAST_STATE;result['pass']=False;result['fatal_error']=traceback.format_exc()
 signal.alarm(0);result['elapsed_seconds_total']=time.monotonic()-start
 result['resource_profile']=profile_record
 result['call_timeout_scale']=cli.call_timeout_scale
 result['resource_profile_manifest']=pin(cli.resource_profile) if cli.resource_profile else None
 result['input_resources']=[{k:(str(v)if isinstance(v,Path)else v)for k,v in spec.items()if k!='directory'}for spec in SPECS];result['input_resources_unchanged']=all(pin(s['path'])==s['before']for s in SPECS)
 for field in ['trace','calls']:
  rows=result.pop(field,[]);p=O/('resource-'+field+'.jsonl.gz')
  with gzip.open(p,'xt',compresslevel=9)as f:
   for x in rows:f.write(json.dumps(x,separators=(',',':'))+'\n')
  result[field+'_artifact']=pin(p);result[field+'_count']=len(rows)
 records=result.get('resource_result',{}).get('files',[]);chunkfile=O/'file-chunks.jsonl.gz'
 with gzip.open(chunkfile,'xt',compresslevel=9)as f:
  for rec in records:
   for phase in ['write','read']:
    rows=rec.pop(phase+'_chunks',[]);rec[phase+'_chunks_count']=len(rows)
    for row in rows:f.write(json.dumps({'file':rec['target'],'phase':phase,**row},separators=(',',':'))+'\n')
 result['chunk_artifact']=pin(chunkfile);result['sqlite_artifacts']=[pin(p)for p in RUN.glob('private.sqlite*')if p.is_file()];result['max_live_pages']=16384;result['FML_blocks']=256;result['virtual_disk_main_bytes']=256*128*1024;result['guest_ram_mapping_bytes']=4*1024*1024
 result['UI_resource_load_tested']=False;result['UI_resource_load_passed']=False;result['readback_scope']='Original REL file API with close/unmount/SQLite reopen/VBF+REL remount in same ARM instance; no UI loader execution'
 (O/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({k:result.get(k)for k in ['pass','fatal_error','elapsed_seconds_total','cow_pages','cow_generation','transport','trace_count','calls_count','UI_resource_load_passed']},indent=2),flush=True)
 if not result['pass']:sys.exit(1)
