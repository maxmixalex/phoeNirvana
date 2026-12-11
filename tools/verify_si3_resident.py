#!/usr/bin/env python3
"""Run actual original REL under a bounded native ARM resident service.

Only the lower logical media is implemented by the host. ARM code handles
file, allocation, semaphore, request lifecycle and buffer splitting. Profiled
pages are an observed dependency bound, not a proof of all reachable paths.
"""
from pathlib import Path
import argparse,collections,hashlib,io,json,random,shutil,struct,sys,time,traceback
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'host'),str(ROOT/'tools')]
from phoedisk import VirtualDisk
from build_si3_resident import pin

OLD_LO,OLD_HI=0x10000000,0x10c00000
REQUEST,BUFFER,STOP,SP=0x1153b000,0x11539000,0x1153b100,0x11100000
MAGIC,EPOCH=0x33524e50,83
CODE_RANGES=[(0x1026e000,0x10275000),(0x102db000,0x102df000),(0x1035b000,0x103f6000)]
STATS=['initialized','mounted','busy','fault','last_sequence','calls','reads','writes','syncs',
       'lower_calls','lower_completed_sectors','allocation_calls','allocation_failures',
       'heap_live','heap_peak','heap_blocks','heap_blocks_peak','locks_live','locks_peak','diagnostics']

class ResidentMachine:
    def __init__(self,build,backend,*,capsule=None,failure=None,profile_access=True,
                 call_instruction_limit=20000000,call_timeout_us=5000000):
        import unicorn as un
        import unicorn.arm_const as ar
        from elftools.elf.elffile import ELFFile
        self.un,self.ar,self.backend=un,ar,backend;self.build=build;self.failure=failure
        assert 0<call_instruction_limit<=200000000 and 0<call_timeout_us<=40000000
        self.profile_access=profile_access;self.call_instruction_limit=call_instruction_limit
        self.call_timeout_us=call_timeout_us
        self.symbols=build['symbols'];self.u=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM)
        assert pin(Path(build['elf']['path']))['sha256']==build['elf']['sha256']
        self.u.ctl_set_cpu_model(ar.UC_CPU_ARM_926);self.u.ctl_set_tcg_buffer_size(4*1024*1024)
        self.regs=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(13)]
        self.calls=[];self.transport=[];self.error=None;self.in_call=False;self.sequence=0
        self.pages={'execute':set(),'read':set(),'write':set()};self.invalid=[];self.entries=collections.Counter()
        self.boundary_samples=[]
        self.min_sp=SP;self.transport_attempts=0;self.fault_triggered=False
        self.initial_pages={}
        if capsule:
            manifest=json.loads(Path(capsule).read_text());blob=(Path(capsule).parent/manifest['image']['file']).read_bytes()
            assert hashlib.sha256(blob).hexdigest()==manifest['image']['sha256']
            assert manifest['build_elf_sha256']==build['elf']['sha256']
            for row in manifest['pages']:
                va=row['va'];data=blob[row['offset']:row['offset']+4096]
                assert len(data)==4096 and hashlib.sha256(data).hexdigest()==row['sha256']
                permissions=sum({'r':un.UC_PROT_READ,'w':un.UC_PROT_WRITE,'x':un.UC_PROT_EXEC}[p] for p in row['permissions'])
                self.u.mem_map(va,4096,permissions);self.u.mem_write(va,data);self.initial_pages[va]=data
        else:
            assert pin(Path(build['profile_image']['path']))['sha256']==build['profile_image']['sha256']
            self.u.mem_map(OLD_LO,OLD_HI-OLD_LO)
            self.u.mem_write(OLD_LO,Path(build['profile_image']['path']).read_bytes())
            self.u.mem_map(0x11000000,0x100000,un.UC_PROT_READ|un.UC_PROT_WRITE)
            self.u.mem_map(0x11e00000,build['mapping']['code_hi']-0x11e00000,un.UC_PROT_READ|un.UC_PROT_EXEC)
            elf=ELFFile(io.BytesIO(Path(build['elf']['path']).read_bytes()))
            for seg in elf.iter_segments():
                if seg['p_type']=='PT_LOAD' and seg['p_filesz']:self.u.mem_write(seg['p_vaddr'],seg.data())
            for lo,hi,_ in self.u.mem_regions():
                for va in range(lo,hi+1,4096):self.initial_pages[va]=bytes(self.u.mem_read(va,4096))
        self.u.mem_map(0x11538000,0x4000)
        self.u.hook_add(un.UC_HOOK_CODE,self.lower,begin=self.symbols['pnr_model_transport'],end=self.symbols['pnr_model_transport'])
        self.u.hook_add(un.UC_HOOK_MEM_INVALID,self.invalid_hook)
        if profile_access:
            self.u.hook_add(un.UC_HOOK_BLOCK,self.block)
            self.u.hook_add(un.UC_HOOK_MEM_READ,self.access,begin=OLD_LO,end=OLD_HI-1,user_data='read')
            self.u.hook_add(un.UC_HOOK_MEM_WRITE,self.access,begin=OLD_LO,end=OLD_HI-1,user_data='write')
        for addr in [0x10394e78,0x10394f60,0x10395004,0x10395630,0x1039577c,0x10395998,0x10395c58,0x10396060,0x10396164,
                     0x10371c90,0x10371d18,0x10370ebc]:
            self.u.hook_add(un.UC_HOOK_CODE,self.entry,begin=addr,end=addr)
    def entry(self,u,pc,n,unused):
        self.entries[hex(pc)]+=1
        if pc in (0x10371c90,0x10371d18,0x10370ebc) and self.entries[hex(pc)]<=8:
            self.boundary_samples.append(dict(entry=pc,args=[u.reg_read(r) for r in self.regs[:4]],
                                              lr=u.reg_read(self.ar.UC_ARM_REG_LR)))
    def access(self,u,access,addr,size,value,kind):
        self.pages[kind].update(range(addr&~4095,(addr+size+4095)&~4095,4096))
    def block(self,u,pc,size,unused):
        if OLD_LO<=pc<OLD_HI:self.pages['execute'].update(range(pc&~4095,(pc+size+4095)&~4095,4096))
        self.min_sp=min(self.min_sp,u.reg_read(self.ar.UC_ARM_REG_SP))
    def invalid_hook(self,u,access,addr,size,value,unused):
        self.invalid.append(dict(pc=u.reg_read(self.ar.UC_ARM_REG_PC),address=addr,bytes=size,access=access));return False
    def lower(self,u,pc,size,unused):
        op,lba,count,buffer=[u.reg_read(r) for r in self.regs[:4]];result=0;self.transport_attempts+=1
        try:
            if op in (1,2):
                assert 1<=count<=4 and buffer==self.symbols['pnr_lower_buffer']
                assert lba<self.backend.sectors and count<=self.backend.sectors-lba
            else:assert op==3 and not(lba or count or buffer)
            row=dict(op=op,lba=lba,count=count)
            if self.failure and not self.fault_triggered and self.failure['op']==op:
                self.fault_triggered=True;row['injected']='before_lower_operation';result=-2
            elif op==1:
                data=self.backend.read(lba,count);assert len(data)==count*2048
                u.mem_write(buffer,data);row['sha256']=hashlib.sha256(data).hexdigest()
            elif op==2:
                data=bytes(u.mem_read(buffer,count*2048));self.backend.write(lba,data)
                row['sha256']=hashlib.sha256(data).hexdigest()
            else:self.backend.sync()
            row['result']=result;self.transport.append(row)
            u.reg_write(self.regs[0],result&0xffffffff);u.reg_write(self.ar.UC_ARM_REG_PC,u.reg_read(self.ar.UC_ARM_REG_LR))
        except BaseException as e:self.error=repr(e);u.emu_stop()
    def call(self,name,*args,expected=0):
        assert not self.in_call and not self.error
        address=self.symbols.get(name,name)
        self.u.reg_write(self.ar.UC_ARM_REG_CPSR,0xd3)
        self.u.reg_write(self.ar.UC_ARM_REG_SP,SP);self.u.reg_write(self.ar.UC_ARM_REG_LR,STOP)
        for i in range(4,12):self.u.reg_write(self.regs[i],0xabb00000+i)
        for i,value in enumerate(args):self.u.reg_write(self.regs[i],value&0xffffffff)
        self.in_call=True;error=None
        try:self.u.emu_start(address,STOP,count=self.call_instruction_limit,timeout=self.call_timeout_us)
        except self.un.UcError as e:error=str(e)
        finally:self.in_call=False
        result=self.u.reg_read(self.regs[0]);pc=self.u.reg_read(self.ar.UC_ARM_REG_PC)
        cpsr=self.u.reg_read(self.ar.UC_ARM_REG_CPSR)
        row=dict(name=str(name),entry=address,args=args,result=result,completed=pc==STOP,pc=pc,
                 abi=self.u.reg_read(self.ar.UC_ARM_REG_SP)==SP and all(self.u.reg_read(self.regs[i])==0xabb00000+i for i in range(4,12)),
                 mode=cpsr&31,irq_fiq_mask=cpsr&0xc0,error=error or self.error)
        self.calls.append(row)
        assert row['completed'] and row['abi'] and row['mode']==0x13 and row['irq_fiq_mask']==0xc0 and not row['error'],row
        if expected is not None:assert result==expected&0xffffffff,row
        return result
    def request(self,op,lba=0,count=0,payload=None,*,expected=0,sequence=None):
        if sequence is None:self.sequence+=1;sequence=self.sequence
        if payload is not None:self.u.mem_write(BUFFER,payload)
        raw=struct.pack('<10I',MAGIC,1,op,EPOCH,lba,count,BUFFER if op in (1,2) else 0,sequence,0xdeadbeef,0xdeadbeef)
        self.u.mem_write(REQUEST,raw);self.call('pnr_service_entry',REQUEST,expected=expected)
        result,done=struct.unpack('<iI',self.u.mem_read(REQUEST+32,8));assert result==expected
        assert done==(count if not result and op in (1,2) else 0)
        return bytes(self.u.mem_read(BUFFER,count*2048)) if not result and op==1 else b''
    def stats(self):return dict(zip(STATS,struct.unpack('<20I',self.u.mem_read(self.symbols['pnr_stats'],80))))
    def report(self):
        return dict(calls=self.calls,transport=self.transport,original_entries=dict(self.entries),stats=self.stats(),
                    logical_boundary_arguments=self.boundary_samples,
                    observed_pages={k:sorted(v) for k,v in self.pages.items()},invalid=self.invalid,
                    access_profiled=self.profile_access,
                    call_instruction_limit=self.call_instruction_limit,call_timeout_us=self.call_timeout_us,
                    stack_observed_bytes=SP-self.min_sp if self.profile_access else None,mapped_bytes=sum(hi-lo+1 for lo,hi,p in self.u.mem_regions()),
                    cpu_instances=1,recursive_emulation=False,host_file_implementation=False,
                    host_heap_implementation=False,host_lock_implementation=False)
    def capsule(self,path):
        assert self.profile_access,'capsule requires observed memory access profile'
        selected=set.union(*self.pages.values())
        for lo,hi in CODE_RANGES:selected.update(range(lo,hi,4096))
        selected.update(p['address']&~4095 for p in self.build['patches'])
        selected.update(range(0x11000000,0x11100000,4096))
        selected.update(range(0x11e00000,self.build['mapping']['code_hi'],4096))
        rows=[];blob=bytearray()
        for va in sorted(selected):
            if 0x11000000<=va<0x11100000:permissions='rw';kind='private'
            elif va>=0x11e00000:permissions='rx';kind='resident-code'
            elif va in self.pages['write']:permissions='rw';kind='original-data'
            elif va in self.pages['execute'] or any(lo<=va<hi for lo,hi in CODE_RANGES):permissions='rx';kind='original-code'
            else:permissions='r';kind='original-data'
            data=self.initial_pages[va]
            rows.append(dict(va=va,offset=len(blob),bytes=4096,permissions=permissions,kind=kind,sha256=hashlib.sha256(data).hexdigest()))
            blob.extend(data)
        path=Path(path);path.mkdir(exist_ok=False)
        image_path=path/'pages.bin';image_path.write_bytes(blob)
        report=dict(schema='phoe-si3-resident-capsule/2',page_bytes=4096,pages=rows,
            image=dict(file='pages.bin',bytes=len(blob),sha256=hashlib.sha256(blob).hexdigest()),
            build_elf_sha256=self.build['elf']['sha256'],source_sha256=self.build['source']['sha256'],
            container_format=self.build.get('container_format',2),
            outer_sectors=self.build.get('outer_sectors',32768),
            device_regions=self.build.get('device_regions',[]),
            entry=self.symbols['pnr_service_entry'],transport=self.symbols['pnr_model_transport'],
            lower_buffer=self.symbols['pnr_lower_buffer'],
            configuration=self.symbols['pnr_configuration'],configuration_layout=self.build['configuration_layout'],
            stats=self.symbols['pnr_stats'],
            stack_top=SP,shared={'lo':0x11538000,'hi':0x1153c000},epoch=EPOCH,
            retained_code_ranges=CODE_RANGES,observed_pages={k:sorted(v) for k,v in self.pages.items()},
            complete_static_closure=False,physical_backend=self.build.get('physical_backend',False),
            boundary='Observed read/write/execute pages plus conservative nearby code ranges; fail-closed unmapped pages; incomplete unobserved indirect/error dependencies')
        (path/'capsule.json').write_text(json.dumps(report,indent=2)+'\n');return report

def copy_exclusive(source,dest):
    with Path(source).open('rb') as s,Path(dest).open('xb') as d:shutil.copyfileobj(s,d,65536)
def smoke_payload():
    return bytes((i*37+(i>>8)*17+0x31)&255 for i in range(8192))
def write_smoke(machine,oracle,reopen=False):
    data=smoke_payload();machine.request(5)
    assert machine.request(1,0,4)==oracle.read(0,4)
    if not reopen:
        assert machine.request(1,15000,4)==oracle.read(15000,4)
        machine.request(2,15000,4,data)
        assert machine.request(1,15000,4)==data
        machine.request(3)
    assert machine.request(1,15000,4)==data
    machine.request(4)
    return dict(lba=15000,count=4,bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),
                explicit_sync=not reopen,fresh_readonly_reopen=reopen)
def workload(machine,oracle,write):
    machine.request(5)
    assert machine.request(1,0,4)==oracle.read(0,4)
    machine.request(1,15554,1)
    machine.request(1,15555,1,expected=-1)
    machine.request(1,0,5,expected=-1)
    machine.request(6,sequence=machine.sequence-2,expected=-1)
    rng=random.Random(20261207)
    expected={}
    for i in range(32):
        count=1+i%4;lba=rng.randrange(15555-count+1)
        if write:
            payload=bytes((i*17+j*31+(j>>8))&255 for j in range(count*2048))
            machine.request(2,lba,count,payload)
            expected.update({lba+j:payload[j*2048:(j+1)*2048] for j in range(count)})
        want=b''.join(expected.get(j,oracle.read(j)) for j in range(lba,lba+count))
        assert machine.request(1,lba,count)==want
    if write:machine.request(3)
    for lba in range(0,15555,4):
        count=min(4,15555-lba)
        want=b''.join(expected.get(j,oracle.read(j)) for j in range(lba,lba+count))
        assert machine.request(1,lba,count)==want,lba
    machine.request(4)
    return expected
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--historical-root',type=Path);ap.add_argument('--build',type=Path,required=True)
    ap.add_argument('--outer',type=Path,required=True);ap.add_argument('--oracle',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True);ap.add_argument('--capsule',type=Path)
    ap.add_argument('--readonly',action='store_true');ap.add_argument('--quick',action='store_true')
    ap.add_argument('--write-smoke',action='store_true')
    ap.add_argument('--reopen-write-smoke',action='store_true')
    a=ap.parse_args()
    if sum((a.quick,a.write_smoke,a.reopen_write_smoke))>1:ap.error('select only one smoke mode')
    if a.write_smoke and a.readonly:ap.error('writer smoke requires a new independent child')
    if a.reopen_write_smoke and not a.readonly:ap.error('reopen smoke requires --readonly')
    if a.historical_root:sys.path.insert(0,str(a.historical_root/'recovery/review-python-deps'))
    out=a.output;out.mkdir(parents=True,exist_ok=False);build=json.loads(a.build.read_text())
    source=pin(a.outer);outer=a.outer
    if not a.readonly:outer=out/'outer.sqlite';copy_exclusive(a.outer,outer)
    report=dict(schema='phoe-si3-resident-verification/1',passed=False,hardware=False,source=source,
                physical_ffx_ntm=False,full_os_coexecution=False)
    db=VirtualDisk(outer,readonly=a.readonly,sectors=32768)
    oracle=VirtualDisk(a.oracle,readonly=True,sectors=15555)
    machine=None
    try:
        machine=ResidentMachine(build,db,capsule=a.capsule)
        if a.write_smoke or a.reopen_write_smoke:
            report['write_smoke']=write_smoke(machine,oracle,a.reopen_write_smoke)
        elif a.quick:
            machine.request(5);assert machine.request(1,0,4)==oracle.read(0,4);machine.request(4)
        else:workload(machine,oracle,not a.readonly)
        report['passed']=True
        if not a.capsule:report['capsule']=machine.capsule(out/'capsule')
    except BaseException as e:report.update(error=repr(e),traceback=traceback.format_exc())
    finally:
        if machine:report['machine']=machine.report()
        oracle.close();db.close();report['source_unchanged']=pin(a.outer)==source;assert report['source_unchanged']
        report['outer_final']=pin(outer)
        (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report.get(k) for k in ('passed','error','outer_final')}))
    if not report['passed']:raise SystemExit(1)
if __name__=='__main__':main()
