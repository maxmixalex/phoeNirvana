#!/usr/bin/env python3
"""Actual ARM continuation and bounded-loop components; no whole-system guest.

Feed, clock query and unsigned division execute original CM24 ARM bytes.
File seek/write/commit and readable PMU clock are explicit component fixtures;
watchdog writes are observed, not a hardware/scheduler timing simulation.
"""
import argparse,copy,json,struct,subprocess,sys
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_READ
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_CPSR
import build_si34_log_progress as M

REGS=[UC_ARM_REG_R0+i for i in range(13)]+[UC_ARM_REG_SP,UC_ARM_REG_LR]
STACK,STOP,WD,CLOCK=0x18010000,0x1fff0000,0x90060000,0x900b0024
ERASE,WRITE,SEEK,COMMIT=0x114fa0e0,0x10424bf4,0x10424954,0x114f9ec4
FEED_RANGES=((M.FEED,0x10338f0c),(0x100022fc,0x10002304),(0x10000ab0,0x10000b40),(0x104f80f8,0x104f81ec))

def check(ok,message):M.check(ok,message)
def reject(name,fn,rows):
    try:fn()
    except (ValueError,KeyError,AssertionError):rows.append(dict(name=name,rejected=True));return
    raise ValueError('negative control accepted: '+name)

class Arm:
    def __init__(self,raw,blob,patched,clock=0xb0002,mask=0,whole=False,fail_at=None,write_return=2047,seek_result=0,commit_result=0):
        self.u=Uc(UC_ARCH_ARM,UC_MODE_ARM);self.clock=clock;self.whole=whole
        self.feed=0;self.io=[];self.steps=0;self.writes=0;self.commits=0;self.min_sp=STACK
        self.helper_sp=None;self.helper_depths=[];self.helper_min=None;self.helper_before=None
        self.feed_hits={hex(lo):0 for lo,hi in FEED_RANGES};self.fail_at=fail_at;self.write_return=write_return
        self.seek_result=seek_result;self.commit_result=commit_result
        ranges=[*M.GUARDS,(0x114fb000,0x114fc000),(WRITE,WRITE+4),(SEEK,SEEK+4),(COMMIT,COMMIT+4)]
        pages={p for lo,hi in ranges for p in range(lo&~4095,(hi+4095)&~4095,4096)}
        for p in sorted(pages):self.u.mem_map(p,4096);self.u.mem_write(p,raw[p-M.BASE:p-M.BASE+4096])
        self.u.mem_map(M.START,4096);self.u.mem_write(M.START,blob)
        if patched:self.u.mem_write(M.SITE,M.branch(M.SITE,M.START))
        for p,n in [(STACK-0x10000,0x11000),(STOP,4096),(WD,4096),(CLOCK&~4095,4096)]:self.u.mem_map(p,n)
        self.u.mem_write(CLOCK,struct.pack('<I',clock));self.u.mem_write(0x114fb63c,struct.pack('<I',0x18008000))
        self.initial=[0xa0000000+i*0x10101 for i in range(13)]+[STACK,STOP]
        self.u.reg_write(UC_ARM_REG_CPSR,0xf8000013|mask)
        for reg,value in zip(REGS,self.initial):self.u.reg_write(reg,value)
        self.u.hook_add(UC_HOOK_CODE,self.code);self.u.hook_add(UC_HOOK_MEM_WRITE,self.write);self.u.hook_add(UC_HOOK_MEM_READ,self.read)
    def state(self):return [self.u.reg_read(r)for r in REGS]+[self.u.reg_read(UC_ARM_REG_CPSR)]
    def ret(self,value):
        self.u.reg_write(UC_ARM_REG_R0,value&0xffffffff);self.u.reg_write(UC_ARM_REG_PC,self.u.reg_read(UC_ARM_REG_LR))
    def code(self,u,pc,size,_):
        self.steps+=1;sp=u.reg_read(UC_ARM_REG_SP);self.min_sp=min(self.min_sp,sp)
        if self.helper_sp is not None:self.helper_min=min(self.helper_min,sp)
        if pc==M.START:self.helper_sp=sp;self.helper_min=sp;self.helper_before=self.state()
        if pc==M.CONTINUE and self.helper_sp is not None:
            current=self.state();before=self.helper_before
            check(current[:-1]==before[:-1],'helper changed an original register including LR/SP')
            r4=before[4];expected=(before[-1]&~0xf0000000)|(0x60000000 if r4==0 else ((r4&0x80000000)|0x20000000))
            check(current[-1]==expected,'helper CMP flags/control differ')
            self.helper_depths.append(self.helper_sp-self.helper_min);self.helper_sp=None
        if pc==STOP or (not self.whole and pc in (M.CONTINUE,0x114fa108)):
            self.stop=pc;u.emu_stop();return
        if pc==M.FEED:self.feed+=1
        for lo,hi in FEED_RANGES:
            if lo<=pc<hi:self.feed_hits[hex(lo)]+=1
        if self.whole and pc==SEEK:
            check(u.reg_read(UC_ARM_REG_R0)==0x18008000,'seek FILE argument');self.ret(self.seek_result);return
        if self.whole and pc==WRITE:
            self.writes+=1
            args=[u.reg_read(UC_ARM_REG_R0+i)for i in range(4)]
            check(args[1:]==[1,2048,0x18008000] and bytes(u.mem_read(args[0],2048))==b'\xff'*2048,'actual erase write ABI/buffer')
            self.ret(self.write_return if self.writes==self.fail_at else 2048);return
        if self.whole and pc==COMMIT:
            check(u.reg_read(UC_ARM_REG_R0)==1,'commit reopen argument');self.commits+=1;self.ret(self.commit_result);return
        allowed=any(lo<=pc<hi for lo,hi in FEED_RANGES)or ERASE<=pc<0x114fa1a0 or M.START<=pc<M.START+20
        check(allowed and size==4,'unexpected component instruction '+hex(pc))
    def write(self,u,access,address,size,value,_):
        if WD<=address<WD+4096:
            check(size==4 and address in (WD,WD+0xc00),'unexpected WDT write (CONTROL/INTCLR forbidden)')
            self.io.append(dict(kind='write',address=address,value=value))
        else:check(STACK-0x10000<=address and address+size<=STACK,'write outside local stack')
    def read(self,u,access,address,size,value,_):
        if address==CLOCK:
            check(size==4,'clock width');self.io.append(dict(kind='read',address=address,value=self.clock))
        elif WD<=address<WD+4096:raise ValueError('unexpected WDT read')
    def run(self,start):
        self.u.emu_start(start,STOP+4,count=1000000)
        check(hasattr(self,'stop'),'component instruction bound/no return')
        load=330000000 if self.clock==0xb0002 else 120000000
        sequence=[dict(kind='write',address=WD+0xc00,value=0x1acce551),dict(kind='read',address=CLOCK,value=self.clock),
                  dict(kind='write',address=WD,value=load),dict(kind='write',address=WD+0xc00,value=0)]
        check(self.io==sequence*self.feed,'original feed MMIO sequence differs')
        check(not self.feed or all(self.feed_hits.values()),'original clock/division closure not executed')
        check(not self.helper_depths or set(self.helper_depths)=={48},'actual full feed-chain additional stack differs')
        return dict(stop=hex(self.stop),registers_and_cpsr=self.state(),feed_calls=self.feed,write_calls=self.writes,
                    commit_calls=self.commits,instructions=self.steps,feed_instruction_hits=self.feed_hits,
                    helper_extra_stack_highwater=max(self.helper_depths,default=0),total_stack_highwater=STACK-self.min_sp,
                    MMIO_sequence_per_feed=sequence if self.feed else [],CONTROL_or_INTCLR_written=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('module','runtime','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    m,blob,_=M.load_module(a.module);raw=Path(m['original']['path']).read_bytes();cases=[]
    # Compare complete register/CPSR state at the unchanged original continuation.
    for clock in (0xb0002,0x100):
        for mask in (0,0xc0):
            for count in (1,2,64,1024):
                rows=[]
                for patched in (False,True):
                    arm=Arm(raw,blob,patched,clock,mask);arm.u.reg_write(UC_ARM_REG_R0,2048);arm.u.reg_write(UC_ARM_REG_R0+4,count)
                    rows.append(arm.run(0x114fa180))
                check(rows[0]['registers_and_cpsr']==rows[1]['registers_and_cpsr'] and rows[1]['feed_calls']==1,'success continuation changed')
                cases.append(dict(name='success-continuation',clock=clock,IF_mask=mask,initial_pages=count,baseline=rows[0],patched=rows[1],passed=True))
    for returned in (0,2047,2049,0xffffffff):
        rows=[]
        for patched in (False,True):
            arm=Arm(raw,blob,patched);arm.u.reg_write(UC_ARM_REG_R0,returned);arm.u.reg_write(UC_ARM_REG_R0+4,3);rows.append(arm.run(0x114fa180))
        check(rows[0]==rows[1] and rows[1]['feed_calls']==0 and rows[1]['stop']=='0x114fa108','failed write feeds or changes error continuation')
        cases.append(dict(name='failed-write-continuation',returned=returned,baseline=rows[0],patched=rows[1],passed=True))
    for spec in [dict(name='one-block',first=0,count=1,pages=64),dict(name='all-sixteen-blocks',first=0,count=16,pages=1024),
                 dict(name='short-first',first=0,count=1,pages=0,fail_at=1),dict(name='short-last',first=0,count=1,pages=63,fail_at=64),
                 dict(name='seek-failure',first=0,count=1,pages=0,seek_result=-1),dict(name='commit-failure',first=0,count=1,pages=64,commit_result=-1),
                 dict(name='invalid-first',first=16,count=1,pages=0),dict(name='zero-count',first=0,count=0,pages=0),
                 dict(name='out-of-bounds-count',first=15,count=2,pages=0)]:
        rows=[]
        for patched in (False,True):
            arm=Arm(raw,blob,patched,whole=True,**{k:v for k,v in spec.items()if k in ('fail_at','seek_result','commit_result')})
            arm.u.reg_write(UC_ARM_REG_R0,spec['first']);arm.u.reg_write(UC_ARM_REG_R0+1,spec['count']);rows.append(arm.run(ERASE))
        check(rows[0]['registers_and_cpsr']==rows[1]['registers_and_cpsr'],'full loop result/registers/CPSR differ')
        check(rows[1]['feed_calls']==spec['pages'],'feeds not exactly successful bounded pages')
        check(rows[0]['write_calls']==rows[1]['write_calls'] and rows[0]['commit_calls']==rows[1]['commit_calls'],'file operation sequence count differs')
        cases.append(dict(**spec,baseline=rows[0],patched=rows[1],passed=True))
    r=json.loads(a.runtime.read_text());image_path=Path(r['model_image']['path']);check(M.pin(image_path)==r['model_image'],'runtime image pin')
    original=image_path.read_bytes();image=bytearray(original);used=r['tail_canary']['address'];end=r['reserved_end']
    row=M.apply_module(image,raw,a.module,used,end);check(M.verify_module(row,image,used,end)==M.END,'independent verification')
    changed=[i+M.BASE for i,(x,y)in enumerate(zip(original,image))if x!=y]
    check(all(M.SITE<=x<M.SITE+4 or M.START<=x<M.END for x in changed),'unrelated runtime byte changed')
    negatives=[]
    reject('already occupied success hook',lambda:M.apply_module(image,raw,a.module,used,end),negatives)
    reject('overlapping preceding module',lambda:M.apply_module(bytearray(original),raw,a.module,M.START+4096,end),negatives)
    for name,address in [('original failure branch changed',0x114fa188),('original feed changed',M.FEED),('helper code changed',M.START),('page padding changed',M.END-1)]:
        bad=bytearray(image);bad[address-M.BASE]^=1;reject(name,lambda:M.verify_module(row,bad,used,end),negatives)
    bad=copy.deepcopy(row);bad['private_mapping']=True;reject('private mapping claimed',lambda:M.verify_module(bad,image,used,end),negatives)
    # Exercise the real launcher verifier dispatch with all prior modules and
    # their exact original pins. This is an in-memory prospective image only.
    from si34_launcher_manifest import verify_runtime
    from phoeplatform.storage import verify_binding,checked
    capsule_spec=r['bound_capsule'];check(M.pin(capsule_spec['path'])==capsule_spec,'bound capsule pin')
    capsule=json.loads(Path(capsule_spec['path']).read_text());bound=r['bound_capsule_image']
    check(M.pin(bound['path'])==bound,'bound capsule image pin');bound_blob=Path(bound['path']).read_bytes()
    storage=verify_binding(checked(r['storage_binding'])) if 'storage_binding' in r else None
    prospective=copy.deepcopy(r);prospective['native_modules'].append(row)
    prospective['used_resident_bytes']=M.END-r['reserved_start']
    prospective['tail_canary']=dict(address=M.END,bytes=end-M.END,value=0xa7)
    integration=verify_runtime(prospective,capsule,image,bound_blob,storage)
    check(integration['initial_flat_bytes_verified'],'full launcher verifier did not accept prospective image')
    collision=copy.deepcopy(prospective)
    collision['native_modules']=[x for x in collision['native_modules']if x['id']!='native-boot-recovery-cm24-v1']
    collision['native_modules'].append(dict(id='native-OOM-pressure-diagnostic-cm24-v1'))
    reject('launcher verifier OOM reservation collision',lambda:verify_runtime(collision,capsule,image,bound_blob,storage),negatives)
    missing=copy.deepcopy(prospective);missing['native_modules'].pop()
    reject('unaccounted helper page/hook',lambda:verify_runtime(missing,capsule,image,bound_blob,storage),negatives)
    for tool,args in [('build_si34_candidate.py',['--inputs','unused','--output','unused']),('build_si3_runtime.py',['--historical-root','unused','--original-raw','unused','--captured-raw','unused','--capsule','unused','--output','unused','--native-save','unused'])]:
        run=subprocess.run([sys.executable,str(M.ROOT/'tools'/tool),*args,'--log-progress',str(a.module),'--native-oom-probe','unused'],capture_output=True,text=True)
        check(run.returncode!=0 and not Path('unused').exists(),'CLI unbound diagnostic not refused before output')
        negatives.append(dict(name=tool+' OOM collision',rejected=True,stderr=run.stderr))
    report=dict(schema='si34-log-progress-arm-component/1',passed=True,tool=M.pin(__file__),module=M.pin(a.module),
                original=m['original'],runtime=M.pin(a.runtime),runtime_image=r['model_image'],cases=cases,negative_controls=negatives,
                actual_original_feed_clock_division_ARM_executed=True,original_erase_ARM_executed=True,
                substituted_file_services=['fseek','fwrite','commit'],PMU_clock_values_are_explicit_component_fixtures=[0xb0002,0x100],
                MMIO_writes_observed_not_hardware_or_scheduler_timing=True,extra_stack_measured_including_original_callees=48,
                full_launcher_verifier_on_prospective_in_memory_image=integration,
                in_memory_runtime_diff_only=dict(changed_bytes=len(changed),allowed_ranges=[[M.SITE,M.SITE+4],[M.START,M.END]],frozen_runtime_unchanged=M.pin(image_path)==r['model_image']),
                whole_system_guest_executed=False,NAND_opened=False,fresh_Standard_Home_verified=False,physical_execution_allowed=False)
    path=out/'RESULT.json';path.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(dict(result=M.pin(path),ARM_cases=len(cases),negative_controls=len(negatives))))

if __name__=='__main__':main()
