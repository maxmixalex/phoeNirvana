#!/usr/bin/env python3
"""Execute CM24 namespace primitives on a real captured GUI task RAM copy.

No OS function or scheduler return is replaced. The caller and receipt occupy
explicit test-only memory; stack aliases follow the captured page tables and
share the same private physical backing. Fault cases only perturb private data
to exercise admission rejection. They cannot establish whole-OS exclusion.
"""
import argparse
from collections import Counter
import ctypes
import io
import json
from pathlib import Path
import struct
import subprocess

from verify_si2_runtime_state import Snapshot,pin,same_pin
from verify_si34_native_heap_probe import RAW_SHA,BASE,RAM_BYTES,FORBIDDEN

FIELDS=('active task old_preemption old_if mount drive volume table list_mutex serial_mutex '
        'drive_mutex table_mutex handle drive_acquired owner_entered list_acquired '
        'preemption_changed open_files release_fault stage native_status result '
        'readonly_entry readonly_owner observed_readonly_entries '
        'log_entry log_owner log_backing_file paused_events paused_task_state teardown_transferred').split()
CALLER,RECEIPT,STOP=0x20000000,0x20010000,0x21000000
ROOT=Path(__file__).resolve().parents[1]

def check(ok,message):
    if not ok:raise ValueError(message)

class Machine:
    def __init__(self,ram,sram,summary,raw,elf):
        import unicorn as uc
        import unicorn.arm_const as ar
        from elftools.elf.elffile import ELFFile
        self.uc,self.ar=uc,ar;self.raw=raw;self.summary=summary
        self.backing=ctypes.create_string_buffer(ram,len(ram))
        self.sram=ctypes.create_string_buffer(sram,len(sram))
        self.u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);self.u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        self.u.mem_map_ptr(BASE,len(ram),uc.UC_PROT_ALL,ctypes.addressof(self.backing))
        self.u.mem_map_ptr(0xa4000000,len(sram),uc.UC_PROT_ALL,ctypes.addressof(self.sram))
        self.task=self.word(0x1149a060)
        check(self.task==self.word(0x1149a068) and self.word(self.task+12)==0x5441534b,'actual current task identity')
        self.stack=summary['registers'][13]
        low,high=self.word(self.task+0x24),self.word(self.task+0x28)
        check(low+8192<self.stack<high and high-low<=0x10000,'captured task stack bounds')
        self.aliases=[]
        for va in range(low&~4095,(high+4095)&~4095,4096):
            pa=self.translate(va)
            check(BASE<=pa<=BASE+RAM_BYTES-4096,'stack outside captured physical RAM')
            if va!=pa:self.u.mem_map_ptr(va,4096,uc.UC_PROT_ALL,ctypes.addressof(self.backing)+pa-BASE)
            self.aliases.append(dict(virtual=hex(va),physical=hex(pa)))
        self.u.mem_map(CALLER,0x20000);self.u.mem_map(STOP,4096)
        e=ELFFile(io.BytesIO(elf.read_bytes()))
        self.symbols={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()}
        self.caller_ranges=[]
        for section in e.iter_sections():
            if section['sh_flags']&2 and section['sh_size']:
                a,n=section['sh_addr'],section['sh_size'];check(CALLER<=a<a+n<RECEIPT,'caller extent')
                self.u.mem_write(a,section.data());self.caller_ranges.append((a,a+n))
        self.calls=[];self.hits=Counter();self.errors=[];self.invalid=[]
        self.u.hook_add(uc.UC_HOOK_CODE,self.code)
        self.u.hook_add(uc.UC_HOOK_MEM_INVALID,self.invalid_memory)
        self.initial=self.state()
    def word(self,a):return struct.unpack('<I',self.u.mem_read(a,4))[0]
    def put(self,a,v):self.u.mem_write(a,struct.pack('<I',v))
    def translate(self,va):
        l1=self.word((self.summary['ttbr']&~0x3fff)+(va>>20)*4)
        if l1&3==2:return (l1&0xfff00000)|(va&0xfffff)
        check(l1&3==1,'mapped coarse page required')
        l2=self.word((l1&~1023)+((va>>12)&255)*4)
        check(l2&3 in (1,2,3),'mapped stack page required')
        return ((l2&~65535)|(va&65535)) if l2&3==1 else ((l2&~4095)|(va&4095))
    def code(self,cpu,pc,size,unused):
        self.hits[pc]+=1
        if any(a<=pc<pc+size<=b for a,b in self.caller_ranges):return
        error=None
        if pc in FORBIDDEN:error=FORBIDDEN[pc]
        elif not BASE<=pc<pc+size<=BASE+len(self.raw):error='outside original CM24 code'
        elif bytes(cpu.mem_read(pc,size))!=self.raw[pc-BASE:pc-BASE+size]:error='OS instruction differs'
        elif self.translate(pc)!=pc:error='native code mapping is not identity'
        if error:self.errors.append(dict(pc=hex(pc),error=error));cpu.emu_stop()
    def invalid_memory(self,cpu,access,address,size,value,unused):
        self.invalid.append(dict(pc=hex(cpu.reg_read(self.ar.UC_ARM_REG_PC)),address=hex(address),size=size))
        return False
    def state(self):
        drive=self.word(0x11415f24);table=self.word(0x11415e1c)
        mutexes={k:a for k,a in [('list',self.word(0x11415f1c)),('serial',self.word(0x11415f20)),
                ('drive',self.word(drive)),('table',self.word(table))]}
        return dict(task=hex(self.word(0x1149a060)),execute=hex(self.word(0x1149a068)),
            preemption=self.u.mem_read(self.task+0x1b,1)[0],protect=hex(self.word(0x1149a558)),
            protect_waiting=self.word(0x1149a55c),task_protect=hex(self.word(self.task+0x38)),
            drive_owner=hex(self.word(drive+0x14)),drive_depth=self.word(drive+0x18),
            mutexes={k:dict(address=hex(a),held=self.word(a+12),count=self.word(a+40),
                waiters=self.word(a+48),queue=hex(self.word(a+52))) for k,a in mutexes.items()},
            vfs=[dict(count=self.word(0x114ccaf8+40*i+24),waiters=self.word(0x114ccaf8+40*i+32),
                      queue=hex(self.word(0x114ccaf8+40*i+36))) for i in range(8)])
    def call(self,entry,args=(),expected_stop=None):
        ar=self.ar;u=self.u;entry=self.symbols.get(entry,entry)
        for i,v in enumerate(args):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),v)
        u.reg_write(ar.UC_ARM_REG_SP,self.stack);u.reg_write(ar.UC_ARM_REG_LR,STOP)
        u.reg_write(ar.UC_ARM_REG_CPSR,self.summary['cpsr'])
        for i in range(4,12):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
        before=sum(self.hits.values());exception=None
        try:u.emu_start(entry,STOP,count=200000,timeout=3000000)
        except self.uc.UcError as e:exception=str(e)
        returned=u.reg_read(ar.UC_ARM_REG_PC)==STOP
        abi=returned and u.reg_read(ar.UC_ARM_REG_SP)==self.stack and all(
            u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==0xabc00000+i for i in range(4,12))
        value=struct.unpack('<i',struct.pack('<I',u.reg_read(ar.UC_ARM_REG_R0)))[0]
        record=dict(entry=hex(entry),arguments=[hex(a) for a in args],returned=returned,value=value,
                    ABI_preserved=abi,instructions=sum(self.hits.values())-before,
                    CPSR=hex(u.reg_read(ar.UC_ARM_REG_CPSR)),exception=exception)
        self.calls.append(record)
        if expected_stop is not None:
            check(not returned and u.reg_read(ar.UC_ARM_REG_PC)==expected_stop and not exception and
                  not self.invalid and self.errors==[dict(pc=hex(expected_stop),error=FORBIDDEN[expected_stop])],
                  'expected native blocking boundary not observed')
            record['expected_native_blocking_boundary']=hex(expected_stop)
        else:check(abi and not exception and not self.errors and not self.invalid,'native primitive did not return cleanly')
        return value
    def receipt(self):
        words=struct.unpack('<'+str(len(FIELDS))+'I',self.u.mem_read(RECEIPT,len(FIELDS)*4))
        r=dict(zip(FIELDS,words))
        for k in ('native_status','result'):r[k]=struct.unpack('<i',struct.pack('<I',r[k]))[0]
        return r
    def result(self,name):
        return dict(name=name,calls=self.calls,receipt=self.receipt(),initial=self.initial,final=self.state(),
                    original_instruction_hits={hex(k):v for k,v in self.hits.items() if BASE<=k<BASE+len(self.raw)},
                    instruction_errors=self.errors,invalid_accesses=self.invalid,stack_aliases=self.aliases)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('snapshot','summary','parent-result','raw','compiler','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--pause-observation',type=Path)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    inputs=[pin(p) for p in (args.snapshot,args.summary,args.parent_result,args.raw)]
    parent=json.loads(args.parent_result.read_text());summary=json.loads(args.summary.read_text())
    check(parent.get('model_segment_accepted') is True and parent['returncode']==0,'accepted parent')
    check(same_pin(inputs[0],parent['paired_state']['snapshot']) and summary==parent['summary'],'paired observed snapshot')
    check(inputs[3]['sha256']==RAW_SHA and summary['cpsr']&0xdf==0x13,'exact CM24 ordinary unmasked SVC task')
    s=Snapshot(args.snapshot,{'nand':4232,'arm':204,'cpu_events':4})
    ram=b''.join(s.physical(BASE+i,65536) for i in range(0,RAM_BYTES,65536))
    s.f.seek(s.memory_offset+0x80000+RAM_BYTES);sram=s.exact(65536)+s.exact(65536);s.finish()
    raw=args.raw.read_bytes()
    pause_proof=None
    if args.pause_observation:
        pause_proof=json.loads(args.pause_observation.read_text());inputs.append(pin(args.pause_observation))
        check(same_pin(pin(args.parent_result),pause_proof['result']) and
              pause_proof['model_segment_accepted'] is True and
              pause_proof['guest_PC_register_memory_injected'] is False,'actual pause provenance')
        def words(address,count):
            return list(struct.unpack('<'+str(count)+'I',ram[address-BASE:address-BASE+count*4]))
        actual_receipt=words(pause_proof['receipt_address'],9)
        actual_closes=words(pause_proof['close_record_address'],4)
        check(actual_receipt==list(pause_proof['receipt'].values()) and
              actual_closes==list(pause_proof['closes'].values()),'pause observation matches actual RAM')
        check(actual_receipt[0]==2 and actual_receipt[3]==actual_receipt[2]+1 and
              actual_receipt[4]&1==0 and actual_receipt[5:]==[7,0,0,0] and
              actual_closes==[actual_receipt[3],0,0,0],'native pause and checked close proof')
    for name in ('cm24_namespace.c','cm24_namespace.h','guest_namespace.inc','pn_guest_64.h','pn_guest_lifecycle64.h'):(out/name).write_bytes((ROOT/'src/save_service'/name).read_bytes())
    elf=out/'namespace.elf'
    command=[str(args.compiler),'-std=c11','-Os','-Wall','-Wextra','-Werror','-mcpu=arm926ej-s','-marm',
        '-ffreestanding','-fno-builtin','-fstack-usage','-nostdlib',
        '-Wl,-Ttext=0x20000000,--entry=pnns_cm24_acquire,--build-id=none',str(out/'cm24_namespace.c'),'-o',str(elf)]
    build=subprocess.run(command,capture_output=True);(out/'build.stdout').write_bytes(build.stdout);(out/'build.stderr').write_bytes(build.stderr)
    check(build.returncode==0,'namespace ARM build')
    cases=[]
    m=Machine(ram,sram,summary,raw,elf);rc=m.call('pnns_cm24_acquire',[RECEIPT])
    if rc==0:
        check(m.receipt()['active']==1 and m.receipt()['owner_entered']==1,'lease concrete ownership')
        check(not m.receipt()['log_entry'] or pause_proof is not None,'positive logger admission needs actual pause provenance')
        held=m.state()
        check(m.call(0x10492718,[RECEIPT+0x200,256])==RECEIPT+0x200,'getcwd within owner-depth lease')
        check(bytes(m.u.mem_read(RECEIPT+0x200,256)).split(b'\0')[0]==b'/phoenix/syst/','actual leased cwd')
        check(m.state()==held,'leased getcwd changed retained locks')
        check(m.call('pnns_cm24_release',[RECEIPT])==0,'successful release')
    else:check(rc==-5704 and not m.receipt()['active'] and not m.receipt()['release_fault'],'expected active-file refusal')
    check(m.state()==m.initial,'ordinary acquire/release counters not restored')
    cases.append(m.result('actual_GUI_task_lease_acquired' if rc==0 else 'actual_GUI_task_writable_handle_refused'))
    # Exercise exact owner-depth primitives without performing any file call or
    # declaring the active writable handle safe. No data fields are synthesized.
    m=Machine(ram,sram,summary,raw,elf);drive=m.word(0x11415f24)
    check(m.call(0x103a84a0,[8])==10,'native preemption disable')
    check(m.call(0x104e9240)==1 and m.call(0x104e94ac,[drive])==1 and m.call(0x104e9268)==1,'native mutex acquisition')
    check(m.call(0x104e96ac,[drive])==1,'owner entry')
    held=m.state();check(held['drive_owner']==hex(m.task) and held['drive_depth']==1,'native owner binding')
    check(m.call(0x104e94ac,[drive])==1 and m.call(0x104e95bc,[drive])==1,'same-owner recursive drive calls')
    check(m.state()==held,'recursive drive call changed physical mutex ownership')
    check(m.call(0x104e96ac,[drive])==1 and m.word(drive+0x18)==2,'nested owner entry')
    check(m.call(0x104e9744,[drive])==1 and m.word(drive+0x18)==1,'nested owner leave')
    check(m.call(0x104e9744,[drive])==1 and m.call(0x104e95bc,[drive])==1,'native final release')
    check(m.call(0x103a84a0,[10])==8 and m.state()==m.initial,'primitive cycle did not restore real locks/task')
    cases.append(m.result('actual_GUI_native_owner_depth_and_recursive_mutex_cycle'))
    # A genuine negative primitive sequence: acquire the original drive mutex
    # but omit the owner-depth primitive, then attempt an ordinary lookup. The
    # original lookup obtains list and waits for drive, retaining list. Stop
    # BEFORE the task-suspend implementation; never invent a scheduler return.
    m=Machine(ram,sram,summary,raw,elf);drive=m.word(0x11415f24)
    check(m.call(0x103a84a0,[8])==10,'native preemption disable')
    check(m.call(0x104e94ac,[drive])==1,'native drive mutex')
    m.call(0x104e9400,[1],expected_stop=0x1042a014)
    blocked=m.state();check(blocked['mutexes']['list']['held']==1 and
        blocked['mutexes']['list']['count']==0 and blocked['mutexes']['drive']['held']==1 and
        blocked['mutexes']['drive']['waiters']==1,'native lookup did not retain list while waiting for drive')
    row=m.result('native_lookup_retains_list_while_waiting_for_drive')
    row['negative_component_discarded_without_resume']=True;cases.append(row)
    # Only private data is perturbed; these are negative branch fixtures, not
    # positive ownership evidence. The original task pointer is never replaced.
    variants=[('vfs_busy',0x114ccaf8+24,0),('vfs_waiter',0x114ccaf8+32,1),
              ('mount_refs',0x114cc7d8+16,2),('special_drive',0x11415f28,drive)]
    for name,address,value in variants:
        m=Machine(ram,sram,summary,raw,elf);m.put(address,value);before=m.state()
        result=m.call('pnns_cm24_acquire',[RECEIPT]);check(result!=0 and not m.receipt()['active'],'unsafe fixture admitted')
        check(m.state()==before,'refusal changed real locks/task')
        row=m.result(name);row['private_data_perturbation']=dict(address=hex(address),value=hex(value));cases.append(row)
    if pause_proof:
        m=Machine(ram,sram,summary,raw,elf)
        check(m.call('pnns_cm24_acquire',[RECEIPT])==0,'acquire before native teardown transfer')
        check(m.call('pnns_cm24_drop_for_teardown',[RECEIPT])==0,'native teardown transfer')
        r=m.receipt();after=m.state();expected=dict(m.initial,preemption=0)
        check(after==expected and r['active']==0 and r['teardown_transferred']==1 and
              r['preemption_changed']==1 and r['old_preemption']==10 and r['stage']==6 and
              m.u.reg_read(m.ar.UC_ARM_REG_CPSR)&0xc0==0,'teardown transfer state and IRQ progress')
        check(m.call('pnns_cm24_release',[RECEIPT])==-5701 and
              m.call('pnns_cm24_acquire',[RECEIPT])==-5701 and
              m.call('pnns_cm24_drop_for_teardown',[RECEIPT])==-5701 and
              m.receipt()==r and m.state()==after,'transferred receipt was reusable')
        row=m.result('actual_GUI_lease_to_native_teardown_transfer')
        row['preemption_restoration_transferred_to_coordinator']=True;cases.append(row)
        m=Machine(ram,sram,summary,raw,elf);table=m.word(0x11415e1c);entry=m.word(table+4)
        variants=[('logger_resume_event',0x1147fa58,1),('logger_not_closed',0x113d6670,0),
                  ('logger_identity',0x114aec90+0x5c,0),('log_handle_owner',entry+0x364,m.task),
                  ('log_backing_unregistered',0x114fb640,0)]
        for name,address,value in variants:
            m=Machine(ram,sram,summary,raw,elf);m.put(address,value);before=m.state()
            result=m.call('pnns_cm24_acquire',[RECEIPT])
            check(result==-5704 and not m.receipt()['active'] and not m.receipt()['release_fault'],
                  'invalid logger state not rejected safely')
            check(m.state()==before,'logger admission failure changed native control state')
            row=m.result(name);row['private_data_perturbation']=dict(address=hex(address),value=hex(value));cases.append(row)
        m=Machine(ram,sram,summary,raw,elf)
        check(m.call('pnns_cm24_acquire',[RECEIPT])==0,'lease for release negative fixture')
        m.put(0x1147fa58,1)
        check(m.call('pnns_cm24_release',[RECEIPT])==-5704 and m.receipt()['release_fault']==1 and
              m.receipt()['active']==1 and m.state()['preemption']==0,
              'changed logger release must retain uncertain lease state')
        row=m.result('logger_resume_during_lease_release_is_terminal')
        row['private_data_perturbation']=dict(address=hex(0x1147fa58),value=hex(1))
        row['negative_component_discarded_without_resume']=True;cases.append(row)
    from verify_si34_native_heap_probe import MemoryView,pools,fixed_pools
    m=Machine(ram,sram,summary,raw,elf);view=MemoryView(m.u)
    before_pools,before_fixed=pools(view),fixed_pools(view)
    check(m.call(0x10492718,[RECEIPT,256])==RECEIPT,'native getcwd result pointer')
    cwd=bytes(m.u.mem_read(RECEIPT,256)).split(b'\0',1)[0]
    check(cwd.startswith(b'/') and len(cwd)<256,'native cwd must be terminated absolute path')
    check(m.call(0x10492718,[RECEIPT,0])==0,'zero-sized getcwd must fail')
    errno_address=m.call(0x1048e0e0)
    check(m.word(errno_address)==22,'native getcwd zero-size errno')
    after_pools,after_fixed=pools(view),fixed_pools(view)
    check(m.state()==m.initial,'getcwd leaked native locks/task state')
    row=m.result('actual_GUI_getcwd_and_task_errno');row['receipt']=None
    row.update(cwd=cwd.decode(),errno_address=hex(errno_address),errno_after_zero_size=22,
               baseline_pools=before_pools,after_pools=after_pools,
               dynamic_pools_restored=before_pools==after_pools,
               fixed_pools_restored=before_fixed==after_fixed)
    cases.append(row)
    paths=[args.snapshot,args.summary,args.parent_result,args.raw]
    if args.pause_observation:paths.append(args.pause_observation)
    check(inputs==[pin(p) for p in paths],'source changed')
    report=dict(schema='si34-namespace-original-ARM-primitives/1',passed=True,inputs=inputs,
        compiler=pin(args.compiler),command=command,elf=pin(elf),sources=[pin(out/n) for n in ('cm24_namespace.c','cm24_namespace.h','guest_namespace.inc','pn_guest_64.h','pn_guest_lifecycle64.h')],
        cases=cases,OS_service_replacements=0,original_task_state_manufactured=False,
        native_scheduler_executed=False,NAND_access=False,publication_executed=False,
        full_IRQ_HISR_exclusion_proven=False,whole_OS_namespace_qualification=False,
        test_only_caller_receipt_bytes=0x20000,tool=pin(__file__),sources_unchanged=True)
    report['native_logger_pause_observation']=pause_proof
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=len(cases),lease_result=rc,output=str(out))))

if __name__=='__main__':main()
