#!/usr/bin/env python3
"""Execute bounded compiled Nest ARM/Thumb action fixtures, never a guest UI.

Original menu, filesystem, power and namespace APIs are explicit fixtures.
This proves project action guards and failure ordering, not native storage
durability or a user operation. Ordinary Launcher/browser acceptance remains
separate. No snapshot, NAND or media input is opened or changed.
"""
import argparse,json,struct
from pathlib import Path
import unicorn as uc
import unicorn.arm_const as ar
from build_si34_nest import load_module
from si34_cm24_return import pin

BASE,STACK,STOP=0x10000000,0x1800f000,0x19000000
TASK,DOCS,PATH,ERR=0x114aefbc,0x18002000,0x18002200,0x18002400

class Fixture:
    def __init__(self,module):
        self.m,self.blob,self.s=load_module(module)
        self.u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);self.u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        self.u.mem_map(BASE,0x2000000);self.u.mem_map(0x18000000,0x10000);self.u.mem_map(STOP,0x1000)
        self.u.mem_write(self.m['module_start'],self.blob);self.events=[];self.stopped=False
        self.thumb=False;self.abi=False;self.lease=0
    def put(self,a,v):self.u.mem_write(a,struct.pack('<I',v&0xffffffff))
    def word(self,a):return struct.unpack('<I',self.u.mem_read(a,4))[0]
    def string(self,a):return bytes(self.u.mem_read(a,256)).split(b'\0',1)[0].decode('utf-8')
    def ret(self,value=0):
        self.u.reg_write(ar.UC_ARM_REG_R0,value&0xffffffff)
        self.u.reg_write(ar.UC_ARM_REG_PC,self.u.reg_read(ar.UC_ARM_REG_LR))
    def args(self):return tuple(self.u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))for i in range(4))
    def call(self,name,args=()):
        self.u.reg_write(ar.UC_ARM_REG_CPSR,0x13);self.u.reg_write(ar.UC_ARM_REG_SP,STACK)
        self.u.reg_write(ar.UC_ARM_REG_LR,STOP)
        for i,value in enumerate(args):self.u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),value)
        for i in range(4,12):self.u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),0x5d000000+i)
        self.u.emu_start(self.s[name],STOP,count=200000,timeout=3000000)
        if self.stopped:return None
        assert self.u.reg_read(ar.UC_ARM_REG_PC)==STOP
        assert self.u.reg_read(ar.UC_ARM_REG_SP)==STACK
        assert all(self.u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==0x5d000000+i for i in range(4,12))
        self.abi=True
        return struct.unpack('<i',struct.pack('<I',self.u.reg_read(ar.UC_ARM_REG_R0)))[0]

def stage_fixtures(module):
    rows=[]
    cases=('file','directory','nested_chinese_space','inside_nest','nest_itself','invalid_utf8',
      'active_transfer','document_open','bad_handoff','source_absent','source_changed','source_kind',
      'source_io','target_collision','target_io','queue_is_file','queue_missing','low_battery',
      'late_low_battery','low_space','pre_sync_failure','rename_conflict','rename_io','post_sync_failure',
      'target_disappeared','target_kind_changed','target_size_changed','source_still_present',
      'pause_failure','acquire_failure','release_failure','resume_failure','lease_changed')
    for case in cases:
        f=Fixture(module);s,u=f.s,f.u;report=s['pnnest_native_cm24'];receipt=s['pnnest_stage_cm24']
        relative='Folder/中文 例子.tns'if case=='nested_chinese_space'else 'folder'if case=='directory'else'file.tns'
        if case=='inside_nest':relative='nest/file.tns'
        if case=='nest_itself':relative='NeSt'
        encoded=b'\xff.tns'if case=='invalid_utf8'else relative.encode()
        u.mem_write(PATH,encoded+b'\0');u.mem_write(DOCS,b'/documents/\0')
        queue_path='/documents/phoeNirvana/nest'if f.m.get('fixed_queue_routes')else'/documents/nest'
        source='/documents/'+relative;target=queue_path+'/'+relative.rsplit('/',1)[-1]
        directory=case=='directory';kind=2 if directory else 1;renamed=[False];polls=[0];syncs=[0]
        queue=[case!='queue_missing'];changes=[]
        if case=='active_transfer':f.put(report,1)
        f.put(0x1149a060,TASK);f.put(0x1149a068,TASK)
        api=s['cm24_native_file_api'];stat,rename,errno=STOP+0x100,STOP+0x104,STOP+0x108
        u.mem_write(api,struct.pack('<8I',stat,0,0,0,0,rename,0,errno))
        f.put(ERR,17 if case=='rename_conflict'else 5)
        def hook(cpu,pc,size,unused):
            a,b,c,d=f.args()
            if pc==(s['pnnest_path_valid']&~1):f.thumb|=bool(cpu.reg_read(ar.UC_ARM_REG_CPSR)&32)
            if pc==(s['storage_stop']&~1):f.stopped=True;f.events.append('terminal');cpu.emu_stop();return
            if pc==0x1004b704:f.ret(case=='document_open');return
            if pc==0x100219c0:f.ret(DOCS);return
            if pc==(s['pnnest_retained_valid']&~1):f.ret(case!='bad_handoff');return
            if pc==s['pnlog_cm24_pause']:
                f.events.append('pause');f.ret(-5301 if case=='pause_failure'else 0);return
            if pc==s['pnns_cm24_acquire']:
                f.events.append('acquire');f.lease=a
                for off,val in ((0,1),(4,TASK),(16,0x114cc100),(20,0x114cc400),(28,0x114cc800)):
                    f.put(a+off,val)
                f.ret(-5702 if case=='acquire_failure'else 0);return
            if pc==0x10429b58:f.ret(TASK+4 if case=='lease_changed'else TASK);return
            if pc==0x10338ee4:f.ret();return
            if pc==(s['pnnest_cm24_power_poll']&~1):
                polls[0]+=1;f.events.append('power')
                f.ret(4 if case=='low_battery'or(case=='late_low_battery'and polls[0]>1)else 0);return
            if pc==(s['capacity_gate']&~1):
                assert (a,b,c,d)==(1,0,1,1)or(case=='queue_missing'and(a,b,c,d)==(1,0,0,2 if f.m.get('fixed_queue_routes')else 1))
                f.events.append('metadata_admission')
                if case=='low_space':f.put(report+76,1)
                f.ret(-6107 if case=='low_space'else 0);return
            if pc==0x104952e4:f.ret();return
            if pc==0x104cca6c:
                path=f.string(b);assert path.startswith('A:\\');path=path[2:].replace('\\','/')
                attr=0;native=0
                if path.rstrip('/')=='/documents':attr=16
                elif f.m.get('fixed_queue_routes')and path=='/documents/phoeNirvana':attr=16
                elif path==queue_path:attr=0 if case=='queue_is_file'else 16;native=0 if queue[0]else -3024
                elif path==source:
                    native=-777 if case=='source_io'else -3024 if case=='source_absent'or(renamed[0]and case!='source_still_present')else 0
                    attr=16 if directory or case=='source_kind'else 0
                elif path==target:
                    native=-777 if case=='target_io'else -3024 if not renamed[0]and case!='target_collision'else 0
                    if renamed[0]and case=='target_disappeared':native=-3024
                    attr=16 if directory or(renamed[0]and case=='target_kind_changed')else 0
                else:raise AssertionError(('unexpected attribute path',path))
                u.mem_write(a,bytes([attr]));f.ret(native);return
            if pc==0x104cbfdc:
                assert f.string(a)=='A:'+queue_path.replace('/','\\');queue[0]=True
                changes.append('mkdir');f.ret();return
            if pc==stat:
                path=f.string(a);assert path in (source,target)
                mode=0x4000 if directory else 0x8000;length=958 if case=='source_changed'or(renamed[0]and case=='target_size_changed')else 957
                u.mem_write(b,bytes(36));u.mem_write(b,struct.pack('<H',3));f.put(b+4,19)
                f.put(b+8,mode);f.put(b+20,length);f.ret();return
            if pc==s['pnfs_cm24_sync']:
                syncs[0]+=1;f.events.append('sync_after'if renamed[0]else'sync_before')
                f.ret(-5801 if(case=='pre_sync_failure'and not renamed[0])or(case=='post_sync_failure'and renamed[0])else 0);return
            if pc==rename:
                assert f.string(a)==source and f.string(b)==target
                assert syncs[0]>=1 and polls[0]>=2 and f.word(f.lease)==1
                f.events.append('rename');changes.append('rename_attempt')
                if case in ('rename_conflict','rename_io'):f.ret(-1);return
                renamed[0]=True;f.ret();return
            if pc==errno:f.ret(ERR);return
            if pc==s['pnns_cm24_release']:
                assert a==f.lease and not f.word(report) and not f.word(s['active_lease'])
                f.events.append('release');f.put(a,0);f.ret(-5706 if case=='release_failure'else 0);return
            if pc==s['pnlog_cm24_resume']:
                assert 'release'in f.events;f.events.append('resume');f.ret(-5308 if case=='resume_failure'else 0);return
        u.hook_add(uc.UC_HOOK_CODE,hook)
        rc=f.call('pnnest_cm24_stage_selection',(PATH,kind,957))
        terminal=case in ('source_io','target_io','pre_sync_failure','rename_io','post_sync_failure',
          'target_disappeared','target_kind_changed','target_size_changed','source_still_present',
          'pause_failure','acquire_failure','release_failure','resume_failure','lease_changed')
        assert f.stopped==terminal,(case,rc,f.events)
        early=case in ('inside_nest','nest_itself','invalid_utf8','active_transfer','document_open','bad_handoff')
        if early:assert not f.events and not changes
        if not terminal and not early:assert f.events[-2:]==['release','resume']
        success=case in ('file','directory','nested_chinese_space','queue_missing')
        if success:assert rc==0 and renamed[0] and f.word(receipt+4)==1
        if not success and not terminal:assert rc and not renamed[0]
        if terminal and case not in ('release_failure','resume_failure'):assert 'resume'not in f.events
        if case in ('target_io','source_io','low_battery','late_low_battery','low_space','target_collision','queue_is_file'):
            assert 'rename_attempt'not in changes
        if not early:assert f.thumb
        rows.append(dict(name=case,passed=True,result=rc,terminal=f.stopped,events=f.events,
          mutations=changes,Thumb_project_code_executed=f.thumb,returned_ABI_preserved=f.abi))
    return rows

def home_callback_fixtures(module):
    rows=[]
    for case in ('once','reentrant','before_rx','data_page','thumb','active','lease','already_registered'):
        f=Fixture(module);s,u=f.s,f.u;callback=0x116d2400;reenter=STOP+0x300;resume=[0]
        if case=='before_rx':callback=0x116d1ffc
        if case=='data_page':callback=0x116d3000
        if case=='thumb':callback|=1
        if case=='active':f.put(s['pnnest_native_cm24'],1)
        if case=='lease':f.put(s['active_lease'],0x18001000)
        if case=='already_registered':f.put(s['home_notice'],0x116d2400)
        def hook(cpu,pc,size,unused):
            if pc==0x1002e0a0:f.events.append('original_home');f.ret();return
            if pc==0x100ad878:
                assert f.events[-1]=='original_home'
                assert cpu.reg_read(ar.UC_ARM_REG_R0)==6 and cpu.reg_read(ar.UC_ARM_REG_R1)==2
                f.events.append('connector_info_off');f.ret();return
            if pc==callback:
                assert not f.word(s['home_notice']);f.events.append('external_notice')
                if case=='reentrant':
                    resume[0]=cpu.reg_read(ar.UC_ARM_REG_LR)
                    cpu.reg_write(ar.UC_ARM_REG_LR,reenter);cpu.reg_write(ar.UC_ARM_REG_PC,s['pnnest_cm24_home_ready'])
                else:f.ret()
                return
            if pc==reenter:cpu.reg_write(ar.UC_ARM_REG_PC,resume[0]);return
            assert pc not in (0x10041648,s['pnns_cm24_acquire'],s['pnlog_cm24_pause'])
        u.hook_add(uc.UC_HOOK_CODE,hook)
        rc=f.call('pnnest_cm24_set_home_notice',(callback,))
        if case in ('once','reentrant'):
            assert rc==0;f.call('pnnest_cm24_home_ready');f.call('pnnest_cm24_home_ready')
            assert f.events.count('external_notice')==1 and f.events[0]=='original_home' and not f.word(s['home_notice'])
        else:assert rc==-6101 and not f.events
        rows.append(dict(name=case,result=rc,events=f.events,passed=True,ABI_preserved=f.abi))
    return rows

def pending_choice_fixtures(module):
    rows=[]
    for case in ('confirm_inbound','confirm_outbound','cancel','close','open_document','active','lease','reentrant_status'):
        f=Fixture(module);s,u=f.s,f.u;report=s['pnnest_native_cm24'];direction=2 if case=='confirm_outbound'else 1
        f.put(report+4,direction);f.put(report+24,1);f.put(report+84,1);u.mem_write(DOCS,b'en\0')
        if case=='active':f.put(report,1)
        if case=='lease':f.put(s['active_lease'],0x18001000)
        if case=='reentrant_status':u.mem_write(s['status_visible'],b'\1')
        def hook(cpu,pc,size,unused):
            if pc==0x1004b704:f.ret(case=='open_document');return
            if pc==0x10061c3c:f.ret(DOCS);return
            if pc==0x10041044:
                assert not f.word(s['recovery_request']) and not f.word(s['active_lease']) and not f.word(report)
                f.events.append('explicit_confirmation');f.ret(0x13ef if case.startswith('confirm_')else 0x13f0 if case=='cancel'else 0);return
            if pc==(s['paused_transfer']&~1):
                assert f.events==['explicit_confirmation'] and f.word(s['recovery_request'])==direction
                assert cpu.reg_read(ar.UC_ARM_REG_R0)==direction
                f.events.append('new_transfer_with_fresh_lease');f.put(report+24,0);f.put(report+80,1);f.ret();return
            if pc==0x10041648:
                assert not f.word(s['recovery_request']) and not f.word(s['active_lease']) and not f.word(report)
                f.events.append('status_after_release');f.ret();return
            assert pc not in (s['pnns_cm24_acquire'],s['pnlog_cm24_pause'])
        u.hook_add(uc.UC_HOOK_CODE,hook);f.call('pnnest_native_entry',(0,4))
        assert ('new_transfer_with_fresh_lease' in f.events)==case.startswith('confirm_')
        if case in ('active','lease','reentrant_status'):assert not f.events
        rows.append(dict(name=case,events=f.events,passed=True,ABI_preserved=f.abi))
    return rows

def browser_fixtures(module):
    rows=[]
    for case in ('menu','menu_allocation_failure','file','nested_chinese_space','folder','inside_nest','nest_itself',
      'selected_root','bad_name_pointer','invalid_utf8','slash_in_leaf','active_transfer','open_document',
      'busy_browser','foreign_browser','collision','low_battery','ignored_command','ignored_event'):
        f=Fixture(module);s,u=f.s,f.u
        root,frame,browser,container,item,name,rootlist=0x11800000,0x11801000,0x11802000,0x11803000,0x11804000,0x11805000,0x11806000
        parent='Folder/'if case=='nested_chinese_space'else'nest/'if case=='inside_nest'else''
        leaf='中文 例子.tns'if case=='nested_chinese_space'else'folder'if case=='folder'else'NeSt'if case=='nest_itself'else'file.tns'
        raw=b'\xff.tns'if case=='invalid_utf8'else b'foo/bar.tns'if case=='slash_in_leaf'else leaf.encode()
        u.mem_write(name,raw+b'\0');u.mem_write(DOCS,b'zh\0'if case=='nested_chinese_space'else b'en\0')
        for a,v in ((0x113d0ecc,root),(root+0x6e4,frame),(frame+0x10,browser),(browser,0 if case=='foreign_browser'else 0x10b8b3e4),
          (browser+0x374,0 if case=='selected_root'else 4),(browser+0x378,container),(container+20,rootlist),
          (item,0x20000000 if case=='bad_name_pointer'else name),(item+4,int(case=='folder')),(item+12,957)):
            f.put(a,v)
        if case=='active_transfer':f.put(s['pnnest_native_cm24'],1)
        if case=='busy_browser':f.put(browser+0x364,1)
        selected=[]
        def hook(cpu,pc,size,unused):
            a,b,c,d=f.args()
            if pc==(s['pnnest_path_valid']&~1):f.thumb|=bool(cpu.reg_read(ar.UC_ARM_REG_CPSR)&32)
            if pc==0x105fc460:f.events.append('original_menu');f.ret();return
            if pc==0x10061c3c:f.ret(DOCS);return
            if pc==0x1025ead8:
                assert f.events==['original_menu']and b==0x35 and c==s['pnnest_cm24_move_activate']
                f.events.append('new_item');f.ret(0 if case=='menu_allocation_failure'else item);return
            if pc==0x1025ea14:
                assert a==item and b==1;f.events.append('enable_new_item');f.ret();return
            if pc==0x1025eabc:f.events.append('append_new_item');f.ret();return
            if pc==0x1004b704:f.ret(case=='open_document');return
            if pc==0x105fb58c:assert a==browser;f.ret(item);return
            if pc==0x103249b0:
                assert(a,b,c)==(rootlist,item,0);u.mem_write(d,parent.encode()+b'\0');f.ret(1);return
            if pc==s['pnnest_cm24_stage_selection']:
                selected.append((f.string(a),b,c));f.events.append('guarded_move')
                f.ret(-6104 if case=='collision'else 4 if case=='low_battery'else 0);return
            if pc==0x1030feb0:assert a==browser;f.events.append('original_refresh');f.ret();return
            if pc==0x10041648:f.events.append('status');f.ret();return
        u.hook_add(uc.UC_HOOK_CODE,hook)
        if case.startswith('menu'):
            f.call('pnnest_cm24_context_menu',(root,frame))
            expected=['original_menu','new_item']+([]if case=='menu_allocation_failure'else['enable_new_item','append_new_item'])
            assert f.events==expected
        else:
            f.call('pnnest_cm24_move_activate',(frame,0 if case=='ignored_command'else 0x35,0 if case=='ignored_event'else 0x14c0b))
            valid=case in ('file','nested_chinese_space','folder','collision','low_battery')
            assert bool(selected)==valid,(case,selected,f.events)
            if valid:assert selected==[(parent+leaf,2 if case=='folder'else 1,957)]
            if case in ('file','nested_chinese_space','folder'):
                assert f.events==['guarded_move','original_refresh']+([]if f.m.get('quiet_success_ui')else['status'])
            elif case.startswith('ignored_'):assert not f.events
            else:assert f.events[-1]=='status'and'original_refresh'not in f.events
        rows.append(dict(name=case,passed=True,events=f.events,selected=selected,
          Thumb_path_validation_executed=f.thumb,returned_ABI_preserved=f.abi))
    return rows

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--nest-module',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    report=dict(schema='si34-nest-browser-action-fixtures/1',module=pin(a.nest_module),
      stage=stage_fixtures(a.nest_module),browser=browser_fixtures(a.nest_module),passed=True,
      original_OS_APIs_are_explicit_fixtures=True,original_native_FS_executed=False,
      ordinary_UI_qualified=False,cross_volume_source_deletion_allowed=False)
    if 'pnnest_cm24_set_home_notice' in load_module(a.nest_module)[2]:
        report['home_callback']=home_callback_fixtures(a.nest_module)
    if load_module(a.nest_module)[0].get('explicit_pending_file_recovery'):
        report['pending_choice']=pending_choice_fixtures(a.nest_module)
    a.output.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
    print(json.dumps(dict(passed=True,stage_cases=len(report['stage']),browser_cases=len(report['browser']))))
if __name__=='__main__':main()
