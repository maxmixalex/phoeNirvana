#!/usr/bin/env python3
"""Explain the recorded CPU-reset keypad IRQ using unchanged stock code/state.

Read only: no model execution, MMIO acknowledgement, callback or TCB rewrite.
The actual saved task frame identifies where native initialization was
interrupted; the idle CPU-only case remains a separate observed comparison.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from audit_si34_power_paths import STOCK31
from si34_reset_integrated_baseline import source_record
from si34_reset_run import pin
from validate_si34_usb_cable_model import check, exact
from verify_si2_runtime_state import Snapshot
sys.path.insert(0,str(Path(__file__).parent/'si34_launcher_handoff'))
from read_stock_vfs import Memory, read_ram

CODE={
    'scan_ISR':(0x10587d50,0x10587e34),
    'scan_change_callback':(0x10056268,0x10056448),
    'scan_complete_callback':(0x10057a98,0x10057af0),
    'native_keypad_callback_registration':(0x10057d6c,0x10057da0),
    'callback_registration_literals':(0x10057e2c,0x10057e34),
    'lazy_GPIO_initialization':(0x10587ee0,0x10588098),
    'callback_registration_wrapper':(0x10588098,0x10588108),
    'native_enable_interrupt':(0x102dc790,0x102dc7b8),
    'native_task_interrupt_save':(0x102ddc08,0x102ddca0),
    'native_current_execute_pointer_literals':(0x10271dd4,0x10271e80),
}


class ObservedMemory(Memory):
    def __init__(self,ram,ttbr):
        super().__init__(ram,ttbr);self.walks=[]

    def pa(self,address):
        l1a=self.ttbr+4*(address>>20);l1=self.p32(l1a)
        if l1&3==2:return(l1&0xfff00000)|(address&0xfffff)
        check(l1&3==1,'unsupported observed first-level mapping')
        l2a=(l1&~0x3ff)+4*((address>>12)&255);l2=self.p32(l2a)
        if l2&3==1:
            group=l2a&~63
            copies=[self.p32(group+i*4)for i in range(16)]
            check(copies==[l2]*16,'large page lacks sixteen identical descriptors')
            physical=(l2&0xffff0000)|(address&0xffff)
            self.walks.append(dict(virtual=address,L1_address=l1a,L1=l1,L2_address=l2a,L2=l2,
                sixteen_identical_L2_descriptors=copies,physical=physical,bytes_per_page=65536))
            return physical
        check(l2&3 in(2,3),'unsupported observed second-level mapping')
        return(l2&~4095)|(address&4095)


def keypad_at(snapshot,layout):
    offsets=layout['compiler_layout'];s=Snapshot(snapshot['path'],dict(nand=4232,arm=204,cpu_events=4))
    offset=s.memory_offset+(65<<20)+sum(layout['ELF_misc_symbol_sizes'].values())
    s.f.seek(offset);raw=s.exact(offsets[0]);s.finish();k=offsets[1]
    active,enable=raw[k+offsets[4]],raw[k+offsets[5]]
    return dict(snapshot=snapshot,serialized_offset=offset,bytes=len(raw),SHA256=hashlib.sha256(raw).hexdigest(),
        key_map=list(struct.unpack_from('<16H',raw)),scan_active=active,scan_enable=enable,
        enabled_scan_pending=active&enable,
        GPIO_enable=struct.unpack_from('<I',raw,k+offsets[6])[0],
        GPIO_active=struct.unpack_from('<I',raw,k+offsets[7])[0])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('case','keypad','idle','raw','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--ui',type=Path,action='append',required=True)
    a=p.parse_args();check(not a.output.exists(),'new report required')
    raw=a.raw.read_bytes();check(hashlib.sha256(raw).hexdigest()==STOCK31,'stock3.1 raw differs')
    case=json.loads(a.case.read_text());keypad=json.loads(a.keypad.read_text());idle=json.loads(a.idle.read_text())
    check(case['boundary_contract_passed'] and case['action']=='cpu-only' and
          keypad['case']==pin(a.case) and idle['boundary_contract_passed'] and idle['action']=='cpu-only',
          'qualified independent CPU-only observations required')
    exact(case['request']);request=json.loads(Path(case['request']['path']).read_text())
    transition=request['source_record']
    check(source_record(Path(transition['accepted_source_root']),Path(transition['fresh_build']['path']).parent)==transition,
          'fresh model or complete source differs')
    interrupt_source=Path(transition['accepted_source_root'])/'core-usb-pmu-pl022-v2/interrupt.c'
    interrupt_body=interrupt_source.read_text().split('void int_cx_write_word',1)[1].split('void int_set',1)[0]
    check('case 0x004: return;'in interrupt_body,'original CX/CM controller write behavior differs')
    for ref in keypad['source_files']+[keypad['layout_source'],keypad['layout_executable']]:exact(ref)
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM);code={}
    for name,(lo,hi)in CODE.items():
        data=raw[lo-0x10000000:hi-0x10000000]
        code[name]=dict(start=lo,end=hi,bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),hex=data.hex(),
            disassembly=[dict(address=i.address,bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
                         for i in md.disasm(data,lo)])
    def original_word(address):return struct.unpack_from('<I',raw,address-0x10000000)[0]
    current_slot,execute_slot=original_word(0x10271e74),original_word(0x10271e78)
    table=original_word(0x10587e2c);check(table==0x10b35c80,'ISR callback table literal differs')
    check(original_word(0x10587e28)==original_word(0x1005643c)==0x900e0000,'keypad MMIO literal differs')
    check(original_word(0x10057e2c)==0x10057a98 and original_word(0x10057e30)==0x10056268,'registered callbacks differ')
    exact(case['segment']);execution=json.loads(Path(case['segment']['path']).read_text())
    endpoint_inputs=[('descriptor-60s',pin(a.case),case['final_pair']['snapshot'],execution['summary'])]
    for path in a.ui:
        ui=json.loads(path.read_text());check(ui['clean_test_segment'],'unclean recorded UI segment')
        endpoint_inputs.append((path.parent.name,pin(path),ui['final_pair']['snapshot'],ui['summary']))
    exact(idle['segments'][-1]);ie=json.loads(Path(idle['segments'][-1]['path']).read_text())
    endpoint_inputs.append(('idle-CPU-only-60s',pin(a.idle),idle['final_observed_pair']['snapshot'],ie['summary']))
    endpoints=[]
    for name,result,snapshot,summary in endpoint_inputs:
        exact(snapshot);ram,layout=read_ram(snapshot['path'],summary);m=ObservedMemory(ram,summary['ttbr'])
        for label,(lo,hi)in CODE.items():
            check(m.read(lo,hi-lo)==raw[lo-0x10000000:hi-0x10000000],name+' original code differs: '+label)
        callbacks=dict(scan_complete=m.u32(table+0xd4),scan_change=m.u32(table+0xd8))
        current,execute=m.u32(current_slot),m.u32(execute_slot)
        task=None
        if execute:
            t=m.read(execute,0x80);check(struct.unpack_from('<I',t,12)[0]==0x5441534b,'execute is not original TASK')
            saved_sp=struct.unpack_from('<I',t,0x2c)[0];frame=m.read(saved_sp,192)
            words=list(struct.unpack('<48I',frame))
            task=dict(address=execute,raw_hex=t.hex(),name=t[16:24].split(b'\0',1)[0].decode('ascii'),
                status=t[0x18],priority=t[0x1a],preemption=t[0x1b],entry=struct.unpack_from('<I',t,0x5c)[0],
                saved_SP=saved_sp,saved_stack_hex=frame.hex(),saved_stack_words=words,stack_page_walks=m.walks)
            check(words[0]==1 and words[1]==0x20000013 and words[16:18]==[0x10587fb0,0x102dc7b4],
                  'actual saved native interrupt frame differs')
            check(words[20:24]==[0x34,0x10057a98,saved_sp+0x9c,0x105880f8] and words[29]==0x10057d80,
                  'original lazy callback-registration call frames differ')
            task['interrupted_before_BX_LR_after_INT16_enable']=True
            task['native_initialization_return_addresses']=[words[16],words[23],words[29]]
            task['first_callback_registration_not_yet_returned']=True
        endpoints.append(dict(name=name,result=result,snapshot=snapshot,snapshot_layout=layout,
            original_code_equal=True,PC=summary['pc'],IRQ_exceptions=summary['exception_counts'][6],
            current_slot=current_slot,current=current,execute_slot=execute_slot,execute=execute,
            callbacks=callbacks,execute_TASK=task,keypad=keypad_at(snapshot,keypad),
            interrupt_state=summary['interrupt_state']))
    active=endpoints[:-1];control=endpoints[-1]
    check(all(x['callbacks']==dict(scan_complete=0,scan_change=0) and x['current']==0 and x['execute_TASK'] and
              x['keypad']['enabled_scan_pending']==2 for x in active),'active initialization stall differs')
    check(control['callbacks']==dict(scan_complete=0x10057a98,scan_change=0x10056268) and
          control['keypad']['enabled_scan_pending']==0,'idle comparison differs')
    idle_boundary=[]
    for phase in ie['phases']:
        if phase['observation']['phase']in('initial','before-event','after-cpu-only'):
            exact(phase['snapshot']);idle_boundary.append(dict(phase=phase['observation']['phase'],
                state=keypad_at(phase['snapshot'],keypad)))
    check(all(x['state']['enabled_scan_pending']==0 for x in idle_boundary),'idle boundary already pending')
    report=dict(schema='si34-CPU-reset-native-IRQ-explanation/1',case=pin(a.case),idle_comparison=pin(a.idle),
        keypad_layout_and_boundary=pin(a.keypad),original_raw=pin(a.raw),original_code=code,
        exact_model_source_record=transition,interrupt_model_source=pin(interrupt_source),
        active_and_idle_endpoints=endpoints,idle_boundary=idle_boundary,
        actual_saved_frame_identifies_INT16_enable_before_callback_install=True,
        native_mechanism=[
            'Original first registration calls 10588098 with index34/callback10057a98.',
            'Lazy initialization clears the callback table, installs ISR10587d50, then enables INT16.',
            'Actual gui TASK saved frame stops at102dc7b4 after the interrupt-enable write, before returning to10587fb0/105880f8/10057d80.',
            'Inherited active3 and enable2 keep scan mask2 asserted; both callbacks remain NULL.',
            'ISR mask2 branch skips the NULL callback. It acknowledges GPIO44 and writes DC000004, but does not acknowledge scan08.',
            'The unchanged CX/CM model ignores writes at DC000004; this write does not deassert the still-active keypad source.',
            'The missing scan-change callback10056268 would reach its original1005637c write of3 to900e0008.',
            'Idle CPU-only has active1/enable2, hence no enabled scan pending; its observed final callback slots are populated.'],
        original_TCB_not_rewritten=True,original_callbacks_not_rewritten=True,MMIO_not_acknowledged_by_host=True,
        no_new_guest_execution=True,counterfactual_fix_not_executed=True,physical_behavior_proven=False,
        whole_model_descriptor_case_not_yet_executed=True,tool=pin(__file__))
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),active_endpoints=len(active),
        actual_saved_return_PC=hex(active[0]['execute_TASK']['saved_stack_words'][17]),
        callbacks_active=active[0]['callbacks'],callbacks_idle=control['callbacks'])))


if __name__=='__main__':main()
