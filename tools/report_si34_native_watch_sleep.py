#!/usr/bin/env python3
"""Read the original Watch task's delta timer queue from an existing CM24 SNP.

No execution or mutation. Queue interpretation is guarded by the actual native
timer start/dispatch/tick instructions, verified against the pinned CM24 input.
"""
import argparse, hashlib, json, struct, sys
from pathlib import Path
from report_si34_watchdog_window import pin, load, check, save, RAW_SHA, RUNTIME_SHA
sys.path.insert(0, str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram, Memory as PrivateMemory
from verify_si2_runtime_state import Snapshot
from si34_font_page_plan import Memory

class Common:
    def __init__(self, ram, sram): self.m=Memory(ram,sram)
    def pa(self,a):
        d=self.m.word(0xa4004000+4*(a>>20))
        if d&3==2:return (d&0xfff00000)|(a&0xfffff)
        check(d&3==1,'unmapped common L1')
        q=self.m.word((d&0xfffffc00)+4*((a>>12)&255))
        check(q&3 in (1,2,3),'unmapped common L2')
        return (q&0xffff0000)|(a&65535) if q&3==1 else (q&0xfffff000)|(a&4095)
    def read(self,a,n):
        out=b''
        while n:
            k=min(n,4096-(a&4095));out+=self.m.read(self.pa(a),k);a+=k;n-=k
        return out
    def u32(self,a):return struct.unpack('<I',self.read(a,4))[0]

def observe(result_path):
    rs=pin(result_path);j=load(rs);s=j['summary'];pl=load(j['plan']);build=load(pl['build']);rt=load(build['runtime'])
    check(build['runtime']['sha256']==RUNTIME_SHA,'different runtime')
    check(j['clean_model_segment'] and j['source_inputs_unchanged'] and s['machine_resets']==0,'not an unreset clean endpoint')
    check(rt['stock_raw']['sha256']==RAW_SHA and pin(rt['stock_raw']['path'])==rt['stock_raw'],'CM24 input pin')
    raw=Path(rt['stock_raw']['path']).read_bytes();sn=j['paired_state']['snapshot']
    check(all(pin(x['path'])==x for x in j['paired_state'].values()),'changed endpoint pair')
    ram,_=read_ram(sn['path'],s);reader=Snapshot(Path(sn['path']),dict(nand=4232,arm=204,cpu_events=4))
    reader.f.seek(reader.memory_offset+0x80000+(32<<20));sr=reader.exact(65536)+reader.exact(65536);reader.finish()
    m=Common(ram,sr);pm=PrivateMemory(ram,rt['private_ttbr']);code=[]
    # Includes Watch feed/sleep, task suspension timer activation, ordered
    # delta insertion, timeout dispatch and original per-entry tick decrement.
    for lo,hi in [(0x10338ee4,0x10338f28),(0x1042a014,0x1042a0b0),
                  (0x1042a28c,0x1042a2c8),(0x103a99c8,0x103a9c64),
                  (0x1042c674,0x1042c710),(0x1042c72c,0x1042c788),
                  (0x114fa0e0,0x114fa1ac)]:
        b=m.read(lo,hi-lo);check(b==raw[lo-0x10000000:hi-0x10000000],'native code differs')
        code.append(dict(start=lo,end=hi,sha256=hashlib.sha256(b).hexdigest(),CM24_equal=True))
    literals={0x103a9b14:0x114869c4,0x103a9b18:0x11486a38,
              0x103a9b1c:0x114869d4,0x103a9b20:0x114869cc,
              0x1042c674:0x11486a34,0x1042c678:0x11486a4c,0x1042c67c:0x114869cc}
    check(all(m.u32(a)==v for a,v in literals.items()),'native timer literal differs')
    tcb=0x11406f44;node=tcb+0x78
    check(m.u32(tcb+0x5c)==0x10338f14,'Watch entry differs')
    state=m.read(tcb+0x18,1)[0];active=m.u32(tcb+0x74)
    globals_={hex(a):m.u32(a) for a in (0x114869c4,0x11486a38,0x114869d4,0x114869cc,0x11486a34,0x11486a4c)}
    head=m.u32(0x114869c4);a=head;nodes=[];seen=set();prefix=0;watch_prefix=None
    for _ in range(128):
        check(a and a not in seen,'timer cycle not rooted at head');seen.add(a)
        typ,delta,owner,next_,prev=struct.unpack('<5I',m.read(a,20))
        check(m.u32(next_+16)==a and m.u32(prev+12)==a,'timer links differ')
        prefix+=delta;nodes.append(dict(address=a,type=typ,delta=delta,owner=owner,next=next_,previous=prev,cumulative_delta=prefix))
        if a==node:
            check(typ==0 and owner==tcb,'Watch timer owner/type');watch_prefix=prefix
        a=next_
        if a==head:break
    else:raise ValueError('timer queue exceeds bound')
    check(state==2 and active==1 and watch_prefix is not None,'Watch is not actively sleeping')
    # Timer start subtracts elapsed baseline-current from the head delta.
    # Only derive a remaining count outside the expiration-dispatch phase.
    check(m.u32(0x11486a38)==0 and m.u32(0x114869cc)==0,'timer is being dispatched')
    baseline=m.u32(0x114869d4);current=m.u32(0x11486a4c)
    check(current<=baseline<=nodes[0]['delta'],'inconsistent stable timer countdown')
    remaining=watch_prefix-(baseline-current);check(0<remaining<=100,'unexpected Watch sleep remainder')
    request=dict(zip(('magic','version','op','epoch','lba','count','payload','sequence','status_word','completed'),struct.unpack('<10I',m.read(rt['symbols']['pnsg_request'],40))))
    gateway={k:m.u32(rt['symbols'][k]) for k in ('pnsg_calls','pnsg_busy','pnsg_fault','pnsg_ready')}
    check(s['ttbr']&~0x3fff==rt['private_ttbr'] and gateway['pnsg_busy']==1 and gateway['pnsg_fault']==0,'not active private service')
    check(request['sequence']==gateway['pnsg_calls']+1 and request['completed']==0,'unexpected pending request')
    savedsp=pm.u32(0x110fffe8);frames=[]
    for a in range(savedsp,(savedsp+4096)&~4095,4):
        if m.u32(a)==0x114fa180:
            f=a-28;w=struct.unpack('<8I',m.read(f,32))
            if w[1:4]==(0x114fb63c,0x10424bf4,f+32):frames.append((f,w))
    check(len(frames)==1,'not one identified legacy erase fwrite frame');f,w=frames[0]
    out=dict(schema='si34-native-watch-sleep-observation/1',tool=pin(__file__),result=rs,pair=j['paired_state'],
        runtime=build['runtime'],raw=rt['stock_raw'],native_code=code,timer_literals={hex(a):v for a,v in literals.items()},
        pc=s['pc'],ttbr=s['ttbr'],CPSR=s['cpsr'],I_F_mask=s['cpsr']&0xc0,gateway=gateway,request=request,
        native_timer=dict(globals=globals_,queue=nodes,head_original_count=baseline,current_count=current,
                          original_timer_entry_count=m.u32(0x11486a34),in_expiration_dispatch=False),
        Watch=dict(TCB=tcb,entry=m.u32(tcb+0x5c),state=state,timer_active=active,scheduled=m.u32(tcb+0x1c),
                   timer_node=node,ordered_delta_sum=watch_prefix,elapsed_since_head_armed=baseline-current,
                   remaining_original_OS_ticks=remaining,not_hardware_seconds=True),
        logger=dict(prepared=m.u32(0x114fb640),created=m.u32(0x114fb644),saved_fwrite_frame=f,
                    remaining_erase_iterations_including_inflight=w[0],fwrite_saved_r4_to_r10_and_lr=list(w)),
        documents_initialized=m.read(0x113cf3b4,1)[0],guest_executed=False,new_NAND_created=False,
        timer_seconds_inferred=False,Standard_Home_qualified=False)
    check(pin(result_path)==rs and all(pin(x['path'])==x for x in j['paired_state'].values()),'inputs changed while reading')
    return out

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--result',required=True,type=Path);ap.add_argument('--output',required=True,type=Path)
    a=ap.parse_args();print(json.dumps(save(a.output,observe(a.result))))
if __name__=='__main__':main()
