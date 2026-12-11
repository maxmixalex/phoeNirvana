"""Observe original CM24 SEM lifecycle. This module never writes guest memory/registers."""
import hashlib
import struct

BASE=0x10000000
TASK=0x3000d004
INIT=0x10a4d6a8
CREATE=0x103a79dc
OBTAIN=0x103a7aac
RELEASE=0x103a7964
DELETE=0x103a7b80
INFO=0x103a7c6c
PRIORITY=0x103a8550
ENTRIES={INIT:'init',CREATE:'create',OBTAIN:'obtain',RELEASE:'release',DELETE:'delete',INFO:'information'}
WRAPPERS=(0x10a4d660,0x10a4d638,0x10a4d5d4,0x10a4d5ac)
STOPS=(0x103a7af0,0x103a799c,0x103a7bd0,0x1042a014)
HEAD=0x114869c0
COUNT=0x114869bc
PROTECT=0x114869b4
MAGIC=0x53454d41
MAX_EVENTS=8192
RANGES=((0x10a4d5ac,0x10a4d6d4),(0x103a7964,0x103a7d58),(0x103a3434,0x103a3510),
        (0x10428920,0x10428a0c),(0x10428be0,0x10428cb8),(0x103a8550,0x103a8688))
RAW_SHA='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'

def need(value,message):
    if not value:raise ValueError(message)

def number(value):return type(value)is int

def extent(address,size):
    return number(address) and number(size) and size>0 and (
        0x10010000<=address<=0x11600000-size or 0x30000000<=address<=0x30400000-size)

def words(data):return struct.unpack('<10I',bytes.fromhex(data))

def object_fields(row):
    need(set(row)=={'address','bytes_hex'} and number(row['address']) and row['address']%4==0 and extent(row['address'],40),'SEM object extent')
    data=bytes.fromhex(row['bytes_hex']);need(len(data)==40,'40 byte SEM required');v=struct.unpack('<10I',data)
    return dict(address=row['address'],prev=v[0],next=v[1],magic=v[3],name=data[16:24].hex(),
                count=v[6],order=data[28],waiting=v[8],waitlist=v[9],opaque_word8=v[2],order_padding=data[29:32].hex())

def registry_rows(rows):
    need(type(rows)is list and len(rows)<=256,'bounded SEM registry')
    parsed=[object_fields(r)for r in rows];addresses=[r['address']for r in parsed]
    need(len(set(addresses))==len(addresses),'unique registry SEM')
    for i,r in enumerate(parsed):
        need(r['magic']==MAGIC and r['order']in(0,1) and r['waiting']==r['waitlist']==0,'valid uncontended native SEM')
        need(r['prev']==addresses[(i-1)%len(rows)] and r['next']==addresses[(i+1)%len(rows)],'complete reciprocal SEM ring')
    return {r['address']:r for r in parsed}

def stable(a,b):
    return {k:v for k,v in a.items()if k not in('prev','next')}=={k:v for k,v in b.items()if k not in('prev','next')}

def verify_event(row,live):
    """Recompute one actually returned primitive, independently of a passed flag."""
    need(set(row)=={'index','call_index','operation','entry','lr','SP','args','object_before','object_after',
        'registry_before','registry_after','return','return_SP','return_PC','information_outputs','name_input',
        'task_before','task_after','protect_before','protect_after','FILE_before','FILE_after'},'exact native SEM event fields')
    for key in ('index','call_index','entry','lr','SP','return','return_SP','return_PC'):
        need(number(row[key]),'integer SEM event '+key)
    need(row['operation']==ENTRIES.get(row['entry']) and row['SP']==row['return_SP'] and
         row['return_PC']==row['lr'] and 0x30300000<=row['SP']<=0x303fff00 and row['SP']%4==0,'native SEM return/ABI')
    need(number(row['task_before'])and number(row['task_after'])and row['task_before']==row['task_after']==TASK and row['protect_before']==row['protect_after']=='0000000000000000','native task/protection ownership')
    args=row['args'];need(len(args)==(6 if row['entry']==INFO else 4)and all(number(v)and 0<=v<=0xffffffff for v in args),'native SEM arguments')
    before=registry_rows(row['registry_before']);after=registry_rows(row['registry_after'])
    need(before==live,'SEM registry continuity')
    op=row['operation'];at=args[0]
    if op=='init':
        need(not before and not after and row['object_before']is None and row['object_after']is None,'fresh original SEM initializer')
    else:
        need(row['return']==0,'native SEM successful return required')
        pre=object_fields(row['object_before']);post=object_fields(row['object_after'])
        need(pre['address']==post['address']==at,'same native SEM object')
        if op=='create':
            need(at not in before and at in after and set(after)==set(before)|{at},'native registry insertion')
            need(pre['magic']!=MAGIC and args[2]<=0xffffffff and args[3]in(6,11),'native create contract')
            need(post==after[at] and post['count']==args[2] and post['order']==int(args[3]==6) and
                 post['name']==row['name_input'] and post['opaque_word8']==pre['opaque_word8'] and post['order_padding']==pre['order_padding'],'native create object bytes')
        else:
            need(at in before and pre==before[at],'original registered live SEM required')
            if op=='delete':
                need(set(after)==set(before)-{at} and post=={**pre,'magic':0},'native registry deletion')
            else:
                need(set(after)==set(before) and post==after[at],'registry membership preserved')
                expected=dict(pre)
                if op=='obtain':
                    need(pre['count']>0 and args[1]in(0,0xffffffff),'uncontended acquire only')
                    expected['count']-=1
                elif op=='release':
                    need(pre['count']<0xffffffff,'release counter overflow');expected['count']+=1
                else:
                    need(op=='information','known primitive');outs=row['information_outputs']
                    need(type(outs)is dict and all(number(outs.get(k))for k in ('count','order','waiting','first_waiting_TASK')),'typed native information outputs')
                    need(outs=={'name':pre['name'],'count':pre['count'],'order':6 if pre['order']else 11,
                                'waiting':0,'first_waiting_TASK':0},'six original information outputs')
                    need(row['lr']==0x10428c20,'information is called by original FILE unlock')
                    file=bytes.fromhex(row['FILE_before']);need(len(file)==76 and row['FILE_before']==row['FILE_after'],'FILE extent/unchanged during information')
                    fd=struct.unpack_from('<I',file,4)[0];need(fd<50 and file[28:68].hex()==row['object_before']['bytes_hex'],'actual FILE embedded SEM')
                    need(pre['name']==('FLK%04X'%fd).encode().ljust(8,b'\0').hex(),'native descriptor/name binding')
                    need(struct.unpack_from('<I',file,68)[0]in(0,TASK),'FILE current owner')
                    ranges=[(args[i],n)for i,n in ((1,8),(2,4),(3,1),(4,4),(5,4))]
                    need(all(row['SP']+8<=p and p+n<=row['SP']+0x200 and p+n<=0x30400000 for p,n in ranges),'information caller-stack outputs')
                    need(all(a+n<=b or b+m<=a for i,(a,n)in enumerate(ranges)for b,m in ranges[i+1:]),'nonoverlapping information outputs')
                need(post==expected,'exact native count/unchanged object transition')
        for address in set(before)&set(after)-{at}:
            need(stable(before[address],after[address]),'unrelated SEM content changed')
    if op!='information':need(row['information_outputs']is None and row['FILE_before']is None and row['FILE_after']is None,'no synthetic information outputs')
    if op!='create':need(row['name_input']is None,'name input only for create')
    return after

def validate(record):
    need(record['schema']=='si34-original-native-SEM/1' and record['error']is None and
         record['pending']is None and record['initialized']is True,'completed native SEM lifecycle')
    rows=record['events'];need(rows and len(rows)<=MAX_EVENTS,'bounded complete SEM ledger')
    live={};ops=[]
    for index,row in enumerate(rows):
        need(row['index']==index,'contiguous native SEM ledger');live=verify_event(row,live);ops.append(row['operation'])
    need(ops[0]=='init'and ops.count('init')==1 and all(op in ops for op in ('create','obtain','release','delete','information')),'complete original primitive coverage')
    need(record['final_registry']==[r for r in rows[-1]['registry_after']],'final exact registry')
    need(type(record['success_return_stubs'])is int and record['success_return_stubs']==0 and record['objects_copied_from_snapshot']is False,'native-only SEM objects')
    return dict(events=len(rows),live_objects=len(live),operations={op:ops.count(op)for op in sorted(set(ops))},native_SEM=True,scheduler=False)

class NativeSem:
    def __init__(self,u,state,raw):
        from unicorn import UC_HOOK_CODE
        from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
        need(hashlib.sha256(raw).hexdigest()==RAW_SHA,'fixed CM24 raw')
        self.u,self.state=u,state;self.regs=(UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)
        self.SP,self.LR,self.PC=UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
        self.hook_kind=UC_HOOK_CODE;self.returns=set();self.frame=None;self.live={}
        self.record=state['native_SEM']=dict(schema='si34-original-native-SEM/1',events=[],pending=None,error=None,initialized=False,
            final_registry=[],success_return_stubs=0,objects_copied_from_snapshot=False,code_ranges=[])
        for lo,hi in RANGES:
            data=raw[lo-BASE:hi-BASE];need(bytes(u.mem_read(lo,hi-lo))==data,'original SEM/lock code changed')
            self.record['code_ranges'].append(dict(start=lo,end=hi,sha256=hashlib.sha256(data).hexdigest()))
        for pc in (*ENTRIES,*WRAPPERS,*STOPS,PRIORITY):u.hook_add(UC_HOOK_CODE,self.hook,begin=pc,end=pc)
    def mem(self,a,n):need(extent(a,n),'bounded observation');return bytes(self.u.mem_read(a,n))
    def word(self,a):return struct.unpack('<I',self.mem(a,4))[0]
    def obj(self,a):return dict(address=a,bytes_hex=self.mem(a,40).hex())
    def registry(self):
        n=self.word(COUNT);head=self.word(HEAD);need(n<=256 and bool(n)==bool(head),'bounded registry head/count')
        rows=[];a=head
        for _ in range(n):
            need(a not in [r['address']for r in rows],'unique registry iteration');r=self.obj(a);rows.append(r);a=words(r['bytes_hex'])[1]
        need(a==head,'registry exact cycle');registry_rows(rows);return rows
    def fail(self,error):
        self.record['error']=repr(error)
        if self.frame is not None:self.record['failed_event']=dict(self.frame)
        self.state['error']='STOP_NATIVE_SEM_CONTRACT: '+repr(error);self.u.emu_stop()
    def hook(self,uc,pc,size,data):
        try:
            if self.frame is not None and pc==self.frame['lr']and uc.reg_read(self.SP)==self.frame['SP']:
                self.finish()
            if pc in STOPS:raise ValueError('unsupported waiting/scheduling branch '+hex(pc))
            if pc==PRIORITY:
                at=uc.reg_read(self.regs[0]);value=uc.reg_read(self.regs[1])
                need(at==TASK and self.word(TASK+12)==0x5441534b and self.mem(TASK+0x1a,1)[0]==value,'same-priority original fast path only')
            if pc in ENTRIES:self.enter(pc)
        except BaseException as error:self.fail(error)
    def enter(self,pc):
        need(self.frame is None,'native SEM primitive already pending')
        need(self.event_count()<self.event_limit(),'native SEM event limit exceeded')
        need(self.word(0x1149a060)==TASK and self.word(TASK+12)==0x5441534b,'actual fixture TASK identity')
        need(self.word(TASK+0x38)==0 and self.mem(PROTECT,8)==bytes(8)and self.mem(0x1149a558,8)==bytes(8),'uncontended protection entry')
        sp=self.u.reg_read(self.SP);lr=self.u.reg_read(self.LR);args=[self.u.reg_read(r)for r in self.regs]
        need(0x30300000<=sp<=0x303fff00 and sp%4==0,'native stack bounds/alignment')
        if pc==INFO:args.extend((self.word(sp),self.word(sp+4)))
        before=self.registry();need(registry_rows(before)==self.live,'live registry changed outside original SEM lifecycle')
        if pc==INIT:need(not self.record['initialized']and not before,'one fresh native SEM init')
        else:
            need(self.record['initialized'],'native init precedes SEM calls');at=args[0];pre=object_fields(self.obj(at))
            if pc==CREATE:
                need(at not in self.live and pre['magic']!=MAGIC and args[3]in(6,11),'fresh original native create')
            else:
                need(at in self.live and pre==self.live[at],'registered native SEM identity')
                if pc==OBTAIN:need(pre['count']>0 and args[1]in(0,0xffffffff),'no native wait')
        frame=dict(index=self.event_count(),call_index=len(self.state['calls']),operation=ENTRIES[pc],entry=pc,lr=lr,SP=sp,args=args,
            object_before=None if pc==INIT else self.obj(args[0]),registry_before=before,name_input=self.mem(args[1],8).hex()if pc==CREATE else None,
            task_before=TASK,protect_before=self.mem(PROTECT,8).hex(),FILE_before=self.mem(args[0]-28,76).hex()if pc==INFO else None)
        if pc==INFO:
            # Check outputs and original fopen allocation before original code can write.
            fp=args[0]-28;need(lr==0x10428c20,'original FILE unlock caller')
            allocations=[a for a in self.state['allocations']if a['address']==fp and a['bytes']>=76 and fp not in self.state['frees']]
            need(len(allocations)==1,'original FILE backed by one current fixture allocation')
            ranges=[(args[i],n)for i,n in ((1,8),(2,4),(3,1),(4,4),(5,4))]
            need(all(sp+8<=a and a+n<=sp+0x200 and a+n<=0x30400000 for a,n in ranges),'information output stack extent')
            need(all(a+n<=b or b+m<=a for i,(a,n)in enumerate(ranges)for b,m in ranges[i+1:]),'information output overlap')
        self.frame=frame;self.record['pending']=dict(frame)
        if lr not in self.returns:
            self.returns.add(lr);self.u.hook_add(self.hook_kind,self.hook,begin=lr,end=lr)
    def finish(self):
        row=self.frame;need(row is not None,'pending native return');args=row['args'];pc=row['entry']
        row.update(object_after=None if pc==INIT else self.obj(args[0]),registry_after=self.registry(),
            **{'return':self.u.reg_read(self.regs[0])},return_SP=self.u.reg_read(self.SP),return_PC=self.u.reg_read(self.PC),
            information_outputs=None,FILE_after=self.mem(args[0]-28,76).hex()if pc==INFO else None,task_after=self.word(0x1149a060),protect_after=self.mem(PROTECT,8).hex())
        if pc==INFO:row['information_outputs']=dict(name=self.mem(args[1],8).hex(),count=self.word(args[2]),order=self.mem(args[3],1)[0],waiting=self.word(args[4]),first_waiting_TASK=self.word(args[5]))
        self.live=verify_event(row,self.live);self.record_event(row);self.record['final_registry']=row['registry_after']
        if pc==INIT:self.record['initialized']=True
        self.frame=None;self.record['pending']=None
    def event_count(self):return len(self.record['events'])
    def event_limit(self):return MAX_EVENTS
    def record_event(self,row):self.record['events'].append(row)
    def after_call(self,completed):
        if completed and self.frame is not None:
            try:self.finish()
            except BaseException as error:self.fail(error)
    def final(self):
        need(self.frame is None and registry_rows(self.registry())==self.live,'final original SEM identity')
        self.record['validation']=validate(self.record);return self.record['validation']
