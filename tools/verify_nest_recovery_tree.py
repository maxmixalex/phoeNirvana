#!/usr/bin/env python3
"""Execute the compiled guest recovery consumer with explicit native-API fixtures.

The original filesystem, power, current lease and resident wire replies are
fixtures. The actual project tree walker, original-directory-event observer,
SHA-256, complete source/target reads, publication guards and prune ordering
execute as ARM/Thumb instructions. No snapshot, disk or NAND is opened.
This is not ordinary UI or durability evidence.
"""
import argparse,hashlib,json,struct
from pathlib import Path
import unicorn as uc
import unicorn.arm_const as ar
from verify_nest_browser_action import Fixture,STACK,STOP,TASK,DOCS,ERR
from si34_cm24_return import pin

ABSENT,CONFLICT,IO,SPACE=1,-6104,-6102,-6107
PENDING=2
LEASE,MOUNT,DRIVE,TABLE=0x18001000,0x114cc100,0x114cc400,0x114cc800
TOP='工作 tree'
PAYLOAD=bytes((i*13+7)&255 for i in range(1057))

def children(fs,parent):
    prefix=parent+'/'if parent else''
    return sorted((p[len(prefix):],v)for p,v in fs.items()
                  if p.startswith(prefix)and p!=parent and '/'not in p[len(prefix):])

def tree_hash(fs,direction):
    h=hashlib.sha256()
    def walk(parent):
        for leaf,value in children(fs,parent):
            path=parent+'/'+leaf
            relative=path if direction==1 else path[len(TOP)+1:]
            h.update(bytes([2 if value is None else 1]));h.update(relative.encode()+b'\0')
            if value is None:walk(path)
            else:h.update(hashlib.sha256(value).digest())
    walk(TOP);return h.digest()

class Recovery(Fixture):
    def __init__(self,module,direction,case,queue_route=1):
        super().__init__(module);self.direction=direction;self.case=case
        full={TOP:None,TOP+'/empty':None,TOP+'/inner space':None,
              TOP+'/inner space/中文.tns':PAYLOAD,TOP+'/old.tns':b'older'}
        self.expected=tree_hash(full,direction);self.oldbytes=sum(len(x)for x in full.values()if x is not None)
        self.oldentries=len(full);self.phase=1 if case=='early1'else 2 if case.startswith('early')else 4 if case=='phase4_subset'else 3
        self.cleanup=case.startswith('cleanup_');self.record_kind=1 if case.startswith('cleanup_file')else 2
        self.recopy=case.startswith('early')or case in('phase3_missing','recopy_low_space','recopy_commit_failure')
        if case in('recopy_low_space','recopy_commit_failure'):self.phase=2
        source=dict(full)
        if not self.recopy:
            source.pop(TOP+'/old.tns')
        target={}if self.recopy else dict(full)
        if case=='target_extra':target[TOP+'/extra.tns']=b'x'
        if case=='target_missing':target.pop(TOP+'/old.tns')
        if case=='target_changed':target[TOP+'/old.tns']=b'other'
        if case=='source_extra':source[TOP+'/extra.tns']=b'x'
        if case=='source_changed':source[TOP+'/inner space/中文.tns']=bytes([PAYLOAD[0]^1])+PAYLOAD[1:]
        if case=='empty_subset':source={TOP:None}
        if self.cleanup:
            source={};target=dict(full);self.phase=2 if case=='cleanup_phase2'else 4
            if self.record_kind==1:
                target={TOP:PAYLOAD};self.oldbytes=len(PAYLOAD);self.oldentries=1;self.expected=hashlib.sha256(PAYLOAD).digest()
            if case in('cleanup_changed','cleanup_file_changed'):
                path=TOP if self.record_kind==1 else TOP+'/old.tns';value=target[path]
                target[path]=bytes([value[0]^1])+value[1:]
            if case in('cleanup_missing','cleanup_file_missing'):target={}
        self.host=source if direction==1 else target
        guest_relative=target if direction==1 else source
        self.routed=bool(self.m.get('fixed_queue_routes'));self.route=0;self.expected_route=queue_route
        assert queue_route==1 or(self.routed and direction==2)
        self.queue='/documents/phoeNirvana/nest'if self.routed and queue_route==1 else'/documents/nest'
        self.guest={'/documents':None,self.queue:None}
        if self.routed:
            self.guest['/documents/phoeNirvana']=None;self.guest['/documents/phoeNirvana/nest']=None
        prefix='/documents/'if direction==1 else self.queue+'/'
        self.guest.update({prefix+k:v for k,v in guest_relative.items()})
        self.source_initial=dict(source);self.target_initial=dict(target)
        self.fds={};self.nextfd=3;self.iterator=None;self.callback=None
        self.authorized=False;self.new_authorizations=0;self.deleted=[];self.target_reads=[];self.source_reads=[]
        self.resident_file=None;self.resident_written=bytearray();self.finished=False;self.counts={}
        self.u.mem_write(DOCS,b'/documents/\0');self.put(ERR,5)
        self.put(0x1149a060,TASK);self.put(0x1149a068,TASK)
        for off,val in((0,1),(4,TASK),(16,MOUNT),(20,DRIVE),(28,TABLE)):
            self.put(LEASE+off,val)
        self.put(MOUNT+0x1c,0x55);self.put(0x114cc29c+16*4,0x104cc1a4)
        self.u.mem_write(0x116d3dc0+64,b'A:\\phoenirvana\\nest\\\0')
        self.put(self.s['recovery_request'],0 if case in('no_confirmation','cleanup_no_confirmation')else direction)
        self.api={STOP+0x100+i*4:name for i,name in enumerate(('stat','open','read','write','close','rename','unlink','errno'))}
        self.u.mem_write(self.s['cm24_native_file_api'],struct.pack('<8I',*self.api))
        self.u.hook_add(uc.UC_HOOK_CODE,self.hook)

    def check_lease(self):
        assert self.word(LEASE)==1 and self.word(self.s['active_lease'])==LEASE

    def call_run(self):
        self.u.reg_write(ar.UC_ARM_REG_CPSR,0x13);self.u.reg_write(ar.UC_ARM_REG_SP,STACK)
        self.u.reg_write(ar.UC_ARM_REG_LR,STOP);self.u.reg_write(ar.UC_ARM_REG_R0,LEASE);self.u.reg_write(ar.UC_ARM_REG_R1,self.direction)
        for i in range(4,12):self.u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),0x5d000000+i)
        self.u.emu_start(self.s['run'],STOP,count=6000000,timeout=15000000)
        assert self.u.reg_read(ar.UC_ARM_REG_PC)==STOP,hex(self.u.reg_read(ar.UC_ARM_REG_PC))
        assert self.u.reg_read(ar.UC_ARM_REG_SP)==STACK
        assert all(self.u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==0x5d000000+i for i in range(4,12))
        assert not self.word(self.s['active_lease'])and not self.word(self.s['pnnest_native_cm24'])
        return struct.unpack('<i',struct.pack('<I',self.u.reg_read(ar.UC_ARM_REG_R0)))[0]

    def native_path(self,a):
        p=self.string(a)
        assert p.startswith('A:\\'),p
        return p[2:].replace('\\','/')

    def stat(self,path,out):
        if path not in self.guest:return -1
        v=self.guest[path];self.u.mem_write(out,bytes(36));self.u.mem_write(out,struct.pack('<H',3))
        self.put(out+4,int.from_bytes(hashlib.sha256(path.encode()).digest()[:4],'little'))
        self.put(out+8,0x4000 if v is None else 0x8000);self.put(out+20,0 if v is None else len(v));return 0

    def original_event(self,kind,status,native):
        assert self.callback is None
        self.callback=(self.u.reg_read(ar.UC_ARM_REG_LR),native)
        self.u.reg_write(ar.UC_ARM_REG_R0,kind);self.u.reg_write(ar.UC_ARM_REG_R1,status)
        self.u.reg_write(ar.UC_ARM_REG_LR,STOP+0x400)
        self.u.reg_write(ar.UC_ARM_REG_PC,self.s['pnnest_cm24_directory_event'])

    def enumerate_reply(self,cursor,kind):
        rows,index=self.iterator
        valid=index<len(rows);self.u.mem_write(cursor,bytes(0x134))
        if valid:
            name,value=rows[index];self.u.mem_write(cursor+13,name.encode()+b'\0')
            self.u.mem_write(cursor+0x10d,bytes([16 if value is None else 0]));self.put(cursor+0x120,0 if value is None else len(value))
        self.put(cursor+0x124,MOUNT);self.put(cursor+0x128,0x11800000);self.put(cursor+0x12c,0x55)
        self.original_event(kind,0 if valid else 18,0 if valid else -3024)

    def gateway_source(self,q):
        op,sequence,index,offset,size,expected=struct.unpack('<6I',self.u.mem_read(q,24));path=self.string(q+24)
        if op==3:
            assert not path and not offset and not size and not expected
            if not self.cleanup or self.finished or index:
                self.put(q+296,ABSENT);return
            name='.pnnest-'+str(self.direction)+'-'+'a'*64+'-3.jrn'
            self.u.mem_write(q+24,name.encode()+b'\0');self.put(q+284,1);self.put(q+288,544);self.put(q+292,1);self.put(q+296,0)
        elif op==1:
            if self.routed and self.direction==2:assert self.route==self.expected_route
            rows=children(self.host,path)
            if index>=len(rows):self.put(q+296,ABSENT);return
            name,value=rows[index];full=(path+'/'if path else'')+name
            self.u.mem_write(q+24,full.encode()+b'\0');self.put(q+284,index+1)
            self.put(q+288,0 if value is None else len(value));self.put(q+292,2 if value is None else 1);self.put(q+296,0)
        elif op==2:
            if self.routed and self.direction==2:assert self.route==self.expected_route
            assert path in self.host and self.host[path]is not None,(path,list(self.host))
            value=self.host[path];assert len(value)==expected
            data=value[offset:offset+size];self.u.mem_write(q+300,data);self.put(q+280,len(data));self.put(q+296,0)
            (self.source_reads if self.direction==1 else self.target_reads).append((path,offset,len(data)))
        else:raise AssertionError(('source op',op))

    def reply(self,q,status=0,state=0,allow=0):
        self.put(q+1300,status);self.put(q+1304,0);self.put(q+1308,state);self.put(q+1320,allow)

    def authorize(self):
        assert self.word(self.s['recovery_request'])==self.direction
        assert not self.authorized
        if self.case in('commit_failure','recopy_commit_failure','cleanup_commit_failure'):return IO
        self.authorized=True;self.new_authorizations+=1;self.events.append('new_authorization');return 0

    def gateway_destination(self,q):
        op,sequence,offset,size,total=struct.unpack('<5I',self.u.mem_read(q,20));name=self.string(q+20)
        data=bytes(self.u.mem_read(q+276,1024));self.events.append('op'+str(op));self.counts[op]=self.counts.get(op,0)+1
        self.reply(q)
        if op==38:
            assert self.routed and offset in(0,1,2)and not name and not size and not total
            self.route=offset;self.put(q+1316,offset);return
        if op==39:
            assert self.routed and self.direction==2 and self.route==0 and name==TOP
            assert self.expected_route in(0,2)and not size and not total
            if self.expected_route==0:self.reply(q,PENDING,8);self.put(q+1316,self.phase)
            return
        if op==36:
            assert self.cleanup and name.startswith('.pnnest-')and offset==self.direction
            if self.routed and self.direction==2 and self.route!=self.expected_route:return
            if self.direction==2 and TOP not in self.host:self.reply(q,CONFLICT);return
            self.reply(q,PENDING,8);self.put(q+8,self.record_kind);self.put(q+12,self.oldentries)
            self.put(q+16,self.oldbytes);self.put(q+1316,self.phase);self.u.mem_write(q+276,self.expected)
            self.u.mem_write(q+20,TOP.encode()+b'\0');return
        if op==37:
            assert self.cleanup and name==TOP and offset==self.direction and data[:32]==self.expected
            assert not self.deleted and self.word(self.s['recovery_request'])==self.direction
            rc=self.authorize();self.reply(q,rc,5 if not rc else 7,0)
            if not rc:self.finished=True;self.events.append('completed_metadata_only')
            return
        if op==32:
            self.reply(q,PENDING,8);self.put(q+1312,0 if self.recopy else 2);self.put(q+1316,self.phase)
            self.put(q+16,self.oldbytes);self.put(q+12,self.oldentries);self.u.mem_write(q+276,self.expected);return
        if op in(17,5,10):self.reply(q,PENDING if op==17 else 0,6);return
        if op in(33,34):
            assert self.word(self.s['recovery_request'])==self.direction
            if op==33:assert total==sum(len(x)for x in self.source_initial.values()if x is not None)
            self.reply(q,0,1 if self.recopy else 9);return
        if op in(21,22):
            assert not self.authorized
            if op==22:self.resident_file=name
            return
        if op==23:
            assert self.resident_file and data[:32]==hashlib.sha256(self.host[self.resident_file]).digest()
            self.resident_file=None;return
        if op==24:
            if not self.recopy:assert data[:32]==self.expected
            rc=self.authorize();self.reply(q,rc)
            self.u.mem_write(q+276,self.expected);return
        if op==25:
            assert self.authorized and data[:32]==self.expected
            self.events.append('published');return
        if op==26:
            assert self.authorized and name in self.host
            if self.host[name]is None:assert not children(self.host,name)
            self.deleted.append(name);del self.host[name];return
        if op==27 or op==12:
            assert self.authorized;self.finished=True;self.events.append('finished');return
        if op==8:
            path=TOP+'/'+name
            if self.recopy:self.host[path]=None
            elif path not in self.host or self.host[path]is not None:self.reply(q,CONFLICT)
            return
        if op==1:
            path=TOP+'/'+name;self.resident_file=path;self.resident_written=bytearray()
            if not self.recopy and(path not in self.host or self.host[path]is None or len(self.host[path])!=total):
                self.reply(q,CONFLICT);return
            self.reply(q,0,1 if self.recopy else 9);return
        if op==2:
            assert self.resident_file and offset==len(self.resident_written)
            self.resident_written+=data[:size]
            if not self.recopy and bytes(self.resident_written)!=self.host[self.resident_file][:len(self.resident_written)]:
                self.reply(q,CONFLICT);return
            self.reply(q,0,1 if self.recopy else 9);return
        if op==3:
            assert self.resident_file
            self.reply(q,0,3 if self.recopy else 5);return
        if op==4:
            assert self.recopy and self.resident_file
            self.host[self.resident_file]=bytes(self.resident_written);self.reply(q,0,5);return
        if op in(9,35):
            if op==35:assert data[:32]==self.expected
            rc=self.authorize();self.reply(q,rc,5 if not rc else 7,0 if rc else 1);return
        raise AssertionError(('destination op',op,name,offset,size,total))

    def hook(self,cpu,pc,size,unused):
        a,b,c,d=self.args();s=self.s
        if pc==STOP+0x400:
            lr,native=self.callback;self.callback=None;cpu.reg_write(ar.UC_ARM_REG_LR,lr);self.ret(native);return
        if pc==(s['pnnest_retained_valid']&~1):self.ret(1);return
        if pc==0x10429b58:self.ret(TASK);return
        if pc in(0x10338ee4,0x104952e4):self.ret();return
        if pc==0x100219c0:self.ret(DOCS);return
        if pc==(s['pnnest_cm24_power_poll']&~1):self.ret(4 if self.case=='low_power'else 0);return
        if pc==(s['capacity_gate']&~1):
            if self.case=='recopy_low_space':self.put(s['pnnest_native_cm24']+76,1);self.ret(SPACE)
            else:self.ret()
            return
        if pc==s['pnfs_cm24_sync']:self.check_lease();self.events.append('guest_sync');self.ret();return
        if pc==s['pnsg_nest_exchange']:
            self.check_lease();assert c==1324
            if a==7:self.gateway_source(b)
            elif a==8:self.gateway_destination(b)
            else:raise AssertionError(('gateway',a))
            self.ret();return
        if pc==0x104cca6c:
            path=self.native_path(b)
            if path not in self.guest:self.ret(-3024)
            else:self.u.mem_write(a,bytes([16 if self.guest[path]is None else 0]));self.ret()
            return
        if pc==0x1049691c:
            pattern=self.native_path(b);assert pattern.endswith('/*.*')
            parent=pattern[:-4].rstrip('/');assert parent in self.guest and self.guest[parent]is None,parent
            self.iterator=(children(self.guest,parent),0);self.enumerate_reply(a,1);return
        if pc==0x104968bc:
            rows,index=self.iterator;self.iterator=(rows,index+1);self.enumerate_reply(a,2);return
        if pc==0x10496850:self.iterator=None;self.ret();return
        if pc==0x104cbfdc:
            path=self.native_path(a)
            if path in self.guest:self.ret(-3025)
            else:self.guest[path]=None;self.ret()
            return
        if pc==0x104cc1a4:
            path=self.native_path(a);assert self.authorized and self.guest[path]is None and not children(self.guest,path)
            self.deleted.append(path);del self.guest[path];self.ret();return
        if pc in self.api:
            op=self.api[pc];self.check_lease()
            if op=='stat':self.ret(self.stat(self.string(a),b));return
            if op=='errno':self.ret(ERR);return
            if op=='open':
                path=self.string(a)
                if b==0x32:
                    if path in self.guest:self.put(ERR,17);self.ret(-1);return
                    self.guest[path]=b''
                elif path not in self.guest or self.guest[path]is None:self.ret(-1);return
                else:assert b==1
                fd=self.nextfd;self.nextfd+=1;self.fds[fd]=[path,0,b];self.ret(fd);return
            if op=='read':
                path,offset,flags=self.fds[a];data=self.guest[path][offset:offset+c];self.u.mem_write(b,data)
                self.fds[a][1]+=len(data)
                (self.target_reads if self.direction==1 else self.source_reads).append((path,offset,len(data)))
                self.ret(len(data));return
            if op=='write':
                path,offset,flags=self.fds[a];assert flags==0x32
                data=bytes(self.u.mem_read(b,c));value=self.guest[path]
                self.guest[path]=value[:offset]+data+value[offset+c:];self.fds[a][1]+=c;self.ret(c);return
            if op=='close':assert a in self.fds;del self.fds[a];self.ret();return
            if op=='rename':
                src,dst=self.string(a),self.string(b);assert src in self.guest and dst not in self.guest
                if src.rsplit('/',1)[-1].startswith('.pnnest-dir-'):assert self.authorized
                for path in list(self.guest):
                    if path==src or path.startswith(src+'/'):self.guest[dst+path[len(src):]]=self.guest.pop(path)
                self.ret();return
            if op=='unlink':
                path=self.string(a);assert self.authorized and path in self.guest and self.guest[path]is not None
                self.deleted.append(path);del self.guest[path];self.ret();return
        if pc==(s['storage_stop']&~1):raise AssertionError('unexpected terminal')

class Transfer(Recovery):
    """Fresh flat transfers with explicit resident publication-receipt fixtures."""
    def __init__(self,module,case):
        super().__init__(module,2,case)
        assert self.routed
        self.host={'keep.tns':b'UNCHANGED'}
        self.guest={'/documents':None,'/documents/keep.tns':b'UNCHANGED',
            '/documents/phoeNirvana':None,'/documents/phoeNirvana/nest':None,'/documents/nest':None,
            '/documents/phoeNirvana/nest/中文 file.tns':PAYLOAD}
        if case=='mixed':
            self.guest['/documents/phoeNirvana/nest/empty.tns']=b''
            self.guest['/documents/nest/old queue.tns']=b'legacy source'
        if case=='cross_queue_conflict':self.guest['/documents/nest/中文 file.tns']=b'other source'
        self.initial_guest=dict(self.guest);self.published=False;self.file=None;self.sequence=0;self.routes=[]
        self.put(self.s['recovery_request'],0)

    def gateway_destination(self,q):
        op,sequence,offset,size,total=struct.unpack('<5I',self.u.mem_read(q,20));name=self.string(q+20)
        assert sequence>self.sequence;self.sequence=sequence
        self.counts[op]=self.counts.get(op,0)+1;self.reply(q)
        if op==38:
            assert offset in(0,1,2)and not name and not size and not total
            self.route=offset;self.put(q+1316,offset);return
        if op==39:
            assert self.route==0 and name in('old queue.tns','中文 file.tns')
            return
        assert self.route in(1,2),'fresh transfer attempted legacy queue destination'
        if op==1:
            if name in self.host:self.reply(q,CONFLICT);return
            self.file=name;self.file_bytes=total;self.resident_written=bytearray();self.published=False
            self.authorized=False;self.routes.append((self.route,name));self.reply(q,0,1);return
        if op==2:
            assert self.file and offset==len(self.resident_written)
            self.resident_written+=bytes(self.u.mem_read(q+276,size));self.reply(q,0,1);return
        if op==3:
            assert self.file and len(self.resident_written)==self.file_bytes
            if self.published:
                assert self.host[self.file]==bytes(self.resident_written)
                self.authorized=self.case!='no_delete_receipt';self.reply(q,0,5,int(self.authorized))
            else:self.reply(q,0,3)
            return
        if op==4:
            assert self.file not in self.host
            self.host[self.file]=bytes(self.resident_written);self.published=True;self.reply(q,0,4);return
        if op==12:
            root='/documents/phoeNirvana/nest'if self.route==1 else'/documents/nest'
            assert self.authorized and root+'/'+self.file not in self.guest
            self.finished=True;self.file=None;return
        raise AssertionError(('fresh resident op',op))

class FixtureInterruption(Exception):
    """Stop a component at a completed callback; never a native-media claim."""

class ContinuedRecovery(Recovery):
    """Restart from the preceding consumer's actual fixture file contents.

    Only filesystem contents cross the interruption. The emulated CPU, static
    state, namespace lease, descriptors and deletion authorization are new.
    Resident commit replies remain explicit fixtures, as in Recovery.
    """
    def __init__(self,module,previous=None,cut=None,case='continued'):
        super().__init__(module,2,case,1)
        if previous is None:
            self.guest[self.queue+'/'+TOP+'/old.tns']=b'older'
        else:
            self.guest=dict(previous.guest);self.host=dict(previous.host)
        self.guest['/documents/unrelated.tns']=b'guest untouched'
        self.host['unrelated.tns']=b'host untouched'
        self.source_initial={p[len(self.queue)+1:]:v for p,v in self.guest.items()
                             if p.startswith(self.queue+'/')}
        self.target_initial=dict(self.host)
        self.cut=cut

    def authorize(self):
        result=super().authorize()
        if not result and self.cut=='before_source_cleanup':
            raise FixtureInterruption(self.cut)
        return result

    def hook(self,cpu,pc,size,unused):
        before=len(self.deleted)
        super().hook(cpu,pc,size,unused)
        if self.cut=='during_source_cleanup'and len(self.deleted)>before:
            # Stop after one successful file removal, while at least one
            # other source file remains. A fresh consumer must reauthorize.
            if self.deleted[-1].endswith('.tns'):
                raise FixtureInterruption(self.cut)

def continued_recovery(module):
    """Two consumer interruptions plus fresh-consent/content controls."""
    first=ContinuedRecovery(module,cut='before_source_cleanup')
    before=dict(first.guest);target=dict(first.host)
    try:first.call_run()
    except FixtureInterruption as e:assert str(e)=='before_source_cleanup'
    else:raise AssertionError('first interruption was not reached')
    assert first.authorized and not first.deleted and not first.finished
    assert first.guest==before and first.host==target and not first.fds

    second=ContinuedRecovery(module,first,cut='during_source_cleanup')
    assert not second.authorized and not second.fds
    try:second.call_run()
    except FixtureInterruption as e:assert str(e)=='during_source_cleanup'
    else:raise AssertionError('second interruption was not reached')
    assert second.authorized and not second.finished and second.host==target
    assert any(p.endswith('.tns')for p in second.deleted)and not second.fds
    assert any(p.endswith('.tns')for p in second.guest if p.startswith(second.queue+'/'))

    controls=[]
    for kind in('no_confirmation','target_changed','source_changed'):
        f=ContinuedRecovery(module,second)
        if kind=='no_confirmation':f.put(f.s['recovery_request'],0)
        elif kind=='target_changed':f.host[TOP+'/old.tns']=b'CHANGED'
        else:
            path=next(p for p in f.guest if p.startswith(f.queue+'/')and p.endswith('.tns'))
            value=f.guest[path];f.guest[path]=bytes([value[0]^1])+value[1:]
        source_before=dict(f.guest);target_before=dict(f.host)
        result=f.call_run()
        assert not f.authorized and not f.deleted and not f.finished and not f.fds
        assert f.guest==source_before and f.host==target_before
        controls.append(dict(case=kind,result=result,source_and_target_unchanged=True))

    last=ContinuedRecovery(module,second)
    assert not last.authorized and not last.fds
    result=last.call_run()
    assert result==0 and last.finished and last.authorized and last.new_authorizations==1
    assert not children(last.guest,last.queue)and last.host==target and not last.fds
    assert last.guest['/documents/unrelated.tns']==b'guest untouched'
    assert first.new_authorizations==second.new_authorizations==1
    return dict(route=1,passed=True,interruption_points=['before_source_cleanup','during_source_cleanup'],
        inherited_state='filesystem fixture contents only',fresh_authorizations=3,
        deletion_counts=[len(first.deleted),len(second.deleted),len(last.deleted)],
        target_unchanged_through_both_interruptions=True,final_queue_empty=True,
        negative_controls=controls,resident_commits_are_fixtures=True,
        original_filesystem_or_cold_boot_executed=False)

def fresh_transfers(module):
    rows=[]
    for case in('mixed','cross_queue_conflict','no_delete_receipt'):
        f=Transfer(module,case);result=f.call_run()
        assert f.host['keep.tns']==b'UNCHANGED'and f.guest['/documents/keep.tns']==b'UNCHANGED'
        assert f.host['中文 file.tns']==PAYLOAD and not f.fds
        if case=='mixed':
            assert result==0 and len(f.deleted)==3
            assert not children(f.guest,'/documents/phoeNirvana/nest')and not children(f.guest,'/documents/nest')
            assert f.routes==[(1,'empty.tns'),(1,'中文 file.tns'),(2,'old queue.tns')]
            assert f.host['old queue.tns']==b'legacy source'and f.host['empty.tns']==b''
        elif case=='cross_queue_conflict':
            assert result==0 and len(f.deleted)==1 and f.guest['/documents/nest/中文 file.tns']==b'other source'
            assert not children(f.guest,'/documents/phoeNirvana/nest')
        else:assert result==-6105 and not f.deleted and f.guest==f.initial_guest
        rows.append(dict(case=case,result=result,passed=True,source_deletions=len(f.deleted),
            published_routes=f.routes,old_source_conflict_preserved=case=='cross_queue_conflict',
            resident_receipts_and_original_file_APIs_are_fixtures=True))
    return rows

def main():
    p=argparse.ArgumentParser();p.add_argument('--module',required=True,type=Path);p.add_argument('--output',required=True,type=Path)
    p.add_argument('--case');p.add_argument('--direction',type=int,choices=(1,2))
    p.add_argument('--queue-route',type=int,choices=(0,1,2),default=1);a=p.parse_args();rows=[]
    if a.case=='double_interruption':
        row=continued_recovery(a.module)
        out=dict(schema='nest-continuous-recovery-component/1',passed=True,module=pin(a.module),
            tool=pin(Path(__file__)),case=row,native_storage_or_whole_UI_qualified=False)
        a.output.write_text(json.dumps(out,indent=2)+'\n')
        print(json.dumps(dict(passed=True,output=str(a.output))));return
    if a.case=='fresh_transfers':
        rows=fresh_transfers(a.module)
        out=dict(schema='nest-fresh-routes-component/1',passed=True,module=pin(a.module),tool=pin(Path(__file__)),
            cases=rows,native_storage_or_whole_UI_qualified=False)
        a.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(dict(passed=True,cases=len(rows),output=str(a.output))));return
    cases=('subset','phase4_subset','empty_subset','target_extra','target_missing','target_changed','source_extra',
           'source_changed','no_confirmation','low_power','commit_failure','early1','early2','phase3_missing',
           'recopy_low_space','recopy_commit_failure','cleanup_tree','cleanup_file','cleanup_changed','cleanup_file_changed',
           'cleanup_missing','cleanup_file_missing','cleanup_no_confirmation','cleanup_commit_failure','cleanup_phase2')
    for direction in((a.direction,)if a.direction else(1,2)):
        for case in((a.case,)if a.case else cases):
            f=Recovery(a.module,direction,case,a.queue_route)
            try:
                result=f.call_run();success=case in('subset','phase4_subset','empty_subset','early1','early2','cleanup_tree','cleanup_file')
                assert f.finished==success,(result,f.events,f.deleted)
                assert bool(f.deleted)==(success and not f.cleanup),(result,f.events,f.deleted)
                assert f.new_authorizations==int(success)
                assert not f.fds
                if success:assert result==0 and f.word(f.s['pnnest_native_cm24']+80)==int(not f.cleanup)
                if not success:assert not f.authorized and not f.deleted
            except Exception as e:
                failed=dict(schema='nest-recovery-tree-component/1',passed=False,module=pin(a.module),direction=direction,
                    case=case,error=str(e),events=f.events,deleted=f.deleted,pc=hex(f.u.reg_read(ar.UC_ARM_REG_PC)))
                a.output.write_text(json.dumps(failed,indent=2)+'\n');raise
            rows.append(dict(direction=direction,queue_route=a.queue_route,case=case,result=result,passed=True,new_authorizations=f.new_authorizations,
              deletions=len(f.deleted),source_reads=len(f.source_reads),target_reads=len(f.target_reads),gateway_operations=f.counts))
    out=dict(schema='nest-recovery-tree-component/1',passed=True,module=pin(a.module),tool=pin(Path(__file__)),cases=rows,
      scope=__doc__,native_storage_or_whole_UI_qualified=False)
    a.output.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(dict(passed=True,cases=len(rows),output=str(a.output))))

if __name__=='__main__':main()
