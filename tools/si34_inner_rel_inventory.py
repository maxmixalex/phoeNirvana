"""Bounded traversal using original CM24 APIs supplied by the ARM worker.

The callable executes native instructions. Tests use explicit doubles solely
to check cleanup and rejection logic; they never qualify a filesystem.
"""
import hashlib
import struct

FIRST,NEXT,CLOSE_DIR=0x1049691c,0x104968bc,0x10496850
OPEN,READ,CLOSE=0x104cb0f4,0x104cb240,0x104cbc28
END=0xfffff430
NAME,BUFFER,INFO=0x30007a00,0x30008000,0x3000a100
LOW_FIRST,LOW_NEXT=0x104d3110,0x104d325c

def require(ok,why):
    if not ok:raise ValueError(why)


class DirectoryTrace:
    """Observe exact lower-call entry/return nesting; never alter ARM state."""
    def __init__(self):
        self.rows=[];self.stack=[];self.event=0;self.active=None
    def begin(self,index,entry):
        require(self.active is None and not self.stack,'unfinished lower directory call')
        self.active=(index,entry,len(self.rows),self.event)
    def enter(self,entry,return_pc,sp,args,stack_arg0):
        require(self.active is not None,'lower call outside original wrapper')
        require(len(self.rows)<4096,'lower directory observation budget exhausted')
        index,outer,start,event=self.active
        if outer==FIRST:
            if not self.stack:
                require(len(self.rows)==start and entry==LOW_FIRST and return_pc==0x104cc614,
                        'unknown original FIRST root')
            else:
                require(len(self.stack)==1 and len(self.rows)==start+1 and entry==LOW_NEXT and
                        return_pc==0x104d3228,'unknown nested FIRST child')
        else:
            require(outer==NEXT and not self.stack and len(self.rows)==start and
                    entry==LOW_NEXT and return_pc==0x104cc858,'unknown original NEXT root')
        self.event+=1
        row=dict(index=len(self.rows),outer_call=index,outer_entry=outer,
            parent=self.stack[-1]['index']if self.stack else None,depth=len(self.stack),
            kind='first'if entry==LOW_FIRST else'next',entry=entry,return_pc=return_pc,
            sp=sp,args=list(args),stack_arg0=stack_arg0 if entry==LOW_FIRST else None,
            entered_event=self.event,returned=False)
        self.rows.append(row);self.stack.append(row)
        return row
    def returned(self,row,pc,sp,status):
        require(self.stack and self.stack[-1]is row and pc==row['return_pc']and sp==row['sp'],
                'lower directory return is not LIFO with restored SP')
        self.event+=1;row.update(returned=True,status=status,return_sp=sp,returned_event=self.event)
        self.stack.pop()
    def end(self):
        require(self.active is not None and not self.stack,'lower directory return missing')
        index,entry,start,event=self.active;self.active=None
        return dict(call_index=index,lower_start=start,lower_end=len(self.rows),
                    lower_event_start=event,lower_event_end=self.event)


def validate_directory_call(call,rows,expected_cursor=None):
    """Exact successful enumeration protocol proven by the pinned CM24 code.

    FIRST has one lower FIRST and precisely one nested NEXT, including clean
    empty-directory EOF. NEXT has one root lower NEXT. No arbitrary extra row
    is discarded or accepted by a count >= 1 test.
    """
    outer=int(call['entry'],16);first=outer==FIRST
    require(outer in (FIRST,NEXT)and call['entry']==hex(outer),'directory wrapper identity differs')
    start=call['lower_start'];event=call['lower_event_start'];count=2 if first else 1
    require(len(rows)==count and call['lower_end']==start+count and
            call['lower_event_end']==event+2*count,'exact lower directory call count required')
    expected_fields={'index','outer_call','outer_entry','parent','depth','kind','entry','return_pc',
        'sp','args','stack_arg0','entered_event','returned','status','return_sp','returned_event'}
    for i,row in enumerate(rows):
        root=i==0;entry=LOW_FIRST if first and root else LOW_NEXT
        require(set(row)==expected_fields and row['index']==start+i and
            row['outer_call']==call['call_index']and row['outer_entry']==outer and
            row['parent']==(None if root else start)and row['depth']==i and
            row['kind']==('first'if entry==LOW_FIRST else'next')and row['entry']==entry and
            row['return_pc']==(0x104cc614 if first and root else 0x104d3228 if first else 0x104cc858)and
            row['returned']is True and row['sp']==row['return_sp']and
            row['entered_event']==event+1+i and row['returned_event']==event+2*count-i,
            'lower directory parent/return identity differs')
        require(all(type(row[k])is int for k in ('index','outer_call','outer_entry','depth','entry',
                'return_pc','sp','return_sp','entered_event','returned_event'))and
                (row['parent']is None or type(row['parent'])is int)and
                row['sp']%4==0 and 0x30000000<=row['sp']<=0x303fff00 and
                isinstance(row['args'],list)and len(row['args'])==4 and
                all(type(a)is int and 0<=a<1<<32 for a in row['args']),
                'lower directory ABI observation differs')
        require(row['status'] in (0,18)and type(row['status'])is int,
                'native directory failure is not clean end-of-directory')
    root=rows[0]
    if first:
        child=rows[1];cursor=root['stack_arg0']
        require(type(cursor)is int and 0x30000000<=cursor<=0x303ffffc and cursor%4==0 and
                root['args'][2:]==[0,65535]and child['stack_arg0']is None and
                child['args'][0]==cursor and child['sp']==root['sp']-0x120 and
                child['status']==root['status'],'FIRST child cursor/stack/status differs')
    else:
        cursor=root['args'][0]
        require(root['stack_arg0']is None and cursor==expected_cursor,'NEXT cursor differs from FIRST')
    require((call['return']==0 and root['status']==0)or(call['return']==END and root['status']==18),
            'native directory failure is not clean end-of-directory')
    return cursor

def inventory(call,read,write,lower_calls,*,maximum_entries=512,maximum_bytes=16<<20):
    rows=[];directories=[];files=[];seen=set();total=0
    def require(ok,why):
        if not ok:raise ValueError(why)
    def invoke_record(pc,*args):
        v=call(pc,*args)
        require(v['completed'] and v['ABI_preserved'] and v['error'] is None and v['mode']==16,
                'native call did not complete with preserved ABI')
        return v
    def invoke(pc,*args):return invoke_record(pc,*args)['return']
    cursor=None
    def cursor_status(pc,*args):
        nonlocal cursor
        before=len(lower_calls);record=invoke_record(pc,*args)
        require(record['lower_start']==before,'lower directory start differs')
        cursor=validate_directory_call(record,lower_calls[before:],cursor if pc==NEXT else None)
        return record['return']
    queue=['A:\\']
    while queue:
        prefix=queue.pop(0);pattern=(prefix+'*.*').encode('utf-8')+b'\0'
        require(len(pattern)<=256,'directory pattern exceeds native bound')
        write(NAME,pattern);write(INFO,bytes(0x140));opened=False;failure=None
        try:
            rc=cursor_status(FIRST,INFO,NAME);opened=rc==0
            while rc==0:
                data=bytes(read(INFO,0x140));name=data[13:269].split(b'\0',1)[0]
                require(0<len(name)<256 and b'/'not in name and b'\\'not in name,
                        'unbounded or unsafe native entry')
                if name not in (b'.',b'..'):
                    name=name.decode('utf-8');path=prefix+name
                    require(len(path.encode('utf-8'))<256 and path not in seen,'duplicate or long native entry')
                    require(len(rows)<maximum_entries,'directory entry budget exhausted')
                    seen.add(path);row=dict(path=path,bytes=struct.unpack_from('<I',data,0x120)[0],attr=data[0x10d])
                    rows.append(row)
                    if row['attr']&16:queue.append(path+'\\')
                rc=cursor_status(NEXT,INFO)
        except BaseException as ex:failure=ex
        finally:
            # If the first wrapper fails after opening, its cursor still must
            # be closed. A nonzero cursor is never silently treated as absent.
            live=struct.unpack_from('<I',bytes(read(INFO,0x140)),0x128)[0]
            if opened or live:
                try:
                    require(invoke(CLOSE_DIR,INFO)==0,'native directory close failed')
                    final=bytes(read(INFO,0x140))
                    require(struct.unpack_from('<I',final,0x124)[0]==0 and
                            struct.unpack_from('<I',final,0x128)[0]==0,'native cursor not released')
                except BaseException as ex:
                    if failure is None:failure=ex
        if failure is not None:raise failure
        directories.append(dict(path=prefix,clean_end=True,closed_if_opened=True))
    for row in rows:
        if row['attr']&16:continue
        require(total+row['bytes']<=maximum_bytes,'aggregate file budget exhausted')
        total+=row['bytes'];write(NAME,row['path'].encode('utf-8')+b'\0')
        fd=invoke(OPEN,0,NAME,0,0x100)
        require(fd<0x80000000,'native readonly open failed')
        failure=None;count=0;digest=hashlib.sha256()
        try:
            while count<row['bytes']:
                n=min(8192,row['bytes']-count)
                require(invoke(READ,fd,BUFFER,n)==n,'native file returned short/error data')
                block=bytes(read(BUFFER,n));require(len(block)==n,'ARM buffer read differs')
                digest.update(block);count+=n
            require(invoke(READ,fd,BUFFER,1)==0,'native file EOF differs from directory length')
        except BaseException as ex:failure=ex
        finally:
            try:require(invoke(CLOSE,fd)==0,'native file close failed')
            except BaseException as ex:
                if failure is None:failure=ex
        if failure is not None:raise failure
        row['sha256']=digest.hexdigest()
        files.append(dict(path=row['path'],read_bytes=count,EOF=True,close=0,sha256=row['sha256']))
    return dict(entries=sorted(rows,key=lambda x:x['path']),directories=directories,files=files,
                total_file_bytes=total,full_directory_and_file_reads=True)
