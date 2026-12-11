"""New r2 observer for original 0x1002dadc, never a native return shim.

The original libc calls run above the existing r4 OS-pool fixture. This does
not qualify a native DYNA free chain, whole copier, first start or GUI.
"""
import hashlib
import re
import struct
from si34_sample_copy_leaf import call_ok, file_pointer
from si34_sample_stdio_compare import expected_lines, live_allocations

ENTRY=0x1002dadc
PATH,DEST,MODE,BUFFER,GUARD=0x30007b00,0x30007c00,0x30007a60,0x30008000,16
IO=dict(open=0x104245bc,read=0x10424760,eof=0x104240a8,error=0x104240d8,close=0x1042403c)
RETURNS={0x1002db18:'path_allocated',0x1002db54:'source_size',0x1002db5c:'content_allocated',
 0x1002db70:'source_opened',0x1002db84:'destination_opened',0x1002dba4:'source_read',
 0x1002dbc4:'destination_written',0x1002dc28:'path_freed',0x1002dc38:'content_freed',
 0x1002dc48:'source_closed',0x1002dc58:'destination_closed'}
OBSERVE=tuple(RETURNS)+(ENTRY,IO['open'],0x104210e8)
FORBIDDEN=(0x1002dccc,0x1002e1bc,0x10a3eff0,0x1049574c,0x104cad58,0x104bb550,
 0x104c6a14,0x100aeadc,0x1016b414,0x1016b764)


def need(value,message):
    if not value:raise ValueError(message)


def destination(value):
    need(type(value)is str and re.fullmatch(r'A:/tnoc-[0-9a-f]{24}\.bin',value),
         'exact fresh task-owned root filename required')
    return value


def admit_write(path,mode,expected,*,absence_proved,writes,copying):
    destination(expected)
    need(path==expected and mode=='wb' and absence_proved is True and type(writes)is int and
         writes==0 and copying is True,'exact first wb requires native absence and admitted copier')


def cstring(u,address,maximum=128):
    data=bytes(u.mem_read(address,maximum));need(b'\0'in data,'bounded native C string')
    return data.split(b'\0',1)[0].decode('ascii')


def baseline(u,state,sem):
    return dict(allocations=live_allocations(state),FD_slots=bytes(u.mem_read(0x114cb29c,200)).hex(),
                SEM_registry=sem.registry())


def baseline_equal(before,after):
    need(before==after,'FILE/FD/SEM/fixture allocations did not return to baseline')
    need(len(before['SEM_registry'])==16,'sixteen established native semaphore objects')


def validate(state,raw,payload):
    """Recompute roles, arguments, bytes and ABI from the complete call journal."""
    expected_lines(payload);r=state['tnoc_native_copier'];destination(r['destination'])
    need(r['schema']=='si34-tnoc-native-copier/2' and r['phase']in('copy','reopen'),'copier record identity')
    need(r['source']=='H:/copysamples' and r['payload_hex']==payload.hex(),'exact immutable source list')
    need(r['helper_sha256']==hashlib.sha256(raw[ENTRY-0x10000000:0x1002dccc-0x10000000]).hexdigest(),
         'exact original helper code')
    need(r['passed']is True and r['failure']is None and state['native_call_safe']is True and
         not state['error'] and not state['invalid'] and not state['leaf_forbidden_hits'],'complete safe component')
    baseline_equal(r['before'],r['after'])
    rounds=2 if r['phase']=='copy' else 1
    need(len(r['reads'])==rounds,'exact real FILE reopen count')
    expected=[]
    if r['phase']=='copy':expected += [('absence',IO['open'],[DEST,MODE],0),('copy',ENTRY,[PATH,DEST],1)]
    for i,read in enumerate(r['reads']):
        fp=read['FILE_pointer'];need(file_pointer(fp),'native FILE object range/alignment')
        expected.extend((f'read{i}_{role}',IO[role],args,result)for role,args,result in (
            ('open',[DEST,MODE],fp),('read',[BUFFER,1,len(payload),fp],len(payload)),
            ('read',[BUFFER+len(payload),1,1,fp],0),('eof',[fp],16),('error',[fp],0),('close',[fp],0)))
        need(read['actual_hex']==payload.hex() and read['closed']is True,'exact reopened bytes and close')
        opened=bytes.fromhex(read['FILE_opened']);eof=bytes.fromhex(read['FILE_at_EOF'])
        need(len(opened)==len(eof)==76 and struct.unpack_from('<I',opened,12)[0]&0x210==0 and
             struct.unpack_from('<I',eof,12)[0]&0x210==0x10,'complete FILE flags/error observation')
        need(read['guards']==[dict(before=('6d'*GUARD),after=('6d'*GUARD))]*2,'both fread canaries')
    refs=r['calls'];need(len(refs)==len(expected),'complete copier call count')
    indexes=[x['index']for x in refs]
    need(indexes==list(range(indexes[0],indexes[0]+len(expected))) and indexes[-1]==len(state['calls'])-1,
         'unique contiguous terminal calls')
    for ref,(role,entry,args,result) in zip(refs,expected):
        row=state['calls'][ref['index']];call_ok(row)
        need(ref['role']==role and row['entry']==hex(entry) and list(row['args'])==args and row['return']==result,
             'actual native call role/arguments/return differ')
    if r['phase']=='copy':
        need(r['absence_proved']is True and r['write_opens']==1,'single new target write admission')
        events=r['helper_events'];need([x['role']for x in events]==list(RETURNS.values()),'all helper returns')
        by={x['role']:x for x in events}
        for pc,role in RETURNS.items():need(by[role]['pc']==pc,'helper PC mapping')
        need(by['source_size']['r0']==by['source_read']['r0']==by['destination_written']['r0']==len(payload),
             'native size/fread/fwrite returned full count')
        need(by['source_size']['path']=='H:/copysamples' and by['source_read']['actual_hex']==payload.hex(),
             'actual helper source path and returned data')
        pointers=[by[k]['r0']for k in ('path_allocated','content_allocated')]
        need(all(type(x)is int and x%4==0 and 0x30010000<=x<0x30300000 for x in pointers) and
             len(set(pointers))==2 and r['free_arguments']==pointers,'two real helper allocation/free pairs')
        for key in ('source_opened','destination_opened'):
            need(file_pointer(by[key]['r0']) and len(bytes.fromhex(by[key]['FILE_hex']))==76,'real helper FILE')
        need(by['source_closed']['r0']==by['destination_closed']['r0']==0,'both helper closes returned zero')
        need([x for x in r['open_events']if x['mode']=='wb']==
             [dict(path=r['destination'],mode='wb',copy_active=True)],'exact sole wb event')
    else:
        need(r['write_opens']==0 and r['helper_events']==[] and r['free_arguments']==[],'read-only reopen')
    return dict(original_helper=r['phase']=='copy',destination=r['destination'],actual_hex=payload.hex(),
                original_FILE_reopens=rounds,FILE_FD_SEM_fixture_allocations_restored=True,
                native_DYNA_free_chain=False,full_copier_GUI=False)


def run_leaf(u,call,state,raw,payload,native_sem,dest,phase):
    from unicorn import UC_HOOK_CODE
    from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_LR
    expected_lines(payload);destination(dest);need(phase in('copy','reopen'),'known copier phase')
    original=raw[ENTRY-0x10000000:0x1002dccc-0x10000000]
    need(bytes(u.mem_read(ENTRY,len(original)))==original,'original helper changed')
    r=dict(schema='si34-tnoc-native-copier/2',phase=phase,source='H:/copysamples',destination=dest,
           payload_hex=payload.hex(),helper_sha256=hashlib.sha256(original).hexdigest(),
           calls=[],reads=[],helper_events=[],open_events=[],free_arguments=[],write_opens=0,
           absence_proved=False,copy_active=False,passed=False,failure=None,
           allocator_scope='original libc above explicit r4 OS-pool fixture; not native DYNA')
    state['tnoc_native_copier']=r;r['before']=baseline(u,state,native_sem);hooks=[]
    def observe(uc,pc,size,unused):
        try:
            value=uc.reg_read(UC_ARM_REG_R0)
            if pc==ENTRY:need(phase=='copy' and r['copy_active'],'helper outside admitted single invocation')
            elif pc==IO['open']:
                path=cstring(u,value);mode=cstring(u,uc.reg_read(UC_ARM_REG_R1),8)
                need(mode in('rb','wb'),'bounded binary read/write modes')
                if mode=='wb':
                    admit_write(path,mode,dest,absence_proved=r['absence_proved'],writes=r['write_opens'],copying=r['copy_active'])
                    r['write_opens']+=1
                else:need(path in('H:/copysamples',dest),'bounded source/reopen path')
                r['open_events'].append(dict(path=path,mode=mode,copy_active=r['copy_active']))
            elif pc==0x104210e8:
                if uc.reg_read(UC_ARM_REG_LR)in(0x1002dc28,0x1002dc38):r['free_arguments'].append(value)
            elif pc in RETURNS:
                need(r['copy_active'],'helper return outside admitted invocation')
                row=dict(pc=pc,role=RETURNS[pc],r0=value)
                if pc==0x1002db54:
                    row['path']=cstring(u,uc.reg_read(UC_ARM_REG_R4));need(row['path']=='H:/copysamples','constructed source differs')
                if pc==0x1002dba4:row['actual_hex']=bytes(u.mem_read(uc.reg_read(UC_ARM_REG_R5),len(payload))).hex()
                if pc in(0x1002db70,0x1002db84):
                    need(file_pointer(value),'helper fopen failed');row['FILE_hex']=bytes(u.mem_read(value,76)).hex()
                r['helper_events'].append(row)
        except BaseException as error:
            state['error']=repr(error);state['native_call_safe']=False;uc.emu_stop()
    for pc in OBSERVE:hooks.append(u.hook_add(UC_HOOK_CODE,observe,begin=pc,end=pc))
    def invoke(role,entry,*args):
        index=len(state['calls']);row=call(entry,*args);call_ok(row)
        r['calls'].append(dict(role=role,index=index));return row['return']
    def read_round():
        i=len(r['reads']);u.mem_write(DEST,dest.encode()+b'\0');u.mem_write(MODE,b'rb\0')
        fp=invoke(f'read{i}_open',IO['open'],DEST,MODE);need(file_pointer(fp),'reopen failed')
        row=dict(FILE_pointer=fp,FILE_opened=bytes(u.mem_read(fp,76)).hex(),closed=False,guards=[]);r['reads'].append(row)
        u.mem_write(BUFFER-GUARD,b'\x6d'*GUARD+b'\xa5'*(len(payload)+1)+b'\x6d'*GUARD)
        def guard():
            g=dict(before=bytes(u.mem_read(BUFFER-GUARD,GUARD)).hex(),after=bytes(u.mem_read(BUFFER+len(payload)+1,GUARD)).hex())
            row['guards'].append(g);need(g==dict(before='6d'*GUARD,after='6d'*GUARD),'read canary changed')
        count=invoke(f'read{i}_read',IO['read'],BUFFER,1,len(payload),fp);guard()
        row['actual_hex']=bytes(u.mem_read(BUFFER,len(payload))).hex()
        extra=invoke(f'read{i}_read',IO['read'],BUFFER+len(payload),1,1,fp);guard()
        eof=invoke(f'read{i}_eof',IO['eof'],fp);error=invoke(f'read{i}_error',IO['error'],fp)
        row['FILE_at_EOF']=bytes(u.mem_read(fp,76)).hex();row['closed']=invoke(f'read{i}_close',IO['close'],fp)==0
        need(count==len(payload) and extra==0 and eof==16 and error==0 and
             row['actual_hex']==payload.hex() and row['closed'],'full original read/EOF/error/close')
    try:
        if phase=='copy':
            u.mem_write(DEST,dest.encode()+b'\0');u.mem_write(MODE,b'rb\0')
            need(invoke('absence',IO['open'],DEST,MODE)==0,'target already exists; wb denied')
            baseline_equal(r['before'],baseline(u,state,native_sem));r['absence_proved']=True
            u.mem_write(PATH,b'copysamples\0');r['copy_active']=True
            success=invoke('copy',ENTRY,PATH,DEST);r['copy_active']=False;need(success==1,'original copier failed')
            baseline_equal(r['before'],baseline(u,state,native_sem));read_round()
        read_round();r['after']=baseline(u,state,native_sem);baseline_equal(r['before'],r['after']);r['passed']=True
        r['validation']=validate(state,raw,payload)
    except BaseException as error:
        r['failure']=dict(type=type(error).__name__,message=str(error));r['passed']=False;raise
    finally:
        # No extra ARM or fclose after incomplete calls. The r4 latch stays unsafe.
        r['copy_active']=False
        for hook in hooks:u.hook_del(hook)
    return r
