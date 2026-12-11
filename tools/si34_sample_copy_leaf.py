#!/usr/bin/env python3
"""Original stdio/trim leaf on an existing native H FILE; no I/O shims."""
import hashlib
import struct

BUFFER=0x30008000
SIZE=256
GUARD=16
PATH=0x30007b00
MODE=0x30007a60
STACK=0x303fff00
FILE_OBJECT_BYTES=0x4c
FILE_OBSERVED_PREFIX_BYTES=0x4c
SAVED=list(range(0xabb00000,0xabb00008))
ENTRIES={'open':0x104245bc,'initial_error':0x104240d8,'initial_EOF':0x104240a8,
         'line_1':0x10424208,'trim_1':0x1002dab8,'line_2':0x10424208,
         'final_EOF':0x104240a8,'final_error':0x104240d8,'close':0x1042403c}
OBSERVE=tuple(sorted(set(ENTRIES.values())|{0x10424e94,0x104286a4,0x10428880,0x10493388,0x10429b58}))
FORBIDDEN=(0x1002dccc,0x1002dadc,0x1002e1bc,0x10a3eff0,0x1049574c,0x104cad58,0x104bb550,0x104c6a14)
LF_SHA=hashlib.sha256(b'\n').hexdigest()

def require(value,message):
    if not value:raise ValueError(message)

def integer(value):return type(value)is int

def file_pointer(value):
    return integer(value) and value%4==0 and (
        0x10010000<=value<=0x11600000-FILE_OBJECT_BYTES or 0x30010000<=value<=0x30300000-FILE_OBJECT_BYTES)

def call_ok(row):
    require(row['completed']is True and row['ABI_preserved']is True and row['error']is None and
            integer(row['mode']) and row['mode']==16 and integer(row['return']), 'native call/ABI failed')
    before,after=row['ABI_entry'],row['ABI_exit']
    require(before['r4_r11']==after['r4_r11']==SAVED and
            all(integer(x)for x in before['r4_r11']+after['r4_r11']) and
            type(before['SP'])is int and before['SP']==after['SP']==STACK and
            integer(before['CPSR']) and integer(after['CPSR']) and
            before['CPSR']&31==after['CPSR']&31==16,'raw native ABI observation differs')
    require(all(integer(x)for x in row['args']) and before['r0_r3'][:min(4,len(row['args']))]==list(row['args'])[:4],
            'native entry arguments differ')

def code_ranges(raw):
    from prepare_si34_sample_copy_contract import code_proof,RANGES
    code_proof(raw)
    ranges=sorted(set(RANGES.values())|{(pc,pc+64)for pc in OBSERVE})
    return [dict(start=lo,end=hi,sha256=hashlib.sha256(raw[lo-0x10000000:hi-0x10000000]).hexdigest())for lo,hi in ranges]

def validate_leaf(state,raw):
    """Recompute the nine-call protocol from the full native call ledger."""
    leaf=state['sample_copy_leaf'];calls=state['calls'];refs=leaf['calls']
    require(leaf['native_code_ranges']==code_ranges(raw),'complete original code range proof differs')
    require(leaf['schema']=='si34-original-sample-copy-leaf/2' and leaf['file']=='H:/copysamples' and
            leaf['mode']=='r' and leaf['file_expected']=={'bytes':1,'sha256':LF_SHA},'leaf identity differs')
    require([x['role']for x in refs]==list(ENTRIES),'complete original call sequence required')
    indexes=[x['index']for x in refs]
    require(all(integer(x)for x in indexes) and indexes==list(range(indexes[0],indexes[0]+9)) and
            indexes[-1]==len(calls)-1,'unique contiguous terminal call indexes required')
    fp=leaf['FILE_pointer'];require(file_pointer(fp),'original FILE must be inside mapped original/work object memory')
    args={'open':[PATH,MODE],'initial_error':[fp],'initial_EOF':[fp],
          'line_1':[BUFFER,SIZE,fp],'trim_1':[BUFFER,SIZE],'line_2':[BUFFER,SIZE,fp],
          'final_EOF':[fp],'final_error':[fp],'close':[fp]}
    returns={'open':fp,'initial_error':0,'initial_EOF':0,'line_1':BUFFER,
             'line_2':0,'final_EOF':16,'final_error':0,'close':0}
    for ref in refs:
        row=calls[ref['index']];role=ref['role'];call_ok(row)
        require(row['entry']==hex(ENTRIES[role]) and list(row['args'])==args[role],'call role/arguments differ')
        if role in returns:require(row['return']==returns[role],'native return differs: '+role)
        require(all(integer(row[k])for k in ('generation_before','generation_after','trace_start','trace_end')) and
                row['generation_before']==row['generation_after'] and row['trace_start']<=row['trace_end'],
                'leaf mutation or trace interval error')
    expected_first=b'\n\0'+b'\xa5'*(SIZE-2)
    expected_trim=b'\0\0'+b'\xa5'*(SIZE-3)+b'\0'
    require(leaf['buffer_after_line_1']==expected_first.hex() and leaf['buffer_after_trim']==expected_trim.hex() and
            leaf['buffer_after_line_2']==expected_trim.hex(),'LF/trim/EOF buffer bytes differ')
    expected_guard=(b'\x6d'*GUARD).hex()
    require(len(leaf['guard_observations'])==9 and all(x=={'before':expected_guard,'after':expected_guard}
            for x in leaf['guard_observations']),'buffer canaries changed or missing')
    require(leaf['FILE_object_bytes']==FILE_OBJECT_BYTES and leaf['FILE_observed_prefix_bytes']==FILE_OBSERVED_PREFIX_BYTES,
            'FILE object extent versus observation prefix differs')
    snapshots=leaf['FILE_prefix_observations']
    require([x['stage']for x in snapshots]==['opened','after_line_1','after_line_2'],'FILE observations incomplete')
    for row in snapshots:
        data=bytes.fromhex(row['bytes_hex']);require(len(data)==FILE_OBSERVED_PREFIX_BYTES,'bounded FILE prefix observation required')
        require(integer(row['flags_word']) and row['flags_word']==struct.unpack_from('<I',data,12)[0],'FILE flags observation differs')
    require(snapshots[0]['flags_word']&0x210==0 and snapshots[1]['flags_word']&0x200==0 and
            snapshots[2]['flags_word']&0x210==0x10,'native FILE EOF/error flags differ')
    require(leaf['closed']is True and leaf['close_attempted']is True and leaf['failure']is None and
            leaf['unsafe_to_resume']is False,'leaf cleanup or error incomplete')
    require(leaf['native_only_entries_unmodified']is True and leaf['forbidden_hits']=={} and
            set(leaf['observed_entries'])<=set(map(hex,OBSERVE)) and
            all(integer(x) and x>0 for x in leaf['observed_entries'].values()) and
            all(leaf['observed_entries'].get(hex(pc),0)>=list(ENTRIES.values()).count(pc)for pc in set(ENTRIES.values())),
            'original entry evidence missing or forbidden path reached')
    require(leaf['whole_copy_or_GUI_qualified']is False and leaf['real_IO_error_observed']is False,
            'normal leaf scope changed')
    return dict(normal_LF_trim_EOF_close=True,EOF_return=16,ferror_return=0,FILE_pointer=fp,
                call_indexes=indexes,whole_copy_or_GUI=False,real_IO_error_coverage=False)

def run_leaf(u,call,state,raw):
    """Only caller argument buffers are written. FILE is produced by original fopen."""
    ranges=code_ranges(raw)
    for row in ranges:
        lo,hi=row['start'],row['end']
        require(bytes(u.mem_read(lo,hi-lo))==raw[lo-0x10000000:hi-0x10000000],'original stdio/copy code changed')
    leaf=dict(schema='si34-original-sample-copy-leaf/2',file='H:/copysamples',mode='r',
        file_expected={'bytes':1,'sha256':LF_SHA},calls=[],guard_observations=[],FILE_prefix_observations=[],
        FILE_object_bytes=FILE_OBJECT_BYTES,FILE_observed_prefix_bytes=FILE_OBSERVED_PREFIX_BYTES,
        closed=False,close_attempted=False,failure=None,unsafe_to_resume=False,
        native_only_entries_unmodified=True,whole_copy_or_GUI_qualified=False,
        real_IO_error_observed=False,native_code_ranges=ranges,passed=False)
    state['sample_copy_leaf']=leaf
    hit_before=dict(state['leaf_entry_hits']);fp=None;safe=True
    u.mem_write(PATH,b'H:/copysamples\0');u.mem_write(MODE,b'r\0')
    u.mem_write(BUFFER-GUARD,b'\x6d'*GUARD+b'\xa5'*SIZE+b'\x6d'*GUARD)
    def guards():
        row={'before':bytes(u.mem_read(BUFFER-GUARD,GUARD)).hex(),
             'after':bytes(u.mem_read(BUFFER+SIZE,GUARD)).hex()}
        leaf['guard_observations'].append(row)
        require(row==dict(before=(b'\x6d'*GUARD).hex(),after=(b'\x6d'*GUARD).hex()),'leaf buffer canary changed')
    def invoke(role,*args):
        nonlocal safe
        index=len(state['calls']);safe=False
        try:row=call(ENTRIES[role],*args)
        except BaseException as error:
            leaf['incomplete_call_attempt']=dict(role=role,index=index,entry=ENTRIES[role],args=list(args),
                call_returned=False,error=dict(type=type(error).__name__,message=str(error)))
            raise
        leaf['calls'].append(dict(role=role,index=index))
        call_ok(row);safe=True
        guards();return row['return']
    def snapshot(stage):
        data=bytes(u.mem_read(fp,FILE_OBSERVED_PREFIX_BYTES))
        leaf['FILE_prefix_observations'].append(dict(stage=stage,bytes_hex=data.hex(),flags_word=struct.unpack_from('<I',data,12)[0]))
    try:
        value=invoke('open',PATH,MODE)
        require(file_pointer(value),'original fopen failed or malformed FILE')
        fp=value;leaf['FILE_pointer']=fp;snapshot('opened')
        require(invoke('initial_error',fp)==0,'initial native file error')
        require(invoke('initial_EOF',fp)==0,'initial native EOF')
        require(invoke('line_1',BUFFER,SIZE,fp)==BUFFER,'first fgets did not return buffer')
        leaf['buffer_after_line_1']=bytes(u.mem_read(BUFFER,SIZE)).hex();snapshot('after_line_1')
        require(leaf['buffer_after_line_1']==(b'\n\0'+b'\xa5'*(SIZE-2)).hex(),'first line is not exact LF/NUL')
        invoke('trim_1',BUFFER,SIZE) # Original helper does not promise an r0 return value.
        leaf['buffer_after_trim']=bytes(u.mem_read(BUFFER,SIZE)).hex()
        require(invoke('line_2',BUFFER,SIZE,fp)==0,'second fgets did not return NULL')
        leaf['buffer_after_line_2']=bytes(u.mem_read(BUFFER,SIZE)).hex();snapshot('after_line_2')
        eof=invoke('final_EOF',fp);error=invoke('final_error',fp)
        leaf['real_IO_error_observed']=bool(error&0x200)
        require(eof==16 and error==0,'NULL is not verified clean native EOF')
    except BaseException as error:
        leaf['failure']=dict(type=type(error).__name__,message=str(error))
    finally:
        if fp is not None:
            if safe and not state.get('error') and not state.get('invalid'):
                leaf['close_attempted']=True
                try:leaf['closed']=invoke('close',fp)==0
                except BaseException as error:
                    leaf['close_error']=dict(type=type(error).__name__,message=str(error))
            else:leaf['unsafe_to_resume']=True
        leaf['observed_entries']={k:v-hit_before.get(k,0) for k,v in state['leaf_entry_hits'].items()if v-hit_before.get(k,0)}
        leaf['forbidden_hits']=dict(state['leaf_forbidden_hits'])
    try:leaf['validation']=validate_leaf(state,raw);leaf['passed']=True
    except BaseException as error:
        leaf['validation_error']=dict(type=type(error).__name__,message=str(error))
    return leaf
