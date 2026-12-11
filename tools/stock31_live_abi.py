#!/usr/bin/env python3
"""Derive CX ordinary-task admission from exact originals and a stopped CX pair.

Full normalized function windows and unique instruction windows are independent
of address deltas. The snapshot supplies observed MMU/object state, not a live
ownership token. Generated code must validate again inside its ordinary task.
"""
import hashlib
import json
from pathlib import Path
import struct
import sys

from stock31_abi import extract
from stock31_physical_abi import recover, normalize
from verify_cx64_ordinary_sdk import read_memory
from verify_cx64_original_baseline import pin, require

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools/si34_launcher_handoff'))
from collect_static_closure import RANGES as CM_RANGES

# Each PC is an actual CM original PC-relative load; its surrounding 96 bytes
# must have one exact normalized match in each complete original image.
GLOBAL_LOADS={
    'CURRENT':0x100a64e4,'EXECUTE':0x10271e08,'PROTECT':0x100583a0,
    'DRIVERS':0x1036b27c,'MOUNTS':0x1036c61c,'LOCKS':0x1036d844,
    'FILES':0x1036dd24,'TABLE_SLOT':0x10394ea0,'LIST_MUTEX':0x103b2568,
    'SERIAL_MUTEX':0x103b2594,'DRIVE_HEAD':0x103b2798,'SPECIAL_DRIVE':0x103b290c,
}
CM_GLOBALS=dict(CURRENT=0x10b89b34,EXECUTE=0x10b89b3c,PROTECT=0x10b8a02c,
    DRIVERS=0x10bbe2b4,MOUNTS=0x10bbe804,LOCKS=0x10bbe994,FILES=0x10bbead8,
    TABLE_SLOT=0x10b22dc4,LIST_MUTEX=0x10b22ec8,SERIAL_MUTEX=0x10b22ecc,
    DRIVE_HEAD=0x10b22ed0,SPECIAL_DRIVE=0x10b22ed4)


def matches(data,shape):
    hits=[];at=data.find(shape)
    while at>=0:
        if at%4==0:hits.append(0x10000000+at)
        at=data.find(shape,at+1)
    return hits


def derive(cm,cx,parent):
    physical=recover(cm,cx)['cx'];rel=extract(cx,'cx')
    originals=[Path(p).read_bytes()for p in(cm,cx)];norm=[normalize(b)for b in originals]
    def word(index,a):
        require(0x10000000<=a<=0x10000000+len(originals[index])-4 and a%4==0,'original read bounds')
        return struct.unpack_from('<I',originals[index],a-0x10000000)[0]
    def load(index,pc):
        ins=word(index,pc);require(ins&0x0f7f0000==0x051f0000,'not an ARM PC-relative word load')
        at=pc+8+((ins&4095)if ins&0x800000 else -(ins&4095))
        return dict(instruction=pc,instruction_word=ins,literal=at,value=word(index,at))
    globals_={}
    for name,pc in GLOBAL_LOADS.items():
        lo=pc-16;shape=norm[0][lo-0x10000000:lo-0x10000000+96]
        require(matches(norm[0],shape)==[lo],'ambiguous CM global code: '+name)
        hits=matches(norm[1],shape);require(len(hits)==1,'ambiguous CX global code: '+name)
        old=load(0,pc);new=load(1,hits[0]+16)
        require(old['value']==CM_GLOBALS[name],'wrong CM original global: '+name)
        globals_[name]=dict(cm=old,cx=new,normalized_window_bytes=96,unique_in_both_full_images=True)
    ranges=dict(CM_RANGES);ranges['VFS_mount']=(0x1036c4ac,0x1036cbc4)
    ranges.pop('poweroff_directory_builder_only');ranges.pop('sleep_then_off_task_terminate_only')
    ranges.update(native_IRQ_control=(0x102dd578,0x102dd59c),
        native_task_stack_check=(0x102dd758,0x102dd7e0),
        native_protect_unprotect=(0x102dd990,0x102dda58),
        REL_drive_detach=(0x103b2714,0x103b2768),
        REL_drive_list_remove=(0x103b2d18,0x103b2e0c))
    code=[];bindings={}
    for name,(lo,hi)in sorted(ranges.items()):
        shape=norm[0][lo-0x10000000:hi-0x10000000];cm_hits=matches(norm[0],shape);cx_hits=matches(norm[1],shape)
        require(lo in cm_hits and len(cm_hits)==len(cx_hits) and cx_hits,'missing/ambiguous code shape: '+name)
        # Identical custom mutex implementations have three actual aliases.
        # Check all aliases in both full images instead of choosing one by delta.
        require(len(cx_hits)==1 or name=='REL_custom_mutex_obtain','unexpected function alias: '+name)
        if len(cx_hits)==1:bindings[name]=cx_hits[0]
        for at in cx_hits:
            data=originals[1][at-0x10000000:at-0x10000000+hi-lo]
            code.append(dict(name=name,address=at,bytes=hi-lo,sha256=hashlib.sha256(data).hexdigest(),
                cm_shape_matches=cm_hits,cx_shape_matches=cx_hits))
    parent=Path(parent).resolve();r=json.loads(parent.read_text())
    require(r['accepted'] and r['clean'] and r['summary']['model']=='cx' and
        r['summary']['product']==0x100 and r['summary']['ram_mib']==64,'wrong ordinary CX parent')
    m=read_memory(parent.parent,r);ttbr=r['summary']['ttbr']
    def w(a):return struct.unpack('<I',m.virtual(a,4))[0]
    require(r['summary']['control']==0x5107f and ttbr==0x10aa8000,'unobserved CX CPU profile')
    end=0x10000000+rel['RAM_bytes'];identity_end=end-0x200000
    for i in range(0x100,identity_end>>20):
        require(w(ttbr+4*i)==(i<<20)|0xc1e,'CX low identity section differs')
    top=[w(ttbr+4*i)for i in range(identity_end>>20,end>>20)]
    require(len(top)==2 and all(x&3==1 for x in top),'CX top coarse sections differ')
    for row in code:
        require(hashlib.sha256(m.virtual(row['address'],row['bytes'])).hexdigest()==row['sha256'],'actual original code differs: '+row['name'])
    fixed={name:row['cx']['value']for name,row in globals_.items()}
    # The original VFS mount already points at its native FX instance. Verify
    # the pointer and original five callbacks; never derive it by CM address delta.
    device=w(fixed['MOUNTS']+8);ops=[physical['entries']['FX_OP'+str(i)]['address']for i in range(5)]
    require(device==physical['entries']['FX_DESCRIPTOR']['address']+44 and
        [w(device+4*i)for i in range(5)]==ops,'actual CX native FX instance differs')
    fixed.update(RAM_BASE=0x10000000,RAM_END=end,IDENTITY_END=identity_end,TTBR=ttbr,DEVICE=device,
        PNL_NATIVE_PREEMPTION=bindings['native_preemption_control'],
        PNL_NATIVE_UNMOUNT=bindings['VFS_unmount'],PNL_NATIVE_MOUNT=bindings['VFS_mount'])
    return dict(schema='cx64-live-task-ABI/1',target='cx',reference_cm=pin(cm),raw=pin(cx),
        parent=pin(parent),snapshot=pin(parent.parent/'final.snp'),globals=globals_,fixed=fixed,
        code_ranges=code,REL_operations=rel['table']['entries'],device_operations=ops,
        actual_MMU=dict(ttbr=ttbr,identity_end=identity_end,top_coarse=top),
        actual_FX_instance=dict(address=device,mount_pointer=fixed['MOUNTS']+8),
        stopped_observation_only=True,ordinary_task_validation_executed=False,
        unmount_or_remount_qualified=False,Launcher_handoff_qualified=False,OS64_runtime_qualified=False)


def header(d):
    require(d['target']=='cx','exact CX only')
    return '\n'.join(['#define PNL_STOCK_SELECTION 0x102f0a10u','#define PNL_CX_EXACT_ABI 1',
        *['#define '+k+' '+hex(v)+'u'for k,v in d['fixed'].items()],
        '#define PNL_REL_OPS {'+','.join(hex(x)+'u'for x in d['REL_operations'])+'}',
        '#define PNL_DEVICE_OPS {'+','.join(hex(x)+'u'for x in d['device_operations'])+'}',''])


def code_header(d,raw):
    data=bytearray();rows=[]
    for row in d['code_ranges']:
        rows.append('{%du,%du,%du}'%(row['address'],row['bytes'],len(data)))
        off=row['address']-0x10000000;data+=raw[off:off+row['bytes']]
    return ('struct pnl_stock_range { uint32_t address,bytes,offset; };\n'+
        'static const unsigned char pnl_stock_bytes[]={'+','.join(hex(x)for x in data)+'};\n'+
        'static const struct pnl_stock_range pnl_stock_ranges[]={'+','.join(rows)+'};\n'+
        '#define PNL_STOCK_RANGE_COUNT %du\n'%len(rows))
