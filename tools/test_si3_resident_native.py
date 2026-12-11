#!/usr/bin/env python3
"""Compiled ARM mailbox/allocator/lock checks; all lower media is denied.

Each isolated case has one serialized CPU. These checks do not initialize
REL, execute a physical backend, or boot OS6.4.
"""
from pathlib import Path
import argparse,gc,json,struct,sys,traceback
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from verify_si3_resident import ResidentMachine,MAGIC,EPOCH,REQUEST,BUFFER,pin

class NoMedia:
    sectors=32768
    def read(self,*args):raise AssertionError('unexpected lower READ')
    def write(self,*args):raise AssertionError('unexpected lower WRITE')
    def sync(self,*args):raise AssertionError('unexpected lower SYNC')

def put(m,address,*words):m.u.mem_write(address,struct.pack('<'+'I'*len(words),*words))
def request(m,where=REQUEST,magic=MAGIC,version=1,op=1,epoch=EPOCH,
            lba=0,count=1,payload=BUFFER,sequence=1):
    put(m,where,magic,version,op,epoch,lba,count,payload,sequence,0xdddddddd,0xcccccccc)
def rejected(m,expected=-1):
    before=len(m.transport);m.call('pnr_service_entry',REQUEST,expected=expected)
    assert struct.unpack('<iI',m.u.mem_read(REQUEST+32,8))==(expected,0)
    assert len(m.transport)==before

def allocator_coalesce(m):
    from elftools.elf.elffile import ELFFile
    import io
    elf=ELFFile(io.BytesIO(Path(m.build['elf']['path']).read_bytes()))
    size=next(s['st_size']for s in elf.get_section_by_name('.symtab').iter_symbols()if s.name=='heap')
    assert size in(764*1024,768*1024)
    m.call('pnr_runtime_reset')
    m.call('pnr_allocate',0,expected=0);m.call('pnr_allocate',0xffffffff,expected=0)
    whole=m.call('pnr_allocate',size-16,expected=None);assert whole and whole%16==0
    m.call('pnr_allocate',1,expected=0);m.call('pnr_free',whole,expected=None)
    pointers=[m.call('pnr_allocate',n,expected=None) for n in (1,63,128,31)]
    assert all(p and p%16==0 for p in pointers) and len(set(pointers))==4
    assert m.stats()['heap_live']==16+64+128+32
    for i in (1,3,2,0):m.call('pnr_free',pointers[i],expected=None)
    s=m.stats();assert s['heap_live']==0 and s['heap_blocks']==1 and s['fault']==0
    m.call('pnr_runtime_reset')

def double_free(m):
    m.call('pnr_runtime_reset');p=m.call('pnr_allocate',64,expected=None)
    m.call('pnr_free',p,expected=None);m.call('pnr_free',p,expected=None)
    assert m.stats()['fault']==1
    m.call('pnr_allocate',16,expected=0);m.call('pnr_runtime_reset',expected=-3)

def forged_header(m):
    m.call('pnr_runtime_reset');p=m.call('pnr_allocate',256,expected=None)
    put(m,p+32,0x314b4c42,32,1,0xffffffff);before=m.stats()['heap_live']
    m.call('pnr_free',p+48,expected=None)
    assert m.stats()['fault']==1 and m.stats()['heap_live']==before
    m.call('pnr_runtime_reset',expected=-3)

def corrupt_successor(m):
    m.call('pnr_runtime_reset');p=m.call('pnr_allocate',64,expected=None)
    put(m,p+64+12,0xffffffff);m.call('pnr_free',p,expected=None)
    assert m.stats()['fault']==1 and m.stats()['heap_live']==64

def locks_bound(m):
    m.call('pnr_runtime_reset')
    for i in range(128):m.call('pnr_lock_create',0x110f0000+4*i,0,1)
    assert m.stats()['locks_live']==128
    m.call('pnr_runtime_reset',expected=-3)
    m.call('pnr_lock_create',0x110f1000,0,1,expected=-2)
    assert m.stats()['fault']==2 and m.stats()['locks_live']==128

def lock_lifecycle(m):
    key=0x110f0000;m.call('pnr_runtime_reset');m.call('pnr_lock_create',key,0,1)
    m.call('pnr_lock_acquire',key);m.call('pnr_runtime_reset',expected=-3)
    m.call('pnr_lock_release',key);m.call('pnr_lock_destroy',key)
    assert m.stats()['locks_live']==0 and m.stats()['fault']==0
    m.call('pnr_runtime_reset')

def recursive_lock(m):
    m.call('pnr_runtime_reset');m.call('pnr_lock_create',0x110f0000,0,1)
    m.call('pnr_lock_acquire',0x110f0000)
    m.call('pnr_lock_acquire',0x110f0000,expected=-2)
    assert m.stats()['fault']==2;m.call('pnr_runtime_reset',expected=-3)

def counting_semaphore(m):
    key=0x110f0000;m.call('pnr_runtime_reset');m.call('pnr_lock_create',key,0,3)
    for _ in range(3):m.call('pnr_lock_acquire',key)
    for _ in range(3):m.call('pnr_lock_release',key)
    m.call('pnr_lock_destroy',key)
    m.call('pnr_lock_create',key,0,0);m.call('pnr_lock_release',key)
    m.call('pnr_lock_acquire',key);m.call('pnr_lock_release',key)
    m.call('pnr_lock_destroy',key)
    assert m.stats()['locks_live']==0 and m.stats()['fault']==0

def counting_exhaustion(m):
    key=0x110f0000;m.call('pnr_runtime_reset');m.call('pnr_lock_create',key,0,3)
    for _ in range(3):m.call('pnr_lock_acquire',key)
    m.call('pnr_lock_acquire',key,expected=-2)
    assert m.stats()['fault']==2

def counting_overrelease(m):
    key=0x110f0000;m.call('pnr_runtime_reset');m.call('pnr_lock_create',key,0,3)
    m.call('pnr_lock_release',key,expected=-2)
    assert m.stats()['fault']==2

def counting_bound(m):
    m.call('pnr_runtime_reset');m.call('pnr_lock_create',0x110f0000,0,129,expected=-2)
    assert m.stats()['fault']==2 and m.stats()['locks_live']==0

def gateway_pointer_guard(m):
    sentinel=bytes((i*37+11)&255 for i in range(0x4000));m.u.mem_write(0x11538000,sentinel)
    for pointer in (0,0x11000000,0x11538000,REQUEST-4,REQUEST+4,0x1153bfe0,0xffffffff):
        m.call('pnr_service_entry',pointer,expected=-1)
        assert bytes(m.u.mem_read(0x11538000,0x4000))==sentinel

def request_guards(m):
    changes=[{'magic':0},{'version':2},{'epoch':EPOCH+1},{'sequence':0},
        {'count':0},{'count':5},{'count':0xffffffff},{'lba':15555},
        {'lba':15554,'count':2},{'payload':0x11538000},{'payload':BUFFER+4},
        {'payload':REQUEST},{'op':3,'count':0,'payload':BUFFER},
        {'op':5,'count':0,'payload':BUFFER},{'op':7,'count':0,'payload':0}]
    for change in changes:request(m,**change);rejected(m)
    assert m.stats()['fault']==0

def sequences(m):
    # STATUS in COLD returns STATE, consumes the sequence, and never calls REL.
    request(m,op=6,count=0,payload=0,sequence=1);rejected(m,-3)
    request(m,op=6,count=0,payload=0,sequence=1);rejected(m,-1)
    request(m,op=6,count=0,payload=0,sequence=0xffffffff);rejected(m,-3)
    request(m,op=6,count=0,payload=0,sequence=0);rejected(m,-1)
    assert m.stats()['last_sequence']==0xffffffff

def relocated_configuration(m):
    new_request,new_payload=0x1153b200,0x11538400
    put(m,m.symbols['pnr_configuration']+48,new_request,new_payload)
    m.u.mem_write(REQUEST,bytes([0xa7])*40);original=bytes(m.u.mem_read(REQUEST,40))
    m.call('pnr_service_entry',REQUEST,expected=-1)
    assert bytes(m.u.mem_read(REQUEST,40))==original
    request(m,where=new_request,op=6,count=0,payload=0)
    m.call('pnr_service_entry',new_request,expected=-3)
    assert struct.unpack('<iI',m.u.mem_read(new_request+32,8))==(-3,0)
    assert bytes(m.u.mem_read(REQUEST,40))==original

def invalid_configuration(m):
    put(m,m.symbols['pnr_configuration']+48,BUFFER,BUFFER)
    sentinel=bytes([0x61])*0x4000;m.u.mem_write(0x11538000,sentinel)
    m.call('pnr_service_entry',BUFFER,expected=-1)
    assert bytes(m.u.mem_read(0x11538000,0x4000))==sentinel

CASES=[allocator_coalesce,double_free,forged_header,corrupt_successor,
       locks_bound,lock_lifecycle,recursive_lock,counting_semaphore,counting_exhaustion,
       counting_overrelease,counting_bound,gateway_pointer_guard,
       request_guards,sequences,relocated_configuration,invalid_configuration]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--historical-root',type=Path)
    args=parser.parse_args()
    if args.historical_root:sys.path.insert(0,str(args.historical_root/'recovery/review-python-deps'))
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    build=json.loads(args.build.read_text());assert build['schema']=='phoe-si3-resident-build/2'
    assert build['configuration_layout']==dict(schema='phoe-si3-resident-config/2',bytes=56,
        request_ptr_offset=48,payload_ptr_offset=52,request_bytes=40,payload_bytes=8192)
    for row in build['source_files']:assert pin(Path(row['path']))['sha256']==row['sha256'],row['path']
    reports=[]
    for case in CASES:
        m=ResidentMachine(build,NoMedia());row=dict(name=case.__name__,passed=False)
        try:
            case(m);assert not m.transport and not m.entries;row['passed']=True
        except BaseException as error:row.update(error=repr(error),traceback=traceback.format_exc())
        row['machine']=m.report();reports.append(row);del m;gc.collect()
    report=dict(schema='phoe-si34-resident-native-unit-tests/1',passed=all(r['passed'] for r in reports),
        build=pin(args.build),elf=build['elf'],sources=[pin(Path(__file__)),pin(ROOT/'tools/verify_si3_resident.py')],
        cases=reports,hardware=False,REL_initialized=False,physical_backend=False,
        scope='Compiled ARM allocator/locks/mailbox checks; one CPU per isolated case; all lower media denied')
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(passed=report['passed'],cases=[dict(name=r['name'],passed=r['passed'],error=r.get('error')) for r in reports])))
    if not report['passed']:raise SystemExit(1)
if __name__=='__main__':main()
