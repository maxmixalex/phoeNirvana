#!/usr/bin/env python3
"""Original-C host controls and bounded existing-SNP inspection, never a guest.

The test replaces native APIs with declared stubs. Its file persistence and
interruptions are not evidence of actual LOGFS format or crash recovery.
"""
import argparse,hashlib,json,struct,subprocess
from pathlib import Path
from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
from si34_reset_run import pin
from validate_si34_usb_cable_model import check,exact
from verify_si2_runtime_state import Snapshot

SOURCE_SHA='bfd719a86ff55a7b22cb0fa12dea6b05855a00a398358b9b47a82c1b2ec729d0'
RAW_SHA='84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
RUNTIME_SHA='f6b160eccc54819584afa59ce5b60dc6e232b50198d1d00d6f5d1589f34a3d57'
PRIOR_SHA='2676b7f152e208b805845610f235697d80bdc4c051d22c7dbcdbb97b64efc2cf'
RUN_SHA='b08de6ebe2591af72bc649162da5d630452c03c47879f5fe0bb7b42bd1f5f216'
BASE=0x10000000


class BoundedCommon:
    def __init__(self,path):
        self.snapshot=Snapshot(path,dict(nand=4232,arm=204,cpu_events=4));self.pages={};self.walks={}
    def physical(self,address,n):
        s=self.snapshot
        if BASE<=address and address+n<=BASE+0x2000000:offset=s.ram_offset+address-BASE
        elif 0xa4000000<=address and address+n<=0xa4020000:
            offset=s.memory_offset+0x80000+0x2000000+address-0xa4000000
        else:raise ValueError('unmapped physical observation: '+hex(address))
        check(0<n<=4096 and (offset&4095)+n<=4096,'bounded physical read')
        page=offset&~4095
        if page not in self.pages:
            check(len(self.pages)<128,'bounded cache exceeded');s.f.seek(page);self.pages[page]=s.exact(4096)
        return self.pages[page][offset-page:offset-page+n]
    def p32(self,a):return struct.unpack('<I',self.physical(a,4))[0]
    def pa(self,a):
        l1_addr=0xa4004000+4*(a>>20);d=self.p32(l1_addr)
        row=dict(va_page=a&~4095,l1_address=l1_addr,l1=d)
        if d&3==2:pa=(d&0xfff00000)|(a&0xfffff)
        else:
            check(d&3==1,'unknown common first-level mapping')
            l2_addr=(d&0xfffffc00)+4*((a>>12)&255);q=self.p32(l2_addr);check(q&3 in (1,2,3),'unknown common second-level mapping')
            row.update(l2_address=l2_addr,l2=q)
            pa=(q&0xffff0000)|(a&65535)if q&3==1 else(q&0xfffff000)|(a&4095)
        row['physical_page']=pa&~4095;self.walks[a&~4095]=row;return pa
    def read(self,a,n):
        check(0<n<=4096,'bounded virtual read');out=bytearray()
        while n:
            take=min(n,4096-(a&4095));out.extend(self.physical(self.pa(a),take));a+=take;n-=take
        return bytes(out)
    def u32(self,a):return struct.unpack('<I',self.read(a,4))[0]


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--workspace',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True);args=ap.parse_args()
    w=args.workspace.resolve();out=args.output.resolve();check(not out.exists(),'fresh output required');out.mkdir(parents=True)
    repo=Path(__file__).resolve().parents[1]
    source=w/'recovery/log-backend-source-r1/boot/src/legacy_logfile.c'
    prior=w/'recovery/log-backend-source-r1/RESULT.json'
    rawpath=w/'recovery/inputs/history-entry/history/inputs/CM24.raw'
    runtimepath=w/'builds/integrated-standard-r6/runtime/runtime.model.bin'
    runpath=w/'runs/integrated-standard-r6/installed-standard-boot-r2/segment/RESULT.json'
    specs=[(source,SOURCE_SHA),(prior,PRIOR_SHA),(rawpath,RAW_SHA),(runtimepath,RUNTIME_SHA),(runpath,RUN_SHA)]
    for p,h in specs:check(pin(p)['sha256']==h,'input differs: '+str(p))
    original=source.read_text();anchor='#define FN(address,type) ((type)(uintptr_t)(address))'
    check(original.count(anchor)==1,'original FN seam differs')
    host=out/'legacy_logfile_host.inc';host.write_text(original.replace(anchor,'#define FN(address,type) ((type)lookup(address))'))
    fixture=repo/'tests/cm_log_init_original.c';binary=out/'original-adapter-test'
    cmd=['cc','-std=c11','-O1','-g','-Wall','-Wextra','-Werror','-fsanitize=undefined',
        '-fno-sanitize-recover=all','-I',str(out),str(fixture),'-o',str(binary)]
    compiled=subprocess.run(cmd,capture_output=True,text=True,timeout=60)
    (out/'COMPILE.txt').write_text(compiled.stdout+compiled.stderr)
    check(compiled.returncode==0,'C compile failed; retained COMPILE.txt')
    executed=subprocess.run([str(binary)],capture_output=True,text=True,timeout=30)
    (out/'CASES.jsonl').write_text(executed.stdout);(out/'STDERR.txt').write_text(executed.stderr)
    check(executed.returncode==0 and not executed.stderr,'original C controls failed')
    cases=[json.loads(x)for x in executed.stdout.splitlines()];check(cases[-1]['cases']==len(cases)-1==27,'case count differs')
    check(all(r['passed']for r in cases[:-1]),'case failure')
    raw=rawpath.read_bytes();runtime=runtimepath.read_bytes();old=json.loads(prior.read_text());run=json.loads(runpath.read_text())
    snapshot=run['paired_state']['snapshot'];exact(snapshot);memory=BoundedCommon(Path(snapshot['path']))
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
    def word(a):return struct.unpack_from('<I',raw,a-BASE)[0]
    def code(name,lo,hi,patches=None):
        before=raw[lo-BASE:hi-BASE];current=runtime[lo-BASE:hi-BASE];expected=bytearray(before)
        for a,oldword,newword in patches or []:
            check(word(a)==oldword,'original instruction differs');struct.pack_into('<I',expected,a-lo,newword)
        check(current==expected and memory.read(lo,hi-lo)==current,'runtime/snapshot code differs: '+name)
        return dict(name=name,start=lo,end=hi,original_hex=before.hex(),runtime_hex=current.hex(),
            original_sha256=hashlib.sha256(before).hexdigest(),runtime_sha256=hashlib.sha256(current).hexdigest(),
            actual_snapshot_equal=True,patches=patches or [],
            aligned_word_decodes=[dict(pc=a,hex=current[a-lo:a-lo+4].hex(),decode=[i.mnemonic+' '+i.op_str for i in md.disasm(current[a-lo:a-lo+4],a)])for a in range(lo,hi,4)])
    adapter=[]
    for f in old['functions']:
        lo=int(f['current_address'],16);hi=lo+f['bytes'];patches=[]
        check(hashlib.sha256(raw[lo-BASE:hi-BASE]).hexdigest()==f['current']['sha256'],'old source attribution differs')
        if f['function']=='erase_blocks':patches=[(0x114fa18c,0xe3540000,0xea000000|((0x116d4000-(0x114fa18c+8))>>2))]
        adapter.append(code(f['function'],lo,hi,patches))
    check(word(0x1049a5c0)==word(0x10497720)==0x114cc288,'registry literals differ')
    registry=[]
    for i in range(10):
        a=0x114cc288+i*0x88;b=memory.read(a,0x88)
        if struct.unpack_from('<I',b,8)[0]&1:
            registry.append(dict(address=a,name=b[:8].split(b'\0')[0].decode(),raw_hex=b.hex(),
                flags=struct.unpack_from('<I',b,8)[0],init=struct.unpack_from('<I',b,0x14)[0],
                mount=struct.unpack_from('<I',b,0x18)[0],format=struct.unpack_from('<I',b,0x68)[0]))
    log=next(x for x in registry if x['name']=='LOGFS')
    check((log['mount'],log['format'])==(0x10080320,0x1007e49c),'actual LOGFS callbacks differ')
    ranges=[('generic-device-create-and-open',0x10495c2c,0x10495ea0),
        ('generic-format-dispatch',0x104973fc,0x10497738),('generic-mount-dispatch',0x1049a088,0x1049a600),
        ('native-LOGFS-format',0x1007e49c,0x1007e4f8),('native-LOGFS-mount',0x10080320,0x10080514),
        ('LFTL-register',0x1008053c,0x100805c8),('LFTL-open',0x10081344,0x10081448),
        ('LFTL-control',0x10081174,0x100812f8),('LFTL-rescan',0x10080fec,0x10081174),
        ('LFTL-one-block-erase',0x10080600,0x10080670),('LOGFS-mount-scan',0x1007ef7c,0x1007f11c),
        ('LOGFS-mount-record-processing',0x1007fc64,0x1007fd04),
        ('LFTL-first-page-classifier',0x10080f50,0x10080fec),
        ('LFTL-control16-delete',0x10080820,0x10080880),
        ('LFTL-control17-read',0x10080d28,0x10080dcc),
        ('LOGFS-record-cleanup',0x1007e550,0x1007e5d4),
        ('LOGFS-record-page-delete',0x1007e4f8,0x1007e550)]
    native=[code(n,a,b)for n,a,b in ranges]
    ops=struct.unpack_from('<5I',raw,0x1130c928-BASE)
    check(ops==(0x10081344,0x100812f8,0x10080e90,0x10081174,0x100805c8),'LFTL static operations differ')
    check(memory.read(0x1130c928,20)==raw[0x1130c928-BASE:0x1130c928-BASE+20],'LFTL actual operations differ')
    control_targets=list(struct.unpack_from('<8I',raw,0x100811fc-BASE))
    rescan_targets=list(struct.unpack_from('<6I',raw,0x100810c4-BASE))
    check(control_targets==[0x100812a8,0x100812cc,0x10081260,0x1008124c,0x100812cc,0x1008123c,0x1008122c,0x1008121c],'control jump table differs')
    check(rescan_targets==[0x10081134,0x100810dc,0x100810dc,0x10081158,0x100810f4,0x100810dc],'rescan jump table differs')
    check([word(a)for a in (0x10080fdc,0x10080fe0,0x10080fe4)]==[0x103,0x101,0x105],'classifier literals differ')
    check(raw[0x10b010d4-BASE:0x10b010d4-BASE+8]==memory.read(0x10b010d4,8)==b'LOGGING\0','actual classifier magic differs')
    logger=dict(backing=memory.u32(0x114fb63c),prepared=memory.u32(0x114fb640),created=memory.u32(0x114fb644))
    check(logger['prepared']==logger['created']==1,'expected actual in-progress r6 endpoint')
    pagewalks=list(memory.walks.values());cache_bytes=sum(map(len,memory.pages.values()));memory.snapshot.finish()
    for p,h in specs:check(pin(p)['sha256']==h,'input changed during observation')
    exact(snapshot)
    result=dict(schema='cm-log-init-consistency-investigation/1',tool=pin(__file__),fixture=pin(fixture),
        input_pins=[pin(p)for p,_ in specs],actual_snapshot=snapshot,
        source_test=dict(original_sha256=SOURCE_SHA,only_replacement=dict(before=anchor,after='#define FN(address,type) ((type)lookup(address))'),
            transformed=pin(host),compile_argv=cmd,compile_log=pin(out/'COMPILE.txt'),binary=pin(binary),
            cases=27,case_log=pin(out/'CASES.jsonl'),stderr=pin(out/'STDERR.txt'),
            original_C_executed=True,native_APIs_are_stubs=True,native_LOGFS_executed=False,
            file_bytes_immediately_persist_in_fixture=True,model_or_physical_reset_simulated=False),
        adapter=adapter,native=native,actual_registry=registry,LFTL_static_operations=list(ops),actual_logger=logger,
        LFTL_control_jump_table=dict(address=0x100811fc,commands=list(range(0xa,0x12)),targets=control_targets),
        LFTL_rescan_jump_table=dict(address=0x100810c4,statuses=list(range(0x100,0x106)),targets=rescan_targets),
        classifier=dict(first_word_FFFFFFFF_status=0x103,other_first_word_above_FF_status=0x101,
            read_error_or_header_string_mismatch_status=0x105,small_id_plus_LOGGING_string_status=0x100,
            classification_covers_first_page_header_not_complete_user_log_integrity=True,
            actual_interrupted_media_classification_not_executed=True),
        pagewalks=pagewalks,max_retained_snapshot_cache_bytes=cache_bytes,
        findings=['created/prepared are volatile; length is the only adapter content check before device registration.',
            'C skips explicit formatter after retained full-length file outcomes. Host cases do not establish native mount failure or recoverability.',
            'Actual LOGFS format delegates geometry and control0x0c, not a proven durable completion marker.',
            'LFTL open invokes rescan, with a conditional single-block raw erase for statuses101/102/105. Registration/mount is not read-only by construction.',
            'FFFFFFFF first header word is a distinct103 free-state path; blank full-length media cannot be declared an invalid LOGFS solely because explicit format is skipped.',
            'No safe automatically destructive recovery decision is established for an existing user log.'],
        production_fix_implemented=False,complete_native_recovery_closure_proven=False,
        guest_executed=False,new_NAND_created=False,new_RAM_file=False,original_inputs_written=False,whole_system_qualified=False)
    (out/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(pin(out/'RESULT.json')))


if __name__=='__main__':main()
