#!/usr/bin/env python3
"""Bounded, read-only review of this profile's own PN0306 cold/sleep/wake pairs.

PN0106/PN0206 readers and their admission remain unchanged. This observer does
not run a guest, normalize snapshots, change registers, or infer physical power.
"""
import argparse,gzip,hashlib,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from si34_usb_cable_profile import pin
MISC=('memctl_cx','gpio','timer','fastboot','watchdog','rtc','pmu','timer_cx','hdq1w','led','adc')
def digest(b):return hashlib.sha256(b).hexdigest()
def cpu_status(cpu):
    # Exact x86_64 arm_state layout in this build: low28 at64; four
    # independent uint8 NZCV fields at68..71. get_cpsr() combines all five.
    assert len(cpu)==204
    low=struct.unpack_from('<I',cpu,64)[0];flags=cpu[68:72]
    assert low<1<<28 and all(value in (0,1)for value in flags)
    full=low
    for value,bit in zip(flags,(31,30,29,28)):full|=value<<bit
    return low,full

def cpu_matches_metadata(observed,metadata):
    assert type(metadata['pc'])is int and type(metadata['cpsr'])is int
    assert observed['PC']==metadata['pc'] and observed['CPSR']==metadata['cpsr']

def validate_nand_extension(ext):
    assert len(ext)==4 and ext[:2]==(0x31434e50,1) and ext[2]<=5 and ext[3]==0
    return ext[2]

def observe(path,sizes):
    before=pin(path)
    with gzip.open(path,'rb') as f:
        def read(n):
            assert 0<=n<=65536
            b=f.read(n);assert len(b)==n;return b
        def skip(n):
            while n:k=min(n,65536);read(k);n-=k
        def hash_region(n):
            h=hashlib.sha256()
            while n:k=min(n,65536);h.update(read(k));n-=k
            return h.hexdigest()
        h=read(1032);assert struct.unpack_from('<II',h)==(0xcafebee0,0x504e0306)
        assert struct.unpack('<8I',read(32))==(0x44494e50,1,32,2,0x10000101,2,0x8c001cc4,0)
        n=read(4232);assert struct.unpack_from('<BBHB3xI',n)==(0xec,0xa1,2112,6,65536)
        dirty=n[49:49+2048];assert all(v in (0,1)for v in dirty)and not any(dirty[1024:])
        remaining=validate_nand_extension(struct.unpack('<4I',read(16)))
        skip(sum(dirty)*0x21000);cpu=read(204);events=struct.unpack('<I',read(4))[0]
        assert struct.unpack('<I',read(4))[0]==32<<20
        memory=f.tell();skip(0x80000);ram=hash_region(32<<20);sram=hash_region(0x20000)
        f.seek(memory+(65<<20));misc={name:read(sizes[name])for name in MISC}
        tail=b''
        while True:
            b=f.read(65536)
            if not b:break
            assert f.tell()<128<<20;tail=(tail+b)[-128:]
        assert len(tail)==128
        assert struct.unpack_from('<4I',tail)==(0x414d4443,1,64,0)
        dma=struct.unpack_from('<16I',tail,16);assert dma[0]==1
        assert struct.unpack_from('<4I',tail,80)==(0x504c5343,1,32,0)
        sleep=dict(zip(('known','armed','wake_pending','reason','command','entries','wakes','masked_on'),struct.unpack_from('<8I',tail,96)))
        assert sleep['known']==1 and sleep['armed']in (0,1)and sleep['wake_pending']in (0,1)
        words=struct.unpack('<51I',cpu)
        low,full=cpu_status(cpu)
        result=dict(snapshot=before,decompressed_bytes=f.tell(),PC=words[15],CPSR=full,CPSR_low28=low,
            control=words[18],cpu_events=events,NAND_address_remaining=remaining,CPU_SHA256=digest(cpu),RAM_SHA256=ram,SRAM_SHA256=sram,
            DMC_status=struct.unpack_from('<I',misc['memctl_cx'])[0],
            pmu_words=list(struct.unpack('<6I',misc['pmu'])),
            misc_SHA256={k:digest(v)for k,v in misc.items()},DMA_words=list(dma),sleep=sleep)
    assert before==pin(path);return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--cold',type=Path,required=True);p.add_argument('--cycle',type=Path,action='append',required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    build=json.loads(a.build.read_text());binary=Path(build['binary']['path']);assert pin(binary)==build['binary']
    assert build['snapshot_version']==0x504e0306
    for row in build['compiled_inputs']:assert pin(row['path'])=={k:row[k]for k in ('path','bytes','sha256')}
    with binary.open('rb')as f:
        syms=ELFFile(f).get_section_by_name('.symtab');sizes={n:syms.get_symbol_by_name(n)[0]['st_size']for n in MISC}
        assert syms.get_symbol_by_name('pn_cm_dma')[0]['st_size']==64
        assert syms.get_symbol_by_name('pn_cm_sleep')[0]['st_size']==32
    assert list(sizes.values())==[12,48,102,4096,12,8,24,72,1,20,120]
    reports=[]
    for folder in [a.cold,*a.cycle]:
        r=json.loads((folder/'RESULT.json').read_text());assert r['clean']and r['inputs']['binary']==build['binary']
        assert r['inputs_unchanged']and r['media_unchanged_during_guest']and r['NAND_audit_complete']
        assert r['mutation_intents']==r['commits']
        for row in r['paired_state'].values():assert pin(row['path'])==row
        end=observe(folder/'final.snp',sizes);summ=r['summary'];cpu_matches_metadata(end,summ)
        samples=[]
        for f in sorted((folder/'samples').glob('*.snp')):
            s=observe(f,sizes);meta=json.loads(f.with_suffix('.json').read_text())
            s['metadata']=pin(f.with_suffix('.json'));s['instructions']=meta['instructions'];s['lcd_control']=meta['lcd_control']
            cpu_matches_metadata(s,meta);samples.append(s)
        item=dict(directory=str(folder),receipt=pin(folder/'RESULT.json'),endpoint=end,samples=samples,
            instructions=summ['instructions'],NAND_commits=r['commits'],profile=summ['cm_power_functional'])
        if folder!=a.cold:
            mmio=[];power=[]
            for line in (folder/'trace.jsonl').open():
                x=json.loads(line)
                if x.get('kind')=='mmio':mmio.append(x)
                elif x.get('kind')=='cm-low-power':power.append(x)
            assert len(mmio)==summ['mmio_accesses']
            relevant=[];previous={};omitted=0
            for x in mmio:
                if x['address']not in (0x8fff0000,0x8fff0004,0x900b0004,0x900b0008,0x900b000c,0x900b0014,0x900b0018,0x900b0020,0xc0000018):continue
                key=(x['address'],x['write'])
                if previous.get(key)==x['value']:omitted+=1;continue
                relevant.append(x);previous[key]=x['value']
            assert [x['event']for x in power]==['enter','ON-wake']
            asleep=[s for s in samples if s['sleep']['armed']]
            assert len(asleep)>=2
            for k in ('RAM_SHA256','SRAM_SHA256','CPU_SHA256','PC','instructions'):
                assert len({s[k]for s in asleep})==1,(k,asleep)
            assert all(s['DMC_status']==3 and s['cpu_events']&16 and s['lcd_control']==0x12c for s in asleep)
            assert end['DMC_status']==1 and not end['sleep']['armed']and not end['sleep']['wake_pending']
            assert summ['power_state']['lcd_control']==0x92d
            assert summ['machine_resets']==0 and summ['scheduler_resets']==0
            assert power[-1]['reason']==0x2000
            item.update(trace=pin(folder/'trace.jsonl'),complete_MMIO=len(mmio),power_events=power,
                power_MMIO_value_changes=relevant,omitted_repeated_same_value_MMIO=omitted,sleep_RAM_SRAM_CPU_frozen=True,ordinary_events=json.loads((folder/'PLAN.json').read_text())['ordinary_key_events'],
                console=pin(folder/'console.log'),native_fastboot_banner='Fastboot resuming' in (folder/'console.log').read_text(errors='replace'))
            assert item['native_fastboot_banner']
        reports.append(item)
    result=dict(schema='si34-cm-power-functional-review/3',passed=True,reader=pin(__file__),build=pin(a.build),
        CPU_interpretation='full CPSR recomputed from low28 and four NZCV bytes; both final and sample metadata compared',
        NAND_remaining_max=5,historical_reports_rewritten=False,
        ELF_sizes=sizes,runs=reports,physical_execution=False,physical_timing_or_chip_identity_proven=False,
        ON_wake_bit13_inferred=True,CPU_only_reset_changed=False,guest_RAM_or_register_writes_by_reviewer=False,
        unsupported=['RTC/USB deep wake','DMA IRQ/peripheral/LLI/endian/PID','physical gate bus response','clock/DDR timing and cache coherency'])
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(passed=True,runs=len(reports),output=str(a.output))))
if __name__=='__main__':main()
