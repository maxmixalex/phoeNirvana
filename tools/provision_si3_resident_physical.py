#!/usr/bin/env python3
"""Create a model-only ordinary container using native original REL writes.

The complete input file is encoded into independent LZ4 blocks before ARM
execution. Two explicit immutable input RAM regions hold the encoded bytes;
the native installer uses one8KiB buffer. No host file/sector/RPC callback runs
during installation. Original NAND input is immutable; only a delta is output.
Protocol1 is an unaccepted prototype with its known descriptor-corruption gap.
"""
from pathlib import Path
import argparse,ctypes,ctypes.util,hashlib,io,json,os,struct,subprocess,time,zlib
ROOT=Path(__file__).resolve().parents[1]
def pin(p):
    b=p.read_bytes();return dict(path=str(p.resolve()),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def main():
    from elftools.elf.elffile import ELFFile
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('build','container','nand','model','compiler','output'):ap.add_argument('--'+name,type=Path,required=True)
    a=ap.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    b=json.loads(a.build.read_text());assert b['physical_backend'] and b['container_format']==3
    assert pin(Path(b['elf']['path']))==b['elf'] and pin(Path(b['profile_image']['path']))==b['profile_image']
    before=pin(a.nand);assert before['sha256']=='0c0f70748af6d8f92c73033093231601301f46a1fed5588e71c070315de5787c'
    source=pin(a.container);data=a.container.read_bytes()
    assert data[:8]==b'PNSTX03\0' and len(data)==31879168
    assert struct.unpack_from('<I',data,48)[0]==1,'do not silently admit unmerged mirror format'
    baseline=ROOT/'evidence/si2-resource-intervention/cm20-single-r1/plan/fixture/baseline-manifest.json'
    assert not any(x['path'].casefold()=='a:\\phoe-os.pnsc' for x in json.loads(baseline.read_text()))
    libname=ctypes.util.find_library('lz4');assert libname
    lib=ctypes.CDLL(libname);compress=lib.LZ4_compress_default
    compress.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_int];compress.restype=ctypes.c_int
    decompress=lib.LZ4_decompress_safe;decompress.argtypes=compress.argtypes;decompress.restype=ctypes.c_int
    encoded=bytearray(32);blocks=0
    for offset in range(0,len(data),8192):
        raw=data[offset:offset+8192];buf=ctypes.create_string_buffer(8240);n=compress(raw,buf,len(raw),len(buf));assert n>0
        if n<len(raw):
            payload=buf.raw[:n];check=ctypes.create_string_buffer(len(raw))
            assert decompress(payload,check,n,len(raw))==len(raw) and check.raw==raw;tag=n
        else:payload=raw;tag=len(raw)|0x80000000
        encoded+=struct.pack('<III',tag,len(raw),zlib.crc32(raw))+payload;blocks+=1
    struct.pack_into('<8I',encoded,0,0x33424c50,1,len(data),blocks,8192,len(encoded),zlib.crc32(data),0)
    assert len(encoded)<=17*1024*1024
    part=4*1024*1024;fixture1=out/'input-part1.bin';fixture2=out/'input-part2.bin'
    fixture1.write_bytes(encoded[:part]);fixture2.write_bytes(encoded[part:])
    assert 0x11100000+fixture2.stat().st_size<=0x11e00000
    sources=[ROOT/'src/resident/physical_install.S',ROOT/'src/resident/physical_install.c',ROOT/'src/resident/physical_probe.ld']
    saved=out/'executed-source';saved.mkdir()
    for f in sources+[Path(__file__)]:
        q=saved/f.relative_to(ROOT);q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(f.read_bytes())
    source_pins=[pin(x) for x in sources+[Path(__file__)]]
    elf_path=out/'install.elf';s=b['symbols']
    cmd=[str(a.compiler),'-mcpu=arm926ej-s','-marm','-O2','-std=c11','-nostdlib','-ffreestanding','-fno-builtin',
         '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wl,-T,'+str(sources[2]),
         '-DPNR_INPUT_BYTES='+str(len(encoded)),'-DPNR_FILE_BYTES='+str(len(data)),
         '-DPNR_RESET='+hex(s['pnr_runtime_reset']),'-DPNR_PHYSICAL_SETUP='+hex(s['pnr_physical31_setup']),
         '-DPNR_PHYSICAL_SYNC='+hex(s['pnr_physical31_sync']),str(sources[0]),str(sources[1]),'-o',str(elf_path)]
    compiled=subprocess.run(cmd,capture_output=True,text=True,timeout=30)
    (out/'build.log').write_text(compiled.stdout+compiled.stderr);assert compiled.returncode==0,compiled.stderr
    loads=[(0x10c00000,fixture1),(0x11100000,fixture2)]
    probe_symbols={}
    for label,path in [('resident',Path(b['elf']['path'])),('installer',elf_path)]:
        elf=ELFFile(io.BytesIO(path.read_bytes()))
        if label=='installer':probe_symbols={x.name:x['st_value'] for x in elf.get_section_by_name('.symtab').iter_symbols()}
        for n,seg in enumerate(elf.iter_segments()):
            if seg['p_type']=='PT_LOAD' and seg['p_filesz']:
                file=out/(label+'-segment-'+str(n)+'.bin');file.write_bytes(seg.data());loads.append((seg['p_vaddr'],file))
    env=os.environ.copy()
    for k in list(env):
        if k.startswith(('PN_SI2_','PN_SI3_','PN_NAND_','PN_AUDIT_','PNR_PAGE_')):del env[k]
    env.update(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(out/'nand.jsonl'),PN_NAND_DELTA=str(out/'nand.delta'),PNR_PAGE_PROFILE=str(out/'pages.bin'))
    run=[str(a.model),'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205','--flash',str(a.nand),
         '--payload',b['profile_image']['path'],'--entry',hex(probe_symbols['pnr_phys_start']),
         '--max-instructions','12000000000','--max-wall-seconds','480','--stop-pc',hex(probe_symbols['pnr_phys_stop']),
         '--stop-on-bad','--stop-on-fault','--trace-limit','32','--io-trace-limit','64','--watch-pc-limit','64',
         '--watch-pc',hex(probe_symbols['pnr_install_checkpoint']),'--watch-pc','0x10395294','--watch-pc','0x103930c8',
         '--trace',str(out/'trace.jsonl'),'--summary',str(out/'summary.json'),
         '--dump','0x110e0a00','64',str(out/'report.bin'),
         '--dump',hex(s['pnr_stats']),'80',str(out/'stats.bin'),
         '--dump',hex(s['pnr_physical31_stats']),'36',str(out/'physical-stats.bin')]
    for address,path in loads:run+=['--load',hex(address),str(path)]
    plan=dict(schema='phoe-si34-physical-install-plan/1',accepted=False,transaction_protocol=1,
        known_acceptance_gap='Protocol1 ACK descriptor corruption can roll back; mirror draft not merged.',
        source_container=source,NAND=before,build=pin(a.build),model=pin(a.model),compiler=pin(a.compiler),
        source_pins=source_pins,compile_command=cmd,command=run,encoded_input_bytes=len(encoded),
        input_regions=[dict(va=address,source=pin(path)) for address,path in loads[:2]],
        private_buffer_bytes=8192,normal_resident_operations=False,host_file_or_sector_RPC=False,
        hardware=False,full_OS=False,logical_sectors=15555)
    (out/'PLAN.json').write_text(json.dumps(plan,indent=2)+'\n')
    start=time.monotonic()
    with (out/'stdout').open('w') as stdout,(out/'stderr').open('w') as stderr:
        result=subprocess.run(run,env=env,stdout=stdout,stderr=stderr,timeout=495)
    summary=json.loads((out/'summary.json').read_text());words=list(struct.unpack('<16I',(out/'report.bin').read_bytes()))
    stats=list(struct.unpack('<20I',(out/'stats.bin').read_bytes()));physical=list(struct.unpack('<9I',(out/'physical-stats.bin').read_bytes()))
    audit=[json.loads(x) for x in (out/'nand.jsonl').read_text().splitlines()]
    unchanged=pin(a.nand)==before and pin(a.container)==source
    completed=bool(summary['stop_reason']=='stop-pc' and words[:3]==[0x33494e50,2,19] and
        words[3:6]==[len(data),blocks,zlib.crc32(data)] and stats[3]==0 and physical[0:2]==[1,0] and physical[7:]==[1,0] and unchanged)
    record=dict(schema='phoe-si34-stock31-native-controller-probe/1',stage='install',component_returned_nonzero=completed,
        accepted=False,hardware=False,full_OS=False,source_pins=source_pins+[pin(a.build),pin(a.model)],
        source_files_unchanged_during_run=source_pins==[pin(x) for x in sources+[Path(__file__)]],
        original_NAND=before,NAND_input_unchanged=unchanged,NAND_audit_complete=any(x['kind']=='audit-coverage' and x['complete'] for x in audit),
        NAND_mutation_intents=sum(x['kind']=='mutation-intent' for x in audit),
        ordinary_file=dict(path='A:\\phoe-os.pnsc',bytes=len(data),matches=completed,
            same_instance_readback=False,expected_sha256=source['sha256'],native_decoded_crc32=words[5]),
        plan=pin(out/'PLAN.json'),summary=summary,seconds=time.monotonic()-start,returncode=result.returncode,
        native_report=words,resident_stats_words=stats,physical_stats_words=physical,transaction_protocol=1,
        known_acceptance_gap=plan['known_acceptance_gap'])
    (out/'RESULT.json').write_text(json.dumps(record,indent=2)+'\n')
    print(json.dumps(dict(completed=completed,seconds=record['seconds'],instructions=summary['instructions'],report=str(out/'RESULT.json'))))
    assert unchanged
if __name__=='__main__':main()
