#!/usr/bin/env python3
"""Read two named files with original ARM before and after a stock cold cycle."""
from pathlib import Path
import argparse,hashlib,io,json,os,struct,subprocess,time
from si34_lifecycle_stock import pin,save
ROOT=Path(__file__).resolve().parents[1]
def main():
    from elftools.elf.elffile import ELFFile
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('native-template','before','after','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    template=a.native_template.resolve();t=json.loads((template/'RESULT.json').read_text())
    assert t['stage']=='inventory' and t['inventory']['native_complete'] and t['NAND_input_unchanged'] and t['NAND_audit_complete'] and t['NAND_mutation_intents']==0
    source=ROOT/'tools/si34_lifecycle_files.c';included=ROOT/'src/resident/physical_inventory.c'
    pins=[pin(x) for x in [source,included,ROOT/'src/resident/physical_probe.S',ROOT/'src/resident/physical_probe.ld',Path(__file__)]]
    build_cmd=t['compile_command'][:];probe=out/'files-probe.elf'
    build_cmd[build_cmd.index('-o')+1]=str(probe)
    build_cmd=[str(source) if x==str(included) else x for x in build_cmd]
    compiled=subprocess.run(build_cmd,capture_output=True,text=True,timeout=30)
    (out/'build.log').write_text(compiled.stdout+compiled.stderr);assert not compiled.returncode,compiled.stderr
    elf=ELFFile(io.BytesIO(probe.read_bytes()));symbols={x.name:x['st_value'] for x in elf.get_section_by_name('.symtab').iter_symbols()}
    for name in ['pnr_phys_start','pnr_phys_stop','pnr_phys_deny_format']:assert symbols[name]==t['probe_symbols'][name]
    wrapper=out/'files-probe.bin';wrapper.write_bytes(elf.get_section_by_name('.text').data())
    assert symbols['pnr_physical_inventory']
    results=[]
    for label,media in [('before',a.before.resolve()),('after',a.after.resolve())]:
        case=out/label;case.mkdir();before=pin(media)
        argv=[]
        for arg in t['command']:
            path=Path(arg)
            if str(path)==str(template/'physical-probe.bin'):arg=str(wrapper)
            elif path.parent==template and path.name not in ('probe-image.bin','resident-segment-0.bin','resident-segment-1.bin'):
                arg=str(case/path.name)
            argv.append(arg)
        argv[argv.index('--flash')+1]=str(media)
        argv[argv.index('--max-instructions')+1]='300000000'
        argv[argv.index('--max-wall-seconds')+1]='45'
        argv+=['--dump','0x11110000','65536',str(case/'selected-bytes.bin')]
        env={k:v for k,v in os.environ.items() if not k.startswith(('PN_','PNR_')) and k!='LD_PRELOAD'}
        env.update(PN_NAND_READONLY='1',PN_NAND_AUDIT=str(case/'nand.jsonl'),PN_NAND_DELTA=str(case/'nand.delta'))
        save(case/'PLAN.json',dict(command=argv,NAND=before,template_result=pin(template/'RESULT.json'),source_pins=pins,compile_command=build_cmd))
        start=time.monotonic()
        with (case/'stdout').open('w') as stdout,(case/'stderr').open('w') as stderr:
            process=subprocess.run(argv,env=env,stdout=stdout,stderr=stderr,timeout=60)
        summary=json.loads((case/'summary.json').read_text());data=(case/'inventory.ram.bin').read_bytes()
        header=list(struct.unpack_from('<8I',data));rows=[];selected=(case/'selected-bytes.bin').read_bytes()
        for i in range(2):
            row=data[32+i*304:32+(i+1)*304];name=row[:256].split(b'\0',1)[0].decode()
            size,native=struct.unpack_from('<II',row,256);read,state=struct.unpack_from('<II',row,296)
            record=dict(path=name,bytes=size,read_bytes=read,state=state,open_error=struct.unpack('<i',struct.pack('<I',native))[0] if state==3 else None,native_sha256=row[264:296].hex() if state==2 else None)
            if state==2:
                content=selected[i*32768:i*32768+size];assert hashlib.sha256(content).hexdigest()==record['native_sha256']
                target=case/('current.zip' if i==0 else 'TI-Nspire.tno');target.write_bytes(content);record['native_extracted_file']=pin(target)
            rows.append(record)
        events=[json.loads(x) for x in (case/'nand.jsonl').read_text().splitlines()]
        mutations=sum(x['kind']=='mutation-intent' for x in events)
        stats=list(struct.unpack('<20I',(case/'stats.ram.bin').read_bytes()))
        passed=bool(process.returncode==0 and summary['stop_reason']=='stop-pc' and not summary['unsupported_accesses'] and
            header[:3]==[0x33564e49,2,2] and stats[3]==stats[12]==0 and mutations==0 and pin(media)==before and
            any(x['kind']=='audit-coverage' and x.get('complete') for x in events))
        result=dict(schema='si34-lifecycle-two-files/1',passed=passed,rows=rows,NAND=before,NAND_input_unchanged=pin(media)==before,
            NAND_mutations=mutations,summary=summary,seconds=time.monotonic()-start,source_files_unchanged=pins==[pin(x['path']) for x in pins])
        save(case/'RESULT.json',result);results.append(result)
    save(out/'RESULT.json',dict(schema='si34-lifecycle-file-pair/1',passed=all(x['passed'] for x in results),results=results,
        source_pins=pins,template=pin(template/'RESULT.json'),whole_inventory_claim=False,hardware=False))
    print(json.dumps(dict(passed=all(x['passed'] for x in results),endpoints=[dict(rows=x['rows'],seconds=x['seconds']) for x in results])))
if __name__=='__main__':main()
