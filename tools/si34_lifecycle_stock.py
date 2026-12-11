#!/usr/bin/env python3
"""Cold Boot1 stock-OS model cycle after an accepted resident app endpoint.

Only a task-owned working copy is materialized. The source image is immutable.
The guest sees read-only host input with model COW NAND writes; after it stops,
completed exported blocks are applied to the working copy as a documented
artifact derivation. No snapshot/RAM/payload from OS6.4 enters the cold CPU.
"""
from pathlib import Path
import argparse,gzip,hashlib,json,os,shutil,struct,subprocess,time
ROOT=Path(__file__).resolve().parents[1]
def pin(path):
    p=Path(path).resolve();h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1<<20),b''):h.update(b)
    return dict(path=str(p),bytes=p.stat().st_size,sha256=h.hexdigest())
def save(path,value):path.write_text(json.dumps(value,indent=2)+'\n')
def apply_delta(child,delta):
    before=pin(child);indices=[]
    with delta.open('rb') as src,child.open('r+b') as dst:
        assert src.read(8)==b'PNDELTA1'
        page,pages,log,count=struct.unpack('<4I',src.read(16))
        assert (page,pages,log)==(2112,65536,6) and count<=1024
        assert delta.stat().st_size==24+count*(4+135168)
        for _ in range(count):
            index=struct.unpack('<I',src.read(4))[0]
            assert index<1024 and (not indices or index>indices[-1]);indices.append(index)
            data=src.read(135168);assert len(data)==135168
            dst.seek(index*135168);dst.write(data)
        assert not src.read(1);dst.flush();os.fsync(dst.fileno())
    return dict(before=before,after=pin(child),completed_exported_blocks=indices,
                applied_only_after_guest_terminated=True,delta=pin(delta))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-result',type=Path,required=True)
    p.add_argument('--cold-recipe',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    parent=json.loads(a.source_result.read_text());assert parent['model_segment_accepted'] and parent['inputs_unchanged']
    source=parent['materialized_media']['child'];assert pin(source['path'])==source
    assert source['bytes']==138412032
    recipe=json.loads(a.cold_recipe.read_text());roles=recipe['input_roles']
    assert recipe['cold_boot1_start'] and not recipe['cpu_state_from_snapshot'] and not recipe['raw_payload_intervention']
    for name in ('binary','boot1','fixed_time'):assert pin(roles[name]['path'])==roles[name]
    assert roles['binary']['sha256']=='c864383b6931e8dd4d10c6e1c62681fdfc4d1086f433ea68c03f895b99259787'
    assert shutil.disk_usage(out).free>1400*1024*1024,'Need >1400MiB before the single working copy'
    child=out/'stock-after-cycle.raw'
    with Path(source['path']).open('rb') as src,child.open('xb') as dst:
        shutil.copyfileobj(src,dst,1<<20);dst.flush();os.fsync(dst.fileno())
    preimage=pin(child);assert preimage['sha256']==source['sha256']
    assert child.stat().st_ino!=Path(source['path']).stat().st_ino
    argv=[roles['binary']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--max-guest-us','60000000','--max-instructions','4000000000','--max-wall-seconds','180',
        '--no-instruction-tail','--trace-limit','0','--io-trace-limit','0','--watch-pc-limit','1',
        '--stop-on-bad','--stop-on-fault','--trace',str(out/'trace.jsonl'),'--summary',str(out/'summary.json'),
        '--frame',str(out/'final.ppm'),'--frame-dir',str(out),'--frame-at-us','30000000',
        '--frame-at-us','60000000','--snapshot-out',str(out/'stock-final.snp'),
        '--boot1',roles['boot1']['path'],'--flash',str(child),'--entry','0',
        '--watch-pc','0x11800000','--watch-pc','0x10000000',
        '--usb-after-us','45000000','--usb-list','/',
        '--get-file','/themes.csv',str(out/'download-themes.csv')]
    environment=dict(PN_HISTORY_SPARSE_FLAGS='1',PN_NAND_READONLY='1',
        PN_AUDIT_SNAPSHOT_FLASH=str(child),PN_AUDIT_SNAPSHOT_BOOT1=roles['boot1']['path'],
        PN_NAND_AUDIT=str(out/'nand.jsonl'),PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(out/'stock.delta'),LD_PRELOAD=roles['fixed_time']['path'])
    inputs=dict(parent_result=pin(a.source_result),source_NAND=source,cold_recipe=pin(a.cold_recipe),
                model=roles['binary'],boot1=roles['boot1'],fixed_time=roles['fixed_time'],runner=pin(Path(__file__)))
    save(out/'PLAN.json',dict(schema='si34-stock-lifecycle-plan/1',input_roles=inputs,
        working_copy_preimage=preimage,working_copy_is_derived_output=True,argv=argv,environment=environment,
        cold_CPU_RAM_controller=True,OS64_snapshot_or_payload_loaded=False,ordinary_exit=False,
        deep_sleep_resume=False,physical_power_cycle=False,model_atomic_program_erase=True,
        reset_recipe_semantic_changes='Only read-only USB list/get at45s and output capture; no boot/timer/device-state overrides',
        phase_fullraw_observer_disabled='No reset event requested; avoids duplicate fullraw copies'))
    env={k:v for k,v in os.environ.items() if not k.startswith(('PN_','PNR_')) and k!='LD_PRELOAD'};env.update(environment)
    started=time.monotonic();peak=0;forced=None
    with (out/'model.log').open('xb') as log:
        proc=subprocess.Popen(argv,env=env,stdout=log,stderr=subprocess.STDOUT)
        while proc.poll() is None:
            try:
                rows=Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                peak=max(peak,next((int(x.split()[1]) for x in rows if x.startswith('VmRSS:')),0))
            except FileNotFoundError:pass
            if peak>1024*1024:forced='RSS bound exceeded'
            if time.monotonic()-started>210:forced='external wall bound exceeded'
            if forced:
                proc.terminate()
                try:proc.wait(timeout=3)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
                break
            time.sleep(.1)
        rc=proc.wait()
    summary=json.loads((out/'summary.json').read_text()) if (out/'summary.json').exists() else None
    source_unchanged=all(pin(v['path'])==v for v in inputs.values())
    working_copy_unchanged_during_guest=pin(child)==preimage
    events=[json.loads(x) for x in (out/'nand.jsonl').read_text().splitlines()]
    coverage=any(x['kind']=='audit-coverage' and x.get('complete') for x in events)
    intents=sum(x['kind']=='mutation-intent' for x in events);commits=sum(x['kind']=='mutation-committed' for x in events)
    clean=bool(not rc and not forced and summary and summary['stop_reason']=='guest-time-limit' and
        not summary['unsupported_accesses'] and all(summary['fault_state'][x]==0 for x in ('address','data_status','instruction_status')))
    materialized=None
    if clean and source_unchanged and working_copy_unchanged_during_guest and coverage and intents==commits:
        assert sum(x['kind']=='delta-export-complete' for x in events)==1
        materialized=apply_delta(child,out/'stock.delta');child.chmod(0o444)
    themes=out/'download-themes.csv';theme_pin=pin(themes) if themes.exists() else None
    record=dict(schema='si34-stock-lifecycle-result/1',plan=pin(out/'PLAN.json'),
        source_inputs_unchanged=source_unchanged,working_copy_unchanged_during_guest=working_copy_unchanged_during_guest,
        materialized_media=materialized,returncode=rc,forced_stop=forced,seconds=time.monotonic()-started,peak_RSS_KiB=peak,
        clean_model_segment=clean,summary=summary,NAND_audit_complete=coverage,NAND_mutation_intents=intents,NAND_commits=commits,
        original_themes_download=theme_pin,themes_exact_original=bool(theme_pin and theme_pin['bytes']==191 and
            theme_pin['sha256']=='7805140f8a457ff008d52f41cd27e1042d3019f665c0850daceb6e922c2ec6f2'),
        paired_state=dict(snapshot=pin(out/'stock-final.snp'),NAND=pin(child)) if materialized else None,
        stock_Home_visually_verified=False,full_outside_inventory_pending=True,
        ordinary_OS64_exit=False,deep_sleep_resume=False,physical_hardware=False,
        interpretation='New process executes original Boot1 from entry0 with only completed NAND state inherited; explicit model power-cycle.')
    save(out/'RESULT.json',record)
    for name in ('trace.jsonl','nand.jsonl'):
        path=out/name;(out/(name+'.gz')).write_bytes(gzip.compress(path.read_bytes(),compresslevel=9,mtime=0));path.unlink()
    print(json.dumps({k:record[k] for k in ('clean_model_segment','seconds','peak_RSS_KiB','NAND_mutation_intents','themes_exact_original','paired_state')}))
if __name__=='__main__':main()
