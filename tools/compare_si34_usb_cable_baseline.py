#!/usr/bin/env python3
"""Compare old/new models for two seconds from one exact ordinary endpoint.

No keys, cable, USB protocol, reset, register or RAM inputs are supplied. Each
run owns an independent media copy and uses the existing read-only/COW model.
Every guest snapshot byte is compared; only verified host pointers and the
two child-media path strings receive explicit normalization.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

from elftools.elf.elffile import ELFFile
from si34_usb_cable_profile import pin
from validate_si34_usb_cable_model import validate, check, exact
from si34_lifecycle_stock import apply_delta
from verify_si2_runtime_state import Snapshot
sys.path.insert(0, str(Path(__file__).resolve().parent / 'si34_launcher_handoff'))
from live_model_profile import cp15_coverage

# emu_loop establishes the core throttle callback. Its normal gui_do_stuff
# callback reaches poll_timed_inputs; the frontend's earlier assignment is
# not the serialized callback after a real run. Verify the actual ELF symbol.
FUNCTIONS = ['_Z23throttle_interval_eventi', '_ZL17keypad_scan_eventi',
             'lcd_event', 'timer_cx_event', 'watchdog_event']
MIN_FREE = 1400 * 1024 * 1024


def write(path, value):
    with Path(path).open('x') as f: f.write(json.dumps(value, indent=2) + '\n')


def snapshot_info(path, model, media):
    snap = Snapshot(path, {'nand':4232, 'arm':204, 'cpu_events':4})
    snap.finish(); layout = snap.layout; length = layout['decompressed_bytes']
    check(length < 256 * 1024 * 1024, 'snapshot bound')
    with Path(model).open('rb') as f:
        elf = ELFFile(f)
        check(elf.elfclass == 64 and elf['e_machine'] == 'EM_X86_64', 'unsupported host model ABI')
        syms = {s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols()}
        check(syms['sched']['st_size'] == 152, 'unknown sched_state geometry')
        offsets = [syms[name]['st_value'] for name in FUNCTIONS]
    with gzip.open(path, 'rb') as f:
        header = f.read(1032)
        recorded_media = header[520:1032].split(b'\0', 1)[0].decode()
        check(recorded_media == str(media), 'snapshot media path binding differs')
        f.seek(length - 384); suffix = f.read(384)
        for off, magic, size in [(0,0x4d554e50,32), (32,0x53534e50,256),
                                (288,0x57504e50,32), (320,0x48504e50,64)]:
            check(struct.unpack_from('<3I', suffix, off) == (magic,1,size), 'snapshot extension geometry differs')
        sched_start = length - 384 - 152
        f.seek(sched_start); sched = f.read(152)
        pointers = [struct.unpack_from('<Q', sched, i * 24 + 16)[0] for i in range(5)]
        load_bias = pointers[0] - offsets[0]
        check(load_bias > 0 and load_bias % 4096 == 0, 'host ELF load bias is not page aligned')
        check(all(p == load_bias + o for p,o in zip(pointers,offsets)), 'unknown scheduler callback pointer')
    patches = [(520, b'\0' * 512)]
    patches += [(sched_start + i * 24 + 16, struct.pack('<Q', i + 1)) for i in range(5)]
    return dict(layout=layout, patches=patches, host_load_bias=load_bias,
        callbacks=[dict(name=n, stored=p, ELF_offset=o, normalized_ordinal=i+1)
                   for i,(n,p,o) in enumerate(zip(FUNCTIONS,pointers,offsets))])


def compare_snapshots(left, right):
    infos = [snapshot_info(x['snapshot']['path'], x['model']['path'], x['media']['path']) for x in (left,right)]
    lengths = [x['layout']['decompressed_bytes'] for x in infos]
    check(lengths[0] == lengths[1], 'full serialized snapshot size differs')
    check(infos[0]['layout'] == infos[1]['layout'], 'snapshot region geometry or PC differs')
    mem = infos[0]['layout']['memory_blob_offset']; ram = infos[0]['layout']['sdram_offset']
    regions = {'serialized_guest_memory':(mem,65*1024*1024), 'DDR':(ram,32*1024*1024),
               'SRAM':(ram+32*1024*1024,128*1024)}
    hashes = [hashlib.sha256(), hashlib.sha256()]
    region_hashes = [{k:hashlib.sha256() for k in regions} for _ in range(2)]
    differences = 0; first_offsets = []; offset = 0
    with gzip.open(left['snapshot']['path'],'rb') as a, gzip.open(right['snapshot']['path'],'rb') as b:
        while True:
            chunks = [a.read(65536), b.read(65536)]
            check(len(chunks[0]) == len(chunks[1]), 'snapshot truncated while comparing')
            if not chunks[0]: break
            normalized = []
            for side, data in enumerate(chunks):
                for key,(start,size) in regions.items():
                    lo, hi = max(offset,start), min(offset+len(data),start+size)
                    if lo < hi: region_hashes[side][key].update(data[lo-offset:hi-offset])
                data = bytearray(data)
                for start,replacement in infos[side]['patches']:
                    lo, hi = max(offset,start), min(offset+len(data),start+len(replacement))
                    if lo < hi: data[lo-offset:hi-offset] = replacement[lo-start:hi-start]
                normalized.append(data); hashes[side].update(data)
            if normalized[0] != normalized[1]:
                for i,(x,y) in enumerate(zip(*normalized)):
                    if x != y:
                        differences += 1
                        if len(first_offsets) < 64: first_offsets.append(offset+i)
            offset += len(chunks[0])
    check(offset == lengths[0], 'snapshot decompressed length changed')
    return dict(equal=differences == 0, compared_bytes=offset,
        differing_bytes=differences, first_difference_offsets=first_offsets,
        normalized_SHA256=[h.hexdigest() for h in hashes],
        region_SHA256=[{k:h.hexdigest() for k,h in hs.items()} for hs in region_hashes],
        host_only_normalization=[dict(media_path=str(x['media']['path']),
            scheduler_callbacks=i['callbacks'], ELF_load_bias=i['host_load_bias']) for x,i in zip((left,right),infos)],
        guest_CPU_RAM_devices_or_flags_excluded=False)


def run_one(name, model, inputs, out):
    out.mkdir()
    check(shutil.disk_usage(out).free >= MIN_FREE, '1400 MiB gate before each independent media copy')
    child = out / 'media.child.raw'
    with Path(inputs['NAND']['path']).open('rb') as src, child.open('xb') as dst:
        shutil.copyfileobj(src,dst,65536)
    child.chmod(0o444); preimage = pin(child)
    check((preimage['bytes'],preimage['sha256']) == (inputs['NAND']['bytes'],inputs['NAND']['sha256']), 'copy mismatch')
    original_stat, child_stat = Path(inputs['NAND']['path']).stat(), child.stat()
    check((child_stat.st_dev,child_stat.st_ino) != (original_stat.st_dev,original_stat.st_ino), 'input and child inode alias')
    argv = [model['path'], '--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--snapshot-in',inputs['snapshot']['path'],'--max-guest-us','2000000',
        '--max-instructions','1000000000','--max-wall-seconds','90',
        '--no-instruction-tail','--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','0',
        '--trace',str(out/'trace.jsonl'),'--summary',str(out/'summary.json'),
        '--frame',str(out/'final.ppm'),'--frame-dir',str(out),'--frame-at-us','1000000',
        '--snapshot-out',str(out/'final.snp')]
    environment = dict(PN_HISTORY_SPARSE_FLAGS='1',PN_NAND_READONLY='1',
        PN_AUDIT_SNAPSHOT_FLASH=str(child),PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],
        PN_NAND_AUDIT=str(out/'nand.jsonl'),PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(out/'media.delta'),LD_PRELOAD=inputs['fixed_time']['path'])
    before = {'model':model, **inputs, 'runner':pin(__file__)}
    invocation = dict(schema='si34-vbus-passive-baseline-invocation/1',name=name,
        inputs=before, child_before=preimage, argv=argv, environment=environment,
        guest_inputs=[], original_model_whitelist_modified=False, physical_hardware=False)
    write(out/'PLAN.json',invocation)
    env = {k:v for k,v in os.environ.items() if not k.startswith(('PN_','PNR_')) and k!='LD_PRELOAD'}
    env.update(environment); start=time.monotonic(); peak=0; forced=None
    with (out/'model.log').open('xb') as log:
        proc=subprocess.Popen(argv,env=env,stdout=log,stderr=subprocess.STDOUT)
        while proc.poll() is None:
            try:
                rows=Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                peak=max(peak,next((int(x.split()[1]) for x in rows if x.startswith('VmRSS:')),0))
            except FileNotFoundError: pass
            if peak > 768*1024: forced='RSS bound'
            if time.monotonic()-start > 120: forced='external wall bound'
            if shutil.disk_usage(out).free < 1050*1024*1024: forced='remaining disk bound'
            if forced:
                proc.terminate()
                try:proc.wait(timeout=3)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
                break
            time.sleep(.1)
        rc=proc.wait()
    summary=json.loads((out/'summary.json').read_text()) if (out/'summary.json').exists() else None
    events=[json.loads(line) for line in (out/'nand.jsonl').read_text().splitlines()] if (out/'nand.jsonl').exists() else []
    coverage=cp15_coverage(events); pending=None; ordered=True; intents=commits=0
    for e in events:
        if e['kind']=='mutation-intent': ordered &= pending is None; pending=e; intents+=1
        elif e['kind']=='mutation-committed': ordered &= pending is not None and pending['row']==e['row']; pending=None; commits+=1
    ordered &= pending is None and intents==commits
    unchanged=all(pin(x['path'])==x for x in before.values()); child_unchanged=pin(child)==preimage
    clean=bool(rc==0 and not forced and summary and summary['stop_reason']=='guest-time-limit' and
        summary['guest_elapsed_ns']>=2000000000 and not summary['unsupported_accesses'] and
        not summary['machine_resets'] and not summary['scheduler_resets'] and
        not summary['timed_key_events'] and not summary['timed_touch_events'] and
        not summary['usb_actions'] and not summary['usb_actions_started'] and
        all(summary['exception_counts'][i]==0 for i in (1,3,4)) and
        all(v==0 for v in summary['fault_state'].values()) and
        summary['usb_pmu']['fault_count']==0 and coverage['passed'] and ordered and unchanged and child_unchanged)
    materialized=None
    if clean:
        check(sum(x['kind']=='delta-export-complete' for x in events)==1,'delta export coverage')
        child.chmod(0o600); materialized=apply_delta(child,out/'media.delta'); child.chmod(0o444)
    record=dict(schema='si34-vbus-passive-baseline-run/1',model=model,plan=pin(out/'PLAN.json'),
        returncode=rc,forced_stop=forced,peak_RSS_KiB=peak,wall_seconds=time.monotonic()-start,
        clean=clean,summary=summary,inputs_unchanged=unchanged,child_unchanged_during_guest=child_unchanged,
        CP15_coverage=coverage,ordered_NAND_commits=bool(ordered),NAND_intents=intents,NAND_commits=commits,
        materialized=materialized,snapshot=pin(out/'final.snp') if (out/'final.snp').exists() else None,
        media=pin(child),NAND_delta=pin(out/'media.delta') if (out/'media.delta').exists() else None,
        frame=pin(out/'final.ppm') if (out/'final.ppm').exists() else None,
        trace=pin(out/'trace.jsonl') if (out/'trace.jsonl').exists() else None,
        audit=pin(out/'nand.jsonl') if (out/'nand.jsonl').exists() else None)
    write(out/'RESULT.json',record)
    check(clean,'baseline segment failed; no later segment or acceptance permitted')
    return record


def clean_metadata(value, mapping):
    if isinstance(value,str): return mapping.get(value,value)
    if isinstance(value,list): return [clean_metadata(x,mapping) for x in value]
    if isinstance(value,dict): return {k:clean_metadata(v,mapping) for k,v in value.items()}
    return value


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--tests',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--execute',action='store_true');a=p.parse_args()
    transition=validate(a.build,a.tests)
    parent=json.loads(a.parent.read_text());parent_plan=json.loads((a.parent.parent/'PLAN.json').read_text())
    check(parent['model_segment_accepted'] and parent['source_inputs_unchanged'] and
        not parent['guest_registers_or_PC_changed'] and not parent['physical_hardware'],'ordinary parent scope')
    check(parent_plan['inputs']['model']==transition['from_model'],'comparison parent model differs')
    inputs=dict(parent_result=pin(a.parent),parent_plan=pin(a.parent.parent/'PLAN.json'),
        snapshot=parent['paired_state']['snapshot'],NAND=parent['paired_state']['NAND'],
        **{k:parent_plan['inputs'][k] for k in ('boot1','fixed_time','candidate','payload')})
    for x in inputs.values():exact(x)
    check(inputs['NAND']['bytes']==138412032,'unexpected media geometry')
    check(all(x['applied'] for x in parent['summary']['timed_key_events']),'parent has unfinished key events')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    plan=dict(schema='si34-vbus-passive-baseline-comparison-plan/1',inputs=inputs,
        model_transition=transition,seconds=2,guest_inputs=[],physical_hardware=False,
        models=[transition['from_model'],transition['to_model']],minimum_copy_free_bytes=MIN_FREE,
        runner=pin(__file__), guest_executed=False)
    write(out/'PLAN.json',plan)
    if not a.execute:print(json.dumps(dict(plan=pin(out/'PLAN.json'),guest_executed=False)));return
    records=[run_one(name,model,inputs,out/name) for name,model in zip(('old','new'),plan['models'])]
    left,right=records; differences=[]; stripped=[]
    sums=[dict(x['summary']) for x in records]
    check(sums[0]['canonical_model_profile']=='si34-explicit-reset-v1' and
          sums[1]['canonical_model_profile']=='si34-cm-b-device-vbus-v1','unexpected explicit profile metadata')
    check(sums[1]['usb_vbus_profile']=='cm-b-device-vbus/1' and
          sums[1]['usb_vbus_events']==[] and sums[1]['usb_vbus_events_complete'],'baseline unexpectedly has cable events')
    for key in ('host_elapsed_ns','canonical_model_profile','usb_vbus_profile','usb_vbus_events','usb_vbus_events_complete'):
        stripped.append(dict(field=key,old=sums[0].pop(key,None),new=sums[1].pop(key,None)))
    for key in sorted(set(sums[0])|set(sums[1])):
        if sums[0].get(key)!=sums[1].get(key):differences.append(dict(field=key,old=sums[0].get(key),new=sums[1].get(key)))
    try: snapshot=compare_snapshots(left,right)
    except ValueError as error: snapshot=dict(equal=False,reason=str(error))
    exact_files={role:left[role]['sha256']==right[role]['sha256'] for role in ('media','NAND_delta','frame')}
    for name in ('frame-000.json','frame-000.ppm'):
        exact_files[name]=pin(out/'old'/name)['sha256']==pin(out/'new'/name)['sha256']
    streams={}
    for name in ('trace.jsonl','nand.jsonl'):
        normalized=[]
        for side,record in zip(('old','new'),records):
            mapping={record['media']['path']:'<paired-child-media>',str(out/side/'media.delta'):'<COW-delta>',
                     record['summary']['canonical_model_profile']:'<explicit-model-profile>'}
            normalized.append([clean_metadata(json.loads(line),mapping) for line in (out/side/name).read_text().splitlines()])
        streams[name]=dict(equal=normalized[0]==normalized[1],records=[len(x) for x in normalized])
        if not streams[name]['equal']:
            streams[name]['first_difference']=next((i for i,(x,y) in enumerate(zip(*normalized)) if x!=y),min(map(len,normalized)))
    unchanged=all(pin(x['path'])==x for x in inputs.values())
    passed=bool(not differences and snapshot['equal'] and all(exact_files.values()) and
                all(x['equal'] for x in streams.values()) and unchanged)
    result=dict(schema='si34-vbus-passive-baseline-comparison/1',passed=passed,
        plan=pin(out/'PLAN.json'),runs=[pin(out/n/'RESULT.json') for n in ('old','new')],
        full_summary_equal_except_explicit_host_metadata=not differences,summary_differences=differences,
        explicit_metadata_differences=stripped,snapshot_comparison=snapshot,exact_output_files=exact_files,
        stream_comparison=streams,inputs_unchanged=unchanged,guest_seconds=2,guest_inputs=[],
        same_parent_candidate_payload_and_runtime=True,USB_cable_semantics_qualified=False,
        whole_system_power_qualified=False,physical_hardware_qualified=False)
    write(out/'RESULT.json',result)
    print(json.dumps(dict(result=pin(out/'RESULT.json'),passed=passed,summary_differences=len(differences),snapshot=snapshot['equal'],files=exact_files,streams=streams)))


if __name__=='__main__':main()
