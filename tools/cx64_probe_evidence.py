"""Ordinary CX-only audit/summary contracts; no model execution or CM parsing."""
import json
import struct
from pathlib import Path
from cx64_cold_evidence import PAGE,PAGES,LOG,BLOCK,MEDIA_BYTES
from verify_cx64_original_baseline import require
from cx64_probe_contract import REMOTE,PROBE_SHA,pin,pinned

def audit(path, delta):
    pending = None; intents = commits = 0; seq = 0
    resumes = 0
    single = {}; cp_sites = cp_runs = cp_run_hooks = 0
    allowed = {'audit-start','initialize','nand-command','mutation-intent','mutation-committed',
               'snapshot-resume-begin','save-changes-attempt','save-changes-blocked','snapshot-suspend','summary',
               'cp15-write-site','cp15-write-run','smc-write-site','cp15-run-coverage',
               'delta-export-complete','audit-coverage'}
    with open(path) as stream:
        for line in stream:
            require(len(line) <= 16384, 'oversize audit record')
            event = json.loads(line); kind = event['kind']
            require(kind in allowed, 'unsupported or incomplete ordinary CX audit: '+kind)
            if kind == 'snapshot-resume-begin':
                require(resumes == 0 and intents == 0 and commits == 0, 'late/duplicate resume')
                resumes += 1
            if 'seq' in event:
                require(event['seq'] == seq+1, 'audit sequence gap'); seq += 1
            if kind in ('audit-start','summary','cp15-run-coverage','delta-export-complete','audit-coverage'):
                require(kind not in single, 'duplicate audit finalization'); single[kind] = event
            if kind == 'mutation-intent':
                require(resumes == 1, 'one actual PN0206 resume required')
                require(pending is None and event['operation'] in ('program','erase') and
                        event['write_enabled'] is True, 'overlap or disabled mutation')
                require(0 <= event['row'] < PAGES and 0 <= event['column'] < PAGE and
                        event['block'] == event['row'] >> LOG and
                        event['raw_offset'] == event['row']*PAGE+event['column'] and
                        0 < event['bytes'] <= MEDIA_BYTES-event['raw_offset'], 'mutation outside geometry')
                pending = event; intents += 1
            elif kind == 'mutation-committed':
                require(pending is not None and event['row'] == pending['row'] and
                        event['value'] == {'program':0x10,'erase':0xd0}[pending['operation']],
                        'unordered or mismatched NAND commit')
                pending = None; commits += 1
            elif kind == 'cp15-write-site':
                require(event['count'] > 0, 'empty CP15 site'); cp_sites += event['count']
            elif kind == 'cp15-write-run':
                require(event['encoding'] == 'mva-u32-step1024-v1' and event['insn'] == 0xee080f37 and
                        event['stride'] == 1024 and 0 < event['count'] <= 1 << 22 and
                        event['first_value'] % 1024 == 0 and
                        event['last_value'] == event['first_value']+1024*(event['count']-1) <= 0xffffffff and
                        event['observation'] == 'pre-effect-hook', 'invalid CP15 run')
                cp_runs += 1; cp_run_hooks += event['count']
    require(resumes == 1, 'one actual PN0206 resume required')
    require(pending is None and intents == commits, 'incomplete NAND mutation')
    require(set(single) == {'audit-start','summary','cp15-run-coverage','delta-export-complete','audit-coverage'},
            'incomplete audit finalization')
    require(single['audit-start']['schema'] == 'cx64-nand-audit/1-mva-runs', 'wrong audit profile')
    coverage = single['audit-coverage']; cp = single['cp15-run-coverage']; summary = single['summary']
    require(coverage['complete'] is True and coverage['overflow'] is False and
            coverage['maximum_sites_per_map'] == 65536, 'incomplete audit coverage')
    require(cp['pending_hooks'] == 0 and cp['run_records'] == cp_runs and
            cp['compressed_hooks'] == cp_run_hooks and cp['observed_hooks'] == cp_run_hooks+cp_sites,
            'CP15 coverage accounting differs')
    require(summary['program_attempts']+summary['erase_attempts'] == intents and
            summary['dirty_blocks'] == single['delta-export-complete']['dirty_blocks'] == len(delta['dirty_blocks']) and
            single['delta-export-complete']['raw_block_bytes'] == BLOCK, 'delta/audit accounting differs')
    return dict(actual_snapshot_resume_events=resumes, complete=True, intents=intents, commits=commits, ordered=True,
                CP15_complete=True, CP15_pre_effect_hooks=cp['observed_hooks'], finalization=single)


def clean_summary(s,request,parent_summary,out):
    require((s['model'],s['product'],s['ram_mib'],s['sram_bytes'])==('cx',0x100,64,0x20000),'wrong model tuple')
    require(s['cx_profile']==dict(name='cx31-noncas-features05-r1',format=0x504e0206,cold_boot=False,
            legacy_snapshot_executed=False,hardware_qualified=False),'not actual PN0206 restore profile')
    require(0<s['instructions']<=12000000000 and 0<=s['guest_elapsed_ns']<=request['guest_us']*1000+10000000,
            'ordinary instruction/time bound')
    require(s['unsupported_accesses']==0 and s['halted_exception']==-1 and
            not any(s['fault_state'].values()) and s['machine_resets']==0,'fault/unsupported/reset')
    require(s['cx_nand_controller']['known'] is True and s['clock_phase']['continuity_known'] is True and
            s['clock_phase']['resume_resets_phase'] is False,'controller/phase is unknown')
    require(s['clock_phase']['start_ticks']==parent_summary['clock_phase']['end_ticks'] and
            s['clock_phase']['start_cpu_hz']==parent_summary['clock_phase']['end_cpu_hz'],
            'scheduler phase was not preserved')
    require(not s['pc_watches'] and s['instruction_tail_enabled'] is False and
            not s['usb_descriptors'] and s['os_transfer_progress']==-2,'unexpected hooks/OS transfer')
    events=request['events']
    keys=[dict(requested_ns=t*1000,row=r,col=c,pressed=bool(v),applied=True) for t,r,c,v in events['keys']]
    require(s['timed_key_events']==keys,'actual key events differ')
    require(len(s['timed_touch_events'])==len(events['touches']),'actual touch count differs')
    for actual,(t,x,y,contact,down) in zip(s['timed_touch_events'],events['touches']):
        expected=dict(requested_ns=t*1000,x=float(format(struct.unpack('<f',struct.pack('<f',x))[0],'.9g')),
            y=float(format(struct.unpack('<f',struct.pack('<f',y))[0],'.9g')),contact=bool(contact),down=bool(down),applied=True)
        require(actual==expected,'actual touch event differs')
    if request['phase']=='upload':
        require(s['stop_reason']=='usb-actions-complete' and s['usb_actions_started'] is True and
                s['usb_protocol']=='navnet','ordinary USB did not finish')
        expected=[dict(action=i,kind=k,remote=REMOTE,progress=100,finished=True,entries=[])
                  for i,k in enumerate(('put-file','get-file'))]
        require(s['usb_actions']==expected,'ordinary exact PUT/GET receipt differs')
        readback=pin(Path(out)/'probe.readback.tns')
        require(readback['bytes']==1431 and readback['sha256']==PROBE_SHA,'probe readback differs')
        return dict(exact_PUT_GET=True,readback=readback)
    require(s['stop_reason']=='guest-time-limit' and s['guest_elapsed_ns']>=request['guest_us']*1000 and
            s['usb_actions_started'] is False and not s['usb_actions'],'UI contains USB actions or ended early')
    return dict(exact_PUT_GET=False,normal_UI_only=True)


def trace(path,parent_summary):
    configs=[];forbidden=[];frames=[]
    with open(path) as stream:
        for line in stream:
            require(len(line)<=32768,'oversize trace record')
            e=json.loads(line)
            if e['kind']=='configuration':configs.append(e)
            if e['kind'] in ('bad-access','unsupported-cx-machine-reset','exception-fault'):forbidden.append(e)
            if e['kind']=='frame':frames.append(e)
    require(len(configs)==1 and not forbidden,'trace configuration/fault differs')
    c=configs[0];entry=parent_summary['pc'] | (1 if parent_summary['cpsr']&0x20 else 0)
    require((c['model'],c['product'],c['features'],c['asic_user_flags'],c['ram_mib'],c['entry'])==
            ('cx',0x100,5,0,64,entry) and c['initial_state']=='snapshot' and
            c['bootrom_supplied'] is True and c['nand_supplied'] is True and c['nand_bytes']==MEDIA_BYTES,
            'not exact original-CX parent snapshot configuration')
    return dict(configuration=c,forbidden_events=0,actual_restore=True)


def frames(out,requested):
    """Verify timed observations actually fired and retain complete frame bytes."""
    rows=[]
    with (Path(out)/'trace.jsonl').open() as stream:
        for line in stream:
            v=json.loads(line)
            if v['kind']=='observed-frame':rows.append(v)
            require(v['kind']!='observed-sample','memory sample is outside ordinary probe contract')
    require(len(rows)==len(requested),'requested frame was not observed')
    files=[]
    directory=Path(out)/'frames'
    expected_names={f'frame-{i:03d}.{extension}' for i in range(len(requested)) for extension in ('ppm','json')}
    require(({p.name for p in directory.iterdir()} if directory.exists() else set())==expected_names,
            'missing/extra timed frame files')
    final_summary=json.loads((Path(out)/'summary.json').read_text())
    for i,(row,at) in enumerate(zip(rows,requested)):
        require(row['index']==i and row['requested_ns']==at*1000 and at*1000<=row['applied_ns']<=final_summary['guest_elapsed_ns'],
                'timed frame event differs')
        p=Path(out)/'frames'/f'frame-{i:03d}.ppm';data=p.read_bytes()
        require(data.startswith(b'P6\n320 240\n255\n') and len(data)==230415,'timed frame incomplete')
        metadata=p.with_suffix('.json');m=json.loads(metadata.read_text())
        require(m['schema']=='phoeNirvana-continuous-observation-v1' and m['model']=='cx' and
                m['checkpoint'] is False and m['requested_ns']==row['requested_ns'] and
                m['applied_ns']==m['guest_elapsed_ns']==row['applied_ns'] and
                m['instructions']==row['step'] and m['ram_mib']==64 and m['sram_bytes']==0x20000 and
                m['unsupported_accesses']==0 and m['halted_exception']==-1 and
                not any(m['fault_state'].values()) and m['machine_resets']==0,'timed frame metadata differs')
        files.extend((pin(p),pin(metadata)))
    return dict(events=rows,frames=files)
