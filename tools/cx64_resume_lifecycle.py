"""Exact pre-CPU empty resume lifecycle, plus unchanged complete audit checks."""
import json
from pathlib import Path
from cx64_frozen_probe import c,media
require=c.require
PAGE,PAGES,LOG,BLOCK,MEDIA_BYTES=media.PAGE,media.PAGES,media.LOG,media.BLOCK,media.MEDIA_BYTES

def audit(path, delta):
    rows=[json.loads(line) for line in Path(path).read_text().splitlines()]
    require(len(rows)>=8,'incomplete actual resume audit')
    require(rows[0]['kind']=='audit-start','missing startup')
    for seq,(kind,value) in enumerate((('snapshot-resume-begin',0),('deinitialize',0),('initialize',1)),1):
        expected=dict(kind=kind,seq=seq,pc_raw=0,value=value,state=0,row=0,column=0,dirty_blocks=0,
                      pending_address_bytes_observed_on_previous_cx_write=0)
        require(rows[seq]==expected,'not exact pre-CPU empty-controller resume lifecycle')
    require([x['kind'] for x in rows if x['kind'] in ('snapshot-resume-begin','deinitialize','initialize')]==
            ['snapshot-resume-begin','deinitialize','initialize'],'extra or late resume lifecycle event')
    pending = None; intents = commits = 0; seq = 0
    resumes = 0
    single = {}; cp_sites = cp_runs = cp_run_hooks = 0
    allowed = {'audit-start','initialize','nand-command','mutation-intent','mutation-committed',
               'snapshot-resume-begin','deinitialize','save-changes-attempt','save-changes-blocked','snapshot-suspend','summary',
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
