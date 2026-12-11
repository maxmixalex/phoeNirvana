#!/usr/bin/env python3
"""Check observed differences between explicitly named reset actions."""
import argparse, json
from pathlib import Path
from si34_reset_run import pin

CPU = ('registers','cpsr','control','ttbr','domain','pc')

def require(ok, message):
    if not ok:
        raise ValueError(message)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--matrix',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    a = ap.parse_args(); root = a.matrix.resolve(strict=True)
    matrix = json.loads((root/'RESULT.json').read_text())
    require(matrix['all_scheduled_actions_finished'],'unfinished matrix')
    cases = {}
    for case in matrix['results']:
        experiment = case['experiment']
        require(pin(experiment['path'])==experiment,'experiment changed')
        reports=[]
        for analysis in case['analyses']:
            p=analysis['analysis'];require(pin(p['path'])==p,'analysis changed')
            reports.append(json.loads(Path(p['path']).read_text()))
        cases[case['action']] = (json.loads(Path(experiment['path']).read_text()), reports)
    checks=[]
    def record(name, value):
        require(value,name);checks.append(name)
    def phase(report, name):
        return next(x for x in report['phases'] if x['phase']==name)
    for name, after_name in [('continue','continued-without-reset'),('cpu-only','after-cpu-only'),
                             ('controller-only','after-controller-only'),('whole-model','whole-model-reset-return')]:
        experiment, reports=cases[name];r=reports[0]
        before, after=phase(r,'before-event'),phase(r,after_name)
        b,c=before['volatile_observation'],after['volatile_observation']
        record(name+': named action and clean bounded segment',r['capture_complete'] and r['normal_guest_segment_clean'])
        record(name+': committed NAND unchanged at reset boundary',before['media']['sha256']==after['media']['sha256'])
        if name!='whole-model':
            record(name+': all 32 MiB SDRAM unchanged at boundary',before['memory']['SDRAM_sha256']==after['memory']['SDRAM_sha256'])
        if name in ('continue','controller-only'):
            record(name+': CPU register and CP15 fields preserved',all(b[k]==c[k] for k in CPU))
        if name in ('continue','cpu-only','whole-model'):
            record(name+': NAND controller fields preserved',b['nand_controller']==c['nand_controller'])
        if name in ('cpu-only','whole-model'):
            record(name+': reset CPU fields observed',not any(c['registers']) and c['control']==0x50078 and
                c['cpsr']==0xd3 and c['ttbr']==c['domain']==c['pc']==0)
        if name=='controller-only':
            n=c['nand_controller']
            record(name+': reset NAND controller fields observed',n['state']==255 and n['known'] and n['writable'] and
                all(n[k]==0 for k in ('row','column','buffer_position','remaining_address_bytes','area_pointer',
                    'phx_operation','phx_op_size','phx_ram_address','phx_ecc')))
        if name=='whole-model':
            record(name+': existing reset clears SDRAM',after['memory']['SDRAM_nonzero_bytes']==0)
            record(name+': machine and scheduler reset counters advance once',c['machine_resets']==b['machine_resets']+1 and
                c['scheduler_resets']==b['scheduler_resets']+1)
        else:
            record(name+': whole-machine and scheduler reset counters do not advance',c['machine_resets']==b['machine_resets'] and
                c['scheduler_resets']==b['scheduler_resets'])
    for name, code in [('process-cut',-9),('power-cycle-model',86)]:
        experiment,reports=cases[name];first=experiment['segments'][0];r=reports[0]
        record(name+': actual expected process termination observed',first['returncode']==code and first['expected_process_cut_observed'])
        record(name+': captured boundary complete without a normal guest stop',r['capture_complete'] and not r['normal_guest_segment_clean'])
        record(name+': normal exit audit/footer and delta absent',not r['audit_complete_footer'] and
            not (Path(first['plan']['path']).parent/'final.delta').exists())
    experiment,reports=cases['power-cycle-model'];first,second=experiment['segments']
    before=phase(reports[0],'before-event');initial=phase(reports[1],'initial')
    cold_plan=json.loads(Path(second['plan']['path']).read_text())
    record('power-cycle-model: restart consumes exactly captured committed media',before['media']['sha256']==initial['media']['sha256'])
    record('power-cycle-model: cold CPU and cleared SDRAM observed',initial['pc']=='0x0' and initial['memory']['SDRAM_nonzero_bytes']==0)
    record('power-cycle-model: no snapshot or payload resumed',cold_plan['cold_boot1_start'] and not cold_plan['cpu_state_from_snapshot'] and
        not cold_plan['raw_payload_intervention'] and 'snapshot' not in cold_plan['input_roles'] and 'payload' not in cold_plan['input_roles'])
    record('power-cycle-model: cold segment reaches Boot2 and stock entry cleanly',second['normal_guest_segment_clean'] and
        all(any(w['pc']==p and w['hits']>=1 for w in reports[1]['pc_watches']) for p in (0x11800000,0x10000000)))
    result={'schema':'si34-explicit-reset-observed-contract/1','matrix':pin(root/'RESULT.json'),
        'passed':True,'checks':checks,'checks_passed':len(checks),'actual_CPU_guest_execution':True,
        'physical_reset_equivalence':False,'electrical_torn_page_modeled':False,
        'semantic_file_integrity_proven':False,'guest_application_close_proven':False,
        'CM_whole_model_reset_preserves_NAND_controller':True,
        'initial_incorrect_reset_assumption':pin(root/'verification-initial-assumption-failed.json'),'tool':pin(__file__)}
    with a.output.open('x') as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps({'passed':True,'checks':len(checks),'output':str(a.output)}))

if __name__=='__main__':main()
