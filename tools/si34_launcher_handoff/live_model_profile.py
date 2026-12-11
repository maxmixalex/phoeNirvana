#!/usr/bin/env python3
"""Exact, independent admission of the host-only CP15 audit replacement."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import check,read_json,pinned,file_pin

STOCK_MODEL_SHA='c864383b6931e8dd4d10c6e1c62681fdfc4d1086f433ea68c03f895b99259787'
AUDIT_MODEL_SHA='119a840670c477bd88eb1e5aa727c5396469691745212a8a474b90662810353a'


def model_profile(build_pin,tests_pin,comparison_pin,from_model):
    build_path=pinned(build_pin,1024*1024);build=read_json(build_path)
    tests=read_json(pinned(tests_pin,1024*1024));comparison=read_json(pinned(comparison_pin,1024*1024))
    check(build['schema']=='si34-reset-model-build/1' and
          build['binary']['sha256']==AUDIT_MODEL_SHA and build['binary']['bytes']==3027552,
          'unknown new audit executable')
    pinned(build['binary'],8*1024*1024);pinned(from_model,8*1024*1024)
    check(from_model['sha256'] in (STOCK_MODEL_SHA,AUDIT_MODEL_SHA),'unknown prior executable')
    profile=build['host_CP15_audit_profile']
    check(profile['schema']=='si34-host-cp15-mva-audit-profile/1' and
        profile['encoding']=='mva-u32-step1024-v1' and profile['observation']=='pre-effect-hook' and
        profile['guest_CP15_code_changed'] is False and profile['NAND_semantics_changed'] is False and
        profile['snapshot_layout_changed'] is False and profile['fallback_site_limit_unchanged'] is True and
        profile['bounded_state_bytes']==56 and profile['exact_opcode']=='0xee080f37' and
        profile['stride']==1024 and profile['maximum_run_count']==4194304 and
        profile['acceptance_requires_zero_process_exit_and_final_coverage'] is True,'profile semantics differ')
    for role in ('after','helper','tool'):pinned(profile[role],1024*1024)
    check(tests['schema']=='si34-cp15-audit-encoding-verification/1' and tests['passed'] is True and
        tests['build']==build_pin and tests['guest_MCR_executed'] is False and
        tests['host_observation_tests_only'] is True and tests['whole_system_acceptance'] is False,
        'encoding fixture evidence must not be mistaken for guest execution')
    check([(x['name'],x['exit'],x['passed'])for x in tests['cases']]==
          [('full',0,True),('mixed',0,True),('overflow',93,True),('io-failure',91,True),('tail-failure',91,True)],
          'missing exact encoding/overflow/output-failure controls')
    for row in tests['cases']:pinned(row['audit'],1024*1024)
    for role in ('source','executable','tool'):pinned(tests[role],1024*1024)
    check(comparison['schema']=='si34-host-audit-model-source-comparison/1' and
        comparison['guest_CP15_implementation_identical'] is True and
        comparison['NAND_device_implementation_identical'] is True and
        comparison['guest_execution_performed'] is False,'model semantics comparison missing')
    old_root=Path(comparison['old_build']).resolve(strict=True)
    new_root=Path(comparison['new_build']).resolve(strict=True)
    check(new_root==build_path.parent and
        (new_root/'headless-usb-pmu-pl022-v2/phoe-harness').resolve()==Path(build['binary']['path']).resolve(),
        'comparison does not refer to the executed build directory')
    old_binary=file_pin(old_root/'headless-usb-pmu-pl022-v2/phoe-harness')
    check(old_binary['sha256']==STOCK_MODEL_SHA,'source comparison old binary differs')
    changed={x['path']:x for x in comparison['changed']}
    check(set(changed)=={'core-usb-pmu-pl022-v2/nand_audit.inc','core-usb-pmu-pl022-v2/mva_runs.inc'},
        'model change exceeds the two host-only instrumentation files')
    for rows,unchanged in ((comparison['unchanged_code_files'],True),(comparison['changed'],False)):
        for row in rows:
            rel=Path(row['path']);check(not rel.is_absolute() and '..'not in rel.parts,'unsafe source member')
            actual=file_pin(new_root/rel)
            check(actual['sha256']==row['sha256'] and actual['bytes']==row['bytes'],'new model source differs')
            old=old_root/rel
            if unchanged:check(old.is_file() and file_pin(old)['sha256']==row['sha256'],'old source comparison differs')
            elif row['prior_sha256'] is None:check(not old.exists(),'helper unexpectedly existed in old model')
            else:check(old.is_file() and file_pin(old)['sha256']==row['prior_sha256'],'prior audit source differs')
    return dict(schema='si34-explicit-host-audit-model-transition/1',from_model=from_model,
        to_model=build['binary'],model_build=build_pin,encoding_tests=tests_pin,source_comparison=comparison_pin,
        encoding=profile['encoding'],guest_CP15_semantics_changed=False,NAND_semantics_changed=False,
        snapshot_layout_changed=False,new_guest_run_acceptance_inherited=False,
        acceptance_requires_zero_process_exit_and_final_coverage=True,
        physical_release_allowed=False,validator=file_pin(Path(__file__)))


def cp15_coverage(events):
    """Validate every record arithmetically, without materializing 4M rows."""
    try:
        select=lambda kind:[x for x in events if x.get('kind')==kind]
        starts=select('audit-start');footers=select('cp15-run-coverage');runs=select('cp15-write-run')
        coverage=select('audit-coverage')
        check(len(starts)==1 and events[0] is starts[0] and
            starts[0]['schema']=='legacy-cm-nand-audit/2-mva-runs','audit encoding start')
        check(len(coverage)==1 and events[-1] is coverage[0] and
            coverage[0]['complete'] is True and coverage[0]['overflow'] is False,
            'missing unique final successful audit coverage')
        check(len(footers)==1 and events[-2] is footers[0],'missing unique penultimate CP15 coverage footer')
        footer=footers[0];total=0;previous_end=0;complete_tlb_runs=[]
        for row in runs:
            for name in ('pc_raw','insn','first_value','stride','count','last_value','first_hook_ordinal','before_next_event_seq'):
                check(type(row[name])is int and row[name]>=0,'CP15 run integer field')
            check(row['pc_raw']<=0xffffffff and row['insn']==0xee080f37 and row['stride']==1024 and
                row['encoding']=='mva-u32-step1024-v1' and row['observation']=='pre-effect-hook', 'unknown run encoding')
            check(1<=row['count']<=4194304 and row['first_value']%1024==0 and
                row['last_value']==row['first_value']+(row['count']-1)*1024 and row['last_value']<2**32,
                'run is not an exact bounded non-wrapping sequence')
            check(row['first_hook_ordinal']>=1 and row['first_hook_ordinal']>=previous_end and
                row['before_next_event_seq']>=1,'run ordinals overlap')
            previous_end=row['first_hook_ordinal']+row['count'];total+=row['count']
            if row['pc_raw']==0xa40000a0 and row['first_value']==0 and row['count']==4194304:
                complete_tlb_runs.append(row)
        mapped=0
        for row in select('cp15-write-site'):
            check(type(row['count'])is int and 1<=row['count']<2**64,'fallback count bounds')
            mapped+=row['count']
        for name in ('observed_hooks','compressed_hooks','run_records','pending_hooks'):
            check(type(footer[name])is int and 0<=footer[name]<2**64,'CP15 footer integer field')
        check(footer['encoding']=='mva-u32-step1024-v1' and footer['scope']=='pre-effect-observations-not-confirmed-execution' and
            footer['guest_semantics_changed'] is False and footer['pending_hooks']==0 and
            footer['run_records']==len(runs) and footer['compressed_hooks']==total and
            footer['observed_hooks']==total+mapped and previous_end<=footer['observed_hooks']+1,
            'CP15 coverage/count mismatch')
        return dict(passed=True,encoding='mva-u32-step1024-v1',run_records=len(runs),compressed_hooks=total,
            mapped_hooks=mapped,observed_hooks=footer['observed_hooks'],full_SRAM_TLB_sweep_records=complete_tlb_runs,
            final_coverage=True,requires_zero_process_exit=True,confirmed_instruction_effects=False)
    except (KeyError,TypeError,ValueError,IndexError)as error:
        return dict(passed=False,reason=str(error),confirmed_instruction_effects=False)
