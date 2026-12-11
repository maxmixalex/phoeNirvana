#!/usr/bin/env python3
"""Independent final Standard relaunch binding, with explicit ec552 inventory.

Uses the original stock-select STEP as ancestry. The new output schema is not
presented as a legacy STEP or automatically consumed by any executor.
"""
import argparse,json,sys
from pathlib import Path
from si34_standard_return_context import context,current_stock,recheck_context,pin,checked,read,check
from si34_standard_return_inventory import baseline,ec_inventory,source_pins
from run_standard_return_inventory import validate_completed

def integrity(ctx,inventory_plan,inventory_result,endpoint_path):
 plan,after,completed=validate_completed(inventory_result);endpoint=read(endpoint_path)
 check(completed['plan']==pin(inventory_plan),'completed inventory plan differs')
 media=endpoint['paired_state']['NAND'];origin=plan['source_pair']['NAND']
 check(all(origin[k]==media[k]for k in ('bytes','sha256')),'inventory must read exact final selected media')
 before,before_proof=baseline(ctx);after_proof=completed['independent_native_checks']
 equality,name=compare_files(ctx,before,after)
 _,value,_=ctx
 return dict(equality,before=before_proof,after=after_proof,inventory_plan=pin(inventory_plan),
  monitored_inventory=pin(inventory_result),exact_selected_endpoint=pin(endpoint_path),
  original_backup_retained_byte_exact=True,backup_path=name,
  exact_r6_upload=value['first_upload'],runtime_revision=value['revision'],
  original_baseline_verdict_unchanged=True,original_ARM_complete_reads_and_EOF_and_close=True,
  native_readonly_probe_writes=0,inner_LOGFS_reopen_qualified=False)

def compare_files(ctx,before,after):
 m,value,_=ctx;completion=read(checked(value['installation_completion']))
 promoter=read(checked(completion['inputs']['promoter']))
 name='A:\\'+promoter['backup_native_path'].lstrip('/').replace('/','\\')
 old=promoter['expected_old_container']
 for rows in (before,after):
  hits=[x for x in rows if x['path']==name]
  check(len(hits)==1 and not hits[0]['attr']&16 and all(hits[0][k]==old[k]for k in ('bytes','sha256')),
   'original Full backup is not retained byte-exact')
 equality=m.expected_files(before,after,read(checked(value['build'])))
 return equality,name

def prepare(session,parent,boot,previous,review,ui,inventory_plan,inventory_result,output,run_output):
 inputs=dict(zip(('session','parent','boot','previous','review','ui','inventory_plan','inventory_result'),
  [pin(p)for p in (session,parent,boot,previous,review,ui,inventory_plan,inventory_result)]))
 sources=source_pins()
 ctx=context(session);m,value,loaded=ctx
 endpoint,parent_plan,stock=current_stock(ctx,parent,boot)
 data=read(ui);m.ui_shape('relaunch',data,value);loaded['run_si2_ui_step'].compile_plan(data)
 visual=m.review_frame(Path(review),Path(parent),endpoint,'relaunch',pin(ui))
 prior=m.chain('relaunch',Path(parent),parent_plan,Path(previous),pin(session))
 old=read(previous);check(old['evidence']['boot']==pin(boot),'previous stock-select has a different returned anchor')
 files=integrity(ctx,inventory_plan,inventory_result,parent)
 check(all(pin(ref['path'])==ref for ref in inputs.values())and source_pins()==sources,
  'relaunch inputs/source changed during validation')
 out=Path(output).absolute();future=Path(run_output).absolute()
 check(not out.exists()and not future.exists(),'new host STEP and future run required')
 check(not any(p.is_symlink()for path in (out,future)for p in (path,*path.parents)),'output path symlink')
 argv=[sys.executable,value['planner']['path'],'--parent',str(Path(parent).resolve()),
  '--build',value['build']['path'],'--phase','ui','--ui',str(Path(ui).resolve()),
  '--output',str(future/'segment'),'--nand-child',str(future/'media.child.raw'),
  '--installation-completion',value['installation_completion']['path'],'--installation-revision',value['revision']['path']]
 for flag,role in (('build','model_build'),('tests','encoding_tests'),('comparison','source_comparison')):
  argv+=['--audit-model-'+flag,value['model_evidence'][role]['path']]
 record=dict(schema='si34-standard-return-relaunch-step/1',session=inputs['session'],phase='relaunch',
  sources=sources,input_pins=inputs,parent=inputs['parent'],parent_pair=endpoint['paired_state'],previous=prior,
  previous_is_original_stock_select_STEP=True,review=visual,UI=inputs['ui'],
  evidence=dict(boot=inputs['boot'],stock_endpoint=stock,outer_integrity=files),prepare_argv=argv,
  execute_argv=[sys.executable,value['executor']['path'],'--plan',str(future/'segment/PLAN.json')],
  automatic_next_step_allowed=False,executor_admission_extended=False,guest_executed=False,NAND_copied=False,
  complete_Home_acceptance_asserted=False,physical_execution_allowed=False,
  future_run_output=str(future),legacy_STEP_schema_reused=False,existing_space_time_and_model_gates_unchanged=True)
 recheck_context(ctx)
 check(all(pin(ref['path'])==ref for ref in inputs.values())and source_pins()==sources,
  'relaunch inputs/source changed before publication')
 out.mkdir()
 with (out/'STEP.json').open('x')as f:f.write(json.dumps(record,indent=2)+'\n')
 return pin(out/'STEP.json')

if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('session','parent','boot','previous','review','ui','inventory-plan','inventory-result','output','run-output'):
  p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();print(json.dumps(prepare(a.session,a.parent,a.boot,a.previous,a.review,a.ui,a.inventory_plan,a.inventory_result,a.output,a.run_output)))
