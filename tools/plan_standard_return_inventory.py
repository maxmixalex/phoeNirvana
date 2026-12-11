#!/usr/bin/env python3
"""Prepare a host-only ec552 readonly inventory command for returned r6 media.

There is deliberately no run/execute subcommand. A recorded native command is
not execution authorization or an outer resource monitor.
"""
import argparse,json,shutil
from pathlib import Path
from si34_standard_return_context import context,current_stock,recheck_context,pin,read,check
from si34_standard_return_inventory import ec_profile,baseline,command_for,source_pins,BOUNDS

def plan_value(session,parent,boot,output):
 from run_standard_return_inventory import environment
 sources_before=source_pins()
 inputs_before=[pin(p)for p in (session,parent,boot)]
 ctx=context(session);endpoint,_,proof=current_stock(ctx,parent,boot)
 _,before=baseline(ctx);recipe,profile=ec_profile();out=Path(output).absolute()
 check(not any(p.is_symlink()for p in (out,*out.parents)),'output path symlink')
 value=dict(schema='si34-standard-return-inventory-plan/1',session=pin(session),parent=pin(parent),boot=pin(boot),
  source_pair=endpoint['paired_state'],stock_endpoint=proof,preupload_baseline=before,
  diagnostic_profile=profile,sources=source_pins(),output=str(out),native_output=str(out/'native'),
  native_command=command_for(recipe,endpoint['paired_state']['NAND'],out/'native'),bounds=BOUNDS,
  required_environment=environment(),python=pin(__import__('sys').executable),
  execution_admitted=False,external_monitored_execution_required=True,guest_executed=False,
  NAND_copied=False,snapshot_resumed=False,baseline_expected_manifest_overridden=False,
  physical_execution_allowed=False,only_native_inventory_profile='ec552-fresh-original31-readonly',
  ordinary_endpoint_model_is_separate='119a-original-ordinary-return',
  no_stage2_inner_inventory_or_GUI_qualification=True)
 check(source_pins()==sources_before,'adapter sources changed during preparation')
 check(inputs_before==[pin(p)for p in (session,parent,boot)],'plan inputs changed during preparation')
 recheck_context(ctx);return value

def validate_plan(path):
 path=Path(path).resolve(strict=True);r=read(path)
 check(path==Path(r['output'])/'PLAN.json','fixed plan output path required')
 expected=plan_value(r['session']['path'],r['parent']['path'],r['boot']['path'],r['output'])
 check(r==expected,'complete current-stock inventory plan differs');return r

def prepare(session,parent,boot,output):
 out=Path(output).absolute();check(not out.exists(),'new host output required')
 check(shutil.disk_usage(out.parent).free>=BOUNDS['prepare_free_MiB']*1024**2,'original preparation space gate')
 value=plan_value(session,parent,boot,out)
 out.mkdir()
 with (out/'PLAN.json').open('x')as f:f.write(json.dumps(value,indent=2)+'\n')
 return pin(out/'PLAN.json')

if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__)
 for name in ('session','parent','boot','output'):p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();print(json.dumps(prepare(a.session,a.parent,a.boot,a.output)))
