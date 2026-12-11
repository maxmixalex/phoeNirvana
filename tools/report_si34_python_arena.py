#!/usr/bin/env python3
"""Read the installed Python-arena module identity and counters without execution."""
import argparse
import json
from pathlib import Path
import struct
import sys

from build_si34_python_arena import load_module, contract, verify_python_arena, observation_image, counter_regions
from si34_memory_fontbanks import BASE, pin, require
sys.path.insert(0,str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('run','build','module','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();run=json.loads(a.run.read_text());build=json.loads(a.build.read_text())
    require(run['model_segment_accepted'] and run['clean_model_segment'] and run['returncode']==0,
        'completed accepted ordinary endpoint required')
    plan=json.loads(Path(run['plan']['path']).read_text())
    require(pin(run['plan']['path'])==run['plan'] and plan['build']==pin(a.build),'ordinary plan/build binding')
    require(pin(build['runtime']['path'])==build['runtime'],'runtime metadata identity')
    runtime=json.loads(Path(build['runtime']['path']).read_text())
    matches=[m for m in runtime['native_modules']if m.get('manifest')==pin(a.module)]
    require(len(matches)==1,'Python module not uniquely bound to this candidate runtime')
    module=load_module(a.module);blob=contract(module)
    snapshot=Path(run['paired_state']['snapshot']['path'])
    require(pin(snapshot)==run['paired_state']['snapshot'],'exact paired snapshot')
    inputs=[pin(x)for x in (a.run,a.build,a.module,snapshot,Path(build['runtime']['path']))]
    ram,layout=read_ram(snapshot,run['summary']);checked=observation_image(ram,module)
    stats_address=module['symbols']['pnpy_stats'];stats_offset=stats_address-BASE
    fields=module['stats_fields'];count=len(fields);nbytes=count*4
    stats=dict(zip(fields,struct.unpack_from('<'+str(count)+'I',ram,stats_offset)))
    # Only the manifest-declared mutable counter words are excluded from the
    # static binary identity check. This is a host observation copy, not guest RAM.
    placement_stats=None
    if module['schema'].endswith('/3'):
        placement_address=module['symbols']['pnpy_placement_stats']
        placement_fields=module['placement']['stats_fields'];placement_bytes=4*len(placement_fields)
        placement_stats=dict(zip(placement_fields,struct.unpack_from('<'+str(len(placement_fields))+'I',
            ram,placement_address-BASE)))
    # The preserved CLI parser may legitimately change its existing size global
    # after boot. Static apply/verify checks its initial image value; this live
    # reader reports the current value and excludes it from that static check.
    default_offset=0x1132b4f4-BASE
    current_default=struct.unpack_from('<I',ram,default_offset)[0]
    original_raw=Path(module['raw']['path']).read_bytes()
    checked[default_offset:default_offset+4]=original_raw[default_offset:default_offset+4]
    verified=verify_python_arena(checked,module)
    require(inputs==[pin(x['path'])for x in inputs],'observation inputs changed')
    report=dict(schema='si34-ordinary-python-arena-module-observation/1',passed=True,
        inputs=inputs,tool=pin(__file__),snapshot_layout=layout,verified=verified,
        actual_module_code_and_all_hooks_equal=True,
        mutable_counter_words=sum(len(fields)for _,fields in counter_regions(module)),
        native_current_default_arena_bytes=current_default,
        original_CLI_mutable_size_global_excluded_from_static_image_check=0x1132b4f4,
        stats=stats,allocation_entry_observed=stats['calls']>0,
        preferred_success_observed=stats['preferred_successes']>0,
        original_fallback_success_observed=stats['original_fallback_successes']>0,
        counters_are_endpoint_observations_not_allocation_ownership_leases=True,
        last_pointer_may_already_have_been_freed=True,
        GC_live_arena_requires_separate_GC_observer=True,
        new_guest_execution=False,guest_RAM_modified=False,original_NAND_modified=False,
        ordinary_50000_item_result_inferred=False,whole_system_qualified=False)
    if placement_stats is not None:
        report.update(placement_stats=placement_stats,placement_is_opportunistic_not_atomic=True,
            placement_lowest_free_is_call_endpoint_only=True)
    with a.output.open('x')as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),passed=True,stats=stats)))


if __name__=='__main__':main()
