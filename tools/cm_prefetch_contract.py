#!/usr/bin/env python3
"""Independent source and trace contract for the CM prefetch observer."""
import gzip
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from build_cm_prefetch_observer import verify,COMMAND
from si34_reset_run import pin
from validate_si34_usb_cable_model import check,exact
from si34_private_samples import arm_layout

PROFILE='si34-cm-prefetch-observer-r1'
RANGES=[[0,0x80000],[0x11800000,0x11900000]]
UNSUPPORTED={'bad-access','usb-pmu-gate-fault','pl022-model-fault','pwm-register-model-fault'}


def permitted(pc,width):
    check(width in (2,4),'unknown instruction width')
    fetch=pc&~(width-1)
    return any(lo<=fetch and fetch+width<=hi for lo,hi in RANGES)


def verify_build(build_path,tests_path):
    build_path=build_path.resolve(strict=True);tests_path=tests_path.resolve(strict=True)
    b=json.loads(build_path.read_text());s=verify(build_path.parent);t=json.loads(tests_path.read_text())
    check(b['schema']=='cm-prefetch-observer-build/1' and b['command']==COMMAND and b['compiled'],'new build required')
    exact(b['source']);exact(b['binary']);exact(b['log'])
    check(b['source']==pin(build_path.parent/'SOURCE.json') and
          Path(b['binary']['path'])==build_path.parent/'headless-usb-pmu-pl022-v2/phoe-harness','build output identity')
    check(not b['GPIO_fix_included'] and not b['guest_executed'] and not b['whole_model_admission'],'scope was promoted')
    check((build_path.parent/'model_profile.h').read_text()=='#define PHOE_MODEL_PROFILE "'+PROFILE+'"\n#define PHOE_UART_SNAPSHOT_JSON "true"\n','profile identity differs')
    check(t['schema']=='cm-prefetch-observer-host-components/1' and t['passed'] and t['core_cases']==54
        and t['negative_original_fetch_cases']==2 and t['translation_rejected'] and t['actual_CLI_rejections']==8,
        'required host controls absent')
    check(t['build']==pin(build_path) and t['source']==b['source'] and t['model_binary']==b['binary'],'host tests bound another model')
    check(not any(t[k]for k in ('firmware_executed','synthetic_instruction_executed','NAND_opened','GPIO_fix_included','whole_model_admission')),'host-test scope differs')
    for r in t['tools']+t['binaries']+[t['trace']]:exact(r)
    for r in t['commands']:exact(r['log'])
    with Path(b['binary']['path']).open('rb')as f:
        elf=ELFFile(f);symbols={sym.name for sym in elf.get_section_by_name('.symtab').iter_symbols()}
    check({'pn_before_fetch','cpu_arm_loop','cpu_thumb_loop'}<=symbols and 'translation_enter'not in symbols,
          'prefetch symbols missing or translated execution present')
    layout=arm_layout(Path(b['binary']['path']))
    return dict(build=pin(build_path),source=b['source'],tests=pin(tests_path),binary=b['binary'],arm_layout=layout,
        profile=PROFILE,GPIO_fix_included=False,translation_enter_present=False,
        source_bytes_verified=True,whole_model_admission=False)


def trace_contract(path,summary,opcodes):
    configs=[];profiles=[];guard_configs=[];stops=[];bad=[];faults=[];initial=[]
    io=0;first_bc=None;last_io=-1;last_watch=-1;watch_counts={};gate_counts={}
    with Path(path).open()as f:
        for line in f:
            e=json.loads(line);k=e['kind']
            check(not k.startswith('injected-'),'guest injection event')
            check(k!='instruction','instruction trace outside fixed trace-zero contract')
            if 'step'in e:check(type(e['step'])is int and 0<=e['step']<=summary['instructions'],'event beyond endpoint')
            if k=='configuration':configs.append(e)
            elif k=='canonical-model-profile':profiles.append(e)
            elif k=='prefetch-guard-configuration':guard_configs.append(e)
            elif k=='observer-prefetch-stop':stops.append(e)
            elif 'prefetch'in k:raise ValueError('unreviewed prefetch event: '+k)
            elif k=='cpu-exception':faults.append(e)
            elif k=='pc-watch':
                check(e['pc']in opcodes and e['opcode']==opcodes[e['pc']],'watch not original fixed opcode')
                check(permitted(e['pc'],e['width']),'a forbidden instruction reached the post-fetch watch')
                last_watch=max(last_watch,e['step']);watch_counts[e['pc']]=watch_counts.get(e['pc'],0)+1
                if e['pc']==0 and e['step']==0:initial.append(e)
            if k=='mmio':
                io+=1;last_io=max(last_io,e['step'])
                check(any(lo<=e['pc']<hi for lo,hi in RANGES),'MMIO from forbidden PC')
                if e['address']==0x900b0018:
                    key=(e['pc'],e['write'],e['value']);gate_counts[key]=gate_counts.get(key,0)+1
            if k in UNSUPPORTED:bad.append(e)
            if k=='mmio'or k in UNSUPPORTED:
                if 0xbc000000<=e['address']<0xc0000000 and first_bc is None:first_bc=e
    check(len(configs)==1 and configs[0]['initial_state']=='synthetic-reset' and configs[0]['entry']==0
          and configs[0]['product']==0x110 and len(initial)==1,'fresh CM reset source missing')
    check(len(profiles)==1 and profiles[0]['profile']==PROFILE and summary['canonical_model_profile']==PROFILE,'new profile record differs')
    expected=dict(kind='prefetch-guard-configuration',enabled=True,allow_ranges=RANGES,
        before_alignment_and_instruction_fetch=True,virtual_addresses=True,
        whole_fetch_must_fit_one_range=True,translated_execution_supported=False)
    check(guard_configs==[expected],'guard configuration missing/duplicate/changed')
    g=summary['prefetch_guard']
    check(g['enabled']and g['allow_ranges']==RANGES and g['checks']>=summary['instructions']
        and g['instruction_fetched_at_stop']is False and g['guest_state_modified_by_guard']is False,'guard summary differs')
    check(io==summary['mmio_accesses']and len(bad)==summary['unsupported_accesses'],'incomplete IO/unsupported coverage')
    declared={r['pc']:r for r in summary['pc_watches']}
    check(len(declared)==len(summary['pc_watches'])and set(declared)==set(opcodes),'watch declaration differs')
    for pc,row in declared.items():
        check(row['records']==min(row['hits'],8)==watch_counts.get(pc,0),'watch trace count differs')
    check(summary['machine_resets']==0 and not summary['timed_key_events']and not summary['timed_touch_events']
        and not summary['usb_actions']and not summary['usb_actions_started'],'reset or guest input outside plan')
    check(len(stops)<=1,'duplicate guard stop')
    check(not first_bc or (bad and first_bc['step']==bad[0]['step']and
        first_bc['address']==bad[0]['address']),'BC access did not stop at first unsupported')
    check(sum(summary['exception_counts'][i]for i in (1,3,4))==len(faults),'fault trace incomplete')
    reason=summary['stop_reason']
    if reason=='observer-prefetch-range':
        check(len(stops)==1 and g['stopped']and not bad and not faults,'missing/conflicting prefetch stop')
        e=stops[0]
        check(not permitted(e['pc'],e['width']) and e['width']==(2 if e['cpsr']&0x20 else 4),'stop not forbidden fetch')
        check(e['fetch_address']==(e['pc']&~(e['width']-1)),'raw/aligned PC mismatch')
        check(all(e[k]is False for k in ('instruction_fetched','instruction_executed','guest_state_modified'))
            and 'opcode'not in e,'prefetch event claims a fetch or mutation')
        for key in ('step','pc','fetch_address','width','cpsr'):check(g[key]==e[key],'guard stop/summary differs')
        check(e['step']==summary['instructions']and e['pc']==summary['pc']==summary['registers'][15]
            and e['cpsr']==summary['cpsr'],'CPU endpoint not unchanged at stop')
        check(last_io<e['step']and last_watch<e['step'],'post-fetch work at/after range stop')
        outcome='prefetch-window-exit'
    else:
        check(not stops and not g['stopped'],'unreported/conflicting guard stop')
        if bad:
            check(not faults,'compound unsupported/CPU fault requires separate review')
            check(all(e['step']==bad[0]['step']for e in bad)and reason in UNSUPPORTED,'continued after unsupported')
            check(summary['instructions']==bad[0]['step']+1 and last_io<=bad[0]['step']and last_watch<=bad[0]['step'],
                'instruction executed after unsupported')
            check(not first_bc or (first_bc['step']==bad[0]['step']and first_bc['address']==bad[0]['address']),
                'BC access was not stopped at first unsupported')
            outcome='first-BC-unsupported'if first_bc else'earlier-unsupported'
        elif reason=='cpu-fault-before-vector':
            check(len(faults)==1 and faults[0]['step']==summary['instructions']and
                faults[0]['vector']==summary['halted_exception'],'fault record differs')
            outcome='earlier-CPU-fault'
        else:
            check(not faults and first_bc is None and reason in ('instruction-limit','guest-time-limit'),'unreviewed stop')
            outcome='bounded-window'
    return dict(schema='cm-prefetch-Boot2-trace/1',outcome=outcome,guard_configuration=expected,
        guard_stop=stops[0]if stops else None,complete_MMIO_count=io,complete_unsupported_count=len(bad),
        first_BC=first_bc,first_unsupported=bad[0]if bad else None,CPU_fault=faults[0]if faults else None,
        original_watch_record_counts=[dict(pc=p,records=n)for p,n in sorted(watch_counts.items())],
        PMU_gate_counts=[dict(pc=p,write=wr,value=v,count=n)for(p,wr,v),n in sorted(gate_counts.items())],
        unsupported_values_are_hardware_state=False,GPIO_corrected=False,
        physical_gate_semantics_verified=False,controller_subtype_established=False,
        original_Off_complete=False,whole_system_qualified=False)


def snapshot_cpu(path,snapshot_report,summary,layout):
    """Compare serialized current registers/CPSR using the exact new ELF DWARF."""
    with gzip.open(path,'rb')as f:
        f.seek(snapshot_report['layout']['cpu_offset']);raw=f.read(layout['bytes'])
    check(len(raw)==layout['bytes'],'snapshot CPU truncated')
    offsets=layout['offsets'];registers=list(struct.unpack_from('<16I',raw,offsets['reg']))
    cpsr=struct.unpack_from('<I',raw,offsets['cpsr_low28'])[0]
    for shift,name in ((31,'cpsr_n'),(30,'cpsr_z'),(29,'cpsr_c'),(28,'cpsr_v')):
        flag=raw[offsets[name]];check(flag in (0,1),'snapshot CPSR flag invalid');cpsr|=flag<<shift
    check(registers==summary['registers']and cpsr==summary['cpsr'],'snapshot registers/CPSR differ')
    return dict(all_16_registers_equal=True,CPSR_equal=True,cpsr=cpsr,pc=registers[15],
        compiler_derived_layout=layout,full_device_resume_qualification=False)
