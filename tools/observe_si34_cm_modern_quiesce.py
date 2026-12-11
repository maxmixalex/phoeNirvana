#!/usr/bin/env python3
"""Inspect a completed PN0306 ordinary modern Off attempt without resuming it.

Accepting a stopped failure for diagnosis never makes it a continuation parent.
All CPU, SRAM, GPIO, PMU and DMA values come from the actual exported state.
No guest executes and no source state is modified.
"""
import argparse
import gzip
import hashlib
import json
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from pack_si34_cm_power_evidence import ram_offset
from review_si34_cm_power_functional import MISC, observe, cpu_status
from si34_usb_cable_profile import pin

BASE = 0x113f724c
STARTS = (0xa4004000, 0xa4000000, 0xa4001000, 0xa40019f4, 0xa4012eb0)
SIZES = (0x4000, 0x100, 0x9f4, 0x101c, 0x200)


def inspect(result_path, runtime_path, output, phase='off'):
    result_path, runtime_path, output = map(Path, (result_path, runtime_path, output))
    r = json.loads(result_path.read_text())
    assert r['schema'] == 'si34-wfi-stock-segment/1'
    assert r['returncode'] == 0 and r['forced_stop'] is None
    assert r['inputs_unchanged'] and r['media_unchanged_during_guest']
    assert r['NAND_audit_complete'] and r['mutation_intents'] == r['commits']
    assert not r['snapshot_rewritten'] and not r['RAM_or_register_injection']
    plan = json.loads(Path(r['plan']['path']).read_text())
    assert pin(r['plan']['path']) == r['plan']
    assert (phase=='home' or plan['ordinary_key_events']) and not plan['CPU_only_reset']
    assert phase in ('home','off')
    if phase=='home':assert r['clean']
    assert (phase=='home' or not plan['ordinary_VBUS_events']) and not plan.get('ordinary_touch_events')
    assert not any(k.startswith('PN_SI34') for k in plan['environment'])
    binary = r['inputs']['binary']
    assert pin(binary['path']) == binary
    with Path(binary['path']).open('rb') as f:
        syms = ELFFile(f).get_section_by_name('.symtab')
        sizes = {n: syms.get_symbol_by_name(n)[0]['st_size'] for n in MISC}
        assert syms.get_symbol_by_name('pn_cm_dma')[0]['st_size'] == 64
        assert syms.get_symbol_by_name('pn_cm_sleep')[0]['st_size'] == 32
    assert list(sizes.values()) == [12,48,102,4096,12,8,24,72,1,20,120]
    snapshot = result_path.parent/'final.snp'
    inputs = dict(result=pin(result_path), plan=r['plan'], binary=binary,
                  snapshot=pin(snapshot), runtime_manifest=pin(runtime_path),
                  observer=pin(__file__),
                  snapshot_layout_reader=pin(Path(__file__).with_name('pack_si34_cm_power_evidence.py')),
                  snapshot_state_reader=pin(Path(__file__).with_name('review_si34_cm_power_functional.py')))
    runtime = json.loads(runtime_path.read_text())
    image = runtime['model_image']; assert pin(image['path']) == image
    if r['clean']:assert pin(snapshot)==r['paired_state']['snapshot']
    inputs['runtime_image'] = image
    endpoint = observe(snapshot, sizes)
    assert endpoint['PC'] == r['summary']['pc']
    offset = ram_offset(snapshot); memory = offset-0x80000
    with gzip.open(snapshot, 'rb') as f:
        def read_at(o, n):
            assert 0 < n <= 65536
            f.seek(o); b = f.read(n); assert len(b) == n; return b
        def physical(a, n):
            if 0x10000000 <= a < a+n <= 0x12000000:
                return read_at(offset+a-0x10000000, n)
            assert 0xa4000000 <= a < a+n <= 0xa4020000
            return read_at(offset+(32<<20)+a-0xa4000000, n)
        cpu = read_at(memory-212, 204)
        words = struct.unpack('<51I', cpu)
        low, full = cpu_status(cpu)
        assert words[15] == endpoint['PC'] and full == endpoint['CPSR']
        assert words[18]&1 and words[19]==0xa4004000
        def native(a, n):
            for page in range(a&~4095, a+n, 4096):
                first=struct.unpack('<I',physical(words[19]+4*(page>>20),4))[0]
                if first&3==2:
                    pa=(first&0xfff00000)|(page&0xfffff)
                else:
                    assert first&3==1
                    second=struct.unpack('<I',physical((first&0xfffffc00)+4*((page>>12)&255),4))[0]
                    assert second&3 in (1,2,3)
                    pa=((second&0xffff0000)|(page&0xffff)) if second&3==1 else ((second&0xfffff000)|(page&4095))
                assert pa==page
            return physical(a,n)
        table = native(BASE, 0x110)
        count = struct.unpack_from('<I', table, 0xac)[0]
        rows = []
        assert count <= 5
        for i in range(count):
            src, backup, n = struct.unpack_from('<3I', table, 0xb0+12*i)
            assert (src, n) == (STARTS[i], SIZES[i])
            assert 0x10000000 <= backup < backup+n <= 0x12000000
            actual, saved = physical(src,n), native(backup,n)
            rows.append(dict(source=src,backup=backup,bytes=n,equal=actual==saved,
                source_sha256=hashlib.sha256(actual).hexdigest(),
                backup_sha256=hashlib.sha256(saved).hexdigest()))
        f.seek(memory+(65<<20));misc={name:f.read(sizes[name]) for name in MISC}
        assert all(len(misc[n]) == sizes[n] for n in MISC)
        code=[]
        with Path(image['path']).open('rb') as source:
            for lo, hi in ((0x10107584,0x10107614),(0x10107188,0x101072d4),
                           (0x10106d74,0x10106f64),(0x10104ba8,0x10104be4)):
                actual=native(lo,hi-lo);source.seek(lo-0x10000000);expected=source.read(hi-lo)
                assert actual==expected
                code.append(dict(address=lo,bytes=hi-lo,sha256=hashlib.sha256(actual).hexdigest()))
            source.seek(0x105454);power_context=struct.unpack('<I',source.read(4))[0]
            provider_names=[]
            for i in range(6):
                source.seek(0xb23258+4*i);address=struct.unpack('<I',source.read(4))[0]
                source.seek(address-0x10000000)
                provider_names.append(source.read(32).split(b'\0',1)[0].decode('ascii'))
        cpu_state=dict(registers=list(words[:16]),CPSR=full,CPSR_low28=low,control=words[18],TTBR=words[19])
        gpio=list(struct.unpack('<12I',misc['gpio']))
        header=list(struct.unpack('<64I',misc['fastboot'][:256]))
        table_header=list(struct.unpack_from('<64I',table,0x10))
        pm_handle=struct.unpack('<I',native(0x113cee20,4))[0]
        provider_flags=list(struct.unpack('<6I',native(power_context+0x4c,24)))
        native_state=struct.unpack('<I',native(0x1130ebd0,4))[0]
    trace=[]
    for line in (result_path.parent/'trace.jsonl').open():
        event=json.loads(line)
        if event['kind'] in ('pc-watch','bad-access','cm-low-power'):
            trace.append(event)
    assert len(trace) < 256
    if phase=='off':
        assert all(any(e['kind']=='pc-watch' and e['pc']==pc for e in trace)
                   for pc in (0x10107584,0x10107218))
    else:
        assert native_state==1 and r['summary']['power_state']['lcd_control']&1
    inputs['trace']=pin(result_path.parent/'trace.jsonl')
    report=dict(schema='si34-CM-modern-quiesce-readonly/1',inputs=inputs,phase=phase,
        actual_endpoint=endpoint,actual_CPU=cpu_state,GPIO_words=gpio,
        published_header_words=header,native_header_words=table_header,
        native_SRAM_save_count=count,native_SRAM_save_rows=rows,
        native_power_code_exact=code,native_trace=trace,
        actual_SRAM_page_table_identity_mapping_verified=True,
        stop_reason=r['summary']['stop_reason'],clean_continuation_parent=r['clean'],
        actual_LCD_control=r['summary']['power_state']['lcd_control'],
        native_PM_class15_handle=pm_handle,
        native_power_state=native_state,power_context=power_context,
        native_provider_flags=[dict(name=name,value=value) for name,value in zip(provider_names,provider_flags)],
        ordinary_VBUS_events=plan['ordinary_VBUS_events'],
        guest_executed=False,snapshot_modified=False,physical_execution=False,
        observed_values_are_not_adapter_constants=True,modern_deep_sleep_qualified=False)
    assert all(pin(row['path'])==row for row in inputs.values())
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x') as f:json.dump(report,f,indent=2);f.write('\n')
    return dict(output=pin(output),PC=endpoint['PC'],CPSR=endpoint['CPSR'],
                DMA_words=endpoint['DMA_words'],PMU_words=endpoint['pmu_words'],
                LCD_control=report['actual_LCD_control'],save_count=count)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('result','runtime','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--phase',choices=('home','off'),default='off')
    a=p.parse_args();print(json.dumps(inspect(a.result,a.runtime,a.output,a.phase)))


if __name__=='__main__':main()
