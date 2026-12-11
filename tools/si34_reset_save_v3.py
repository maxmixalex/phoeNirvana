#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exact resident-r7 / PN0306-v3 Save controls and completed-NAND cuts.

Independent host-only admission. Historical validators, model and runtime are
unchanged. No event can run without recomputing the full passive comparison.
Cold Boot1 success is explicitly NOT strict-reopen/file-persistence success.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import time

from elftools.elf.elffile import ELFFile
from si34_lifecycle_stock import pin
from read_si34_power_endpoint import MODEL_SHA, BOOT_SHA, TIME_SHA, MISC, MISC_BYTES
from read_si34_power_endpoint_v3 import read_endpoint, gate, RUNNER_SHA_V3
from review_si34_cm_power_functional import observe, cpu_matches_metadata
from si34_reset_run import plan as reset_plan

ROOT = Path(__file__).resolve().parents[1]
ELF_SHA = '581ee2c730dbcb2d353eb4676d64ca063ab3c0111cf06be2a1c5501870f0b257'
TRANSACTION_SHA = 'ab192c84420738b8f07398aa6b15547aaeb9cfa3443eefd6d8272595cc699374'
BOUNDARIES = ('payload_synced_before_descriptor', 'descriptor_synced_before_replay')
TOTAL, BLOCK = 138412032, 135168


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(path):
    def unique(items):
        result = {}
        for key, value in items:
            require(key not in result, 'duplicate JSON field')
            result[key] = value
        return result
    return json.loads(Path(path).read_text(), object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))


def checked(record):
    require(type(record) is dict and set(record) == {'path', 'bytes', 'sha256'}, 'exact pin required')
    p = Path(record['path'])
    require(p.is_absolute() and not any(q.is_symlink() for q in (p, *p.parents)), 'regular absolute input required')
    require(pin(p) == record, 'changed input: ' + str(p))
    return p


def write(path, value):
    with Path(path).open('x') as f:
        json.dump(value, f, indent=2); f.write('\n')


def branch_target(word, pc, opcode):
    require(word >> 24 == opcode, 'unexpected ARM branch condition/opcode')
    offset = word & 0xffffff
    if offset & 0x800000:
        offset -= 0x1000000
    return (pc + 8 + 4 * offset) & 0xffffffff


def derive_windows(data, address, symbols):
    """Decode the unique sync-success paths, then resolve their actual BLs.

    ldr r3,[r4]; ldr r0,[r4,#4]; ldr r3,[r3,#8]; blx r3;
    cmp/subs return,#0; bne error; add r1,sp,#8; mov r0,r4; bl target.
    The first target is encode_record; the second is replay.part.0.
    """
    require(len(data) % 4 == 0, 'unaligned ARM function')
    words = struct.unpack('<' + 'I' * (len(data)//4), data)
    prefix = (0xe5943000, 0xe5940004, 0xe5933008, 0xe12fff33)
    rows = []
    for i in range(len(words)-8):
        if words[i:i+4] != prefix:
            continue
        require(words[i+4] in (0xe3500000, 0xe2507000) and
                words[i+6:i+8] == (0xe28d1008, 0xe1a00004), 'unreviewed sync-success shape')
        error = branch_target(words[i+5], address+4*(i+5), 0x1a)
        target = branch_target(words[i+8], address+4*(i+8), 0xeb)
        require(address <= error < address+4*i, 'failure branch does not leave success path')
        rows.append(dict(PC=address+4*(i+6), window_start=address+4*i,
            bytes_hex=data[i*4:(i+9)*4].hex(), error_target=error, call_target=target,
            disassembly=['ldr r3,[r4]', 'ldr r0,[r4,#4]', 'ldr r3,[r3,#8]', 'blx r3',
                'cmp r0,#0' if words[i+4] == 0xe3500000 else 'subs r7,r0,#0',
                'bne '+hex(error), 'add r1,sp,#8', 'mov r0,r4', 'bl '+hex(target)]))
    require(len(rows) == 2 and rows[0]['call_target'] == symbols['encode_record'] and
            rows[1]['call_target'] == symbols['replay.part.0'] and
            rows[0]['error_target'] == rows[1]['error_target'], 'exact two original success paths required')
    return {name: row for name, row in zip(BOUNDARIES, rows)}


def transaction_code(build_path):
    build = load(build_path); elf_path = checked(build['elf'])
    require(build['elf']['sha256'] == ELF_SHA and build['container_format'] == 3 and
            build.get('nest_gateway') is True, 'unchanged reviewed resident-r7 ELF required')
    sources = build['captured_sources']; require(sources, 'captured source closure required')
    for row in sources:
        checked(row['saved'])
        require(all(row['saved'][k] == row['original'][k] for k in ('bytes', 'sha256')), 'captured source mismatch')
    tx = [r['saved'] for r in sources if Path(r['original']['path']).name == 'pnsc_transaction.c']
    require(len(tx) == 1 and tx[0]['sha256'] == TRANSACTION_SHA, 'reviewed transaction source required')
    elf = ELFFile(io.BytesIO(elf_path.read_bytes()))
    require(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_ARM', 'ARM32 LE required')
    objects = {s.name: s for s in elf.get_section_by_name('.symtab').iter_symbols()}
    symbol = objects['pnst_write']; start, size = symbol['st_value'], symbol['st_size']
    require(symbol['st_info']['type'] == 'STT_FUNC' and size == 816, 'pnst_write ABI differs')
    segment = next(s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD' and s['p_flags'] == 5 and
                   s['p_vaddr'] <= start and start+size <= s['p_vaddr']+s['p_filesz'])
    data = segment.data()[start-segment['p_vaddr']:start-segment['p_vaddr']+size]
    symbols = {name: objects[name]['st_value'] for name in ('encode_record', 'replay.part.0')}
    return dict(build=pin(build_path), ELF=build['elf'], captured_sources=[r['saved'] for r in sources],
        transaction_source=tx[0], function=dict(name='pnst_write', address=start, bytes=size,
        sha256=hashlib.sha256(data).hexdigest()), windows=derive_windows(data, start, symbols),
        derivation='actual ELF symbol, unique ARM sync-success instructions and resolved BL targets')


def support_pins():
    require(__debug__, 'Python assertion checks must remain enabled for existing snapshot parsers')
    names = ('si34_reset_save_v3.py', 'si34_reset_run.py', 'read_si34_power_endpoint.py',
        'read_si34_power_endpoint_v3.py', 'run_si34_wfi_stock_v3.py', 'review_si34_cm_power_functional.py',
        'si34_lifecycle_stock.py', 'si34_compact_ordinary_media.py', 'observe_si34_nest_endpoint_v3.py',
        'report_si34_native_save.py', 'si34_save_receipt_abi.py', 'build_si34_save_publish.py',
        'si34_cm24_return.py', 'compare_si34_usb_cable_baseline.py', 'si34_nest_layout.py',
        'si34_launcher_handoff/read_stock_vfs.py')
    rows = [pin(ROOT/'tools'/name) for name in names]
    require(next(r for r in rows if Path(r['path']).name == 'run_si34_wfi_stock_v3.py')['sha256'] == RUNNER_SHA_V3,
            'frozen ordinary v3 runner differs')
    return rows


def snapshot_data(snapshot, media, flash_binding, boot, model, delta=None):
    """Original PN0306 parser plus exact full committed-media/dirty-map check."""
    from compare_si34_usb_cable_baseline import FUNCTIONS
    with Path(model).open('rb') as f:
        elf = ELFFile(f); syms = {s.name: s for s in elf.get_section_by_name('.symtab').iter_symbols()}
        sizes = {n: syms[n]['st_size'] for n in MISC}
        callbacks = [syms[n]['st_value'] for n in FUNCTIONS]
        require(tuple(sizes.values()) == MISC_BYTES and syms['sched']['st_size'] == 152, 'fixed model ABI differs')
    state = observe(snapshot, sizes)
    from si34_compact_ordinary_media import blocks
    iterator=iter(blocks(Path(delta))) if delta else iter(())
    current=next(iterator,None)
    with gzip.open(snapshot, 'rb') as f, Path(media).open('rb') as medium, Path(flash_binding).open('rb') as base:
        header = f.read(1064)
        require(struct.unpack_from('<II', header) == (0xcafebee0, 0x504e0306), 'PN0306 required')
        for raw, expected in ((header[8:520], boot), (header[520:1032], flash_binding)):
            require(b'\0' in raw and Path(raw.split(b'\0')[0].decode()).resolve() == Path(expected).resolve(),
                    'snapshot file binding differs')
        ctl = f.read(4232); flags = ctl[49:2097]
        require(len(flags) == 2048 and set(flags) <= {0, 1} and not any(flags[1024:]), 'dirty map')
        f.read(16)
        for index,flag in enumerate(flags[:1024]):
            actual, original = medium.read(BLOCK), base.read(BLOCK)
            require(len(actual) == len(original) == BLOCK, 'truncated medium')
            expected = f.read(BLOCK) if flag else original
            require(actual == expected, 'phase medium differs from complete serialized NAND/base')
            if flag and delta:
                require(current == (index,expected),'complete cumulative delta differs from captured NAND')
                current=next(iterator,None)
        require(current is None,'unexpected trailing delta block')
        require(not medium.read(1) and not base.read(1), 'oversize medium')
        cpu = f.read(204); f.read(4)
        require(struct.unpack('<I', f.read(4))[0] == 32 << 20, 'RAM geometry')
        require(hashlib.sha256(f.read(0x80000)).hexdigest() == BOOT_SHA, 'serialized Boot1 differs')
        ram = f.read(32 << 20); sram = f.read(0x20000)
        sched = state['decompressed_bytes'] - 512 - 152
        f.seek(sched); sched_bytes = f.read(152); suffix = f.read(512)
        for off, magic, size in ((0,0x4d554e50,32),(32,0x53534e50,256),(288,0x57504e50,32),
                                 (320,0x48504e50,64),(384,0x414d4443,64),(464,0x504c5343,32)):
            require(struct.unpack_from('<3I', suffix, off) == (magic,1,size), 'device tail geometry')
        pointers = [struct.unpack_from('<Q', sched_bytes, i*24+16)[0] for i in range(5)]
        bias = pointers[0]-callbacks[0]
        require(bias > 0 and bias % 4096 == 0 and all(p == bias+s for p,s in zip(pointers,callbacks)),
                'unverified host scheduler pointers')
        require(not f.read(1), 'unexpected state suffix')
    require(hashlib.sha256(ram).hexdigest() == state['RAM_SHA256'] and
            hashlib.sha256(sram).hexdigest() == state['SRAM_SHA256'], 'snapshot reread differs')
    return dict(state=state, cpu=cpu, ram=ram, sram=sram, patches=[(520,bytes(512))]+
        [(sched+i*24+16,struct.pack('<Q',i+1)) for i in range(5)])


def normalized_snapshot(path, patches, expected_length):
    digest = hashlib.sha256(); offset = 0
    with gzip.open(path, 'rb') as f:
        while data := f.read(65536):
            data = bytearray(data)
            for start, replacement in patches:
                lo, hi = max(offset,start), min(offset+len(data),start+len(replacement))
                if lo < hi:
                    data[lo-offset:hi-offset] = replacement[lo-start:hi-start]
            digest.update(data); offset += len(data)
    require(offset == expected_length, 'full snapshot length differs')
    return dict(bytes=offset, sha256=digest.hexdigest())


def normalized_summary(value):
    result = dict(value)
    result.pop('host_elapsed_ns', None); result.pop('pc_watches', None)
    return result


def late_boot_complete(boot, nest, active_lease):
    """Derived late-startup ABI predicate, not an ELF symbol or copy claim."""
    require(boot.get('magic') == 0x52424e50 and boot.get('stage') == 8 and boot.get('completed') == 1 and
        all(boot.get(k) == 0 for k in ('active','result','lease_status','release_status','native_cursor_active')),
        'late Boot stage8 completion required; stage5 is early recovery only')
    require(type(active_lease) is int and active_lease == 0 and nest.get('active') == 0 and
            nest.get('direction') == 1, 'late Nest inbound must release its actual active lease')
    result=nest.get('result'); refused=nest.get('admission_refused')
    require(type(result) is int and type(refused) is int and 0 <= refused <= 0xffffffff and
        (result in (0,1,2,3,4,-6104,-6109) or result in (-6107,-6108) and refused != 0),
        'late Nest startup result did not safely continue to original UI')
    return dict(boot_startup_complete=True,derived_from_actual_receipts=True,
        boot_stage=8,nest_direction=1,nest_result=result,admission_refused=refused,active_lease=active_lease,
        queued_files_copied_qualified=False,power_refusal_cleared=False)


def late_manifest_binding(boot, boot_pin, nest, nest_pin):
    """Bind the supplied runtime's exact manifests, not a permanent build SHA."""
    require(load(checked(boot_pin)) == boot and load(checked(nest_pin)) == nest,
            'exact runtime-referenced Boot/Nest manifests required')
    require(boot.get('nest_post_documents') is True and boot.get('nest_module') == nest_pin and
            nest.get('native_capacity_preflight') is True and nest.get('native_battery_adapter') is True,
            'late post-Documents Boot/Nest manifest binding required')
    records=[]
    for manifest in (boot,nest):
        checked(manifest['elf']);require(manifest.get('sources'),'complete module source pins required')
        for source in manifest['sources']:checked(source)
        records.append(dict(elf=manifest['elf'],sources=manifest['sources']))
    return dict(boot_manifest=boot_pin,nest_manifest=nest_pin,modules=records,
        candidate_identity_from_runtime=True,rebuilt_candidate_requires_fresh_control=True)


def writable_object(image, name, size):
    address=image.object(name,size)
    owners=[s for s in image.elf.iter_segments() if s['p_type']=='PT_LOAD' and s['p_flags']==6 and
            s['p_vaddr']<=address and address+size<=s['p_vaddr']+s['p_memsz']]
    require(address%4==0 and len(owners)==1,'exact owned writable object required: '+name)
    return address


def native_state(ram, sram, summary, runtime_path, code, completed=False, compiler=None):
    from observe_si34_nest_endpoint_v3 import Memory, Image, module, fields, BOOT_FIELDS, REPORT_FIELDS, abi_headers
    from report_si34_native_save import (SnapshotMemory, load_module, parse_receipt,
        elf_layout, parse_extra_receipts, classify, START)
    runtime = load(runtime_path)
    checked(runtime['model_image'])
    require(runtime.get('diagnostic_only') is False and runtime.get('nest_gateway') is True and
            runtime['nest_authority']['symbol_pin']['resident_elf'] == code['ELF'], 'runtime/resident binding differs')
    from si34_nest_layout import verify_mapping, PRIMARY_START
    verify_mapping(runtime['physical_pages'],runtime['capsule_page_banks'],PRIMARY_START,runtime['reserved_end'])
    m = Memory(ram, runtime['physical_pages'])
    require(struct.unpack('<I',m.read(0x1042ae90,4))[0] == runtime['reserved_end'] and
        hashlib.sha256(m.read(runtime['private_ttbr'],runtime['table_bytes'])).hexdigest() == runtime['table_sha256'],
        'actual reserve/private page table differs')
    ri = Image(code['ELF']); configuration = ri.object('pnr_configuration',56)
    patches = runtime['configuration_patches']
    require([(r['field'],r['address']) for r in patches] ==
        [('request_ptr',configuration+48),('payload_ptr',configuration+52)], 'only reviewed gateway pointer patches allowed')
    identity = runtime['storage_identity']
    expected_identity = bytes.fromhex(identity['uuid'])+struct.pack('<II',identity['transaction_protocol'],identity['sectors'])
    require(identity['format'] == 3 and identity['sector_bytes'] == 2048 and
            m.resident(configuration+24,24) == expected_identity, 'actual final container identity differs')
    verified = ri.readonly(m.resident,[(configuration+24,configuration+48)],patches)
    boot, boot_pin = module(runtime, 'native-boot-recovery-cm24-v1')
    nest, nest_pin = module(runtime, 'native-nest-cm24-v1')
    late_identity=late_manifest_binding(boot,boot_pin,nest,nest_pin)
    bi, ni = Image(boot['elf']), Image(nest['elf'])
    abi_headers(boot,['cm24_boot_recover.h'])
    abi_headers(nest,['pn_nest_native_cm24.h'])
    bi.readonly(m.read); ni.readonly(m.read)
    for hook in boot['patches']:
        expected=bytes.fromhex(hook['after'])
        require(m.read(hook['address'],len(expected)) == expected, 'actual early/late Boot hook differs')
    boot_address=writable_object(bi,'pnbr_cm24',2744)
    nest_address=writable_object(ni,'pnnest_native_cm24',80)
    lease_address=writable_object(ni,'active_lease',4)
    receipt = fields(m.read(boot_address,104), BOOT_FIELDS,
        ('original_init_status','result','lease_status','release_status','lower_status','last_nu_status','last_recovery_status'))
    nest_receipt=fields(m.read(nest_address,80),REPORT_FIELDS,('result','lower_status','setup_result','return_choice'))
    startup=late_boot_complete(receipt,nest_receipt,struct.unpack('<I',m.read(lease_address,4))[0])
    manifest, save_pin = module(runtime, 'native-save-publication-cm24-v1')
    module_data, pages, symbols = load_module(save_pin['path'])
    Image(module_data['elf']).readonly(m.read)
    for hook in module_data['patches']:
        require(m.read(hook['address'],len(bytes.fromhex(hook['after']))) == bytes.fromhex(hook['after']), 'save hook differs')
    memory = SnapshotMemory(ram,summary['ttbr'],sram)
    parsed = parse_receipt(memory,symbols['pnsp_cm24'])
    result = dict(attempt=parsed['receipt']['attempt'],boot=receipt,save_module=save_pin,
                  late_startup=startup,late_module_binding=late_identity,
                  late_objects=dict(boot=boot_address,nest=nest_address,active_lease=lease_address),
                  native_save_entry=symbols['pn34_save_guard'],
                  verified_resident_RX_bytes=verified)
    if completed:
        layout = elf_layout(module_data,symbols,layout_compiler=compiler)
        extra = parse_extra_receipts(memory,symbols,layout)
        classification = classify(parsed,summary,layout,extra)
        require(classification['completed_save_receipt'] and not classification['consistency_issues'],
                'completed original native Save receipt required')
        queue = extra.get('namespace_queue')
        if queue:
            require(all(queue[k] == 0 for k in ('active','owner','lease','vfs_mask','list_mutex','list_depth','fault')) and
                all(queue['vfs_depth'+str(i)] == 0 for i in range(8)) and
                queue['physical_obtains'] == queue['physical_releases'], 'queue ownership not released')
        temporary = extra.get('temporary_owner')
        if temporary:
            require(temporary['active'] == 0 and temporary['phase'] == 5 and temporary['descriptor'] == -1 and
                temporary['close_calls'] == 1 and temporary['close_status'] == temporary['result'] ==
                temporary['identity_failures'] == 0 and extra['staging_telemetry']['reservation_released'] == 1,
                'temporary ownership not released')
        result.update(classification=classification,receipt=parsed['receipt'],target=parsed['paths']['target'])
    return result


def ordinary(path):
    result = load(path); plan = load(checked(result['plan']))
    gate(result,plan); ram,sram,provenance = read_endpoint(path)
    require(result['summary']['machine_resets'] == result['summary']['scheduler_resets'] == 0,
            'ordinary modern segment must not reset')
    expected=[dict(requested_ns=us*1000,row=row,col=col,pressed=bool(down),applied=True)
              for us,row,col,down in plan['ordinary_key_events']]
    require(result['summary']['timed_key_events']==expected,'ordinary key input did not complete exactly')
    return result,plan,ram,sram,provenance


def prerequisites(home_path, save_path, runtime_path, build_path, confirm_us, compiler=None):
    code = transaction_code(build_path); supports = support_pins()
    home,hp,hr,hs,_ = ordinary(home_path)
    save,sp,sr,ss,_ = ordinary(save_path)
    require(not hp['ordinary_key_events'] and not hp['ordinary_touch_events'] and not hp['ordinary_VBUS_events'] and
            hp['ordinary_USB_actions'] is None, 'selected Home must be an idle ordinary segment')
    require(sp['ordinary_key_events'] and not sp['ordinary_touch_events'] and not sp['ordinary_VBUS_events'] and
            sp['ordinary_USB_actions'] is None and '--sample-at-us' not in sp['argv'] and
            sp['argv'][sp['argv'].index('--io-trace-limit')+1] == '0', 'bounded key-only Save required')
    require(type(confirm_us) is int and [confirm_us,0,1,1] in sp['ordinary_key_events'],
            'actual ordinary Enter confirmation required')
    parent_path = checked(save['inputs']['parent']); previous,pp,pr,ps,_ = ordinary(parent_path)
    require(save['inputs']['snapshot'] == previous['paired_state']['snapshot'] and
            save['inputs']['nand'] == previous['paired_state']['media'], 'Save parent pair differs')
    chain=[]; current=parent_path
    for _ in range(64):
        row=pin(current); chain.append(row)
        if row == pin(home_path):break
        value=load(current); p=load(checked(value['plan'])); gate(value,p)
        require(value['inputs']['binary'] == home['inputs']['binary'] and
                value['summary']['machine_resets'] == value['summary']['scheduler_resets'] == 0,'nonordinary Home ancestor')
        current=checked(value['inputs']['parent'])
    else:raise ValueError('Save does not descend from selected idle Home within 64 segments')
    native_state(hr,hs,home['summary'],runtime_path,code)
    prior=native_state(pr,ps,previous['summary'],runtime_path,code)
    actual=native_state(sr,ss,save['summary'],runtime_path,code,True,compiler)
    require(actual['attempt'] == prior['attempt']+1, 'exactly one new completed Save required')
    for role,expected in (('binary',MODEL_SHA),('boot1',BOOT_SHA),('fixed_time',TIME_SHA)):
        require(save['inputs'][role]['sha256'] == expected, 'fixed model input differs')
    return dict(home=pin(home_path),save=pin(save_path),runtime=pin(runtime_path),resident=code,
        parent=pin(parent_path),save_plan=save['plan'],home_ancestry=chain,confirm_us=confirm_us,
        native_Save=actual,support=supports,compiler=pin(compiler) if compiler else None,
        home_screen_selected_by_operator=True,automatic_UI_image_recognition=False)


def invocation(request,out,action='none',selected=None,cold_media=None):
    from types import SimpleNamespace
    save=load(checked(request['save'])); source=load(checked(request['save_plan']))
    inputs=save['inputs']; args=SimpleNamespace(action=action,trigger='pc' if selected else 'none',
        value=selected['pc'] if selected else 0,occurrence=selected['hit'] if selected else 1,
        binary=Path(inputs['binary']['path']),boot1=Path(inputs['boot1']['path']),nand=out.parent/'media.input.raw',
        fixed_time=Path(inputs['fixed_time']['path']),snapshot=Path(inputs['snapshot']['path']),payload=None,entry=None,
        guest_us=int(source['argv'][source['argv'].index('--max-guest-us')+1]),
        max_instructions=source['instruction_limit'],wall_seconds=360,rss_mib=768,
        watch_pc=[x['PC'] for x in request['resident']['windows'].values()]+[request['native_Save']['native_save_entry']],
        key=source['ordinary_key_events'])
    if cold_media:args.guest_us=60000000;args.watch_pc=[0,0x11800000,0x10000000]
    value=reset_plan(args,out,nand=cold_media,cold=bool(cold_media))
    value['argv']+=['--usb-protocol',source['host_usb_protocol']]
    value['argv'][value['argv'].index('--watch-pc-limit')+1]='4096'
    if not cold_media:
        ordinary_watches=[source['argv'][i+1] for i,x in enumerate(source['argv']) if x=='--watch-pc']
        for pc in ordinary_watches:value['argv']+=['--watch-pc',pc]
    value.update(wrapper=pin(__file__),minimum_free_MiB=2200,running_free_MiB=1050,
                 ordinary_source_plan=request['save_plan'],raw_payload_intervention=False)
    return value


def execute_segment(plan,out):
    """Same frozen model/reset protocol; bounded host process and exact exports."""
    require(shutil.disk_usage(out.parent).free >= 2200*1024*1024,'2200 MiB capture gate')
    out.mkdir();(out/'phases').mkdir();write(out/'plan.json',plan)
    env={k:v for k,v in os.environ.items() if not k.startswith(('PN_','PNR_')) and k!='LD_PRELOAD'}
    env.update(plan['environment']);started=time.monotonic();peak=0;forced=None
    with (out/'console.log').open('xb') as log:
        child=subprocess.Popen(plan['argv'],env=env,stdout=log,stderr=subprocess.STDOUT)
        while child.poll() is None:
            try:
                lines=Path('/proc/%d/status'%child.pid).read_text().splitlines()
                peak=max(peak,next((int(x.split()[1])for x in lines if x.startswith('VmRSS:')),0))
            except FileNotFoundError:pass
            if peak>plan['rss_mib']*1024:forced='RSS bound'
            if time.monotonic()-started>plan['wall_seconds']+30:forced='wall bound'
            if shutil.disk_usage(out).free<1050*1024*1024:forced='disk bound'
            if forced:
                child.terminate()
                try:child.wait(timeout=3)
                except subprocess.TimeoutExpired:child.kill();child.wait()
                break
            time.sleep(.1)
        rc=child.wait()
    phases=[]
    for p in sorted((out/'phases').glob('*.json')):
        j=load(p);phases.append(dict(metadata=pin(p),observation=j,
            media=pin(p.parent/j['raw_file']),snapshot=pin(p.parent/j['snapshot_file'])))
    summary=load(out/'summary.json') if (out/'summary.json').exists() else None
    result=dict(schema='si34-v3-save-reset-segment/1',plan=pin(out/'plan.json'),returncode=rc,
        forced_stop=forced,peak_RSS_KiB=peak,wall_seconds=time.monotonic()-started,phases=phases,summary=summary,
        inputs_unchanged=all(pin(v['path'])==v for v in plan['input_roles'].values()),
        trace=pin(out/'trace.jsonl'),audit=pin(out/'nand.jsonl'),
        delta=pin(out/'final.delta') if (out/'final.delta').exists() else None)
    write(out/'result.json',result)
    require(not forced and result['inputs_unchanged'],'segment host/input failure')
    require(rc==86 if plan['action']=='power-cycle-model' else rc==0,'unexpected process exit')
    return result


def verify_segment(path,expected_action):
    result=load(path);plan=load(checked(result['plan']))
    require(result['schema']=='si34-v3-save-reset-segment/1' and plan['action']==expected_action and
        result['forced_stop'] is None and result['inputs_unchanged'] is True,'segment not completed')
    require(result['returncode']==(86 if expected_action=='power-cycle-model' else 0),'segment exit')
    for row in plan['input_roles'].values():checked(row)
    checked(plan['wrapper']);checked(result['trace']);checked(result['audit'])
    phases=result['phases'];expected=['initial','before-event'] if expected_action=='power-cycle-model' else ['initial','final']
    require([p['observation']['phase']for p in phases]==expected,'exact capture sequence required')
    pending=None;commits=0;captures=[];coverage=[];exports=0
    with Path(result['audit']['path']).open()as f:
        for line in f:
            event=json.loads(line)
            if event['kind']=='mutation-intent':
                require(pending is None,'nested NAND intent');pending=event
            elif event['kind']=='mutation-committed':
                require(pending is not None and pending['row']==event['row'],'unmatched NAND commit')
                pending=None;commits+=1
            elif event['kind']=='snapshot-suspend':
                require(pending is None,'capture inside unfinished NAND command');captures.append(commits)
            elif event['kind']=='audit-coverage':coverage.append(event)
            elif event['kind']=='delta-export-complete':exports+=1
    require(pending is None and len(captures)==len(phases),'complete capture/audit correspondence')
    for phase,count in zip(phases,captures):
        for key in ('metadata','media','snapshot'):checked(phase[key])
        require(load(phase['metadata']['path'])==phase['observation'] and phase['media']['bytes']==TOTAL and
            phase['observation']['nand_mutation_ordinal']==count and not phase['observation']['inside_device_handler'],
            'phase binding or completed-NAND count differs')
    require(phases[0]['media']['sha256']==plan['input_roles']['nand']['sha256'],'initial NAND differs')
    if expected_action=='none':
        require(len(coverage)==1 and coverage[0].get('complete') is True and
                coverage[0].get('overflow') is False and exports==1 and result['delta'] is not None,
                'complete original audit and delta footer required')
        checked(result['delta'])
        s=result['summary']
        require(s and s['stop_reason']=='guest-time-limit' and s['unsupported_accesses']==0 and
            s['halted_exception']==-1 and s['snapshot_write_version']==0x504e0306 and
            s['canonical_model_profile']=='si34-cm-power-functional-v2' and
            s['cm_power_functional']['faults']==0 and all(s['fault_state'][k]==0 for k in
            ('address','data_status','instruction_status')),'unclean final segment')
    return result,plan


def passive_comparison(request,segment_path):
    result,plan=verify_segment(segment_path,'none');save=load(checked(request['save']))
    original_plan=load(checked(request['save_plan']));end=result['phases'][-1]
    expected=invocation(request,Path(segment_path).parent)
    require(plan==expected,'passive invocation differs from exact ordinary Save replay')
    roles=save['inputs'];model=roles['binary']['path'];boot=roles['boot1']['path']
    left=snapshot_data(save['paired_state']['snapshot']['path'],save['paired_state']['media']['path'],
                       save['paired_state']['media']['path'],boot,model)
    right=snapshot_data(end['snapshot']['path'],end['media']['path'],plan['input_roles']['nand']['path'],boot,model,
                        result['delta']['path'])
    cpu_matches_metadata(right['state'],result['summary'])
    hashes=[normalized_snapshot(p,d['patches'],d['state']['decompressed_bytes']) for p,d in
        ((save['paired_state']['snapshot']['path'],left),(end['snapshot']['path'],right))]
    equal=dict(full_snapshot=hashes[0]==hashes[1],NAND=end['media']['sha256']==save['paired_state']['media']['sha256'],
               frame=pin(Path(request['save']['path']).parent/'frame.ppm')['sha256']==
                     pin(Path(segment_path).parent/'frame.ppm')['sha256'],
               summary=normalized_summary(result['summary'])==normalized_summary(save['summary']))
    require(all(equal.values()),'passive full-state/NAND/summary mismatch')
    events=[]
    with Path(result['trace']['path']).open()as f:
        for line in f:
            value=json.loads(line)
            if value.get('kind')in('pc-watch','guest-time-key-event'):events.append(value)
    confirm=[x for x in events if x['kind']=='guest-time-key-event' and
        x['requested_ns']==request['confirm_us']*1000 and x['pressed'] and x['row']==0 and x['col']==1]
    require(len(confirm)==1,'exact Save confirmation trace required')
    entry_pc=request['native_Save']['native_save_entry']
    entry_counts=[x for x in result['summary']['pc_watches'] if x['pc']==entry_pc]
    entries=[x for x in events if x['kind']=='pc-watch' and x['pc']==entry_pc]
    require(len(entry_counts)==1 and entry_counts[0]['hits']==entry_counts[0]['records']==len(entries)==1,
            'exactly one actual native Save entry required')
    selected={}
    for name,window in request['resident']['windows'].items():
        count=[x for x in result['summary']['pc_watches'] if x['pc']==window['PC']]
        require(len(count)==1 and 0<count[0]['hits']==count[0]['records']<=4096,'transaction watch truncated/absent')
        matches=[x for x in events if x['kind']=='pc-watch' and x['pc']==window['PC'] and
                 x['step']>max(confirm[0]['step'],entries[0]['step']) and x['registers'][0]==0]
        require(matches,'no successful transaction after Save confirmation')
        selected[name]=matches[0]
    for row in (result['plan'],result['trace'],result['audit'],result['delta'],
                end['metadata'],end['snapshot'],end['media']):checked(row)
    return dict(equality=equal,normalized_full_snapshots=hashes,selected=selected,
        normalization_only=['host media path','five ELF-verified scheduler callback ASLR pointers','summary host_elapsed_ns/pc_watches'],
        guest_or_device_bytes_excluded=False,ordinary_Save=request['native_Save'])


def copy_input(request,out):
    require(shutil.disk_usage(out).free>=2200*1024*1024,'2200 MiB copy gate')
    source=checked(load(request['save']['path'])['inputs']['nand']);target=out/'media.input.raw'
    with source.open('rb')as a,target.open('xb')as b:shutil.copyfileobj(a,b,1<<20);b.flush();os.fsync(b.fileno())
    target.chmod(0o444)
    require(pin(target)['sha256']==pin(source)['sha256'] and target.stat().st_ino!=source.stat().st_ino,'independent exact input required')


def recheck_request(request):
    compiler=checked(request['compiler']) if request['compiler'] else None
    actual=prerequisites(checked(request['home']),checked(request['save']),checked(request['runtime']),
        checked(request['resident']['build']),request['confirm_us'],compiler)
    require(actual==request,'current candidate/control prerequisites changed')


def verify_control(control_path):
    control=load(control_path)
    require(control.get('schema')=='si34-v3-save-passive-control/1' and control.get('passed') is True and
            control.get('guest_executed') is True,'executed successful current control required')
    request=load(checked(control['request']));recheck_request(request)
    proof=passive_comparison(request,checked(control['segment']))
    require(proof==control['comparison'],'control proof differs from actual captured bytes')
    return request,proof


def mutation_prefix(cut_audit,control_audit):
    def rows(path):
        result=[]
        with Path(path).open()as f:
            for line in f:
                row=json.loads(line)
                if row.get('kind') in ('mutation-intent','mutation-committed'):
                    result.append(row)
                    require(len(result)<=100000,'bounded complete NAND command trace required')
        return result
    short,long=rows(cut_audit),rows(control_audit)
    require(len(short)<=len(long) and short==long[:len(short)],'cut NAND commands differ from equal passive control')
    return dict(equal=True,compared_command_events=len(short),control_command_events=len(long))


def transaction_state(phase,plan,expected,request):
    meta=phase['observation']
    require(meta['pc']==expected['pc'] and meta['instructions']==expected['step'] and
        meta['registers']==expected['registers'] and meta['ttbr']==expected['ttbr'] and
        meta['registers'][0]==0 and not meta['inside_device_handler'],'cut instruction differs from equal passive control')
    roles=plan['input_roles'];d=snapshot_data(phase['snapshot']['path'],phase['media']['path'],
        roles['nand']['path'],roles['boot1']['path'],roles['binary']['path'])
    cpu_matches_metadata(d['state'],meta)
    require(list(struct.unpack_from('<16I',d['cpu']))==meta['registers'],'full boundary registers differ')
    def physical(address,n):
        if 0x10000000<=address<=0x12000000-n:return d['ram'][address-0x10000000:address-0x10000000+n]
        if 0xa4000000<=address<=0xa4020000-n:return d['sram'][address-0xa4000000:address-0xa4000000+n]
        raise ValueError('boundary read outside RAM/SRAM')
    def read(va,n):
        require((va&4095)+n<=4096,'bounded private page read')
        l1=struct.unpack('<I',physical((meta['ttbr']&~16383)+(va>>20)*4,4))[0]
        require(l1&3==1,'private coarse table required')
        l2=struct.unpack('<I',physical((l1&~1023)+((va>>12)&255)*4,4))[0]
        require(l2&3==2,'private small page required')
        return physical((l2&~4095)+(va&4095),n)
    window=next(w for w in request['resident']['windows'].values()if w['PC']==meta['pc'])
    require(read(window['window_start'],len(bytes.fromhex(window['bytes_hex'])))==bytes.fromhex(window['bytes_hex']),
            'actual active boundary instructions differ')
    context=struct.unpack('<18I',read(meta['registers'][4],72))
    pending=struct.unpack('<8I',read(meta['registers'][13]+8,32));generation,slot,operation,lba,count,crc,lo,hi=pending
    txid=lo+(hi<<32)
    require(context[8:10]==(1,1) and generation==context[10]+1 and slot==context[11]^1 and operation==1 and
        1<=count<=4 and txid==context[16]+(context[17]<<32)+1,'active next transaction invariant differs')
    return dict(context_words=list(context),pending_record=dict(generation=generation,slot=slot,operation=operation,
        LBA=lba,sectors=count,payload_crc32=crc,txid=txid),whole_control_instruction_equal=True)


def main():
    ap=argparse.ArgumentParser(description=__doc__);sub=ap.add_subparsers(dest='mode',required=True)
    inspect=sub.add_parser('inspect');inspect.add_argument('--resident-build',type=Path,required=True)
    inspect.add_argument('--output',type=Path,required=True)
    control=sub.add_parser('control')
    for name in ('home','save','runtime','resident-build','output'):control.add_argument('--'+name,type=Path,required=True)
    control.add_argument('--confirm-us',type=int,required=True);control.add_argument('--layout-compiler',type=Path)
    control.add_argument('--execute',action='store_true')
    cut=sub.add_parser('cut');cut.add_argument('--control',type=Path,required=True)
    cut.add_argument('--boundary',choices=BOUNDARIES,required=True);cut.add_argument('--output',type=Path,required=True)
    cut.add_argument('--execute',action='store_true');a=ap.parse_args()
    if a.mode=='inspect':write(a.output,transaction_code(a.resident_build));return
    if a.mode=='control':
        request=prerequisites(a.home,a.save,a.runtime,a.resident_build,a.confirm_us,a.layout_compiler)
    else:request,proof=verify_control(a.control)
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    write(out/'REQUEST.json',request if a.mode=='control' else dict(schema='si34-v3-save-cut-request/1',
        control=pin(a.control),boundary=a.boundary,selected=proof['selected'][a.boundary],wrapper=pin(__file__)))
    if not a.execute:
        write(out/'PLAN-ONLY.json',dict(guest_executed=False,passed=False,prerequisites_verified=True,
            source_deletion_allowed=False));return
    try:
        copy_input(request,out)
        if a.mode=='control':
            segment=out/'segment';execute_segment(invocation(request,segment),segment)
            comparison=passive_comparison(request,segment/'result.json');recheck_request(request)
            result=dict(schema='si34-v3-save-passive-control/1',request=pin(out/'REQUEST.json'),
                segment=pin(segment/'result.json'),comparison=comparison,passed=True,guest_executed=True,
                fault_executed=False,physical_execution=False,whole_system_durability_qualified=False)
        else:
            selected=proof['selected'][a.boundary];segment=out/'segment-cut'
            execute_segment(invocation(request,segment,'power-cycle-model',selected),segment)
            r,p=verify_segment(segment/'result.json','power-cycle-model');before=r['phases'][-1]
            tx=transaction_state(before,p,selected,request)
            control_result=load(checked(load(a.control)['segment']))
            prefix=mutation_prefix(r['audit']['path'],checked(control_result['audit']))
            medium=checked(before['media']);medium.chmod(0o444)
            cold=out/'segment-cold-boot1';execute_segment(invocation(request,cold,cold_media=medium),cold)
            cr,cp=verify_segment(cold/'result.json','none')
            require('snapshot' not in cp['input_roles'] and '--snapshot-in' not in cp['argv'] and
                cp['cold_boot1_start'] and not cp['raw_payload_intervention'] and
                cp['input_roles']['nand']==before['media'],'cold process inherited more than committed NAND')
            final=cr['phases'][-1]
            snapshot_data(final['snapshot']['path'],final['media']['path'],medium,cp['input_roles']['boot1']['path'],
                          cp['input_roles']['binary']['path'],cr['delta']['path'])
            boot=all(any(w['pc']==pc and w['hits']for w in cr['summary']['pc_watches'])for pc in (0,0x11800000,0x10000000))
            require(boot,'Boot1/Boot2/stock entry not all observed')
            verify_control(a.control)
            result=dict(schema='si34-v3-save-storage-cut/1',request=pin(out/'REQUEST.json'),
                segments=[pin(segment/'result.json'),pin(cold/'result.json')],boundary=a.boundary,
                actual_transaction=tx,control_NAND_prefix=prefix,model_cut_and_clean_cold_Boot1_completed=True,
                committed_NAND_only=True,final_pair=dict(snapshot=final['snapshot'],media=final['media']),
                interrupted_pair=dict(snapshot=before['snapshot'],media=before['media']),
                strict_reopen_pending=True,semantic_file_comparison_pending=True,
                source_deletion_allowed=False,passed=False,whole_system_durability_qualified=False,
                physical_execution=False,electrical_partial_program_modeled=False)
        write(out/'RESULT.json',result);print(json.dumps(dict(result=pin(out/'RESULT.json'),mode=a.mode)))
    except Exception as error:
        write(out/'FAILURE.json',dict(passed=False,guest_may_have_executed=True,error=str(error),
            source_deletion_allowed=False,whole_system_durability_qualified=False));raise


if __name__=='__main__':main()
