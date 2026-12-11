"""Independent Standard eight-to-nine module diagnostic byte admission.

This is not installed-runtime-revision/1 and supplies no ordinary execution
permission. Existing seven-to-eight log and eight-module application gates
remain unchanged. No function in this module starts a guest or writes media.
"""
import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'host'))
import build_si34_save_publish as S
import build_si34_boot_recovery as B
import build_si34_native_oom_probe as O
import build_si34_log_progress as L
from si34_cm24_return import check, pin
from si34_launcher_manifest import verify_runtime
from phoeplatform.storage import verify_binding

BASE = 0x10000000
END = 0x116fc000
SAVE = 'native-save-publication-cm24-v1'
BOOT = 'native-boot-recovery-cm24-v1'
LOG = 'native-log-progress-cm24-v1'
IDS = ['native-return-cm24-v1', 'native-outer-return-cm24-v1', 'native-python-arena-cm24-v2',
       'native-font-pages-cm24-v1', 'native-inner-return-cm24-v1', SAVE, BOOT, LOG]
PROBE = 'native-OOM-pressure-diagnostic-cm24-v2'
SCHEMA = 'si34-standard-after-log-diagnostic-revision/1'


def checked(ref):
    check(type(ref) is dict and set(ref) == {'path', 'bytes', 'sha256'} and
          pin(ref['path']) == ref, 'exact diagnostic input changed')
    return Path(ref['path'])


def read(path):
    return json.loads(Path(path).read_text())


def exact(left, right):
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def same_content(left, right):
    return all(left[k] == right[k] for k in ('bytes', 'sha256'))


def production_shape(runtime):
    check([row['id'] for row in runtime['native_modules']] == IDS and
          runtime['diagnostic_only'] is False, 'exact production eight-module base required')
    check(runtime['container_format'] == 3 and runtime['sectors'] == 8192 and runtime['sector_bytes'] == 2048 and
          runtime['outer_sectors'] == 59008 and runtime['cpu_instances'] == 1 and
          runtime['resident_reservation_kib'] == 1792 and runtime['reserved_end'] == END and
          runtime['storage_identity']['profile'] == 'Standard' and runtime['storage_identity']['format'] == 3,
          'diagnostic cannot change Standard storage/RAM/CPU geometry')
    check(runtime['tail_canary'] == dict(address=0x116d5000, bytes=END-0x116d5000, value=0xa7) and
          runtime['used_resident_bytes'] + runtime['reserved_start'] == 0x116d5000,
          'original after-log canary ownership required')
    return {row['id']: row for row in runtime['native_modules']}


def module_contract(runtime, save_path, boot_path, probe_path):
    rows = production_shape(runtime)
    sm, save_page, ss = S.load_module(save_path)
    bm, boot_page, bs = B.load_module(boot_path)
    om, probe_page, osyms = O.load_module(probe_path)
    old_sm, _, _ = S.load_module(checked(rows[SAVE]['manifest']))
    old_bm, _, _ = B.load_module(checked(rows[BOOT]['manifest']))
    log_path = checked(rows[LOG]['manifest'])
    O.log_combination(probe_path, log_path)
    font = read(checked(rows['native-font-pages-cm24-v1']['manifest']))
    check(sm['return_module'] == rows[IDS[0]]['manifest'] == old_sm['return_module'] and
          bm['save_module'] == om['save_module'] == pin(save_path) and
          old_bm['save_module'] == rows[SAVE]['manifest'] and om['font_plan'] == font['plan'],
          'exact return/save/boot/probe/font pairing required')
    checked(font['plan'])
    check(sm.get('diagnostic_pressure_layout') == 'after-log' and sm.get('diagnostic_only') is True and
          om['schema'] == 'si34-native-OOM-probe-build/4' and om['trigger_attempt'] == 2 and
          om['final_pressure_allocator'] == 'original-wrapper' and om['runtime_module_id'] == PROBE and
          om['assigned_reservation'] == [0x116d5000, 0x116d7000] and
          len(save_page) == 0x6000 and len(boot_page) == len(probe_page) == 0x2000,
          'only second-overwrite original-wrapper after-log diagnostic is admitted')
    check(sm['original'] == bm['original'] == om['original'] == old_sm['original'] == old_bm['original'] and
          ss['pnmp_archive_allocate'] == 0x116d5000 and om['imports']['__pnmp_expected_lr'] == osyms['__pnmp_expected_lr'],
          'original code or imported allocation ABI differs')
    # Actual module loaders already compare ELF segments, initialized RX/RW,
    # original instruction ranges, imports, Save BL and all observer symbols.
    return dict(save=pin(save_path), boot=pin(boot_path), probe=pin(probe_path), log=rows[LOG]['manifest'],
                preserved_ids=[name for name in IDS if name not in (SAVE, BOOT)],
                replaced_ids=[SAVE, BOOT], appended_id=PROBE,
                regions=dict(save=[S.START, S.START+len(save_page)], boot=[B.START, B.START+len(boot_page)],
                             log=[L.START, L.END], probe=om['assigned_reservation']),
                trigger_attempt=2, final_pressure_allocator='original-wrapper',
                original_wrapper=0x103292e0, low_level_allocator=0x10329064,
                expected_allocation_return_LR=osyms['__pnmp_expected_lr'],
                Save_receipt=ss['pnsp_cm24'], temporary_owner=ss['pnft_cm24'],
                probe_ABI=om['abi'], probe_loads=om['loads'], probe_symbols=osyms,
                new_tail_canary=dict(address=0x116d7000, bytes=END-0x116d7000, value=0xa7),
                actual_native_NULL_observed=False, ordinary_second_save_retry_qualified=False)


def replay(runtime, image, save_path, boot_path, probe_path):
    """Return exact expected bytes in host RAM; never publishes an image file."""
    contract = module_contract(runtime, save_path, boot_path, probe_path)
    check(len(image) == END-BASE, 'complete production image required')
    rows = production_shape(runtime)
    expected = bytearray(image)
    raw = checked(S.load_module(save_path)[0]['original']).read_bytes()
    for identity in (SAVE, BOOT):
        row = rows[identity]
        for patch in row['patches']:
            offset = patch['address']-BASE
            after, before = bytes.fromhex(patch['after']), bytes.fromhex(patch['before'])
            check(len(after) == len(before) and expected[offset:offset+len(after)] == after,
                  'production Save/boot hook differs before diagnostic replacement')
            expected[offset:offset+len(after)] = before
    expected[S.START-BASE:B.END-BASE] = bytes([0xa7]) * (B.END-S.START)
    save_row = S.apply_save_module(expected, raw, save_path, S.START, END, rows[IDS[0]]['manifest']['path'], probe_path)
    boot_row = B.apply_module(expected, raw, boot_path, save_row['physical_start']+save_row['bytes'], END, save_path)
    used = L.verify_module(rows[LOG], expected, B.END, END)
    probe_row = O.apply_oom_probe(expected, raw, probe_path, used, END, save_path)
    future_rows = [save_row if x['id'] == SAVE else boot_row if x['id'] == BOOT else copy.deepcopy(x)
                   for x in runtime['native_modules']] + [probe_row]
    check(expected[L.START-BASE:L.END-BASE] == image[L.START-BASE:L.END-BASE], 'production log page changed')
    return expected, future_rows, contract


# Runtime provenance is reconstructed from the unchanged compiler recipe and
# the exact production source-role list, not accepted as arbitrary metadata.
RUNTIME_SOURCE_ROLES = (
    'src/si2_runtime/model_boot_disk.c', 'src/virtual_disk/pnvb_block.c',
    'src/si3_runtime/gateway.c', 'src/si3_runtime/gateway.S',
    'src/si2_runtime/model_boot_disk.ld', 'src/si3_runtime/gateway.h',
    'tools/build_si3_runtime.py', 'tools/si34_cm24_cleanup.py',
    'tools/si34_cm24_return.py', 'tools/si34_cm24_outer_return.py',
    'tools/si34_python_arena_runtime.py', 'tools/build_si34_python_arena.py',
    'tools/si34_font_pages_runtime.py', 'tools/build_si34_font_pages.py',
    'tools/si34_cm24_inner_return.py', 'tools/build_si34_save_publish.py',
    'tools/build_si34_boot_recovery.py', 'tools/build_si34_log_progress.py',
    'host/phoeplatform/storage.py',
)
DIAGNOSTIC_SOURCE_ROLES = RUNTIME_SOURCE_ROLES[:-1] + ('tools/build_si34_native_oom_probe.py',) + RUNTIME_SOURCE_ROLES[-1:]
CHANGED_SOURCE_ROLES = ('tools/build_si3_runtime.py', 'tools/build_si34_save_publish.py')


def runtime_compile_command(root, elf, compiler):
    root = Path(root)
    return [str(compiler), '-std=c11', '-mcpu=arm926ej-s', '-marm', '-Os',
            '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-fno-lto',
            '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fstack-usage',
            '-Wall', '-Wextra', '-Werror', '-nostdlib', '-DPN_SI3_RESIDENT',
            '-Wl,-T,' + str(root/'src/si2_runtime/model_boot_disk.ld'),
            '-I' + str(root/'src/virtual_disk'),
            *[str(root/role) for role in RUNTIME_SOURCE_ROLES[:4]], '-o', str(elf)]


def expected_runtime_provenance(old, new_elf):
    rows = old['sources']
    check(type(rows) is list and len(rows) == len(RUNTIME_SOURCE_ROLES),
          'complete production runtime source roles required')
    old_root = Path(rows[0]['path']).parents[2]
    check(exact(rows, [pin(old_root/role) for role in RUNTIME_SOURCE_ROLES]),
          'production runtime source role/order/pin differs')
    check(type(old['command']) is list and old['command'] and type(old['command'][0]) is str,
          'production compiler command missing')
    compiler = Path(old['command'][0]); pin(compiler)
    check(exact(old['command'], runtime_compile_command(old_root, old['elf']['path'], compiler)),
          'production compiler argv differs from supported recipe')
    new_rows = [pin(ROOT/role) for role in DIAGNOSTIC_SOURCE_ROLES]
    for row, role in zip(rows, RUNTIME_SOURCE_ROLES):
        if role not in CHANGED_SOURCE_ROLES:
            check(same_content(row, pin(ROOT/role)), 'unchanged runtime source bytes differ: ' + role)
    return dict(command=runtime_compile_command(ROOT, new_elf, compiler), sources=new_rows,
                old_source_root=str(old_root), new_source_root=str(ROOT), compiler=pin(compiler),
                replaced_source_roles=list(CHANGED_SOURCE_ROLES),
                appended_source_role='tools/build_si34_native_oom_probe.py')


def runtime_provenance(old, new):
    expected = expected_runtime_provenance(old, new['elf']['path'])
    check(exact(new['command'], expected['command']), 'diagnostic compiler argv is not the exact rebuilt recipe')
    check(exact(new['sources'], expected['sources']), 'diagnostic runtime sources are not the complete exact roles')
    return expected


def relocate_metadata(value, old_root, new_root, old_output, new_output):
    """Only two explicit absolute prefixes move; hashes and all other data stay."""
    if type(value) is str:
        return value.replace(str(old_root) + '/', str(new_root) + '/').replace(str(old_output) + '/', str(new_output) + '/')
    if type(value) is list:
        return [relocate_metadata(x, old_root, new_root, old_output, new_output) for x in value]
    if type(value) is dict:
        return {k:relocate_metadata(v, old_root, new_root, old_output, new_output) for k,v in value.items()}
    return value


def capsule_provenance(old, new, output):
    """Bind exact artifact roles and original capsule metadata after relocation."""
    output = Path(output)
    old_root = Path(old['sources'][0]['path']).parents[2]
    old_output = Path(old['model_image']['path']).parent.parent
    roles = dict(capsule='capsule/capsule.json', bound_capsule='runtime/resident-bound-capsule.json',
                 capsule_image='capsule/pages.bin', bound_capsule_image='runtime/resident-bound-pages.bin',
                 elf='runtime/gateway.elf', model_image='runtime/runtime.model.bin')
    for role, relative in roles.items():
        check(checked(new[role]) == output/relative, 'diagnostic runtime artifact role differs: ' + role)
    for role in ('elf', 'capsule_image', 'bound_capsule_image'):
        checked(old[role])
        check(same_content(old[role], new[role]), 'unchanged resident/gateway artifact bytes differ: ' + role)
    before = read(checked(old['capsule'])); after = read(checked(new['capsule']))
    check(checked(before['source']) == old_root/'tools/publish_si3_resident_physical.py' and
          checked(after['source']) == ROOT/'tools/publish_si3_resident_physical.py' and
          same_content(before['source'], after['source']), 'capsule publisher identity differs')
    expected = copy.deepcopy(before)
    for key, relative in [('initial_elf', 'resident/resident31.elf'), ('initial_profile_image', 'resident/profile-image.bin')]:
        checked(before[key])
        check(checked(after[key]) == output/relative and same_content(before[key], after[key]),
              'capsule original resident artifact differs: ' + key)
        expected[key] = after[key]
    check(checked(after['build_receipt']) == output/'resident/BUILD.json', 'capsule resident BUILD role differs')
    old_build = read(checked(before['build_receipt']))
    new_build = read(checked(after['build_receipt']))
    expected_build = relocate_metadata(old_build, old_root, ROOT, old_output, output)
    check(exact(new_build, expected_build), 'resident BUILD changed beyond exact source/output relocation')
    # The resident receipt has only current source/generated/artifact pins.
    # Historical unresolved profile pins live in the unchanged capsule instead.
    def validate_pins(value):
        if type(value) is dict:
            if set(value) == {'path','bytes','sha256'}: checked(value)
            else:
                for child in value.values(): validate_pins(child)
        elif type(value) is list:
            for child in value: validate_pins(child)
    validate_pins(new_build)
    expected['build_receipt'] = after['build_receipt']
    expected['source'] = after['source']
    check(exact(after, expected), 'capsule content changed beyond four exact provenance roles')
    old_bound = read(checked(old['bound_capsule'])); new_bound = read(checked(new['bound_capsule']))
    expected_bound = copy.deepcopy(old_bound)
    for key in ('initial_elf','initial_profile_image','build_receipt','source'):
        expected_bound[key] = after[key]
    old_binding = old_bound['gateway_binding']
    check(old_binding['source_capsule'] == old['capsule'] and old_binding['source_image'] == old['capsule_image'] and
          old_binding['gateway_elf'] == old['elf'], 'production gateway provenance differs')
    expected_bound['gateway_binding'].update(source_capsule=new['capsule'], source_image=new['capsule_image'], gateway_elf=new['elf'])
    check(exact(new_bound, expected_bound), 'bound capsule content/gateway lineage changed beyond exact roles')
    return dict(artifact_roles=roles, production_source_root=str(old_root), diagnostic_source_root=str(ROOT),
                production_output=str(old_output), diagnostic_output=str(output),
                original_resident_BUILD=before['build_receipt'], diagnostic_resident_BUILD=after['build_receipt'],
                exact_resident_BUILD_relocation=True, exact_capsule_and_bound_metadata=True,
                unchanged_resident_ELF_profile_and_page_bytes=True)


def runtime_delta(old, new, old_image, new_image, save_path, boot_path, probe_path):
    provenance = runtime_provenance(old, new)
    expected, expected_rows, contract = replay(old, old_image, save_path, boot_path, probe_path)
    allowed = {'command', 'sources', 'capsule', 'bound_capsule', 'elf', 'capsule_image', 'bound_capsule_image',
               'model_image', 'native_modules', 'diagnostic_only', 'used_resident_bytes', 'tail_canary'}
    check(set(old) == set(new), 'runtime field set changed')
    check(exact({k:v for k,v in old.items() if k not in allowed},
                {k:v for k,v in new.items() if k not in allowed}),
          'undeclared runtime geometry/PTE/device/ABI/patch metadata change')
    for key in ('elf', 'capsule_image', 'bound_capsule_image'):
        checked(old[key]); checked(new[key])
        check(same_content(old[key], new[key]), 'resident/gateway bytes changed: ' + key)
    check(exact(new['native_modules'], expected_rows) and new['diagnostic_only'] is True and
          new['used_resident_bytes'] == 0x116d7000-old['reserved_start'] and
          exact(new['tail_canary'], contract['new_tail_canary']), 'nine-module row/extent/scope differs')
    check(len(new_image) == len(old_image) and bytes(expected) == bytes(new_image),
          'new image differs outside exact module/branch reconstruction')
    proofs = []
    for runtime, image in ((old, old_image), (new, new_image)):
        capsule = read(checked(runtime['bound_capsule']))
        blob = checked(runtime['bound_capsule_image']).read_bytes()
        storage = verify_binding(checked(runtime['storage_binding']))
        proofs.append(verify_runtime(runtime, capsule, image, blob, storage))
    return dict(module_contract=contract, whole_image_bytes=len(expected),
                changed_bytes=sum(a != b for a,b in zip(old_image, new_image)),
                expected_new_image_sha256=hashlib.sha256(expected).hexdigest(),
                exact_full_image_reconstruction=True, six_production_modules_unchanged=True,
                production_log_page_unchanged=True, unchanged_runtime_fields=sorted(set(old)-allowed),
                runtime_source_command_proof=provenance,
                artifact_metadata_requires_separate_capsule_provenance=True,
                changed_artifact_and_provenance_field_roles=sorted(allowed),
                old_complete_PTE_and_ABI_proof=proofs[0], new_complete_PTE_and_ABI_proof=proofs[1],
                new_runtime_schema=SCHEMA, not_legacy_installed_revision=True,
                ordinary_execution_admission=False, actual_native_NULL_observed=False)
